# MIT License © 2025 Motohiro Suzuki
"""
Stage140: QSP Async Server (Pluggable Signature Engine)

- transport.message_frame: encode_frame / read_frame
- Stage139 safety: decode error normalization (FrameDecodeError)
- Stage140: SignatureEngine abstraction + handshake negotiation

Handshake flow (2-phase):
1) CLIENT_HELLO (HANDSHAKE, flags=HELLO, unsigned):
   payload: {"sig_engines":[...]}
2) SERVER_HELLO (HANDSHAKE, flags=SERVER_HELLO, signed with chosen engine):
   payload: {"ok":true,"sig_engine":"...","epoch":1}
3) CLIENT_FINISH (HANDSHAKE, flags=CLIENT_FINISH, signed with chosen engine):
   payload: {"finish":true}

After finish: all frames must be signed and verified.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Optional

from qsp_core.key_manager import KeyManager
from qsp_core.policy import (
    client_supported_sig_engines,
    choose_sig_engine,
    FLAG_HS_HELLO,
    FLAG_HS_SERVER_HELLO,
    FLAG_HS_CLIENT_FINISH,
)
from qsp_core.sig_engine import SignatureEngine, make_engine

from transport.message_frame import (
    QSPFrameType,
    encode_frame,
    read_frame,
    FrameDecodeError,
)

LOG = logging.getLogger("ST140.SERVER")


def _default_initial_key() -> bytes:
    # Client and server must match.
    import hashlib
    return hashlib.sha256(b"stage140-default-initial-key").digest()


class QSPServerAsync:
    def __init__(self, host: str = "127.0.0.1", port: int = 9033, initial_key: Optional[bytes] = None) -> None:
        self.host = host
        self.port = port
        self.initial_key = initial_key or _default_initial_key()
        self._server: Optional[asyncio.base_events.Server] = None

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
        addr = self._server.sockets[0].getsockname() if self._server and self._server.sockets else (self.host, self.port)
        LOG.info("Listening on %r", addr)
        async with self._server:
            await self._server.serve_forever()

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        LOG.info("Session opened: %r", peer)

        km = KeyManager.create(self.initial_key)
        engine: Optional[SignatureEngine] = None
        established = False

        try:
            while True:
                try:
                    hdr, payload, sig_bytes = await read_frame(reader)
                except FrameDecodeError as e:
                    # Stage139/140: normalize decode errors, do not crash server.
                    LOG.info("DECODE_ERROR code=%s detail=%s peer=%r", e.code, e.detail, peer)
                    # Before established, safest is just close.
                    # After established, send ERROR then close.
                    if established:
                        await self._send_error(writer, km, engine, code=e.code, detail=e.detail)
                    break

                # --- Handshake flow ---
                if hdr.frame_type == QSPFrameType.HANDSHAKE and (hdr.flags & FLAG_HS_HELLO):
                    # CLIENT_HELLO is unsigned by design (policy).
                    # Bind session_id to the client's value for subsequent signing domain separation.
                    km.session_id = hdr.session_id

                    try:
                        hello = json.loads(payload.decode("utf-8"))
                        client_list = hello.get("sig_engines", [])
                        if not isinstance(client_list, list):
                            client_list = []
                    except Exception:
                        client_list = []

                    chosen = choose_sig_engine(client_list)
                    engine = make_engine(chosen, km.sig_key)

                    LOG.info("HANDSHAKE_HELLO sid=%s chosen_engine=%s", km.session_id[:6], chosen)

                    reply = json.dumps(
                        {"ok": True, "sig_engine": chosen, "epoch": km.epoch},
                        separators=(",", ":"),
                    ).encode("utf-8")

                    await self._send_frame(writer, km, engine, QSPFrameType.HANDSHAKE, reply, flags=FLAG_HS_SERVER_HELLO)
                    continue

                if hdr.frame_type == QSPFrameType.HANDSHAKE and (hdr.flags & FLAG_HS_CLIENT_FINISH):
                    # CLIENT_FINISH must be signed with the chosen engine
                    if engine is None:
                        await self._send_error(writer, km, None, code="NO_ENGINE", detail="client_finish_before_engine")
                        break

                    ok = self._verify_frame(km, engine, hdr.frame_type, hdr.flags, hdr.seq, hdr.epoch, hdr.session_id, payload, sig_bytes)
                    LOG.info("HANDSHAKE_FINISH verify=%s sid=%s", ok, hdr.session_id[:6])

                    if not ok:
                        await self._send_error(writer, km, engine, code="BAD_SIG", detail="handshake_finish_verify_failed")
                        break

                    established = True
                    ack = json.dumps({"established": True, "epoch": km.epoch}, separators=(",", ":")).encode("utf-8")
                    await self._send_frame(writer, km, engine, QSPFrameType.HANDSHAKE, ack, flags=FLAG_HS_CLIENT_FINISH)
                    continue

                # --- Post-establishment requires signatures ---
                if not established:
                    # If client sends anything else before finish, close.
                    LOG.info("UNESTABLISHED_FRAME type=%s flags=%d -> close", hdr.frame_type, hdr.flags)
                    break

                assert engine is not None

                ok = self._verify_frame(km, engine, hdr.frame_type, hdr.flags, hdr.seq, hdr.epoch, hdr.session_id, payload, sig_bytes)
                LOG.info("%s verify=%s sid=%s seq=%d epoch=%d bytes=%d",
                         hdr.frame_type, ok, hdr.session_id[:6], hdr.seq, hdr.epoch, len(payload))

                if not ok:
                    await self._send_error(writer, km, engine, code="BAD_SIG", detail="verify_failed")
                    break

                if hdr.frame_type == QSPFrameType.TEXT:
                    try:
                        txt = payload.decode("utf-8", errors="replace")
                    except Exception:
                        txt = "<binary>"
                    ack = ("ACK:" + txt).encode("utf-8", errors="replace")
                    await self._send_frame(writer, km, engine, QSPFrameType.TEXT, ack, flags=0)
                    continue

                if hdr.frame_type == QSPFrameType.REKEY:
                    new_epoch = km.bump_epoch()
                    reply = json.dumps({"rekey": True, "epoch": new_epoch}, separators=(",", ":")).encode("utf-8")
                    await self._send_frame(writer, km, engine, QSPFrameType.REKEY, reply, flags=0)
                    continue

                if hdr.frame_type == QSPFrameType.CLOSE:
                    break

                if hdr.frame_type == QSPFrameType.ERROR:
                    # client sent error; just close
                    break

                await self._send_error(writer, km, engine, code="UNKNOWN_FRAME", detail=f"type={int(hdr.frame_type)}")
                break

        except asyncio.IncompleteReadError:
            pass
        except Exception:
            LOG.exception("Server handler crashed")
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            LOG.info("Session closed: %r", peer)

    def _verify_frame(
        self,
        km: KeyManager,
        engine: SignatureEngine,
        frame_type: QSPFrameType,
        flags: int,
        seq: int,
        epoch: int,
        session_id: bytes,
        payload: bytes,
        sig_bytes: bytes,
    ) -> bool:
        msg = km.sign_message_bytes(
            frame_type=int(frame_type),
            flags=int(flags),
            seq=int(seq),
            epoch=int(epoch),
            payload=payload,
            session_id=session_id,  # IMPORTANT: verify against header sid
        )
        return engine.verify(msg, sig_bytes)

    async def _send_error(self, writer: asyncio.StreamWriter, km: KeyManager, engine: Optional[SignatureEngine], *, code: str, detail: str) -> None:
        obj = {"error": True, "code": code, "detail": detail}
        payload = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        await self._send_frame(writer, km, engine, QSPFrameType.ERROR, payload, flags=0)

    async def _send_frame(
        self,
        writer: asyncio.StreamWriter,
        km: KeyManager,
        engine: Optional[SignatureEngine],
        frame_type: QSPFrameType,
        payload: bytes,
        flags: int = 0,
    ) -> None:
        seq = km.next_seq()
        epoch = km.epoch

        sig_bytes = b""
        if engine is not None:
            msg = km.sign_message_bytes(int(frame_type), flags, seq, epoch, payload, session_id=km.session_id)
            sig_bytes = engine.sign(msg)

        blob = encode_frame(
            frame_type=frame_type,
            flags=flags,
            session_id=km.session_id,
            seq=seq,
            epoch=epoch,
            payload=payload,
            signature=sig_bytes,
        )
        writer.write(blob)
        await writer.drain()
