# MIT License © 2025 Motohiro Suzuki
"""
Stage140: QSP Async Client (Pluggable Signature Engine)

Handshake flow (2-phase):
1) CLIENT_HELLO (unsigned)
2) SERVER_HELLO (signed) -> choose engine
3) CLIENT_FINISH (signed) -> establish

After finish: sign all frames and verify server signatures.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from dataclasses import dataclass
from typing import Optional

from qsp_core.key_manager import KeyManager
from qsp_core.policy import (
    client_supported_sig_engines,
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

log = logging.getLogger("ST140.CLIENT")


def _default_initial_key() -> bytes:
    import hashlib
    return hashlib.sha256(b"stage140-default-initial-key").digest()


@dataclass
class _State:
    session_id: bytes
    seq: int = 0
    epoch: int = 1
    established: bool = False


class QSPClientAsync:
    def __init__(self, host: str = "127.0.0.1", port: int = 9033) -> None:
        self.host = host
        self.port = port
        self.reader: Optional[asyncio.StreamReader] = None
        self.writer: Optional[asyncio.StreamWriter] = None

        self.st = _State(session_id=os.urandom(16))
        self.km = KeyManager.create(_default_initial_key(), session_id=self.st.session_id)

        self.engine: Optional[SignatureEngine] = None

    def _next_seq(self) -> int:
        self.st.seq += 1
        return self.st.seq

    async def _send_frame(self, frame_type: QSPFrameType, payload: bytes = b"", *, flags: int = 0, signed: bool = True) -> None:
        if not self.writer:
            raise RuntimeError("writer is not ready. call connect() first.")

        seq = self._next_seq()
        epoch = self.st.epoch

        sig = b""
        if signed:
            if self.engine is None:
                raise RuntimeError("signature_engine_not_ready")
            msg = self.km.sign_message_bytes(int(frame_type), flags, seq, epoch, payload, session_id=self.st.session_id)
            sig = self.engine.sign(msg)

        blob = encode_frame(
            frame_type=frame_type,
            session_id=self.st.session_id,
            seq=seq,
            epoch=epoch,
            payload=payload,
            signature=sig,
            flags=flags,
        )
        self.writer.write(blob)
        await self.writer.drain()

    async def _recv_frame(self):
        if not self.reader:
            raise RuntimeError("reader is not ready. call connect() first.")
        return await read_frame(self.reader)

    def _verify_server(self, hdr, payload: bytes, sig: bytes) -> bool:
        if self.engine is None:
            return False
        msg = self.km.sign_message_bytes(
            frame_type=int(hdr.frame_type),
            flags=int(hdr.flags),
            seq=int(hdr.seq),
            epoch=int(hdr.epoch),
            payload=payload,
            session_id=hdr.session_id,  # verify using header sid
        )
        return self.engine.verify(msg, sig)

    async def connect(self) -> None:
        self.reader, self.writer = await asyncio.open_connection(self.host, self.port)
        log.info("[CLIENT] Connected to %s:%s", self.host, self.port)

        # 1) CLIENT_HELLO (unsigned)
        hello = json.dumps({"sig_engines": client_supported_sig_engines()}, separators=(",", ":")).encode("utf-8")
        await self._send_frame(QSPFrameType.HANDSHAKE, hello, flags=FLAG_HS_HELLO, signed=False)

        # 2) SERVER_HELLO (signed with chosen engine)
        try:
            hdr, payload, sig = await self._recv_frame()
        except FrameDecodeError as e:
            log.info("[CLIENT] HANDSHAKE rejected by server (%s)", e.code)
            await self.close()
            raise RuntimeError("handshake_failed")

        if hdr.frame_type == QSPFrameType.ERROR:
            try:
                obj = json.loads(payload.decode("utf-8"))
                raise RuntimeError(f"server_error:{obj.get('code')}:{obj.get('detail')}")
            except Exception:
                raise RuntimeError("server_error")

        if not (hdr.frame_type == QSPFrameType.HANDSHAKE and (hdr.flags & FLAG_HS_SERVER_HELLO)):
            raise RuntimeError("bad_server_hello")

        # We need engine name from payload before verifying signature.
        obj = json.loads(payload.decode("utf-8"))
        chosen = obj.get("sig_engine", "HMAC")
        self.engine = make_engine(str(chosen), self.km.sig_key)

        # Now verify server_hello signature with chosen engine.
        if not self._verify_server(hdr, payload, sig):
            raise RuntimeError("server_hello_bad_sig")

        log.info("[CLIENT] server chose engine=%s epoch=%s", chosen, obj.get("epoch"))

        # 3) CLIENT_FINISH (signed)
        finish = json.dumps({"finish": True}, separators=(",", ":")).encode("utf-8")
        await self._send_frame(QSPFrameType.HANDSHAKE, finish, flags=FLAG_HS_CLIENT_FINISH, signed=True)

        # receive finish ack
        hdr2, payload2, sig2 = await self._recv_frame()
        if hdr2.frame_type == QSPFrameType.ERROR:
            raise RuntimeError("server_error_on_finish")

        if not self._verify_server(hdr2, payload2, sig2):
            raise RuntimeError("finish_ack_bad_sig")

        self.st.established = True
        log.info("[CLIENT] HANDSHAKE established")

    async def send_text(self, text: str) -> str:
        if not self.st.established:
            raise RuntimeError("session_not_established")

        data = text.encode("utf-8")
        await self._send_frame(QSPFrameType.TEXT, payload=data, flags=0, signed=True)

        hdr, payload, sig = await self._recv_frame()
        if hdr.frame_type == QSPFrameType.ERROR:
            return payload.decode("utf-8", errors="replace")

        if not self._verify_server(hdr, payload, sig):
            return "ERROR:bad_server_sig"

        return payload.decode("utf-8", errors="replace")

    async def rekey(self) -> int:
        if not self.st.established:
            raise RuntimeError("session_not_established")

        await self._send_frame(QSPFrameType.REKEY, payload=b"REKEY", flags=0, signed=True)
        hdr, payload, sig = await self._recv_frame()

        if hdr.frame_type == QSPFrameType.ERROR:
            raise RuntimeError(payload.decode("utf-8", errors="replace"))

        if not self._verify_server(hdr, payload, sig):
            raise RuntimeError("bad_server_sig")

        obj = json.loads(payload.decode("utf-8"))
        new_epoch = int(obj.get("epoch", self.st.epoch + 1))
        self.st.epoch = new_epoch
        self.km.epoch = new_epoch
        return new_epoch

    async def close(self) -> None:
        try:
            if self.writer and self.st.established and self.engine is not None:
                # best-effort CLOSE
                await self._send_frame(QSPFrameType.CLOSE, payload=b"BYE", flags=0, signed=True)
        except Exception:
            pass

        try:
            if self.writer:
                self.writer.close()
                await self.writer.wait_closed()
        finally:
            self.reader = None
            self.writer = None
            log.info("[CLIENT] closed")
