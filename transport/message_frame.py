# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import asyncio
import enum
import struct
from dataclasses import dataclass
from typing import Tuple

MAGIC = b"QSP1"
VERSION = 1

# Header:
# magic(4) ver(1) type(1) flags(2) session_id(16) seq(4) epoch(4) payload_len(4) sig_len(4)
_HDR_STRUCT = struct.Struct("!4sBBH16sIIII")
HDR_SIZE = _HDR_STRUCT.size

# Safety limits (Stage139/140 rationale)
MAX_PAYLOAD_LEN = 1_000_000   # 1 MB
MAX_SIG_LEN = 25_000         # allow large stub signatures


class QSPFrameType(enum.IntEnum):
    HANDSHAKE = 1
    TEXT = 2
    REKEY = 3
    CLOSE = 4
    ERROR = 5


@dataclass(frozen=True)
class QSPFrameHeader:
    version: int
    frame_type: QSPFrameType
    flags: int
    session_id: bytes  # 16 bytes
    seq: int
    epoch: int
    payload_len: int
    sig_len: int


class FrameDecodeError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}:{detail}")
        self.code = code
        self.detail = detail


def _pack_header(h: QSPFrameHeader) -> bytes:
    if len(h.session_id) != 16:
        raise ValueError("session_id must be 16 bytes")
    return _HDR_STRUCT.pack(
        MAGIC,
        h.version & 0xFF,
        int(h.frame_type) & 0xFF,
        h.flags & 0xFFFF,
        h.session_id,
        h.seq & 0xFFFFFFFF,
        h.epoch & 0xFFFFFFFF,
        h.payload_len & 0xFFFFFFFF,
        h.sig_len & 0xFFFFFFFF,
    )


def _unpack_header(b: bytes) -> QSPFrameHeader:
    try:
        magic, ver, ftype, flags, sid, seq, epoch, plen, slen = _HDR_STRUCT.unpack(b)
    except Exception as e:
        raise FrameDecodeError("BAD_HEADER", f"unpack_failed:{e}")

    if magic != MAGIC:
        raise FrameDecodeError("BAD_MAGIC", "magic_mismatch")
    if ver != VERSION:
        raise FrameDecodeError("BAD_VERSION", f"ver={ver}")

    # type check
    try:
        ft = QSPFrameType(ftype)
    except Exception:
        raise FrameDecodeError("BAD_TYPE", f"type={ftype}")

    if plen < 0 or plen > MAX_PAYLOAD_LEN:
        raise FrameDecodeError("LEN_TOO_LARGE", f"payload_len={plen}")
    if slen < 0 or slen > MAX_SIG_LEN:
        raise FrameDecodeError("SIG_TOO_LARGE", f"sig_len={slen}")

    return QSPFrameHeader(
        version=ver,
        frame_type=ft,
        flags=flags,
        session_id=sid,
        seq=seq,
        epoch=epoch,
        payload_len=plen,
        sig_len=slen,
    )


def encode_frame(
    frame_type: QSPFrameType,
    session_id: bytes,
    seq: int,
    epoch: int,
    payload: bytes,
    signature: bytes = b"",
    flags: int = 0,
) -> bytes:
    payload = payload or b""
    signature = signature or b""
    h = QSPFrameHeader(
        version=VERSION,
        frame_type=frame_type,
        flags=flags,
        session_id=session_id,
        seq=seq,
        epoch=epoch,
        payload_len=len(payload),
        sig_len=len(signature),
    )
    return _pack_header(h) + payload + signature


def decode_frame(data: bytes) -> Tuple[QSPFrameHeader, bytes, bytes]:
    if len(data) < HDR_SIZE:
        raise FrameDecodeError("FRAME_TOO_SHORT", "len<data_hdr")
    h = _unpack_header(data[:HDR_SIZE])
    need = HDR_SIZE + h.payload_len + h.sig_len
    if len(data) != need:
        raise FrameDecodeError("FRAME_LEN_MISMATCH", f"need={need} got={len(data)}")
    payload = data[HDR_SIZE : HDR_SIZE + h.payload_len]
    sig = data[HDR_SIZE + h.payload_len :]
    return h, payload, sig


async def read_frame(reader: asyncio.StreamReader) -> Tuple[QSPFrameHeader, bytes, bytes]:
    # Stage139/140: normalize short reads and decode issues
    try:
        hdr_bytes = await reader.readexactly(HDR_SIZE)
    except asyncio.IncompleteReadError as e:
        # 0 bytes read on expected header -> SHORT_HEADER
        got = len(e.partial) if e.partial else 0
        raise FrameDecodeError("SHORT_HEADER", f"incomplete_header got={got}")

    h = _unpack_header(hdr_bytes)

    payload = b""
    sig = b""

    try:
        if h.payload_len:
            payload = await reader.readexactly(h.payload_len)
        if h.sig_len:
            sig = await reader.readexactly(h.sig_len)
    except asyncio.IncompleteReadError as e:
        got = len(e.partial) if e.partial else 0
        raise FrameDecodeError("SHORT_BODY", f"incomplete_body got={got}")

    return h, payload, sig
