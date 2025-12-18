# MIT License © 2025 Motohiro Suzuki
"""
Stage140: Signature Engines (pluggable)

- HMAC engine: baseline (fast, small)
- SPHINCS_STUB engine:
  - simulates very large signatures (boundary testing)
  - uses HMAC internally to keep determinism, but expands output to large size
  - verify checks size + internal tag
This is NOT a real SPHINCS+ implementation.
"""

from __future__ import annotations

import hmac
import hashlib
from dataclasses import dataclass

class SignatureEngine:
    name: str
    max_sig_size: int

    def sign(self, msg: bytes) -> bytes:  # pragma: no cover
        raise NotImplementedError

    def verify(self, msg: bytes, sig: bytes) -> bool:  # pragma: no cover
        raise NotImplementedError

@dataclass
class HMACEngine(SignatureEngine):
    key: bytes
    name: str = "HMAC"
    max_sig_size: int = 64  # real HMAC-SHA256 is 32, keep headroom

    def sign(self, msg: bytes) -> bytes:
        return hmac.new(self.key, msg, hashlib.sha256).digest()

    def verify(self, msg: bytes, sig: bytes) -> bool:
        if not isinstance(sig, (bytes, bytearray)):
            return False
        if len(sig) > self.max_sig_size:
            return False
        expect = self.sign(msg)
        return hmac.compare_digest(expect, sig)

@dataclass
class SPHINCSStubEngine(SignatureEngine):
    key: bytes
    name: str = "SPHINCS_STUB"
    # Typical SPHINCS+ signature sizes are large. We simulate a large one.
    max_sig_size: int = 20000
    target_sig_size: int = 17088  # boundary size (simulated)

    def sign(self, msg: bytes) -> bytes:
        # Build a deterministic "core" tag:
        core = hmac.new(self.key, b"SPHINCS_STUB|" + msg, hashlib.sha256).digest()
        # Expand to target size by repeating hashed blocks.
        out = bytearray()
        ctr = 0
        while len(out) < self.target_sig_size:
            blk = hmac.new(self.key, core + bytes([ctr]), hashlib.sha256).digest()
            out.extend(blk)
            ctr = (ctr + 1) % 256
        sig = bytes(out[: self.target_sig_size])
        return sig

    def verify(self, msg: bytes, sig: bytes) -> bool:
        if not isinstance(sig, (bytes, bytearray)):
            return False
        if len(sig) > self.max_sig_size:
            return False
        # Must match exactly target size in this stub policy.
        if len(sig) != self.target_sig_size:
            return False
        expect = self.sign(msg)
        return hmac.compare_digest(expect, sig)

def make_engine(name: str, key: bytes) -> SignatureEngine:
    n = (name or "").upper()
    if n in ("HMAC", "HMAC_DEMO"):
        return HMACEngine(key=key)
    if n in ("SPHINCS_STUB", "SIG_DEMO", "SPHINCS+"):
        return SPHINCSStubEngine(key=key)
    # default
    return HMACEngine(key=key)
