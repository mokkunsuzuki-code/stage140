# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations
from typing import List

# Handshake flags (bitmask)
FLAG_HS_HELLO = 0x0001
FLAG_HS_SERVER_HELLO = 0x0002
FLAG_HS_CLIENT_FINISH = 0x0004

def client_supported_sig_engines() -> List[str]:
    # In Stage140, we offer both baseline and SPHINCS+ boundary stub.
    return ["SPHINCS_STUB", "HMAC"]

def choose_sig_engine(client_list: List[str]) -> str:
    # Server policy: prefer SPHINCS boundary if offered; else HMAC.
    if "SPHINCS_STUB" in client_list:
        return "SPHINCS_STUB"
    if "HMAC" in client_list:
        return "HMAC"
    return "HMAC"
