Stage140: SPHINCS+ Stub Integration & Rekey Verification
MIT License © 2025 Motohiro Suzuki

## Overview
Stage140 is a major milestone of the QSP (Quantum-Safe Protocol) project.
This stage integrates a **SPHINCS+ signature stub** into the transport layer,
verifying that the protocol can operate correctly with a
*post-quantum signature interface* before switching to a full SPHINCS+ implementation.

The focus is **protocol correctness**, not cryptographic strength.

## Goals
- Replace legacy signature logic with a SPHINCS-compatible interface
- Maintain async client/server operation
- Preserve REKEY correctness across epochs
- Validate behavior under benchmark and fuzz testing

## What This Stage Proves
- Signature engine abstraction works
- Rekey does not break signed transport
- Error-frame handling remains stable
- Protocol remains robust under malformed input

## Key Features
- Async TCP client/server
- Custom binary frame format (QSPFrameHeader)
- AEAD-based payload protection
- Epoch-based REKEY
- SPHINCS_STUB signature engine
- Deterministic error handling (ERROR frame + normalization)

## Bench Result (Example)
- 200 message round-trip
- ~380 msgs/sec (local loopback)
- No signature-related failures

## Fuzz Test Result
- Random / malformed frames rejected
- No crashes or undefined behavior
- Sessions closed deterministically

## Scope (Explicitly Out of Scope)
- Full SPHINCS+ cryptographic security
- External PQC libraries
- Production deployment

## Directory Structure
stage140/
├─ api/
├─ diagnostics/
├─ qsp_core/
│ ├─ crypto.py
│ ├─ crypto_aead.py
│ ├─ hkdf.py
│ ├─ key_epoch.py
│ ├─ key_manager.py
│ ├─ key_switch.py
│ ├─ sig_adapter.py
│ ├─ sig_engine.py
│ └─ qsp_108_protocol.py
├─ transport/
├─ run_server140.py
├─ run_client140.py
├─ run_bench140_text.py
├─ run_fuzz140.py
├─ SPEC_140.md
└─ LICENSE

shell
コードをコピーする

## Why This Matters
This stage confirms that QSP can **evolve its cryptographic primitives**
without rewriting the transport protocol — a critical requirement for
post-quantum migration.

## License
MIT License © 2025 Motohiro Suzuki