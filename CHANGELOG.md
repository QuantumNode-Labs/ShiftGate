# Changelog

All notable changes to **ShiftGate** are documented in this file.

## [0.1.0] - 2026-12-28

### Added
- **`shiftgate-protocol`**: Core protocol library built on public `crypshift-core` and `crypshift-policy` `v0.2.1` (`NIST Category 5 Hybrid`), providing 72-byte stateless `HMAC-SHA256` challenge tickets, `Argon2id` (`19,456 KiB`, `t=2`, `p=1`) `.sgk` v2 operator keyfiles, length-prefixed canonical `AAD` framing, bidirectional `AES-256-GCM` response sealing, detached `Ed25519 + ML-DSA-87` record verification, and atomic file + parent-directory `fsync`.
- **`shiftgate-keygen`**: Operator and capability-gateway lifecycle CLI (`init`, `add-operator`, `revoke-key`, `rotate-gateway`, `inspect`).
- **`shiftgate-daemon`**: Zero-TCP Unix-domain-socket verification daemon supporting `systemd LoadCredential` (`$CREDENTIALS_DIRECTORY`), RFC 9112 header hardening, hot-reloaded `trust-bundle.json` revocations, post-authentication `SpentNonceFilter`, and structured `SG_SIEM_EVENT` telemetry.
- **`shiftgate-wasm`**: Zeroizing WebAssembly client session (`WasmShiftGateSession`) and browser-side detached `Ed25519 + ML-DSA-87` verifier.
- **`shiftgate-fuzz`**: Reproducible 510,000+ execution fuzzing suite covering canonical framing collision resistance, stateless challenge MAC/clock boundaries, response AEAD integrity, `.sgk` parser bounds, detached PQC record mutations, and multi-threaded hostile Unix-socket HTTP streams.
- **`web/`**: Reusable TypeScript client SDK (`shiftgateClient.ts`) and institutional operator console (`App.tsx`) with 600-second inactivity auto-zeroize and `pagehide` memory scrubbing.
- **Deployment & Verification**: Hardened `systemd` service unit, Wazuh SIEM decoder and correlation rules (`100700-100707`), polyglot verifier reference (`Node.js`, `Python`, `Go`), OPSEC WASM section stripper (`scripts/build_wasm.py`), live E2E test runner (`scripts/verify_e2e.mjs`), and optional Docker sandbox.

