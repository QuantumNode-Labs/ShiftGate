# Security Policy -- ShiftGate

**QuantumNode-Labs** treats cryptographic memory safety, post-quantum key custody, stateless DoS resistance, and mutual transport authentication as primary security invariants.

## Supported Versions

| Crate / Component | Version | Security Support |
| :--- | :--- | :--- |
| `shiftgate-protocol` | `0.1.x` | Active |
| `shiftgate-keygen` | `0.1.x` | Active |
| `shiftgate-daemon` | `0.1.x` | Active |
| `shiftgate-wasm` | `0.1.x` | Active |
| `shiftgate-console` (`web/`) | `0.1.x` | Active |

## Built-in Security Invariants

1. **Memory Safety and Zeroization:**
   - `#![forbid(unsafe_code)]` is enforced across every Rust crate in the workspace (`shiftgate-protocol`, `shiftgate-keygen`, `shiftgate-daemon`, `shiftgate-wasm`, and `shiftgate-fuzz`).
   - All passphrases, `Argon2id` intermediate key material, `HKDF-SHA256` subkeys, capability seeds, and ephemeral response keys are wrapped in `zeroize::Zeroizing` or `CrypShift` `SecretBytes<N>` (`ZeroizeOnDrop`).
   - `WasmShiftGateSession` keeps private signing keys strictly inside WebAssembly linear memory, enforces a 600-second inactivity watchdog, and triggers immediate zeroization on manual lock or browser `pagehide`.
2. **NIST Category 5 Hybrid Enforcement:**
   - All cryptographic operations route through `crypshift-core` and `crypshift-policy` (`v0.2.1`) pinned to `minimum_nist_level: 5` and `require_hybrid: true` (`Ed25519 + ML-DSA-87`, `X25519 + ML-KEM-1024`, `AES-256-GCM`).
   - Structural pre-checks reject downgraded or malformed tokens in `O(1)` before executing lattice verification.
3. **Stateless Pre-Auth & Bidirectional Response Integrity:**
   - `POST /challenge` allocates `0 bytes` in server memory via 72-byte `HMAC-SHA256` tickets; nonces enter the bounded `SpentNonceFilter` only after `Ed25519 + ML-DSA-87` and constant-time `SHA-256(envelope)` checks pass.
   - Every HTTP response is encrypted and status-bound under `AES-256-GCM` using a single-use 32-byte `resp_key` delivered inside the `ML-KEM-1024` request ciphertext.

For full threat boundaries and explicit out-of-scope assumptions, review [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Reporting a Vulnerability

Please do **not** open public GitHub issues for suspected cryptographic, parser, authentication, or memory-safety vulnerabilities.

1. Report privately via GitHub Security Advisories (`https://github.com/QuantumNode-Labs/ShiftGate/security/advisories/new`) or email `contact@quantumnode.com.co`.
2. Include a minimal reproduction, affected component/commit, and impact assessment.
3. Reports are acknowledged within 48 hours and coordinated for a patched release prior to public disclosure.

