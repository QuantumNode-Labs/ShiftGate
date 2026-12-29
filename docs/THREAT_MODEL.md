# ShiftGate Threat Model & Security Architecture

ShiftGate is a **Post-Quantum Proof-of-Possession (`PQC-PoP`) & Bidirectional Sealed-Transport Administrative Gateway** built on [`crypshift-core`](https://crates.io/crates/crypshift-core) and [`crypshift-policy`](https://crates.io/crates/crypshift-policy) (`v0.2.1`, **NIST Category 5 Hybrid**).

This document defines the exact cryptographic primitives, threat assumptions, mitigated attack classes, and explicit out-of-scope boundaries.

---

## 1. Cryptographic Baseline (`NIST Category 5 Hybrid`)

ShiftGate enforces `minimum_nist_level: 5` and `require_hybrid: true` in `CrypShift`, rejecting classical-only or lower-category suites at policy validation time:

| Layer | Suite / Construction | Security Property |
| :--- | :--- | :--- |
| **Operator Keyfile KDF** | `Argon2id` (`m = 19,456 KiB`, `t = 2`, `p = 1`, `32 B` CSPRNG salt) + `HKDF-SHA256` | Memory-hard resistance against offline GPU/ASIC brute-force of stolen `.sgk` files |
| **Operator Keyfile AEAD** | `AES-256-GCM` (`AAD = "SGK-V2-OUTER-HEADER"`) + inner sealed `CrypShift` keyset | Local integrity verification inside WASM; wrong passphrase produces **0 network packets** |
| **Capability Routing** | `SHA-256("SG-CAPABILITY-GATEWAY-V1:" \|\| gateway_seed_32B)[0..24]` | Unadvertised `192`-bit `/__sgg_<48hex>/` prefix derived in WASM; never present in static JS/HTML |
| **Stateless Challenge** | `nonce_32B \|\| issued_u64_be \|\| HMAC-SHA256(secret_32B, dom \|\| nonce \|\| issued)` | `0 bytes` allocated in daemon RAM on `POST /challenge`; eliminates unauthenticated challenge-pool DoS |
| **Proof-of-Possession** | `Ed25519 + ML-DSA-87` (`CS-PQC+JWT`) | Classical + FIPS 204 Category 5 hybrid signature binding `sub`, `act`, `chl`, `iat`, `exp`, and `env_sha256` |
| **Request Confidentiality** | `X25519 + ML-KEM-1024` + `AES-256-GCM` | Classical + FIPS 203 Category 5 hybrid KEM protecting commands and ephemeral `resp_key` beneath TLS/CDN |
| **Response Integrity** | `AES-256-GCM(resp_key_32B, nonce_12B, canonical_aad(act, chl, http_status))` | Mutual response encryption and status-code binding; blocks MITM response spoofing (e.g., `401 -> 200`) |
| **Record Persistence** | Detached `Ed25519 + ML-DSA-87` + `atomic_write_with_dir_fsync` | End-to-end non-repudiation on disk + crash-consistent file and parent-directory `fsync` |

---

## 2. Adversarial Model & Mitigated Threats

### 2.1 TLS-Terminating Reverse Proxies, CDNs, and Intercepting Proxies (MITM)
- **Threat**: An adversary operating or compromising a TLS-terminating CDN edge, corporate proxy, or local intercepting tool (e.g., Burp Suite) inspects or modifies HTTP payloads and status codes between the browser and the origin server.
- **Mitigation**:
  1. **Zero Network Credentials**: Passphrases and private keys never leave local WASM linear memory.
  2. **Application-Layer Hybrid KEM**: Every command payload is encapsulated to the daemon's `X25519 + ML-KEM-1024` public key before entering `fetch()`. Terminating TLS reveals only opaque `application/octet-stream` ciphertext.
  3. **Harvest-Now-Decrypt-Later (HNDL) Resistance**: Recorded traffic remains confidential against both classical adversaries (`X25519`) and cryptographically relevant quantum computers (`ML-KEM-1024`).
  4. **Bidirectional Response Authentication**: The client generates a fresh single-use 32-byte `resp_key` per request inside WASM and seals it inside the `ML-KEM-1024` request envelope. The daemon encrypts its response with `resp_key` and binds `(action, challenge_ticket_bytes, http_status)` into `AES-256-GCM` AAD. Rewriting an HTTP `401` to `200 {"ok":true}` fails AEAD tag verification inside WASM.

### 2.2 Unauthenticated Denial-of-Service on `/challenge`
- **Threat**: If an attacker discovers `/__sgg_<48hex>/challenge` (e.g., from browser history or network logs), flooding `POST /challenge` on a stateful challenge pool would evict legitimate nonces or exhaust memory.
- **Mitigation**: `POST /challenge` is **100% stateless**. The daemon issues a 72-byte `HMAC-SHA256`-authenticated ticket and allocates `0 bytes` in memory. A nonce is recorded in the bounded `SpentNonceFilter` **only after**:
  1. Pre-check rejects missing or downgraded `CS-PQC+JWT` headers,
  2. `Ed25519 + ML-DSA-87` signature verification succeeds against an active operator in `trust-bundle.json`,
  3. Strict `claims.sub == header.kid` and constant-time `SHA-256(envelope) == claims.env_sha256` checks pass, and
  4. Stateless HMAC ticket MAC and 20-second TTL (`+/- 10s` clock skew) validate.

### 2.3 Replay, Cross-Endpoint Substitution, and Delimiter Injection
- **Threat**: Replaying a captured `(X-CrypShift-Token, body)` pair within its 20s TTL, re-routing a signed `/ping` request to `/delete`, impersonating another active operator's `KeyId` on `/upsert`, or injecting delimiter characters into fields to collide `AAD`.
- **Mitigation**:
  - `SpentNonceFilter` atomically marks each authenticated 32-byte challenge nonce as spent for its full validity window (`TTL + skew + 5s`), immediately rejecting replays with HTTP `401` (`SG_AUDIT_EVENT: auth_challenge_replay_blocked`).
  - Both `claims.act` and length-prefixed `AAD` (`key:<u32_be_len>:bytes\n`) bind the exact route action, raw 72-byte challenge ticket, and 64-bit `iat` without separator ambiguity.
  - `VaultCommand::Upsert` requires `record.operator_kid == authed_kid` and enforces a `+/- 300s` timestamp window.

### 2.4 Stolen Operator Keyfile (`.sgk`) or Compromised Former Operator
- **Threat**: An operator's laptop backup leaks `shiftgate-alice.sgk`, or an operator leaves the organization.
- **Mitigation**:
  - Each `.sgk` is sealed with a fresh 256-bit salt and `Argon2id` (`19 MiB` RAM, `2` passes), followed by dual `HKDF-SHA256` subkeys (`outer_key` + `CrypShift` `sks_kek`).
  - Each operator has an **independent** `Ed25519 + ML-DSA-87` keypair (`KeyId`). Running `shiftgate-keygen revoke-key --key-id <kid>` atomically updates `trust-bundle.json` via temp-file + directory `fsync`. `shiftgate-daemon` reloads `trust-bundle.json` on verification, revoking access immediately with **zero daemon downtime** and zero impact on other operators.
  - If the capability URL prefix `/__sgg_<48hex>/` is exposed in a screenshot, `shiftgate-keygen rotate-gateway` rotates `gateway.seed` without invalidating existing signed records.

### 2.5 Server Disk Read Disclosure & Build Artifact Reconnaissance
- **Threat**: Partial filesystem read of `/etc/shiftgate/server/server-kem.csks`, or reverse-engineering `.wasm` / native binaries to harvest developer usernames and directory structures.
- **Mitigation**:
  - `shiftgate-daemon` natively resolves `server-kem.kek` and `challenge-hmac.secret` from `systemd`'s isolated `tmpfs` `$CREDENTIALS_DIRECTORY` (`LoadCredential` / `LoadCredentialEncrypted`), keeping unsealing secrets separated from `server-kem.csks`.
  - Release builds apply `--remap-path-prefix` and `scripts/build_wasm.py` strips Wasm `name`, `producers`, and `.debug_*` custom sections while scrubbing residual path literals.

---

## 3. Explicit Out-of-Scope Threats (Honest Boundaries)

ShiftGate does **not** claim protection against the following scenarios:

1. **Active Endpoint Malware or Malicious Browser Extensions During an Unlocked Session**:
   While `WasmShiftGateSession` isolates private keys inside WebAssembly linear memory (rather than JavaScript strings), zeroizes buffers on lock/unload/`pagehide`, and enforces a `600s` inactivity watchdog, an attacker with same-origin XSS, a malicious browser extension with debugger permissions, or OS-level memory access on the operator's workstation *while the tab is unlocked* can invoke actions or inspect browser process memory. ShiftGate enforces strict `Content-Security-Policy` (`default-src 'self'; object-src 'none'; frame-ancestors 'none'`) to minimize XSS surface, and operators should use dedicated, extension-free browser profiles.
2. **Malicious Origin Replacement of Static HTML/WASM Assets**:
   Like any browser-delivered web cryptography client, if an adversary compromises the origin web server or CDN *and* serves a backdoored `.js`/`.wasm` bundle before the operator selects their `.sgk`, the trojaned client could capture the passphrase. High-assurance deployments can host their client `.wasm` bundle locally on `127.0.0.1` (pointing requests to the remote HTTPS capability origin) or enforce Subresource Integrity (`SRI`).
3. **Full Root Compromise of the Daemon Host**:
   A root attacker on the daemon host while `shiftgate-daemon` is running can read process memory or `/run/systemd/credentials`. Hardware HSMs/TPMs (`systemd-creds encrypt --with-key=tpm2`) reduce at-rest exposure prior to boot.
4. **Volumetric L3/L4/L7 Network Floods**:
   Stateless HMAC challenge tickets prevent application-memory exhaustion on `/challenge`, and `MAX_CONCURRENT_CONNECTIONS` bounds daemon worker threads, but volumetric bandwidth saturation must still be absorbed at the network edge or firewall.

