# ShiftGate

[![CI & Security Verification](https://github.com/QuantumNode-Labs/ShiftGate/actions/workflows/ci.yml/badge.svg)](https://github.com/QuantumNode-Labs/ShiftGate/actions/workflows/ci.yml)
[![CrypShift Engine](https://img.shields.io/crates/v/crypshift-policy.svg?label=crypshift-policy)](https://crates.io/crates/crypshift-policy)
[![Rust Safety](https://img.shields.io/badge/unsafe-forbidden-success.svg)](crates/shiftgate-protocol/src/lib.rs)
[![NIST Level](https://img.shields.io/badge/policy-NIST%20Category%205%20Hybrid-0052FF.svg)](docs/THREAT_MODEL.md)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-APACHE)

**Post-Quantum Proof-of-Possession (`PQC-PoP`) & Bidirectional Sealed-Transport Administrative Gateway** (`MIT OR Apache-2.0`) engineered in memory-safe Rust (`#![forbid(unsafe_code)]`) and zeroizing WebAssembly on top of [`crypshift-core`](https://crates.io/crates/crypshift-core) and [`crypshift-policy`](https://crates.io/crates/crypshift-policy) `v0.2.1`.

> **Maturity Notice:** ShiftGate is **Pre-1.0 (`v0.1.0`)** reference infrastructure built on `CrypShift v0.2.1`. Review [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and [SECURITY.md](SECURITY.md) prior to deployment in high-consequence environments.

---

## Executive Overview

Conventional administrative portals transmit bearer credentials, session cookies, or static API paths across TLS-terminating CDNs and reverse proxies, exposing control planes to endpoint discovery, Harvest-Now-Decrypt-Later (`HNDL`) traffic capture, credential replay, and intercepting-proxy response manipulation.

**ShiftGate** eliminates network-transmitted secrets and static gateway routes through four tightly coupled mechanisms:

1. **Local WebAssembly Custody & Capability-URL Derivation (`Argon2id` + `HKDF-SHA256`):**
   - Each operator holds an independent `.sgk` v2 keyfile sealed under `Argon2id` (`m = 19,456 KiB`, `t = 2`, `p = 1`) and `AES-256-GCM`.
   - Unsealing executes strictly inside WebAssembly linear memory (`WasmShiftGateSession`). An invalid passphrase aborts locally in the browser with **0 network packets emitted**.
   - Upon unsealing, WASM derives an unadvertised 192-bit capability route (`/__sgg_<48hex>/`) from a 256-bit `gateway.seed` that never appears in static HTML, JavaScript, or Nginx access logs.
2. **Stateless Pre-Authentication Challenge Tickets (`0 Bytes` Allocated Pre-Auth):**
   - `POST /__sgg_<48hex>/challenge` issues a 72-byte `HMAC-SHA256` ticket (`nonce_32B || issued_u64_be || mac_32B`) without allocating state in daemon RAM, neutralizing unauthenticated challenge-pool exhaustion.
   - Nonces enter the bounded `SpentNonceFilter` **only after** `Ed25519 + ML-DSA-87` signature verification and constant-time `SHA-256(envelope)` binding succeed.
3. **Hybrid Application-Layer Envelope & Mutual Response Authentication:**
   - Every command payload (together with a fresh single-use 32-byte `resp_key`) is encapsulated under hybrid **`X25519 + ML-KEM-1024 + AES-256-GCM`** and signed with a Proof-of-Possession **`Ed25519 + ML-DSA-87`** `CS-PQC+JWT` token.
   - The daemon encrypts its HTTP response under `AES-256-GCM(resp_key)` binding `(action, challenge_ticket, http_status)` in canonical length-prefixed `AAD`. An intercepting proxy (such as Burp Suite or a compromised CDN edge) can neither inspect payloads nor rewrite `401 Unauthorized` into `200 {"ok":true}`.
4. **Detached Post-Quantum Non-Repudiation & Zero-Downtime Lifecycle:**
   - Every persisted governance record carries a detached `Ed25519 + ML-DSA-87` operator signature verified before atomic `temp-write + file fsync + rename + directory fsync`, and re-verifiable client-side inside browser WASM.
   - Operators can be added or revoked individually (`shiftgate-keygen revoke-key`) with immediate hot-reload and zero daemon downtime.

---

## Cryptographic Baseline (`NIST Category 5 Hybrid`)

ShiftGate pins `minimum_nist_level: 5` and `require_hybrid: true` in `CrypShift`:

| Protocol Layer | Algorithm / Construction | Standard / Floor | Key / Artifact Size |
| :--- | :--- | :--- | :--- |
| **Keyfile KDF** | `Argon2id` (`19,456 KiB`, `t=2`, `p=1`) + `HKDF-SHA256` | RFC 9106 / RFC 5869 | `32 B` salt -> `2 x 32 B` subkeys |
| **Capability Route** | `SHA-256("SG-CAPABILITY-GATEWAY-V1:" \|\| seed)[0..24]` | FIPS 180-4 | `192-bit` path (`/__sgg_<48hex>/`) |
| **Stateless Ticket** | `nonce_32B \|\| issued_u64_be \|\| HMAC-SHA256` | RFC 2104 | `72 B` (`144` hex chars, `20s` TTL) |
| **PoP Signature** | `ed25519-mldsa87` (`CS-PQC+JWT` + detached records) | RFC 8032 + FIPS 204 Cat-5 | `2,624 B` PK / `4,691 B` signature |
| **Request Envelope** | `x25519-mlkem1024` + `aes-256-gcm` | RFC 7748 + FIPS 203 Cat-5 | `1,600 B` PK / `1,600 B` KEM CT |
| **Mutual Response** | `aes-256-gcm` (`resp_key` bound to HTTP status) | NIST SP 800-38D | `12 B` nonce + CT + `16 B` tag |

Full binary layouts and length-prefixed `AAD` grammars are specified in [docs/WIRE_SPECIFICATION.md](docs/WIRE_SPECIFICATION.md).

---

## Protocol State Machine & Cryptographic Flow (`S0 .. S10` + `SR`)

```mermaid
flowchart LR
    subgraph WASM_Unlock ["Client WASM -- Vault Unlock"]
        S0["S0: Locked Vault (Clean RAM, 0 routes exposed)"]
        S1["S1: Keyfile .sgk Loaded in Memory"]
        S2["S2: Argon2id + HKDF Unseal in WASM Linear Memory (Derive /__sgg_48hex/)"]
    end

    subgraph Daemon_Challenge ["Daemon -- Challenge"]
        S3["S3: Stateless Challenge Ticket (TTL 20s, 32B CSPRNG + HMAC-SHA256, 0B RAM)"]
    end

    subgraph WASM_Seal ["Client WASM -- PQC Sealing"]
        S4["S4: Hybrid X25519 + ML-KEM-1024 Envelope (resp_key) + Ed25519 + ML-DSA-87 Token"]
    end

    subgraph Daemon_Verify ["Daemon -- Verification"]
        S5["S5: Pre-Auth & Signature Verify (CS-PQC+JWT Ed25519 + ML-DSA-87)"]
        S6["S6: Constant-Time SHA-256 Binding + Post-Auth Anti-Replay"]
        S7["S7: Hybrid Decapsulation (X25519 + ML-KEM-1024 + Canonical AAD)"]
    end

    subgraph Crypto_Reject ["Cryptographic Rejection"]
        SR["SR: Rejection Gate (HTTP 401 / 422 / 503)"]
    end

    subgraph Daemon_Commit ["Daemon -- Write Authorization & Commit"]
        S9["S9: Write Authorization + Detached ML-DSA-87 Record Verification"]
        S10["S10: Atomic Commit (temp write + file fsync + rename + dir fsync)"]
    end

    subgraph Client_Session ["Client WASM -- Authenticated Session"]
        S8["S8: Authenticated Session (Mutual AES-256-GCM Response Verified, 600s Watchdog)"]
    end

    S0 -->|"Select .sgk + passphrase"| S1
    S1 -.->|"Invalid header (0 packets)"| S0
    S1 -->|"Argon2id (19 MiB) + HKDF-SHA256"| S2
    S2 -.->|"Invalid AEAD tag -> wipe RAM (0 packets)"| S0

    S2 -->|"POST /__sgg_48hex/challenge (ping)"| S3
    S3 -->|"challenge_ticket_hex + server_unix"| S4
    S4 -->|"POST + X-CrypShift-Token"| S5

    S5 -->|"Valid PQC signature"| S6
    S6 -->|"Challenge consumed"| S7

    S5 -.->|"Invalid signature or claims (401)"| SR
    S6 -.->|"Digest mismatch or replay (401)"| SR
    S7 -.->|"ML-KEM or AAD failure (401)"| SR
    S9 -.->|"Invalid ID or record signature (422)"| SR

    SR -.->|"Handshake failure -> zeroize"| S0
    SR -.->|"Session open -> request fresh challenge"| S8

    S7 -->|"ping -> Sealed HTTP 200 (resp_key)"| S8
    S7 -->|"upsert or delete"| S9
    S9 -->|"Valid canonical signature"| S10
    S10 -->|"Sealed HTTP 200 (resp_key)"| S8

    S8 -->|"POST /__sgg_48hex/challenge (list / upsert / delete)"| S3
    S8 -.->|"Zeroize & Lock (600s idle or pagehide)"| S0
```

| State | Execution Boundary | Operation & Security Transition |
| :--- | :--- | :--- |
| **`S0`** | Browser + WASM | **Locked Vault**: Zero secrets in memory; zero `/__sgg_<48hex>/` capability prefixes exist in static HTML, JS, or CSS bundles. |
| **`S1`** | Browser + WASM | **Keyfile Intake**: Reads `.sgk` (`<= 256 KiB`) locally via browser File API. Structural header failure returns to `S0` with `0` network traffic. |
| **`S2`** | WASM Linear RAM | **Local KDF & Unseal**: `Argon2id` (`19,456 KiB`, `t=2`, `p=1`) -> `HKDF-SHA256` -> `AES-256-GCM` outer open -> derives `/__sgg_<48hex>/` and unseals `Ed25519 + ML-DSA-87` keyset. Wrong passphrase wipes buffers and returns to `S0` (`0` packets). |
| **`S3`** | Unix-Socket Daemon | **Stateless Ticket Issuance**: Issues `72 B` ticket (`nonce_32B \|\| issued_u64_be \|\| HMAC-SHA256`) with `20s` TTL (`0 B` stored in server RAM). |
| **`S4`** | WASM Linear RAM | **Hybrid Sealing & PoP Signing**: Mints ephemeral `32 B` `resp_key`, seals command under `X25519 + ML-KEM-1024 + AES-256-GCM`, and signs `CS-PQC+JWT` (`Ed25519 + ML-DSA-87`) binding `sub`, `act`, `chl`, `iat`, `exp`, and `env_sha256`. |
| **`S5`** | Unix-Socket Daemon | **Pre-Auth & PQC Signature Gate**: Enforces `CS-PQC+JWT` Cat-5 structural floor (`>= 6,300` chars) and verifies `Ed25519 + ML-DSA-87` against hot-reloaded `trust-bundle.json` (`+/- 10s` skew, `sub == header.kid`). Failure -> `SR` (`401`). |
| **`S6`** | Unix-Socket Daemon | **Constant-Time Binding & Anti-Replay**: Verifies `ct_eq(SHA256(body), claims.env_sha256)`, validates stateless HMAC ticket, and burns `nonce_32B` in `SpentNonceFilter`. Replay or mismatch -> `SR` (`401`). |
| **`S7`** | Unix-Socket Daemon | **Hybrid KEM Decapsulation**: Hard-pins `X25519 + ML-KEM-1024` + `AES-256-GCM`, verifies canonical length-prefixed `AAD`, and extracts `resp_key`. Failure -> `SR` (`401`). |
| **`S8`** | Browser + WASM | **Authenticated Session**: Decrypts and authenticates the daemon's `AES-256-GCM(resp_key)` response bound to HTTP status. Enforces `600s` inactivity timer + `pagehide` instant zeroization back to `S0`. |
| **`S9`** | Unix-Socket Daemon | **Write Authorization**: Enforces `record.operator_kid == authed_kid`, `+/- 300s` clock window, `SHA-256(content)`, and detached `Ed25519 + ML-DSA-87` record signature. Failure -> `SR` (`422`). |
| **`S10`** | Unix-Socket Daemon | **Crash-Safe Atomic Commit**: Writes `.tmp.*` (`0640`), calls `file.sync_all()`, atomically `rename()`s, calls `parent_dir.sync_all()`, and seals HTTP `200` response under `resp_key` -> `S8`. |
| **`SR`** | Gateway / Client | **Cryptographic Rejection Gate**: Emits structured `SG_SIEM_EVENT` alert; initial handshake failure triggers immediate client `zeroize()` (`-> S0`), while mid-session errors preserve session (`-> S8`) requiring a fresh challenge. |

---

## Quickstart

### Option A -- Native Build & Key Lifecycle CLI (Recommended for Production)

**Prerequisites:** Rust `1.85+` (`wasm32-unknown-unknown` target + `wasm-bindgen-cli 0.2.130`), Python `3.10+`, and Node.js `20+`.

```bash
# 1. Build native release binaries with host-path OPSEC remapping
RUSTFLAGS="--remap-path-prefix=$(pwd)=/src --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$HOME=/build" \
  cargo build --release -p shiftgate-keygen -p shiftgate-daemon

# 2. Build & OPSEC-sanitize shiftgate-wasm (strips Wasm `name` & `producers` sections)
python3 scripts/build_wasm.py

# 3. Build TypeScript SDK & React Operator Console -> web/dist/
cd web && npm ci && npm run build && cd ..
```

Initialize a vault and manage operators with `shiftgate-keygen`:

```bash
# Initialize server ML-KEM-1024 keyset, stateless HMAC secret, gateway seed, and first operator
./target/release/shiftgate-keygen init \
  --server-dir ./.demo-vault/server \
  --credentials-dir ./.demo-vault/credentials \
  --operators-dir ./.demo-vault/operators \
  --operator alice

# Mint an independent .sgk keyfile for a second operator (appends public key to trust-bundle.json)
./target/release/shiftgate-keygen add-operator \
  --server-dir ./.demo-vault/server \
  --credentials-dir ./.demo-vault/credentials \
  --operators-dir ./.demo-vault/operators \
  --operator bob

# Inspect active public keys in trust-bundle.json
./target/release/shiftgate-keygen inspect --server-dir ./.demo-vault/server

# Revoke a single operator KeyId (hot-reloaded immediately by shiftgate-daemon, 0 downtime)
./target/release/shiftgate-keygen revoke-key \
  --server-dir ./.demo-vault/server \
  --key-id <16-char-hex-kid>

# Rotate the 256-bit capability gateway seed (regenerates nginx-shiftgate.conf -> new /__sgg_<48hex>/)
./target/release/shiftgate-keygen rotate-gateway \
  --server-dir ./.demo-vault/server \
  --credentials-dir ./.demo-vault/credentials
```

### Option B -- 1-Command Docker Sandbox (Local Evaluation)

For isolated evaluation without installing Rust or Nginx on the host:

```bash
docker compose up --build
```

On first startup, the container initializes `./docker-vault/`, binds `shiftgate-daemon` to `/run/shiftgate/api.sock` under an unprivileged user, and serves the console on `http://127.0.0.1:8080`:
- Operator Keyfile: `./docker-vault/operators/admin/shiftgate-admin.sgk`
- Generated Passphrase: `./docker-vault/operators/admin/PASSPHRASE.txt`

---

## TypeScript SDK Usage (`web/src/shiftgateClient.ts`)

```typescript
import {
  ShiftGateClient,
  verifyRecordDetachedInWasm,
} from './shiftgateClient';

// 1. Unseal .sgk locally inside WASM linear memory (0 network packets on wrong passphrase)
const client = await ShiftGateClient.unlock(sgkFileText, passphrase);

try {
  // 2. Verify bidirectional sealed PQC transport (stateless HMAC ticket + mutual AES-256-GCM response)
  await client.ping();

  // 3. Sign a governance record in WASM (Ed25519 + ML-DSA-87) and seal via X25519 + ML-KEM-1024
  await client.upsertRecord({
    id: 'prod-root-ceremony-2026',
    title: 'Q4 Root Quorum Attestation',
    classification: 'RESTRICTED',
    content: 'Quorum 3-of-5 attested under NIST Category 5 Hybrid policy.',
  });

  // 4. List records and independently re-verify detached ML-DSA-87 signature in browser WASM
  const { records, trustBundleJson } = await client.listRecords();
  const proof = await verifyRecordDetachedInWasm(trustBundleJson, records[0]);
  console.log(`Verified ${proof.suite} for KeyId ${proof.kid} in ${proof.elapsedMs} ms`);
} finally {
  // 5. Explicitly zeroize WASM keysets, gateway prefix, and pending response keys
  client.lockAndZeroize();
}
```

---

## Production Hardening & SIEM Telemetry

1. **`systemd LoadCredential` Custody ([deploy/systemd/shiftgate-daemon.service](deploy/systemd/shiftgate-daemon.service)):**
   - Mounts `server-kem.kek` and `challenge-hmac.secret` via `LoadCredential` into an isolated kernel `tmpfs` (`$CREDENTIALS_DIRECTORY`) inaccessible to other services and separated from `/etc/shiftgate/server/server-kem.csks`.
   - Enforces `RestrictAddressFamilies=AF_UNIX`, `ProtectSystem=strict`, `NoNewPrivileges=true`, and `MemoryDenyWriteExecute=true`.
2. **Zero-Log Nginx Capability Routing:**
   - `shiftgate-keygen` generates `nginx-shiftgate.conf` with `access_log off`, `log_not_found off`, `proxy_pass_request_headers off`, and Unix-socket forwarding (`http://unix:/run/shiftgate/api.sock:/`). Set `large_client_header_buffers 4 16k;` in `http {}` to accommodate `~6.5 KB` hybrid `ML-DSA-87` headers.
3. **Wazuh SIEM Integration ([deploy/wazuh/shiftgate_siem_rules.xml](deploy/wazuh/shiftgate_siem_rules.xml)):**
   - PCRE2 decoder and correlation rules (`100700-100707`) parse structured `SG_SIEM_EVENT` logs for unencrypted probes, PQC signature failures, envelope digest mismatches, post-auth replay attempts, and burst active-response blocking.

---

## Security Fuzzing & End-to-End Verification

ShiftGate ships with an in-workspace fuzzing engine (`shiftgate-fuzz`) and a live Unix-socket + WASM E2E test suite:

```bash
# Execute 510,025 structure-aware fuzz iterations (canonical AAD collision checks, HMAC tickets,
# response AEAD tampering, Argon2id .sgk bounds, detached ML-DSA-87 mutations, and 5,000 concurrent
# hostile Unix-socket HTTP/PQC connections)
cargo run --release -p shiftgate-fuzz

# Execute live E2E verification (real WASM binary + shiftgate-daemon + replay & MITM response checks)
node scripts/verify_e2e.mjs
```

---

## Repository Architecture

| Path | Description |
| :--- | :--- |
| [`crates/shiftgate-protocol`](crates/shiftgate-protocol) | Canonical length-prefixed framing, stateless `HMAC-SHA256` tickets, `Argon2id` `.sgk` v2 keyfiles, mutual `AES-256-GCM` response sealing, and atomic file+dir `fsync` |
| [`crates/shiftgate-keygen`](crates/shiftgate-keygen) | Operator & gateway lifecycle CLI (`init`, `add-operator`, `revoke-key`, `rotate-gateway`, `inspect`) |
| [`crates/shiftgate-daemon`](crates/shiftgate-daemon) | Zero-TCP Unix-socket PQC verification & signed-record daemon (`systemd LoadCredential` + `SG_SIEM_EVENT`) |
| [`crates/shiftgate-wasm`](crates/shiftgate-wasm) | Zeroizing WebAssembly client session (`WasmShiftGateSession`) & browser detached verifier |
| [`crates/shiftgate-fuzz`](crates/shiftgate-fuzz) | Structure-aware cryptographic, parser, and multi-threaded Unix-socket fuzzer (`510,025` cases) |
| [`web/`](web) | Reusable TypeScript SDK (`src/shiftgateClient.ts`) & Institutional Operator Console (`src/App.tsx`) |
| [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) | Adversarial model, security guarantees, and explicit out-of-scope boundaries |
| [`docs/WIRE_SPECIFICATION.md`](docs/WIRE_SPECIFICATION.md) | Domain separators, binary ticket/response byte offsets, `.sgk` v2 schema, and canonical `AAD` grammar |
| [`examples/polyglot_verifiers/`](examples/polyglot_verifiers) | Cross-language backend verification reference for Node.js, Python, and Go (`CrypShift v0.2.1+`) |
| [`deploy/`](deploy) | Hardened `systemd` service unit (`LoadCredential`) & Wazuh SIEM decoder/rules (`100700-100707`) |
| [`scripts/build_wasm.py`](scripts/build_wasm.py) | Reproducible WASM builder + Custom Section (`name`, `producers`) & host-path OPSEC scrubber |
| [`scripts/verify_e2e.mjs`](scripts/verify_e2e.mjs) | Automated E2E integration & anti-MITM verification suite |

---

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
