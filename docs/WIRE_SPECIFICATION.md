# ShiftGate Wire & Cryptographic Framing Specification (`v1 / SGK v2`)

This specification documents every domain separator, binary wire layout, JSON envelope, and canonical framing rule implemented in `crates/shiftgate-protocol`.

---

## 1. Domain Separators

| Constant | Value (ASCII) | Purpose |
| :--- | :--- | :--- |
| `POLICY_ID` | `shiftgate-nist-cat5-hybrid-v1` | Declarative `CrypShift` policy identifier |
| `TOKEN_ISSUER` | `shiftgate-operator-client` | Expected `iss` claim in `CS-PQC+JWT` |
| `TOKEN_AUDIENCE` | `shiftgate-authority-gateway` | Expected `aud` claim in `CS-PQC+JWT` |
| `KEYFILE_FORMAT` | `SHIFTGATE-PQC-KEYFILE` | `.sgk` outer format discriminator |
| `KEYFILE_HKDF_INFO` | `SHIFTGATE-KEYFILE-V2-KEY-SCHEDULE` | `HKDF-SHA256` info label expanding `Argon2id` output |
| `KEYFILE_OUTER_AAD` | `SHIFTGATE-KEYFILE-V2-OUTER-HEADER` | `AES-256-GCM` AAD protecting inner `.sgk` JSON |
| `GATEWAY_DERIVATION_DOMAIN` | `SG-API-GATEWAY-V1:` | `SHA-256` prefix deriving `/__sgg_<48hex>/` from `gateway.seed` |
| `CHALLENGE_MAC_DOMAIN` | `SG-STATELESS-CHALLENGE-V1` | `HMAC-SHA256` prefix authenticating 72-byte tickets |
| `REQUEST_AAD_DOMAIN` | `SG-REQ-ENV-V1` | Canonical AAD `dom` field for `X25519 + ML-KEM-1024` requests |
| `RESPONSE_AAD_DOMAIN` | `SG-RESP-AEAD-V1` | Canonical AAD `dom` field for `AES-256-GCM` responses |
| `RECORD_SIGNING_DOMAIN` | `SG-SIGNED-RECORD-V1` | Canonical preimage `dom` field for detached `ML-DSA-87` records |

---

## 2. Capability Route Derivation (`/__sgg_<48hex>/`)

Given a 256-bit CSPRNG `gateway_seed` (`32 bytes`):

```text
digest = SHA-256("SG-API-GATEWAY-V1:" || gateway_seed)
prefix = "/__sgg_" || hex_lower(digest[0..24]) || "/"
```

This yields `192 bits` (`48` lowercase hexadecimal characters) of capability-URL entropy. Nginx terminates TLS and forwards `location ^~ /__sgg_<48hex>/` over `/run/shiftgate/api.sock` with `access_log off`.

---

## 3. Stateless `HMAC-SHA256` Challenge Ticket (`72 Bytes`)

Issued on `POST /challenge` with `0 bytes` stored in daemon RAM:

```text
Offset   Length   Field
0..32    32 B     nonce         (CSPRNG random nonce)
32..40    8 B     issued_unix   (u64 big-endian UNIX timestamp in seconds)
40..72   32 B     hmac_tag      HMAC-SHA256(secret_32B, "SG-STATELESS-CHALLENGE-V1" || nonce || issued_unix)
```

Transported as `144` lowercase hex characters (`challenge_ticket_hex`). Valid for `CHALLENGE_TTL_SECS = 20` (`+/- 10s` clock skew).

---

## 4. Operator Keyfile (`.sgk` Version 2)

1. **Input Size Cap**: `<= 262,144 bytes` (`256 KiB`); passphrase `12..=1024 bytes`.
2. **KDF Schedule**:
   - `ikm_32B = Argon2id(passphrase, salt_32B, m_kib=19456, t=2, p=1, tag_len=32)`
   - `okm_64B = HKDF-SHA256(salt=salt_32B, ikm=ikm_32B, info="SHIFTGATE-KEYFILE-V2-KEY-SCHEDULE")`
   - `outer_key = okm[0..32]`, `sks_kek = okm[32..64]`
3. **Outer Encryption**:
   - `ciphertext = AES-256-GCM(key=outer_key, nonce=nonce_12B, aad="SHIFTGATE-KEYFILE-V2-OUTER-HEADER", msg=inner_json)`
   - Inside `inner_json`, `sealed_signing_keyset_b64` is independently sealed by `CrypShift` (`SigningKeySet::to_sealed_bytes`) using `sks_kek`.

---

## 5. Canonical Length-Prefixed Framing

To prevent separator injection across polyglot verifiers, every multi-field preimage or `AAD` is serialized as concatenated big-endian length-prefixed tuples:

```text
field(key, value_bytes) := ascii(key) || ":" || u32_be(len(value_bytes)) || ":" || value_bytes || "\n"
```

- **Request Envelope `AAD`**: `field("dom", "SG-REQ-ENV-V1") || field("act", action) || field("chl", ticket_72B) || field("iat", u64_be(iat))`
- **Response `AAD`**: `field("dom", "SG-RESP-AEAD-V1") || field("act", action) || field("chl", ticket_72B) || field("st", u16_be(http_status))`
- **Detached Record Preimage**: `field("dom", "SG-SIGNED-RECORD-V1") || field("id", id) || field("title", title) || field("class", classification) || field("sha256", content_sha256_hex) || field("ts", u64_be(updated_at_unix)) || field("kid", operator_kid) || field("suite", "ed25519-mldsa87")`

---

## 6. Bidirectional Sealed HTTP Response Wire Layout

Every post-decapsulation HTTP response (`Content-Type: application/octet-stream`) uses the single-use `resp_key` (`32 B`) extracted from the `X25519 + ML-KEM-1024` request plaintext:

```text
Offset   Length      Field
0..12    12 B        resp_nonce   (CSPRNG 96-bit GCM nonce)
12..N    N - 28 B    ciphertext   (Encrypted UTF-8 JSON VaultHttpResponse)
N-16..N  16 B        gcm_tag      (AES-256-GCM tag over Response AAD + ciphertext)
```

