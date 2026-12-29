# ShiftGate Polyglot Verifier Reference (`CrypShift v0.2.1+`)

Because ShiftGate encodes every Additional Authenticated Data (`AAD`) and detached record preimage using **deterministic big-endian length-prefixed framing** (`key:<u32_be_len>:bytes\n`) with zero `|` delimiter ambiguity and explicit `clock_skew_secs = 10`, any downstream microservice written in **Rust**, **Node.js**, **Python**, or **Go** can verify ShiftGate tokens, envelopes, and detached `Ed25519 + ML-DSA-87` records byte-for-byte identically.

---

## Canonical Length-Prefixed Framing Specification

Every length-prefixed field is encoded as:

```text
<ascii_key> ":" <u32_big_endian_byte_length> ":" <raw_value_bytes> "\n"
```

### 1. Request Envelope `AAD` (`SG-REQ-ENV-V1`)

| Field Key | Value Bytes |
| :--- | :--- |
| `dom` | `b"SG-REQ-ENV-V1"` (`13` bytes) |
| `act` | UTF-8 action string (`b"ping"`, `b"list"`, `b"upsert"`, `b"delete"`) |
| `chl` | Raw `72`-byte decoded challenge ticket (`nonce_32B \|\| issued_u64_be \|\| hmac_32B`) |
| `iat` | `8`-byte big-endian `u64` UNIX timestamp (`claims.iat.to_be_bytes()`) |

### 2. Detached Signed Record Preimage (`SG-SIGNED-RECORD-V1`)

| Field Key | Value Bytes |
| :--- | :--- |
| `dom` | `b"SG-SIGNED-RECORD-V1"` (`19` bytes) |
| `id` | UTF-8 record identifier |
| `title` | UTF-8 record title |
| `class` | UTF-8 classification label |
| `sha256` | Lowercase hex `SHA-256(content)` (`64` ASCII bytes) |
| `ts` | `8`-byte big-endian `u64` (`updated_at_unix`) |
| `kid` | Lowercase `16`-char hex operator `KeyId` |
| `suite` | `b"ed25519-mldsa87"` |

---

## 1. Node.js (`@crypshift/node` v0.2.2+)

```typescript
import crypto from 'node:crypto';
import { PolicyEngine, PublicTrustBundle, KemKeySet } from '@crypshift/node';

function lpField(key: string, val: Buffer): Buffer {
  const k = Buffer.from(`${key}:`, 'utf8');
  const len = Buffer.alloc(4);
  len.writeUInt32BE(val.length, 0);
  return Buffer.concat([k, len, Buffer.from(':'), val, Buffer.from('\n')]);
}

export function buildCanonicalRequestAad(
  action: string,
  ticketBytes: Buffer,
  iatUnix: bigint,
): Buffer {
  const iatBuf = Buffer.alloc(8);
  iatBuf.writeBigUInt64BE(iatUnix, 0);
  return Buffer.concat([
    lpField('dom', Buffer.from('SG-REQ-ENV-V1', 'utf8')),
    lpField('act', Buffer.from(action, 'utf8')),
    lpField('chl', ticketBytes),
    lpField('iat', iatBuf),
  ]);
}

export function verifyShiftGateRequest(opts: {
  policyYaml: string;
  trustBundleJson: string;
  kemKeySet: KemKeySet;
  action: string;
  tokenHeader: string;
  envelopeBody: Buffer;
  nowUnix: number;
}) {
  const engine = PolicyEngine.fromYaml(opts.policyYaml);
  const trustBundle = PublicTrustBundle.fromJson(opts.trustBundleJson);

  // 1. Verify hybrid Ed25519 + ML-DSA-87 CS-PQC+JWT with 10s clock skew tolerance
  const verified = engine.verifyTokenWithTrustBundle(trustBundle, opts.tokenHeader, {
    nowUnix: opts.nowUnix,
    clockSkewSecs: 10,
  });
  const claims = JSON.parse(Buffer.from(verified.claims).toString('utf8'));

  if (
    claims.iss !== 'shiftgate-operator-client' ||
    claims.aud !== 'shiftgate-authority-gateway' ||
    claims.act !== opts.action
  ) {
    throw new Error('Token claim binding mismatch');
  }

  // 2. Constant-time SHA-256 digest comparison on decoded 32-byte digests
  const actualDigest = crypto.createHash('sha256').update(opts.envelopeBody).digest();
  const claimedDigest = Buffer.from(claims.env_sha256, 'hex');
  if (
    claimedDigest.length !== 32 ||
    !crypto.timingSafeEqual(actualDigest, claimedDigest)
  ) {
    throw new Error('Envelope SHA-256 binding mismatch');
  }

  // 3. Decapsulate hybrid X25519 + ML-KEM-1024 + AES-256-GCM envelope
  const ticketBytes = Buffer.from(claims.chl, 'hex');
  const aad = buildCanonicalRequestAad(opts.action, ticketBytes, BigInt(claims.iat));
  const plaintext = engine.openEnvelopeWithKeyset(opts.kemKeySet, aad, opts.envelopeBody);
  return JSON.parse(Buffer.from(plaintext).toString('utf8'));
}
```

---

## 2. Python (`crypshift` v0.2.1+)

```python
import hashlib
import hmac
import json
import struct
from crypshift import PolicyEngine, PublicTrustBundle, KemKeySet


def lp_field(key: str, val: bytes) -> bytes:
    return key.encode("utf-8") + b":" + struct.pack(">I", len(val)) + b":" + val + b"\n"


def build_canonical_request_aad(action: str, ticket_bytes: bytes, iat: int) -> bytes:
    return b"".join([
        lp_field("dom", b"SG-REQ-ENV-V1"),
        lp_field("act", action.encode("utf-8")),
        lp_field("chl", ticket_bytes),
        lp_field("iat", struct.pack(">Q", iat)),
    ])


def build_record_signing_bytes(rec: dict) -> bytes:
    return b"".join([
        lp_field("dom", b"SG-SIGNED-RECORD-V1"),
        lp_field("id", rec["id"].encode("utf-8")),
        lp_field("title", rec["title"].encode("utf-8")),
        lp_field("class", rec["classification"].encode("utf-8")),
        lp_field("sha256", rec["content_sha256"].encode("utf-8")),
        lp_field("ts", struct.pack(">Q", int(rec["updated_at_unix"]))),
        lp_field("kid", rec["operator_kid"].encode("utf-8")),
        lp_field("suite", rec["signature_suite"].encode("utf-8")),
    ])


def verify_shiftgate_request_and_record(
    policy_yaml: str,
    trust_bundle_json: str,
    kem_keyset: KemKeySet,
    action: str,
    token_header: str,
    envelope_body: bytes,
    now_unix: int,
) -> dict:
    engine = PolicyEngine.from_yaml(policy_yaml)
    tb = PublicTrustBundle.from_json(trust_bundle_json)

    # 1. Hybrid Ed25519 + ML-DSA-87 PoP verification with 10s clock skew
    verified = engine.verify_token_with_trust_bundle(
        tb, token_header, now_unix=now_unix, clock_skew_secs=10
    )
    claims = json.loads(bytes(verified.claims).decode("utf-8"))
    if claims.get("act") != action or claims.get("aud") != "shiftgate-authority-gateway":
        raise ValueError("Invalid token claims")

    # 2. Constant-time SHA-256 envelope binding check
    actual_sha = hashlib.sha256(envelope_body).digest()
    claimed_sha = bytes.fromhex(claims["env_sha256"])
    if len(claimed_sha) != 32 or not hmac.compare_digest(actual_sha, claimed_sha):
        raise ValueError("Envelope digest mismatch")

    # 3. Decapsulate X25519 + ML-KEM-1024 + AES-256-GCM envelope
    ticket_bytes = bytes.fromhex(claims["chl"])
    aad = build_canonical_request_aad(action, ticket_bytes, int(claims["iat"]))
    pt = engine.open_envelope_with_keyset(kem_keyset, aad, envelope_body)
    inner = json.loads(bytes(pt).decode("utf-8"))

    # 4. Optional: Verify detached ML-DSA-87 record signature on upsert
    if inner["command"]["op"] == "upsert":
        rec = inner["command"]["record"]
        expected_hash = hashlib.sha256(rec["content"].encode("utf-8")).hexdigest()
        if not hmac.compare_digest(expected_hash, rec["content_sha256"]):
            raise ValueError("Record SHA-256 content mismatch")
        import base64
        sig = base64.b64decode(rec["signature_b64"])
        engine.verify_with_trust_bundle(
            tb, rec["operator_kid"], "ed25519-mldsa87", build_record_signing_bytes(rec), sig
        )

    return inner
```

---

## 3. Go (`crypshift` Go FFI v0.2.1+)

```go
package shiftgateverifier

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"

	crypshift "github.com/QuantumNode-Labs/CrypShift/bindings/go"
)

func pushLPField(buf *bytes.Buffer, key string, val []byte) {
	buf.WriteString(key)
	buf.WriteByte(':')
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(val)))
	buf.Write(lenBuf[:])
	buf.WriteByte(':')
	buf.Write(val)
	buf.WriteByte('\n')
}

func BuildCanonicalRequestAAD(action string, ticketBytes []byte, iat uint64) []byte {
	var buf bytes.Buffer
	var iatBuf [8]byte
	binary.BigEndian.PutUint64(iatBuf[:], iat)
	pushLPField(&buf, "dom", []byte("SG-REQ-ENV-V1"))
	pushLPField(&buf, "act", []byte(action))
	pushLPField(&buf, "chl", ticketBytes)
	pushLPField(&buf, "iat", iatBuf[:])
	return buf.Bytes()
}

func VerifyEnvelopeDigest(envelope []byte, claimedHex string) error {
	claimed, err := hex.DecodeString(claimedHex)
	if err != nil || len(claimed) != 32 {
		return errors.New("malformed env_sha256")
	}
	actual := sha256.Sum256(envelope)
	if subtle.ConstantTimeCompare(actual[:], claimed) != 1 {
		return errors.New("env_sha256 mismatch")
	}
	return nil
}

func VerifyShiftGateToken(
	engine *crypshift.PolicyEngine,
	tb *crypshift.PublicTrustBundle,
	token string,
	nowUnix uint64,
) (map[string]any, error) {
	verified, err := engine.VerifyTokenWithTrustBundleWithSkew(tb, token, nowUnix, 10)
	if err != nil {
		return nil, err
	}
	var claims map[string]any
	if err := json.Unmarshal(verified.Claims, &claims); err != nil {
		return nil, err
	}
	return claims, nil
}
```
