#![forbid(unsafe_code)]

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use crypshift_core::{
    backends::rustcrypto::RustCryptoBackend, AeadSuite, BackendKind, KemSuite, SecretBytes,
    SigSuite,
};
use crypshift_policy::{
    decode_base64, encode_base64, AeadPolicy, CryptoPolicy, KemPolicy, PolicyEngine,
    PublicTrustBundle, SignaturePolicy, SigningKeySet, ValidatedPolicy,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

pub const POLICY_ID: &str = "shiftgate-nist-cat5-hybrid-v1";
pub const TOKEN_ISSUER: &str = "shiftgate-operator-client";
pub const TOKEN_AUDIENCE: &str = "shiftgate-authority-gateway";

pub const KEYFILE_FORMAT: &str = "SHIFTGATE-PQC-KEYFILE";
pub const KEYFILE_VERSION: u32 = 2;
pub const MAX_KEYFILE_JSON_BYTES: usize = 256 * 1024;
pub const KEYFILE_KDF_ID: &str = "argon2id-v19";
pub const KEYFILE_OUTER_AAD: &[u8] = b"SHIFTGATE-KEYFILE-V2-OUTER-HEADER";
pub const KEYFILE_HKDF_INFO: &[u8] = b"SHIFTGATE-KEYFILE-V2-KEY-SCHEDULE";

// OWASP minimum recommended Argon2id parameters compatible with 32-bit Browser WASM linear memory:
// m = 19,456 KiB (19 MiB), t = 2 iterations, p = 1 lane -> 32-byte master IKM.
pub const ARGON2_M_COST_KIB: u32 = 19_456;
pub const ARGON2_T_COST: u32 = 2;
pub const ARGON2_P_COST: u32 = 1;
pub const MIN_ARGON2_M_COST_KIB: u32 = 8_192;
pub const MAX_ARGON2_M_COST_KIB: u32 = 131_072;

pub const GATEWAY_DERIVATION_DOMAIN: &[u8] = b"SG-API-GATEWAY-V1:";
pub const CHALLENGE_MAC_DOMAIN: &[u8] = b"SG-STATELESS-CHALLENGE-V1";
pub const REQUEST_AAD_DOMAIN: &str = "SG-REQ-ENV-V1";
pub const RESPONSE_AAD_DOMAIN: &str = "SG-RESP-AEAD-V1";
pub const RECORD_SIGNING_DOMAIN: &str = "SG-SIGNED-RECORD-V1";

pub const CHALLENGE_TICKET_BYTES: usize = 72; // 32B nonce + 8B issued_unix_be + 32B HMAC-SHA256
pub const CHALLENGE_TTL_SECS: u64 = 20;
pub const TOKEN_TTL_SECS: u64 = 25;
pub const CLOCK_SKEW_SECS: u64 = 10;

pub const NIST_CAT5_HYBRID_POLICY_YAML: &str = r#"version: "1.0"
policy_id: "shiftgate-nist-cat5-hybrid-v1"
minimum_nist_level: 5
require_hybrid: true
kem:
  active_suite: "x25519-mlkem1024"
  allowed_decapsulation_suites:
    - "x25519-mlkem1024"
signature:
  active_suite: "ed25519-mldsa87"
  allowed_verification_suites:
    - "ed25519-mldsa87"
aead:
  active_cipher: "aes-256-gcm"
  allowed_decryption_ciphers:
    - "aes-256-gcm"
"#;

pub fn build_nist_cat5_hybrid_engine() -> Result<PolicyEngine, String> {
    let policy = CryptoPolicy {
        version: "1.0".to_owned(),
        policy_id: POLICY_ID.to_owned(),
        minimum_nist_level: 5,
        require_hybrid: true,
        backend: BackendKind::RustCrypto,
        kem: KemPolicy {
            active_suite: KemSuite::X25519MlKem1024,
            allowed_decapsulation_suites: vec![KemSuite::X25519MlKem1024],
            allow_legacy_rsa_oaep_unwrap: false,
        },
        signature: SignaturePolicy {
            active_suite: SigSuite::Ed25519MlDsa87,
            allowed_verification_suites: vec![SigSuite::Ed25519MlDsa87],
            allow_legacy_transition_verify: false,
        },
        aead: AeadPolicy {
            active_cipher: AeadSuite::Aes256Gcm,
            allowed_decryption_ciphers: vec![AeadSuite::Aes256Gcm],
        },
    };
    let validated: ValidatedPolicy = policy.validate().map_err(|e| e.to_string())?;
    PolicyEngine::new(validated).map_err(|e| e.to_string())
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, &'static str> {
    let trimmed = s.trim();
    if (trimmed.len() & 1) != 0 {
        return Err("odd hex length");
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let bytes = trimmed.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_nibble(bytes[i]).ok_or("invalid hex character")?;
        let lo = hex_nibble(bytes[i + 1]).ok_or("invalid hex character")?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Decodes a strictly canonical lowercase hexadecimal string of exact `expected_bytes` decoded length (`2 * expected_bytes` ASCII chars, zero whitespace, zero uppercase).
pub fn hex_decode_canonical_lower(s: &str, expected_bytes: usize) -> Result<Vec<u8>, &'static str> {
    let expected_chars = expected_bytes
        .checked_mul(2)
        .ok_or("hex length overflow")?;
    let raw = s.as_bytes();
    if raw.len() != expected_chars {
        return Err("non-canonical hex length or surrounding whitespace");
    }
    let mut out = Vec::with_capacity(expected_bytes);
    for i in (0..raw.len()).step_by(2) {
        let hi = match raw[i] {
            b'0'..=b'9' => raw[i] - b'0',
            b'a'..=b'f' => raw[i] - b'a' + 10,
            _ => return Err("non-lowercase or invalid hex character"),
        };
        let lo = match raw[i + 1] {
            b'0'..=b'9' => raw[i + 1] - b'0',
            b'a'..=b'f' => raw[i + 1] - b'a' + 10,
            _ => return Err("non-lowercase or invalid hex character"),
        };
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    let res = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

/// Derives the unadvertised 192-bit capability prefix `/__sgg_<48-hex>/` from the 32-byte `gateway_seed`.
pub fn derive_gateway_prefix(gateway_seed: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(GATEWAY_DERIVATION_DOMAIN);
    h.update(gateway_seed);
    let raw = h.finalize();
    let mut digest = Zeroizing::new([0u8; 32]);
    digest.copy_from_slice(&raw);
    format!("/__sgg_{}/", hex_encode(&digest[..24]))
}

// ============================================================================
// CANONICAL LENGTH-PREFIXED AAD (Eliminates '|' delimiter & float ambiguity)
// ============================================================================

fn push_lp_field(out: &mut Vec<u8>, key: &str, val: &[u8]) {
    let len_u32 = u32::try_from(val.len()).expect("canonical field exceeds u32::MAX");
    out.extend_from_slice(key.as_bytes());
    out.push(b':');
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.push(b':');
    out.extend_from_slice(val);
    out.push(b'\n');
}

/// Canonical length-prefixed AAD binding the ML-KEM-1024 request envelope to `(action, challenge_ticket_bytes, iat_u64_be)`.
pub fn build_canonical_request_aad(
    action: &str,
    challenge_ticket_bytes: &[u8],
    iat: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(140);
    push_lp_field(&mut out, "dom", REQUEST_AAD_DOMAIN.as_bytes());
    push_lp_field(&mut out, "act", action.as_bytes());
    push_lp_field(&mut out, "chl", challenge_ticket_bytes);
    push_lp_field(&mut out, "iat", &iat.to_be_bytes());
    out
}

/// Canonical length-prefixed AAD binding the AES-256-GCM server response to `(action, challenge_ticket_bytes, http_status_u16_be)`.
pub fn build_canonical_response_aad(
    action: &str,
    challenge_ticket_bytes: &[u8],
    http_status: u16,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(136);
    push_lp_field(&mut out, "dom", RESPONSE_AAD_DOMAIN.as_bytes());
    push_lp_field(&mut out, "act", action.as_bytes());
    push_lp_field(&mut out, "chl", challenge_ticket_bytes);
    push_lp_field(&mut out, "st", &http_status.to_be_bytes());
    out
}

// ============================================================================
// STATELESS HMAC-SHA256 CHALLENGE TICKETS (Zero server RAM allocated pre-auth!)
// ============================================================================

/// Issues a 72-byte stateless challenge ticket: `nonce_32B || issued_unix_u64_be || HMAC_SHA256(secret, domain || nonce || issued)`.
pub fn issue_stateless_challenge_ticket(
    hmac_secret: &[u8; 32],
    now_unix: u64,
) -> Result<[u8; CHALLENGE_TICKET_BYTES], &'static str> {
    let mut nonce = [0u8; 32];
    getrandom::getrandom(&mut nonce).map_err(|_| "csprng failure")?;

    let ts_be = now_unix.to_be_bytes();
    let mut mac = <HmacSha256 as Mac>::new_from_slice(hmac_secret).map_err(|_| "hmac init")?;
    mac.update(CHALLENGE_MAC_DOMAIN);
    mac.update(&nonce);
    mac.update(&ts_be);
    let tag = mac.finalize().into_bytes();

    let mut ticket = [0u8; CHALLENGE_TICKET_BYTES];
    ticket[..32].copy_from_slice(&nonce);
    ticket[32..40].copy_from_slice(&ts_be);
    ticket[40..72].copy_from_slice(&tag);
    Ok(ticket)
}

/// Verifies a 72-byte stateless challenge ticket in constant time and enforces `CHALLENGE_TTL_SECS` + `CLOCK_SKEW_SECS`.
/// Returns `(nonce_32B, issued_unix)` so the caller can atomically record `nonce_32B` in the spent-nonce replay filter.
pub fn verify_stateless_challenge_ticket(
    hmac_secret: &[u8; 32],
    ticket: &[u8],
    now_unix: u64,
) -> Result<([u8; 32], u64), &'static str> {
    if ticket.len() != CHALLENGE_TICKET_BYTES {
        return Err("invalid challenge ticket length");
    }
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&ticket[..32]);

    let mut ts_arr = [0u8; 8];
    ts_arr.copy_from_slice(&ticket[32..40]);
    let issued_unix = u64::from_be_bytes(ts_arr);

    let claimed_tag = &ticket[40..72];

    let mut mac = <HmacSha256 as Mac>::new_from_slice(hmac_secret).map_err(|_| "hmac init")?;
    mac.update(CHALLENGE_MAC_DOMAIN);
    mac.update(&nonce);
    mac.update(&ts_arr);
    let expected_tag = mac.finalize().into_bytes();

    if !bool::from(expected_tag.as_slice().ct_eq(claimed_tag)) {
        return Err("challenge ticket mac verification failed");
    }

    // Exact u128 temporal check: ticket must not be from the future beyond skew, nor older than CHALLENGE_TTL_SECS + skew.
    if u128::from(issued_unix) > u128::from(now_unix) + u128::from(CLOCK_SKEW_SECS) {
        return Err("challenge ticket timestamp in the future");
    }
    if u128::from(now_unix)
        > u128::from(issued_unix) + u128::from(CHALLENGE_TTL_SECS) + u128::from(CLOCK_SKEW_SECS)
    {
        return Err("challenge ticket expired");
    }

    Ok((nonce, issued_unix))
}

// ============================================================================
// BIDIRECTIONAL RESPONSE SEALING (Prevents Burp Suite response tampering!)
// ============================================================================

/// Encrypts and authenticates an HTTP response payload using the single-use `resp_key` delivered inside the ML-KEM-1024 request.
/// Wire layout: `nonce_12B || AES_256_GCM(resp_key, aad = canonical_response_aad(action, ticket, status), plaintext)`.
pub fn seal_authenticated_response(
    resp_key: &[u8; 32],
    action: &str,
    challenge_ticket_bytes: &[u8],
    http_status: u16,
    plaintext_json: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let mut nonce_bytes = [0u8; 12];
    getrandom::getrandom(&mut nonce_bytes).map_err(|_| "csprng failure")?;

    let aad = build_canonical_response_aad(action, challenge_ticket_bytes, http_status);
    let cipher = Aes256Gcm::new_from_slice(resp_key).map_err(|_| "aes key init")?;
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext_json,
                aad: &aad,
            },
        )
        .map_err(|_| "response encryption failed")?;

    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Verifies and decrypts an authenticated server response inside WASM, rejecting any proxy/MITM response modification.
pub fn open_authenticated_response(
    resp_key: &[u8; 32],
    action: &str,
    challenge_ticket_bytes: &[u8],
    http_status: u16,
    wire_bytes: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if wire_bytes.len() < 12 + 16 {
        return Err("truncated authenticated response");
    }
    let nonce = Nonce::from_slice(&wire_bytes[..12]);
    let ct = &wire_bytes[12..];
    let aad = build_canonical_response_aad(action, challenge_ticket_bytes, http_status);
    let cipher = Aes256Gcm::new_from_slice(resp_key).map_err(|_| "aes key init")?;
    cipher
        .decrypt(nonce, Payload { msg: ct, aad: &aad })
        .map_err(|_| "mutual response authentication failed (MITM tampering or status mismatch)")
}

// ============================================================================
// ARGON2ID OPERATOR KEYFILE (.sgk v2)
// ============================================================================

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct SgKeyfileOuter {
    pub format: String,
    pub version: u32,
    pub kdf: String,
    pub argon2_m_kib: u32,
    pub argon2_t: u32,
    pub argon2_p: u32,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SgKeyfileInner {
    pub operator_label: String,
    pub operator_kid: String,
    pub server_kem_kid: String,
    pub server_kem_pk_b64: String,
    pub gateway_seed_b64: String,
    pub policy_yaml: String,
    pub sealed_signing_keyset_b64: String,
}

pub struct UnsealedOperatorMaterial {
    pub operator_label: String,
    pub operator_kid: String,
    pub server_kem_kid: String,
    pub server_kem_pk: Vec<u8>,
    pub gateway_prefix: String,
    pub engine: PolicyEngine,
    pub signing_keyset: SigningKeySet,
}

type KeyfileSubkeys = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

fn derive_argon2id_schedule(
    passphrase: &[u8],
    salt: &[u8; 32],
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<KeyfileSubkeys, String> {
    if !(MIN_ARGON2_M_COST_KIB..=MAX_ARGON2_M_COST_KIB).contains(&m_kib)
        || !(1..=16).contains(&t_cost)
        || !(1..=8).contains(&p_cost)
    {
        return Err("Argon2id parameters out of safe bounds".to_owned());
    }
    let params = Params::new(m_kib, t_cost, p_cost, Some(32)).map_err(|e| e.to_string())?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut ikm = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(passphrase, salt, ikm.as_mut_slice())
        .map_err(|e| format!("Argon2id derivation failed: {e}"))?;

    let hk = Hkdf::<Sha256>::new(Some(salt), ikm.as_slice());
    let mut okm = Zeroizing::new([0u8; 64]);
    hk.expand(KEYFILE_HKDF_INFO, okm.as_mut_slice())
        .map_err(|_| "HKDF expansion failed".to_owned())?;

    let mut outer_key = Zeroizing::new([0u8; 32]);
    let mut sks_kek = Zeroizing::new([0u8; 32]);
    outer_key.copy_from_slice(&okm[..32]);
    sks_kek.copy_from_slice(&okm[32..64]);
    Ok((outer_key, sks_kek))
}

pub fn seal_operator_keyfile(
    operator_label: &str,
    operator_kid: &str,
    server_kem_kid: &str,
    server_kem_pk: &[u8],
    gateway_seed: &[u8; 32],
    signing_keyset: &SigningKeySet,
    passphrase: &[u8],
) -> Result<String, String> {
    if passphrase.len() < 12 {
        return Err("passphrase must be at least 12 bytes".to_owned());
    }
    let mut salt = [0u8; 32];
    let mut nonce_bytes = [0u8; 12];
    getrandom::getrandom(&mut salt).map_err(|_| "csprng failure".to_owned())?;
    getrandom::getrandom(&mut nonce_bytes).map_err(|_| "csprng failure".to_owned())?;

    let (outer_key, sks_kek) = derive_argon2id_schedule(
        passphrase,
        &salt,
        ARGON2_M_COST_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
    )?;

    let kek_secret =
        SecretBytes::<32>::try_from_slice(sks_kek.as_slice(), "operator_sks_kek").map_err(|e| e.to_string())?;
    let rc = RustCryptoBackend::new();
    let sealed_sks = signing_keyset
        .to_sealed_bytes(&kek_secret, &rc)
        .map_err(|e| e.to_string())?;

    let inner = SgKeyfileInner {
        operator_label: operator_label.to_owned(),
        operator_kid: operator_kid.to_owned(),
        server_kem_kid: server_kem_kid.to_owned(),
        server_kem_pk_b64: encode_base64(server_kem_pk),
        gateway_seed_b64: encode_base64(gateway_seed),
        policy_yaml: NIST_CAT5_HYBRID_POLICY_YAML.to_owned(),
        sealed_signing_keyset_b64: encode_base64(&sealed_sks),
    };

    let inner_json = Zeroizing::new(serde_json::to_vec(&inner).map_err(|e| e.to_string())?);
    let cipher = Aes256Gcm::new_from_slice(outer_key.as_slice()).map_err(|_| "aes init".to_owned())?;
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &inner_json,
                aad: KEYFILE_OUTER_AAD,
            },
        )
        .map_err(|_| "outer keyfile encryption failed".to_owned())?;

    let outer = SgKeyfileOuter {
        format: KEYFILE_FORMAT.to_owned(),
        version: KEYFILE_VERSION,
        kdf: KEYFILE_KDF_ID.to_owned(),
        argon2_m_kib: ARGON2_M_COST_KIB,
        argon2_t: ARGON2_T_COST,
        argon2_p: ARGON2_P_COST,
        salt_b64: encode_base64(&salt),
        nonce_b64: encode_base64(&nonce_bytes),
        ciphertext_b64: encode_base64(&ct),
    };

    serde_json::to_string_pretty(&outer).map_err(|e| e.to_string())
}

pub fn unseal_operator_keyfile(
    keyfile_json: &str,
    passphrase: &[u8],
) -> Result<UnsealedOperatorMaterial, String> {
    if keyfile_json.len() > MAX_KEYFILE_JSON_BYTES || passphrase.len() > 1024 {
        return Err("keyfile or passphrase exceeds maximum permitted size".to_owned());
    }
    let outer: SgKeyfileOuter =
        serde_json::from_str(keyfile_json).map_err(|_| "invalid .sgk JSON structure".to_owned())?;
    if outer.format != KEYFILE_FORMAT
        || outer.version != KEYFILE_VERSION
        || outer.kdf != KEYFILE_KDF_ID
    {
        return Err("unsupported or downgraded keyfile format/version".to_owned());
    }

    let salt_vec = decode_base64(&outer.salt_b64).map_err(|_| "invalid salt base64".to_owned())?;
    let nonce_vec =
        decode_base64(&outer.nonce_b64).map_err(|_| "invalid nonce base64".to_owned())?;
    let ct_vec =
        decode_base64(&outer.ciphertext_b64).map_err(|_| "invalid ciphertext base64".to_owned())?;

    let salt: [u8; 32] = salt_vec
        .try_into()
        .map_err(|_| "invalid salt length".to_owned())?;
    if nonce_vec.len() != 12 {
        return Err("invalid nonce length".to_owned());
    }

    let (outer_key, sks_kek) = derive_argon2id_schedule(
        passphrase,
        &salt,
        outer.argon2_m_kib,
        outer.argon2_t,
        outer.argon2_p,
    )?;

    let cipher = Aes256Gcm::new_from_slice(outer_key.as_slice()).map_err(|_| "aes init".to_owned())?;
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&nonce_vec),
                Payload {
                    msg: &ct_vec,
                    aad: KEYFILE_OUTER_AAD,
                },
            )
            .map_err(|_| "keyfile authentication failed (wrong passphrase or tampered file)".to_owned())?,
    );

    let inner: SgKeyfileInner =
        serde_json::from_slice(&pt).map_err(|_| "corrupted inner keyfile payload".to_owned())?;

    let _ = hex_decode_canonical_lower(&inner.operator_kid, 8)
        .map_err(|_| "invalid inner operator_kid hex".to_owned())?;
    let _ = hex_decode_canonical_lower(&inner.server_kem_kid, 8)
        .map_err(|_| "invalid inner server_kem_kid hex".to_owned())?;

    let seed_vec = Zeroizing::new(
        decode_base64(&inner.gateway_seed_b64).map_err(|_| "bad gateway seed".to_owned())?,
    );
    if seed_vec.len() != 32 {
        return Err("invalid gateway seed length".to_owned());
    }
    let mut seed_arr = Zeroizing::new([0u8; 32]);
    seed_arr.copy_from_slice(&seed_vec);
    let gateway_prefix = derive_gateway_prefix(&seed_arr);

    let server_kem_pk =
        decode_base64(&inner.server_kem_pk_b64).map_err(|_| "bad server kem pk".to_owned())?;
    if server_kem_pk.is_empty() {
        return Err("empty server_kem_pk in keyfile".to_owned());
    }
    let sealed_sks = Zeroizing::new(
        decode_base64(&inner.sealed_signing_keyset_b64)
            .map_err(|_| "bad sealed signing keyset".to_owned())?,
    );

    let validated = ValidatedPolicy::from_yaml_str(&inner.policy_yaml).map_err(|e| e.to_string())?;
    let pol = validated.as_policy();
    if pol.minimum_nist_level < 5
        || !pol.require_hybrid
        || pol.kem.active_suite != KemSuite::X25519MlKem1024
        || pol.kem.allow_legacy_rsa_oaep_unwrap
        || pol.signature.active_suite != SigSuite::Ed25519MlDsa87
        || pol.signature.allow_legacy_transition_verify
        || pol.aead.active_cipher != AeadSuite::Aes256Gcm
    {
        return Err("keyfile policy violates strict NIST Category 5 Hybrid floor".to_owned());
    }
    let engine = PolicyEngine::new(validated).map_err(|e| e.to_string())?;

    let kek_secret =
        SecretBytes::<32>::try_from_slice(sks_kek.as_slice(), "operator_sks_kek").map_err(|e| e.to_string())?;
    let rc = RustCryptoBackend::new();
    let signing_keyset =
        SigningKeySet::from_sealed_bytes(&sealed_sks, &kek_secret, &rc).map_err(|e| e.to_string())?;
    let unsealed_primary_kid = signing_keyset
        .primary_key_id()
        .ok_or_else(|| "unsealed keyfile signing keyset has no primary key".to_owned())?
        .to_hex();
    if unsealed_primary_kid != inner.operator_kid {
        return Err("keyfile operator_kid does not match unsealed primary signing key".to_owned());
    }

    Ok(UnsealedOperatorMaterial {
        operator_label: inner.operator_label,
        operator_kid: inner.operator_kid,
        server_kem_kid: inner.server_kem_kid,
        server_kem_pk,
        gateway_prefix,
        engine,
        signing_keyset,
    })
}

// ============================================================================
// WIRE TYPES & DETACHED SIGNED VAULT RECORDS
// ============================================================================

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct AuthTokenClaims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub jti: String,
    pub iat: u64,
    pub exp: u64,
    pub act: String,
    pub chl: String,
    pub env_sha256: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct ChallengeHttpResponse {
    pub challenge_ticket_hex: String,
    pub server_unix: u64,
    pub expires_in: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct SignedVaultRecord {
    pub id: String,
    pub title: String,
    pub classification: String,
    pub content: String,
    pub content_sha256: String,
    pub updated_at_unix: u64,
    pub operator_kid: String,
    pub signature_suite: String,
    pub signature_b64: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedRequestInner {
    pub action: String,
    pub resp_key_hex: String,
    pub command: VaultCommand,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "op")]
pub enum VaultCommand {
    #[serde(rename = "ping")]
    Ping,
    #[serde(rename = "list")]
    List,
    #[serde(rename = "upsert")]
    Upsert { record: SignedVaultRecord },
    #[serde(rename = "delete")]
    Delete { id: String },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct VaultHttpResponse {
    pub ok: bool,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator_kid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub records: Option<Vec<SignedVaultRecord>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_bundle_json: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub fn validate_record_id(id: &str) -> Result<(), &'static str> {
    if id.len() < 2 || id.len() > 64 {
        return Err("record id must be 2..=64 chars");
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err("record id allows only [a-z0-9-_]");
    }
    Ok(())
}

pub fn canonical_record_signing_bytes(rec: &SignedVaultRecord) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + rec.content.len());
    push_lp_field(&mut out, "dom", RECORD_SIGNING_DOMAIN.as_bytes());
    push_lp_field(&mut out, "id", rec.id.as_bytes());
    push_lp_field(&mut out, "title", rec.title.as_bytes());
    push_lp_field(&mut out, "class", rec.classification.as_bytes());
    push_lp_field(&mut out, "sha256", rec.content_sha256.as_bytes());
    push_lp_field(&mut out, "ts", &rec.updated_at_unix.to_be_bytes());
    push_lp_field(&mut out, "kid", rec.operator_kid.as_bytes());
    push_lp_field(&mut out, "suite", rec.signature_suite.as_bytes());
    out
}

pub fn verify_signed_vault_record(
    engine: &PolicyEngine,
    trust_bundle: &PublicTrustBundle,
    rec: &SignedVaultRecord,
) -> Result<(), String> {
    validate_record_id(&rec.id).map_err(|e| e.to_owned())?;
    if rec.title.trim().is_empty()
        || rec.title.len() > 160
        || rec.title.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("invalid record title length or control character".to_owned());
    }
    if rec.classification.trim().is_empty()
        || rec.classification.len() > 48
        || rec.classification.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("invalid classification or control character".to_owned());
    }
    if rec.content.len() > 256 * 1024 {
        return Err("record content exceeds 256 KiB".to_owned());
    }
    if rec.signature_suite != "ed25519-mldsa87" {
        return Err("record signature suite must be ed25519-mldsa87".to_owned());
    }
    let _ = hex_decode_canonical_lower(&rec.operator_kid, 8)
        .map_err(|_| "non-canonical record operator_kid hex".to_owned())?;
    let actual_hash = sha256_bytes(rec.content.as_bytes());
    let claimed_hash = hex_decode_canonical_lower(&rec.content_sha256, 32)
        .map_err(|_| "non-canonical content_sha256 hex".to_owned())?;
    if !bool::from(actual_hash.ct_eq(&claimed_hash)) {
        return Err("record content_sha256 mismatch".to_owned());
    }
    let sig_bytes =
        decode_base64(&rec.signature_b64).map_err(|_| "invalid signature base64".to_owned())?;
    let msg = canonical_record_signing_bytes(rec);
    let (suite, kid) = engine
        .verify_with_trust_bundle(trust_bundle, &msg, &sig_bytes)
        .map_err(|e| e.to_string())?;
    if suite != SigSuite::Ed25519MlDsa87 {
        return Err("downgraded record signature suite rejected".to_owned());
    }
    if kid.to_hex() != rec.operator_kid {
        return Err("record operator_kid does not match signing key".to_owned());
    }
    Ok(())
}

/// Validates a Unix domain socket filesystem path (`AF_UNIX` `sun_path <= 104 B`, absolute, no `..`, no Nginx metacharacters).
pub fn validate_unix_socket_path(raw: &str) -> Result<&str, &'static str> {
    if raw.len() < 2 || raw.len() > 104 || !raw.starts_with('/') {
        return Err("socket path must be an absolute path of 2..=104 bytes");
    }
    if raw.contains("..")
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_'))
    {
        return Err("socket path contains forbidden characters or '..'");
    }
    Ok(raw)
}

// ============================================================================
// CRASH-SAFE ATOMIC FILE WRITE WITH FILE + PARENT DIRECTORY FSYNC
// ============================================================================

#[cfg(all(unix, not(target_arch = "wasm32")))]
pub fn atomic_write_with_dir_fsync(
    path: &std::path::Path,
    data: &[u8],
    mode: u32,
) -> Result<(), String> {
    use std::fs::{self, File, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let parent = path
        .parent()
        .ok_or_else(|| "target path has no parent directory".to_owned())?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;

    let mut rnd = [0u8; 6];
    getrandom::getrandom(&mut rnd).map_err(|_| "csprng failure".to_owned())?;
    let tmp_name = format!(
        ".tmp.{}.{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("artifact"),
        hex_encode(&rnd)
    );
    let tmp_path = parent.join(tmp_name);

    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(mode)
        .open(&tmp_path)
        .map_err(|e| format!("open tmp {}: {e}", tmp_path.display()))?;

    let write_and_rename = (|| -> Result<(), String> {
        f.write_all(data).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| format!("file fsync: {e}"))?;
        drop(f);
        fs::rename(&tmp_path, path).map_err(|e| format!("atomic rename: {e}"))?;
        Ok(())
    })();

    if let Err(err) = write_and_rename {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    // Durable parent directory entry fsync (ensures crash durability on ext4/xfs)
    let dir_file = File::open(parent).map_err(|e| format!("open parent dir: {e}"))?;
    dir_file
        .sync_all()
        .map_err(|e| format!("parent dir fsync: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypshift_policy::KemKeySet;

    #[test]
    fn stateless_challenge_ticket_roundtrip_and_tamper_rejection() {
        let secret = [0x42u8; 32];
        let now = 1_900_000_000;
        let ticket = issue_stateless_challenge_ticket(&secret, now).expect("issue");
        let (nonce, issued) =
            verify_stateless_challenge_ticket(&secret, &ticket, now + 15).expect("valid");
        assert_eq!(issued, now);
        assert_ne!(nonce, [0u8; 32]);

        // Expired beyond TTL + skew
        assert!(verify_stateless_challenge_ticket(&secret, &ticket, now + 35).is_err());

        // Single-bit MAC tamper
        let mut tampered = ticket;
        tampered[45] ^= 0x01;
        assert!(verify_stateless_challenge_ticket(&secret, &tampered, now + 2).is_err());
    }

    #[test]
    fn argon2id_keyfile_seal_unseal_and_wrong_passphrase_rejection() {
        let engine = build_nist_cat5_hybrid_engine().expect("engine");
        let mut sks = SigningKeySet::new();
        let op_kid = sks.generate_and_set_primary(&engine).expect("sks").to_hex();
        let mut kks = KemKeySet::new();
        let kem_kid = kks.generate_and_set_primary(&engine).expect("kks");
        let kem_pk = kks.public_key(kem_kid).expect("pk").to_vec();
        let seed = [0x99u8; 32];

        let sgk = seal_operator_keyfile(
            "alice",
            &op_kid,
            &kem_kid.to_hex(),
            &kem_pk,
            &seed,
            &sks,
            b"correct-horse-battery-staple",
        )
        .expect("seal");

        assert!(unseal_operator_keyfile(&sgk, b"wrong-passphrase-attempt").is_err());

        let unsealed =
            unseal_operator_keyfile(&sgk, b"correct-horse-battery-staple").expect("unseal");
        assert_eq!(unsealed.operator_kid, op_kid);
        assert_eq!(unsealed.gateway_prefix, derive_gateway_prefix(&seed));
    }

    #[test]
    fn bidirectional_response_authentication_detects_status_or_body_mitm() {
        let resp_key = [0x77u8; 32];
        let ticket = [0x11u8; CHALLENGE_TICKET_BYTES];
        let body = br#"{"ok":true,"status":"authenticated"}"#;

        let wire =
            seal_authenticated_response(&resp_key, "ping", &ticket, 200, body).expect("seal");
        let pt =
            open_authenticated_response(&resp_key, "ping", &ticket, 200, &wire).expect("open");
        assert_eq!(pt, body);

        // MITM altering HTTP status code (e.g. 401 -> 200) or action fails AES-256-GCM AAD check
        assert!(open_authenticated_response(&resp_key, "ping", &ticket, 401, &wire).is_err());
        assert!(open_authenticated_response(&resp_key, "delete", &ticket, 200, &wire).is_err());
    }

    #[test]
    fn canonical_hex_socket_path_and_keyfile_kid_mismatch_guards() {
        assert_eq!(
            hex_decode_canonical_lower("00ff1a", 3).expect("lower"),
            vec![0x00, 0xff, 0x1a]
        );
        assert!(hex_decode_canonical_lower("00FF1A", 3).is_err());
        assert!(hex_decode_canonical_lower(" 00ff1a ", 3).is_err());

        assert!(validate_unix_socket_path("/run/shiftgate/api.sock").is_ok());
        assert!(validate_unix_socket_path("/run/sg.sock;\nallow all;").is_err());
        assert!(validate_unix_socket_path("/run/../etc/passwd").is_err());

        // Pin exact specification domain separators against accidental drift
        assert_eq!(GATEWAY_DERIVATION_DOMAIN, b"SG-API-GATEWAY-V1:");
        assert_eq!(CHALLENGE_MAC_DOMAIN, b"SG-STATELESS-CHALLENGE-V1");
        assert_eq!(KEYFILE_OUTER_AAD, b"SHIFTGATE-KEYFILE-V2-OUTER-HEADER");
        assert_eq!(KEYFILE_HKDF_INFO, b"SHIFTGATE-KEYFILE-V2-KEY-SCHEDULE");

        // Mismatched operator_kid inside .sgk inner payload must be rejected on unseal!
        let engine = build_nist_cat5_hybrid_engine().expect("engine");
        let mut sks = SigningKeySet::new();
        let _real_kid = sks.generate_and_set_primary(&engine).expect("sks");
        let mut kks = KemKeySet::new();
        let kem_kid = kks.generate_and_set_primary(&engine).expect("kks");
        let kem_pk = kks.public_key(kem_kid).expect("pk").to_vec();

        let bad_sgk = seal_operator_keyfile(
            "alice",
            "0000000000000000",
            &kem_kid.to_hex(),
            &kem_pk,
            &[0x11u8; 32],
            &sks,
            b"strong-passphrase-123",
        )
        .expect("seal");
        assert!(
            unseal_operator_keyfile(&bad_sgk, b"strong-passphrase-123").is_err(),
            "keyfile with mismatched inner operator_kid must fail unseal"
        );
    }
}
