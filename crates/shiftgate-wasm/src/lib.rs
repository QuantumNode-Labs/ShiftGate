#![forbid(unsafe_code)]

use crypshift_policy::{encode_base64, PublicTrustBundle};
use shiftgate_protocol::{
    build_canonical_request_aad, build_nist_cat5_hybrid_engine, canonical_record_signing_bytes,
    hex_decode_canonical_lower, hex_encode, open_authenticated_response, sha256_bytes,
    unseal_operator_keyfile, validate_record_id, verify_signed_vault_record, AuthTokenClaims,
    SealedRequestInner, SignedVaultRecord, UnsealedOperatorMaterial, VaultCommand,
    CHALLENGE_TICKET_BYTES, TOKEN_AUDIENCE, TOKEN_ISSUER, TOKEN_TTL_SECS,
};
use std::collections::{HashMap, VecDeque};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

const MAX_PENDING_REQUESTS: usize = 16;

struct PendingResponseContext {
    action: String,
    ticket_bytes: Vec<u8>,
    resp_key: Zeroizing<[u8; 32]>,
}

fn validate_js_unix(ts: f64) -> Result<u64, &'static str> {
    if !ts.is_finite() || ts <= 0.0 || ts > 9_007_199_254_740_991.0 || ts.fract() != 0.0 {
        return Err("invalid JavaScript integer UNIX timestamp");
    }
    Ok(ts as u64)
}

fn action_matches_command(action: &str, cmd: &VaultCommand) -> bool {
    matches!(
        (action, cmd),
        ("ping", VaultCommand::Ping)
            | ("list", VaultCommand::List)
            | ("upsert", VaultCommand::Upsert { .. })
            | ("delete", VaultCommand::Delete { .. })
    )
}

#[wasm_bindgen]
pub struct PreparedPqcRequest {
    request_id: u32,
    token: String,
    envelope: Vec<u8>,
}

#[wasm_bindgen]
impl PreparedPqcRequest {
    #[wasm_bindgen(getter)]
    pub fn request_id(&self) -> u32 {
        self.request_id
    }

    #[wasm_bindgen(getter)]
    pub fn token(&self) -> String {
        self.token.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn envelope(&self) -> Vec<u8> {
        self.envelope.clone()
    }
}

/// Zeroizing WebAssembly PQC Proof-of-Possession Session.
/// All private signing keys (`Ed25519 + ML-DSA-87`), Argon2id derivations, gateway seeds,
/// and ephemeral bidirectional response keys remain strictly inside WASM linear memory.
#[wasm_bindgen]
pub struct WasmShiftGateSession {
    inner: Option<UnsealedOperatorMaterial>,
    pending: HashMap<u32, PendingResponseContext>,
    pending_order: VecDeque<u32>,
    next_req_id: u32,
}

#[wasm_bindgen]
impl WasmShiftGateSession {
    /// Locally unseals an Argon2id-protected `.sgk` keyfile inside WASM linear memory.
    /// Zero network packets are sent if the passphrase or integrity tag is invalid.
    pub fn unlock(keyfile_json: &str, passphrase: &str) -> Result<WasmShiftGateSession, JsError> {
        let pass_bytes = Zeroizing::new(passphrase.as_bytes().to_vec());
        let mat = unseal_operator_keyfile(keyfile_json, &pass_bytes)
            .map_err(|e| JsError::new(&e))?;
        Ok(WasmShiftGateSession {
            inner: Some(mat),
            pending: HashMap::new(),
            pending_order: VecDeque::with_capacity(MAX_PENDING_REQUESTS),
            next_req_id: 1,
        })
    }

    #[wasm_bindgen(getter)]
    pub fn is_unlocked(&self) -> bool {
        self.inner.is_some()
    }

    #[wasm_bindgen(getter)]
    pub fn operator_label(&self) -> String {
        self.inner
            .as_ref()
            .map(|m| m.operator_label.clone())
            .unwrap_or_default()
    }

    #[wasm_bindgen(getter)]
    pub fn operator_kid(&self) -> String {
        self.inner
            .as_ref()
            .map(|m| m.operator_kid.clone())
            .unwrap_or_default()
    }

    #[wasm_bindgen(getter)]
    pub fn server_kem_kid(&self) -> String {
        self.inner
            .as_ref()
            .map(|m| m.server_kem_kid.clone())
            .unwrap_or_default()
    }

    #[wasm_bindgen(getter)]
    pub fn gateway_prefix(&self) -> String {
        self.inner
            .as_ref()
            .map(|m| m.gateway_prefix.clone())
            .unwrap_or_default()
    }

    /// Immediately revokes and zeroizes all cryptographic material in WASM linear memory.
    pub fn zeroize(&mut self) {
        self.pending.clear();
        self.pending_order.clear();
        if let Some(mut mat) = self.inner.take() {
            if let Some(kid) = mat.signing_keyset.primary_key_id() {
                let _ = mat.signing_keyset.revoke(kid);
            }
            mat.server_kem_pk.fill(0);
            mat.gateway_prefix.clear();
        }
    }

    /// Prepares a hybrid `X25519 + ML-KEM-1024 + AES-256-GCM` request envelope and an
    /// `Ed25519 + ML-DSA-87` `CS-PQC+JWT` Proof-of-Possession token bound to `env_sha256`.
    /// Embeds a fresh 32-byte `resp_key` inside the KEM ciphertext for mutual response authentication.
    pub fn prepare_request(
        &mut self,
        action: &str,
        challenge_ticket_hex: &str,
        server_unix: f64,
        command_json: &str,
    ) -> Result<PreparedPqcRequest, JsError> {
        let mat = self
            .inner
            .as_ref()
            .ok_or_else(|| JsError::new("session is locked and zeroized"))?;

        let iat = validate_js_unix(server_unix).map_err(JsError::new)?;
        let exp = iat
            .checked_add(TOKEN_TTL_SECS)
            .ok_or_else(|| JsError::new("timestamp overflow"))?;

        let canonical_chl = challenge_ticket_hex.trim();
        let ticket_bytes =
            hex_decode_canonical_lower(canonical_chl, CHALLENGE_TICKET_BYTES)
                .map_err(JsError::new)?;

        let cmd: VaultCommand = serde_json::from_str(command_json)
            .map_err(|e| JsError::new(&format!("invalid command JSON: {e}")))?;
        if !action_matches_command(action, &cmd) {
            return Err(JsError::new(
                "action does not match VaultCommand operation variant",
            ));
        }

        let mut resp_key = Zeroizing::new([0u8; 32]);
        let mut jti_raw = [0u8; 16];
        getrandom::getrandom(resp_key.as_mut_slice())
            .map_err(|_| JsError::new("csprng failure"))?;
        getrandom::getrandom(&mut jti_raw).map_err(|_| JsError::new("csprng failure"))?;

        let inner_req = SealedRequestInner {
            action: action.to_owned(),
            resp_key_hex: hex_encode(resp_key.as_slice()),
            command: cmd,
        };
        let pt = Zeroizing::new(
            serde_json::to_vec(&inner_req).map_err(|e| JsError::new(&e.to_string()))?,
        );

        let aad = build_canonical_request_aad(action, &ticket_bytes, iat);
        let envelope = mat
            .engine
            .seal_envelope(&mat.server_kem_pk, &aad, &pt)
            .map_err(|e| JsError::new(&e.to_string()))?;

        let env_sha256 = hex_encode(&sha256_bytes(&envelope));

        let claims = AuthTokenClaims {
            iss: TOKEN_ISSUER.to_owned(),
            aud: TOKEN_AUDIENCE.to_owned(),
            sub: mat.operator_kid.clone(),
            jti: hex_encode(&jti_raw),
            iat,
            exp,
            act: action.to_owned(),
            chl: canonical_chl.to_owned(),
            env_sha256,
        };
        let claims_bytes =
            serde_json::to_vec(&claims).map_err(|e| JsError::new(&e.to_string()))?;
        let token = mat
            .engine
            .issue_token_with_keyset(&mat.signing_keyset, &claims_bytes)
            .map_err(|e| JsError::new(&e.to_string()))?;

        // Evict only the oldest unconsumed pending slot (FIFO) so in-flight concurrent requests remain valid
        while self.pending.len() >= MAX_PENDING_REQUESTS {
            if let Some(oldest_id) = self.pending_order.pop_front() {
                self.pending.remove(&oldest_id);
            } else {
                self.pending.clear();
                break;
            }
        }
        let req_id = self.next_req_id;
        self.next_req_id = self.next_req_id.wrapping_add(1).max(1);
        self.pending_order.push_back(req_id);
        self.pending.insert(
            req_id,
            PendingResponseContext {
                action: action.to_owned(),
                ticket_bytes,
                resp_key,
            },
        );

        Ok(PreparedPqcRequest {
            request_id: req_id,
            token,
            envelope,
        })
    }

    /// Discards an unconsumed pending `resp_key` if a transport/pre-auth error occurred before `open_response`.
    pub fn discard_request(&mut self, request_id: u32) {
        self.pending.remove(&request_id);
        self.pending_order.retain(|&id| id != request_id);
    }

    /// Consumes the single-use `resp_key` for `request_id` and cryptographically authenticates & decrypts
    /// the server's `AES-256-GCM` response bound to `(action, challenge_ticket, http_status)`.
    pub fn open_response(
        &mut self,
        request_id: u32,
        http_status: u16,
        wire_bytes: &[u8],
    ) -> Result<String, JsError> {
        self.pending_order.retain(|&id| id != request_id);
        let ctx = self
            .pending
            .remove(&request_id)
            .ok_or_else(|| JsError::new("unknown or already-consumed response context"))?;

        let pt = open_authenticated_response(
            &ctx.resp_key,
            &ctx.action,
            &ctx.ticket_bytes,
            http_status,
            wire_bytes,
        )
        .map_err(JsError::new)?;

        String::from_utf8(pt).map_err(|_| JsError::new("non-utf8 authenticated response"))
    }

    /// Creates a detached `Ed25519 + ML-DSA-87` signed vault record JSON ready for `upsert`.
    pub fn sign_vault_record(
        &self,
        id: &str,
        title: &str,
        classification: &str,
        content: &str,
        updated_at_unix: f64,
    ) -> Result<String, JsError> {
        let mat = self
            .inner
            .as_ref()
            .ok_or_else(|| JsError::new("session is locked"))?;
        validate_record_id(id).map_err(JsError::new)?;
        let ts = validate_js_unix(updated_at_unix).map_err(JsError::new)?;

        let clean_title = title.trim();
        let clean_class = classification.trim();
        if clean_title.is_empty()
            || clean_title.len() > 160
            || clean_title.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(JsError::new("invalid record title"));
        }
        if clean_class.is_empty()
            || clean_class.len() > 48
            || clean_class.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(JsError::new("invalid record classification"));
        }
        if content.len() > 256 * 1024 {
            return Err(JsError::new("record content exceeds 256 KiB"));
        }

        let mut rec = SignedVaultRecord {
            id: id.to_owned(),
            title: clean_title.to_owned(),
            classification: clean_class.to_owned(),
            content: content.to_owned(),
            content_sha256: hex_encode(&sha256_bytes(content.as_bytes())),
            updated_at_unix: ts,
            operator_kid: mat.operator_kid.clone(),
            signature_suite: "ed25519-mldsa87".to_owned(),
            signature_b64: String::new(),
        };

        let canonical = canonical_record_signing_bytes(&rec);
        let sig = mat
            .engine
            .sign_with_keyset(&mat.signing_keyset, &canonical)
            .map_err(|e| JsError::new(&e.to_string()))?;
        rec.signature_b64 = encode_base64(&sig);

        serde_json::to_string(&rec).map_err(|e| JsError::new(&e.to_string()))
    }
}

/// Public browser verification helper: re-verifies a `SignedVaultRecord`'s `SHA-256` digest
/// and detached `Ed25519 + ML-DSA-87` signature against `trust_bundle_json`.
#[wasm_bindgen]
pub fn verify_detached_vault_record_wasm(
    trust_bundle_json: &str,
    record_json: &str,
) -> Result<String, JsError> {
    let engine = build_nist_cat5_hybrid_engine().map_err(|e| JsError::new(&e))?;
    let tb = PublicTrustBundle::from_json_str(trust_bundle_json)
        .map_err(|e| JsError::new(&e.to_string()))?;
    let rec: SignedVaultRecord =
        serde_json::from_str(record_json).map_err(|e| JsError::new(&e.to_string()))?;
    verify_signed_vault_record(&engine, &tb, &rec).map_err(|e| JsError::new(&e))?;
    Ok(format!("{}:{}", rec.signature_suite, rec.operator_kid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_js_timestamp_and_action_command_binding_guards() {
        assert!(validate_js_unix(0.0).is_err());
        assert!(validate_js_unix(-10.0).is_err());
        assert!(validate_js_unix(12.5).is_err());
        assert!(validate_js_unix(f64::NAN).is_err());
        assert_eq!(validate_js_unix(1_900_000_000.0).unwrap(), 1_900_000_000);

        assert!(action_matches_command("ping", &VaultCommand::Ping));
        assert!(!action_matches_command("delete", &VaultCommand::Ping));
        assert!(!action_matches_command("unknown", &VaultCommand::List));
    }
}
