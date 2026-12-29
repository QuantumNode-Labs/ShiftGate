#![forbid(unsafe_code)]

use crypshift_core::{
    backends::rustcrypto::RustCryptoBackend, AeadSuite, KemSuite, SecretBytes, SigSuite,
};
use crypshift_policy::{KemKeySet, PolicyEngine, PublicTrustBundle, TokenValidationOptions};
use shiftgate_protocol::{
    atomic_write_with_dir_fsync, build_canonical_request_aad, build_nist_cat5_hybrid_engine,
    hex_decode_canonical_lower, hex_encode, issue_stateless_challenge_ticket,
    seal_authenticated_response, sha256_bytes, validate_record_id, validate_unix_socket_path,
    verify_signed_vault_record, verify_stateless_challenge_ticket, AuthTokenClaims,
    ChallengeHttpResponse, SealedRequestInner, SignedVaultRecord, VaultCommand,
    VaultHttpResponse, CHALLENGE_TICKET_BYTES, CHALLENGE_TTL_SECS, CLOCK_SKEW_SECS,
    TOKEN_AUDIENCE, TOKEN_ISSUER,
};
use std::collections::HashMap;
use std::env;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 512 * 1024;
const MAX_CHALLENGE_BODY_BYTES: usize = 64;
const MAX_CONCURRENT_CONNECTIONS: usize = 12;
const MAX_SPENT_NONCES: usize = 4096;
const IO_TIMEOUT: Duration = Duration::from_secs(15);

/// Post-authentication spent-nonce filter.
/// Only inserts nonces AFTER Ed25519 + ML-DSA-87 signature and HMAC challenge ticket verification succeed,
/// preventing unauthenticated callers from exhausting memory via POST /challenge.
struct SpentNonceFilter {
    entries: HashMap<[u8; 32], u64>,
}

impl SpentNonceFilter {
    fn new() -> Self {
        Self {
            entries: HashMap::with_capacity(256),
        }
    }

    fn try_mark_spent(
        &mut self,
        nonce: [u8; 32],
        issued_unix: u64,
        now: u64,
    ) -> Result<(), &'static str> {
        self.entries.retain(|_, &mut exp| exp > now);
        if self.entries.contains_key(&nonce) {
            return Err("replayed challenge ticket rejected");
        }
        if self.entries.len() >= MAX_SPENT_NONCES {
            return Err("replay cache saturated");
        }
        let retain_until = issued_unix
            .saturating_add(CHALLENGE_TTL_SECS)
            .saturating_add(CLOCK_SKEW_SECS)
            .saturating_add(5);
        self.entries.insert(nonce, retain_until);
        Ok(())
    }
}

struct DaemonState {
    engine: PolicyEngine,
    trust_bundle_path: PathBuf,
    kem_keyset: KemKeySet,
    challenge_hmac_secret: Zeroizing<[u8; 32]>,
    records_dir: PathBuf,
    spent_nonces: Mutex<SpentNonceFilter>,
    storage_lock: Mutex<()>,
    active_conns: AtomicUsize,
}

fn unix_now() -> Result<u64, &'static str> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| "system clock before unix epoch")
}

fn emit_audit_event(
    event: &'static str,
    severity: &'static str,
    srcip: Option<&str>,
    action: &str,
    key_id: Option<&str>,
    http_status: u16,
    detail: &'static str,
) {
    let line = serde_json::json!({
        "action": action,
        "component": "shiftgate-daemon",
        "detail": detail,
        "event": event,
        "http_status": http_status,
        "key_id": key_id.unwrap_or("unauthenticated"),
        "severity": severity,
        "srcip": srcip.unwrap_or("unknown"),
    });
    eprintln!("SG_AUDIT_EVENT {line}");
}

fn sanitize_ip(raw: &str) -> Option<String> {
    let t = raw.trim();
    if !t.is_empty()
        && t.len() <= 45
        && t.bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'.' || b == b':')
    {
        Some(t.to_owned())
    } else {
        None
    }
}

fn has_media_type(ct: Option<&str>, expected_media: &str) -> bool {
    let Some(raw) = ct else {
        return false;
    };
    let media = raw.split(';').next().unwrap_or("").trim();
    media.eq_ignore_ascii_case(expected_media)
}

#[derive(Debug)]
struct ParsedHttp {
    method: String,
    path: String,
    token_header: Option<String>,
    content_type: Option<String>,
    client_ip: Option<String>,
    body: Vec<u8>,
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
        )
}

fn read_http<R: Read>(stream: &mut R) -> Result<ParsedHttp, (u16, &'static str)> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        let n = stream
            .read(&mut chunk)
            .map_err(|_| (400u16, "socket read error"))?;
        if n == 0 {
            return Err((400, "eof in headers"));
        }
        let scan_start = buf.len().saturating_sub(3);
        buf.extend_from_slice(&chunk[..n]);
        if let Some(rel) = find_subslice(&buf[scan_start..], b"\r\n\r\n") {
            let pos = scan_start + rel;
            if pos > MAX_HEADER_BYTES {
                return Err((431, "headers too large"));
            }
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err((431, "headers too large"));
        }
    };

    let header_str =
        std::str::from_utf8(&buf[..header_end]).map_err(|_| (400u16, "non-utf8 headers"))?;
    let mut lines = header_str.split("\r\n");
    let req_line = lines.next().ok_or((400u16, "empty request line"))?;
    let mut parts = req_line.split(' ');
    let method = parts.next().ok_or((400u16, "missing method"))?;
    let raw_path = parts.next().ok_or((400u16, "missing path"))?;
    let version = parts.next().ok_or((400u16, "missing version"))?;
    if method.is_empty()
        || !raw_path.starts_with('/')
        || parts.next().is_some()
        || (version != "HTTP/1.1" && version != "HTTP/1.0")
    {
        return Err((400, "invalid request line"));
    }
    let method = method.to_owned();
    let path = raw_path.split('?').next().unwrap_or(raw_path).to_owned();

    let mut content_length: Option<usize> = None;
    let mut token_header = None;
    let mut content_type = None;
    let mut saw_client_ip = false;
    let mut client_ip = None;

    for line in lines {
        if line.is_empty() {
            return Err((400, "unexpected empty header line"));
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err((400, "malformed header"));
        };
        if k.is_empty()
            || !k.bytes().all(is_http_tchar)
            || v.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err((400, "invalid header syntax"));
        }
        let name = k;
        let val = v.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err((400, "transfer-encoding not permitted"));
        } else if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err((400, "duplicate content-length"));
            }
            let n: usize = val.parse().map_err(|_| (400u16, "bad content-length"))?;
            if n > MAX_BODY_BYTES {
                return Err((413, "payload exceeds limit"));
            }
            content_length = Some(n);
        } else if name.eq_ignore_ascii_case("x-crypshift-token") {
            if token_header.is_some() {
                return Err((400, "duplicate auth token header"));
            }
            token_header = Some(val.to_owned());
        } else if name.eq_ignore_ascii_case("content-type") {
            if content_type.is_some() {
                return Err((400, "duplicate content-type"));
            }
            content_type = Some(val.to_owned());
        } else if name.eq_ignore_ascii_case("x-client-ip") {
            if saw_client_ip {
                return Err((400, "duplicate x-client-ip header"));
            }
            saw_client_ip = true;
            client_ip = sanitize_ip(val);
        }
    }

    let expected = content_length.unwrap_or(0);
    let already = &buf[header_end + 4..];
    if already.len() > expected {
        return Err((400, "body exceeds content-length"));
    }
    let mut body = Vec::with_capacity(expected);
    body.extend_from_slice(already);
    while body.len() < expected {
        let rem = expected - body.len();
        let cap = rem.min(chunk.len());
        let n = stream
            .read(&mut chunk[..cap])
            .map_err(|_| (400u16, "body read timeout"))?;
        if n == 0 {
            return Err((400, "truncated body"));
        }
        body.extend_from_slice(&chunk[..n]);
    }

    Ok(ParsedHttp {
        method,
        path,
        token_header,
        content_type,
        client_ip,
        body,
    })
}

fn write_raw_response(stream: &mut UnixStream, code: u16, content_type: &str, body: &[u8]) {
    let status = match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Entity",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    let hdr = format!(
        "HTTP/1.1 {code} {status}\r\nContent-Type: {content_type}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(hdr.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Write);
}

fn write_plain_json_error(stream: &mut UnixStream, code: u16, msg: &str) {
    let body = serde_json::to_vec(&serde_json::json!({"ok": false, "error": msg}))
        .unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
    write_raw_response(stream, code, "application/json; charset=utf-8", &body);
}

fn write_sealed_response(
    stream: &mut UnixStream,
    code: u16,
    resp_key: &[u8; 32],
    action: &str,
    ticket_bytes: &[u8],
    payload: &VaultHttpResponse,
) {
    let Ok(json_bytes) = serde_json::to_vec(payload) else {
        write_plain_json_error(stream, 500, "serialization error");
        return;
    };
    match seal_authenticated_response(resp_key, action, ticket_bytes, code, &json_bytes) {
        Ok(wire) => write_raw_response(stream, code, "application/octet-stream", &wire),
        Err(_) => write_plain_json_error(stream, 500, "response seal failure"),
    }
}

/// Loads and cryptographically re-verifies every persisted `SignedVaultRecord` (`SHA-256` + detached `Ed25519 + ML-DSA-87`) against `trust_bundle`.
/// Any unsigned, tampered, filename-mismatched, or revoked-operator record on disk is excluded.
fn list_verified_records(
    dir: &Path,
    engine: &PolicyEngine,
    trust_bundle: &PublicTrustBundle,
) -> Result<Vec<SignedVaultRecord>, String> {
    let mut out = Vec::new();
    if !dir.exists() {
        return Ok(out);
    }
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if !meta.file_type().is_file() || meta.len() > MAX_BODY_BYTES as u64 {
            continue;
        }
        let bytes = fs::read(&p).map_err(|e| e.to_string())?;
        if let Ok(rec) = serde_json::from_slice::<SignedVaultRecord>(&bytes) {
            if rec.id == stem && verify_signed_vault_record(engine, trust_bundle, &rec).is_ok() {
                out.push(rec);
            }
        }
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.updated_at_unix));
    Ok(out)
}

fn fsync_dir(dir: &Path) -> Result<(), String> {
    let df = File::open(dir).map_err(|e| e.to_string())?;
    df.sync_all().map_err(|e| e.to_string())
}

fn handle_request(state: &DaemonState, req: ParsedHttp, stream: &mut UnixStream) {
    let srcip = req.client_ip.as_deref();
    if req.method != "POST" {
        write_plain_json_error(stream, 405, "method not allowed");
        return;
    }

    let Ok(now) = unix_now() else {
        write_plain_json_error(stream, 500, "clock error");
        return;
    };

    // O(1) Stateless HMAC Challenge Issuance (allocates 0 bytes in server RAM!)
    if req.path == "/challenge" {
        if !has_media_type(req.content_type.as_deref(), "application/json") {
            write_plain_json_error(stream, 415, "unsupported media type");
            return;
        }
        if req.body.len() > MAX_CHALLENGE_BODY_BYTES {
            write_plain_json_error(stream, 413, "challenge payload too large");
            return;
        }
        match issue_stateless_challenge_ticket(&state.challenge_hmac_secret, now) {
            Ok(ticket) => {
                let resp = ChallengeHttpResponse {
                    challenge_ticket_hex: hex_encode(&ticket),
                    server_unix: now,
                    expires_in: CHALLENGE_TTL_SECS,
                };
                let body = serde_json::to_vec(&resp).unwrap_or_default();
                write_raw_response(stream, 200, "application/json; charset=utf-8", &body);
            }
            Err(_) => write_plain_json_error(stream, 500, "csprng failure"),
        }
        return;
    }

    let expected_action = match req.path.as_str() {
        "/ping" => "ping",
        "/list" => "list",
        "/upsert" => "upsert",
        "/delete" => "delete",
        _ => {
            write_plain_json_error(stream, 404, "not found");
            return;
        }
    };

    if !has_media_type(req.content_type.as_deref(), "application/octet-stream")
        || req.body.is_empty()
    {
        emit_audit_event(
            "unencrypted_probe",
            "medium",
            srcip,
            expected_action,
            None,
            415,
            "missing binary ML-KEM-1024 envelope",
        );
        write_plain_json_error(stream, 415, "encrypted envelope required");
        return;
    }

    let Some(ref raw_token) = req.token_header else {
        emit_audit_event(
            "auth_missing_token",
            "high",
            srcip,
            expected_action,
            None,
            401,
            "missing X-CrypShift-Token header",
        );
        write_plain_json_error(stream, 401, "unauthorized request");
        return;
    };

    // 1. O(1) Structural Anti-Downgrade Floor: hybrid Ed25519 + ML-DSA-87 tokens are >= 6,300 Base64url chars.
    if raw_token.len() < 6_300
        || raw_token.len() > 12_288
        || !raw_token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        || raw_token.as_bytes().iter().filter(|&&b| b == b'.').count() != 2
    {
        emit_audit_event(
            "auth_suite_floor_violation",
            "critical",
            srcip,
            expected_action,
            None,
            401,
            "token failed NIST Cat-5 hybrid structural floor",
        );
        write_plain_json_error(stream, 401, "unauthorized request");
        return;
    }

    // Hot-read trust-bundle.json so key revocations take effect immediately without daemon downtime.
    let Ok(tb_json_str) = fs::read_to_string(&state.trust_bundle_path) else {
        write_plain_json_error(stream, 500, "trust bundle unavailable");
        return;
    };
    let Ok(trust_bundle) = PublicTrustBundle::from_json_str(&tb_json_str) else {
        write_plain_json_error(stream, 500, "trust bundle invalid");
        return;
    };

    // 2. Cryptographically verify hybrid Ed25519 + ML-DSA-87 CS-PQC+JWT BEFORE parsing claims or touching challenge cache.
    let opts = TokenValidationOptions::new()
        .with_now(now)
        .with_issuer(TOKEN_ISSUER)
        .with_audience(TOKEN_AUDIENCE)
        .with_clock_skew(CLOCK_SKEW_SECS);

    let verified = match state
        .engine
        .verify_token_with_trust_bundle(&trust_bundle, raw_token, &opts)
    {
        Ok(v) => v,
        Err(_) => {
            emit_audit_event(
                "auth_pqc_signature_failed",
                "critical",
                srcip,
                expected_action,
                None,
                401,
                "hybrid Ed25519 + ML-DSA-87 verification failed",
            );
            write_plain_json_error(stream, 401, "unauthorized request");
            return;
        }
    };

    if verified.suite != SigSuite::Ed25519MlDsa87
        || verified.header.typ != "CS-PQC+JWT"
        || verified.header.alg != "ed25519-mldsa87"
    {
        emit_audit_event(
            "auth_downgraded_suite_rejected",
            "critical",
            srcip,
            expected_action,
            None,
            401,
            "non-Cat5 token suite rejected",
        );
        write_plain_json_error(stream, 401, "unauthorized request");
        return;
    }

    let Some(authed_kid) = verified.header.kid else {
        write_plain_json_error(stream, 401, "unauthorized request");
        return;
    };
    if hex_decode_canonical_lower(&authed_kid, 8).is_err() {
        write_plain_json_error(stream, 401, "unauthorized request");
        return;
    }

    let Ok(claims) = serde_json::from_slice::<AuthTokenClaims>(&verified.payload) else {
        write_plain_json_error(stream, 401, "unauthorized request");
        return;
    };

    if claims.sub != authed_kid
        || claims.jti.len() < 16
        || claims.jti.len() > 64
        || !claims
            .jti
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || claims.act != expected_action
        || claims.exp <= claims.iat
        || claims.exp.saturating_sub(claims.iat) > 60
    {
        emit_audit_event(
            "auth_claims_violation",
            "high",
            srcip,
            expected_action,
            Some(&authed_kid),
            401,
            "token subject, jti, action, or lifetime violation",
        );
        write_plain_json_error(stream, 401, "unauthorized request");
        return;
    }

    // 3. Constant-time SHA-256 binding between signed token and raw ML-KEM-1024 ciphertext bytes.
    let Ok(claimed_env_digest) = hex_decode_canonical_lower(&claims.env_sha256, 32) else {
        write_plain_json_error(stream, 401, "unauthorized request");
        return;
    };
    let actual_env_digest = sha256_bytes(&req.body);
    if !bool::from(actual_env_digest.ct_eq(&claimed_env_digest)) {
        emit_audit_event(
            "auth_envelope_digest_mismatch",
            "critical",
            srcip,
            expected_action,
            Some(&authed_kid),
            401,
            "signed env_sha256 does not match envelope ciphertext",
        );
        write_plain_json_error(stream, 401, "unauthorized request");
        return;
    }

    // 4. Verify stateless HMAC challenge ticket & commit nonce to post-auth anti-replay filter.
    let Ok(ticket_bytes) = hex_decode_canonical_lower(&claims.chl, CHALLENGE_TICKET_BYTES) else {
        write_plain_json_error(stream, 401, "unauthorized request");
        return;
    };
    let (nonce, issued_unix) = match verify_stateless_challenge_ticket(
        &state.challenge_hmac_secret,
        &ticket_bytes,
        now,
    ) {
        Ok(pair) => pair,
        Err(_) => {
            emit_audit_event(
                "auth_challenge_invalid_or_expired",
                "high",
                srcip,
                expected_action,
                Some(&authed_kid),
                401,
                "stateless challenge ticket expired or forged",
            );
            write_plain_json_error(stream, 401, "unauthorized request");
            return;
        }
    };

    {
        let Ok(mut cache) = state.spent_nonces.lock() else {
            write_plain_json_error(stream, 500, "lock error");
            return;
        };
        if cache.try_mark_spent(nonce, issued_unix, now).is_err() {
            emit_audit_event(
                "auth_challenge_replay_blocked",
                "critical",
                srcip,
                expected_action,
                Some(&authed_kid),
                401,
                "replay attempt blocked on spent challenge nonce",
            );
            write_plain_json_error(stream, 401, "unauthorized request");
            return;
        }
    }

    // 5. Hard-pin X25519 + ML-KEM-1024 + AES-256-GCM envelope suites & decapsulate with length-prefixed AAD.
    let Ok(meta) = PolicyEngine::inspect_envelope(&req.body) else {
        write_plain_json_error(stream, 401, "unauthorized request");
        return;
    };
    if meta.kem_suite != KemSuite::X25519MlKem1024 || meta.aead_suite != AeadSuite::Aes256Gcm {
        write_plain_json_error(stream, 401, "unauthorized request");
        return;
    }

    let req_aad = build_canonical_request_aad(&claims.act, &ticket_bytes, claims.iat);
    let decrypted = match state
        .engine
        .open_envelope_with_keyset(&state.kem_keyset, &req_aad, &req.body)
    {
        Ok(pt) => pt,
        Err(_) => {
            emit_audit_event(
                "auth_kem_decapsulation_failed",
                "critical",
                srcip,
                expected_action,
                Some(&authed_kid),
                401,
                "X25519 + ML-KEM-1024 + AES-256-GCM decapsulation failed",
            );
            write_plain_json_error(stream, 401, "unauthorized request");
            return;
        }
    };

    let Ok(inner_req) = serde_json::from_slice::<SealedRequestInner>(decrypted.as_slice()) else {
        write_plain_json_error(stream, 422, "malformed sealed command schema");
        return;
    };

    if inner_req.action != expected_action {
        write_plain_json_error(stream, 400, "inner action mismatch");
        return;
    }

    let Ok(resp_key_vec) = hex_decode_canonical_lower(&inner_req.resp_key_hex, 32) else {
        write_plain_json_error(stream, 400, "invalid resp_key_hex");
        return;
    };
    let mut resp_key = Zeroizing::new([0u8; 32]);
    resp_key.copy_from_slice(&resp_key_vec);

    // 6. Execute authenticated command & return mutually authenticated AES-256-GCM response!
    match inner_req.command {
        VaultCommand::Ping => {
            emit_audit_event(
                "auth_ping_ok",
                "info",
                srcip,
                "ping",
                Some(&authed_kid),
                200,
                "operator PQC Proof-of-Possession session verified",
            );
            write_sealed_response(
                stream,
                200,
                &resp_key,
                expected_action,
                &ticket_bytes,
                &VaultHttpResponse {
                    ok: true,
                    status: "authenticated".to_owned(),
                    operator_kid: Some(authed_kid),
                    records: None,
                    trust_bundle_json: Some(tb_json_str),
                    error: None,
                },
            );
        }
        VaultCommand::List => {
            let Ok(_g) = state.storage_lock.lock() else {
                write_plain_json_error(stream, 500, "storage lock error");
                return;
            };
            match list_verified_records(&state.records_dir, &state.engine, &trust_bundle) {
                Ok(records) => write_sealed_response(
                    stream,
                    200,
                    &resp_key,
                    expected_action,
                    &ticket_bytes,
                    &VaultHttpResponse {
                        ok: true,
                        status: "listed".to_owned(),
                        operator_kid: Some(authed_kid),
                        records: Some(records),
                        trust_bundle_json: Some(tb_json_str),
                        error: None,
                    },
                ),
                Err(e) => write_sealed_response(
                    stream,
                    500,
                    &resp_key,
                    expected_action,
                    &ticket_bytes,
                    &VaultHttpResponse {
                        ok: false,
                        status: "error".to_owned(),
                        operator_kid: None,
                        records: None,
                        trust_bundle_json: None,
                        error: Some(e),
                    },
                ),
            }
        }
        VaultCommand::Upsert { record } => {
            if record.operator_kid != authed_kid {
                write_sealed_response(
                    stream,
                    422,
                    &resp_key,
                    expected_action,
                    &ticket_bytes,
                    &VaultHttpResponse {
                        ok: false,
                        status: "kid_mismatch".to_owned(),
                        operator_kid: None,
                        records: None,
                        trust_bundle_json: None,
                        error: Some(
                            "record operator_kid must match authenticated PoP session KeyId"
                                .to_owned(),
                        ),
                    },
                );
                return;
            }
            if record.updated_at_unix > now.saturating_add(300)
                || record.updated_at_unix < now.saturating_sub(300)
            {
                write_sealed_response(
                    stream,
                    422,
                    &resp_key,
                    expected_action,
                    &ticket_bytes,
                    &VaultHttpResponse {
                        ok: false,
                        status: "timestamp_out_of_range".to_owned(),
                        operator_kid: None,
                        records: None,
                        trust_bundle_json: None,
                        error: Some("record timestamp outside +/-300s clock window".to_owned()),
                    },
                );
                return;
            }
            if let Err(e) = verify_signed_vault_record(&state.engine, &trust_bundle, &record) {
                emit_audit_event(
                    "record_signature_rejected",
                    "high",
                    srcip,
                    "upsert",
                    Some(&authed_kid),
                    422,
                    "detached ML-DSA-87 record verification failed",
                );
                write_sealed_response(
                    stream,
                    422,
                    &resp_key,
                    expected_action,
                    &ticket_bytes,
                    &VaultHttpResponse {
                        ok: false,
                        status: "invalid_record".to_owned(),
                        operator_kid: None,
                        records: None,
                        trust_bundle_json: None,
                        error: Some(e),
                    },
                );
                return;
            }

            let Ok(_g) = state.storage_lock.lock() else {
                write_plain_json_error(stream, 500, "storage lock error");
                return;
            };
            let dst = state.records_dir.join(format!("{}.json", record.id));
            if let Ok(meta) = fs::symlink_metadata(&dst) {
                if !meta.file_type().is_file() {
                    write_sealed_response(
                        stream,
                        422,
                        &resp_key,
                        expected_action,
                        &ticket_bytes,
                        &VaultHttpResponse {
                            ok: false,
                            status: "invalid_target".to_owned(),
                            operator_kid: None,
                            records: None,
                            trust_bundle_json: None,
                            error: Some("refusing to overwrite non-regular file".to_owned()),
                        },
                    );
                    return;
                }
                if let Ok(existing_bytes) = fs::read(&dst) {
                    if let Ok(existing_rec) =
                        serde_json::from_slice::<SignedVaultRecord>(&existing_bytes)
                    {
                        if existing_rec.updated_at_unix > record.updated_at_unix {
                            emit_audit_event(
                                "record_rollback_blocked",
                                "high",
                                srcip,
                                "upsert",
                                Some(&authed_kid),
                                422,
                                "stale signed record timestamp rejected",
                            );
                            write_sealed_response(
                                stream,
                                422,
                                &resp_key,
                                expected_action,
                                &ticket_bytes,
                                &VaultHttpResponse {
                                    ok: false,
                                    status: "stale_record_rollback".to_owned(),
                                    operator_kid: None,
                                    records: None,
                                    trust_bundle_json: None,
                                    error: Some(
                                        "incoming record updated_at_unix is older than persisted record"
                                            .to_owned(),
                                    ),
                                },
                            );
                            return;
                        }
                    }
                }
            }

            let rec_bytes = match serde_json::to_vec_pretty(&record) {
                Ok(b) => b,
                Err(e) => {
                    write_plain_json_error(stream, 500, &e.to_string());
                    return;
                }
            };
            if let Err(e) = atomic_write_with_dir_fsync(&dst, &rec_bytes, 0o640) {
                write_sealed_response(
                    stream,
                    500,
                    &resp_key,
                    expected_action,
                    &ticket_bytes,
                    &VaultHttpResponse {
                        ok: false,
                        status: "io_error".to_owned(),
                        operator_kid: None,
                        records: None,
                        trust_bundle_json: None,
                        error: Some(e),
                    },
                );
                return;
            }
            emit_audit_event(
                "record_upserted",
                "notice",
                srcip,
                "upsert",
                Some(&authed_kid),
                200,
                "signed vault record committed atomically",
            );
            let records = list_verified_records(&state.records_dir, &state.engine, &trust_bundle).ok();
            write_sealed_response(
                stream,
                200,
                &resp_key,
                expected_action,
                &ticket_bytes,
                &VaultHttpResponse {
                    ok: true,
                    status: "upserted".to_owned(),
                    operator_kid: Some(authed_kid),
                    records,
                    trust_bundle_json: None,
                    error: None,
                },
            );
        }
        VaultCommand::Delete { id } => {
            if let Err(e) = validate_record_id(&id) {
                write_sealed_response(
                    stream,
                    422,
                    &resp_key,
                    expected_action,
                    &ticket_bytes,
                    &VaultHttpResponse {
                        ok: false,
                        status: "invalid_id".to_owned(),
                        operator_kid: None,
                        records: None,
                        trust_bundle_json: None,
                        error: Some(e.to_owned()),
                    },
                );
                return;
            }
            let Ok(_g) = state.storage_lock.lock() else {
                write_plain_json_error(stream, 500, "storage lock error");
                return;
            };
            let dst = state.records_dir.join(format!("{id}.json"));
            if let Ok(meta) = fs::symlink_metadata(&dst) {
                if !meta.file_type().is_file() {
                    write_sealed_response(
                        stream,
                        422,
                        &resp_key,
                        expected_action,
                        &ticket_bytes,
                        &VaultHttpResponse {
                            ok: false,
                            status: "invalid_target".to_owned(),
                            operator_kid: None,
                            records: None,
                            trust_bundle_json: None,
                            error: Some("refusing to unlink non-regular file".to_owned()),
                        },
                    );
                    return;
                }
                if let Err(e) = fs::remove_file(&dst).map_err(|e| e.to_string()).and_then(|()| fsync_dir(&state.records_dir)) {
                    write_sealed_response(
                        stream,
                        500,
                        &resp_key,
                        expected_action,
                        &ticket_bytes,
                        &VaultHttpResponse {
                            ok: false,
                            status: "io_error".to_owned(),
                            operator_kid: None,
                            records: None,
                            trust_bundle_json: None,
                            error: Some(e),
                        },
                    );
                    return;
                }
            }
            emit_audit_event(
                "record_deleted",
                "notice",
                srcip,
                "delete",
                Some(&authed_kid),
                200,
                "vault record deleted",
            );
            let records = list_verified_records(&state.records_dir, &state.engine, &trust_bundle).ok();
            write_sealed_response(
                stream,
                200,
                &resp_key,
                expected_action,
                &ticket_bytes,
                &VaultHttpResponse {
                    ok: true,
                    status: "deleted".to_owned(),
                    operator_kid: Some(authed_kid),
                    records,
                    trust_bundle_json: None,
                    error: None,
                },
            );
        }
    }
}

/// Resolves a secret file preferring systemd's `CREDENTIALS_DIRECTORY` (`LoadCredential` / `LoadCredentialEncrypted`)
/// so `server-kem.kek` and `challenge-hmac.secret` never need to reside alongside `server-kem.csks` on disk.
fn load_credential_32b(
    cred_name: &str,
    env_fallback: &str,
    default_path: &str,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let resolved = if let Ok(cred_dir) = env::var("CREDENTIALS_DIRECTORY") {
        let p = Path::new(&cred_dir).join(cred_name);
        if p.exists() {
            p
        } else {
            PathBuf::from(env::var(env_fallback).unwrap_or_else(|_| default_path.to_owned()))
        }
    } else {
        PathBuf::from(env::var(env_fallback).unwrap_or_else(|_| default_path.to_owned()))
    };

    let raw = Zeroizing::new(
        fs::read(&resolved)
            .map_err(|e| format!("failed to read secret {}: {e}", resolved.display()))?,
    );
    if raw.len() != 32 {
        return Err(format!(
            "secret {} must be exactly 32 bytes",
            resolved.display()
        ));
    }
    let mut arr = Zeroizing::new([0u8; 32]);
    arr.copy_from_slice(&raw);
    Ok(arr)
}

fn prepare_socket_path(sock: &Path) -> Result<(), String> {
    let sock_str = sock
        .to_str()
        .ok_or_else(|| "SG_SOCKET_PATH must be valid UTF-8".to_owned())?;
    let _ = validate_unix_socket_path(sock_str).map_err(|e| e.to_owned())?;
    if let Some(parent) = sock.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    if let Ok(meta) = fs::symlink_metadata(sock) {
        if !meta.file_type().is_socket() {
            return Err(format!(
                "refusing to unlink non-socket path at SG_SOCKET_PATH ({})",
                sock.display()
            ));
        }
        fs::remove_file(sock).map_err(|e| e.to_string())?;
    }
    Ok(())
}

struct ConnGuard<'a>(&'a AtomicUsize);
impl Drop for ConnGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn main() -> Result<(), String> {
    let socket_path =
        env::var("SG_SOCKET_PATH").unwrap_or_else(|_| "/run/shiftgate/api.sock".to_owned());
    let server_dir = PathBuf::from(
        env::var("SG_SERVER_DIR").unwrap_or_else(|_| "./.demo-vault/server".to_owned()),
    );
    let records_dir = PathBuf::from(
        env::var("SG_RECORDS_DIR").unwrap_or_else(|_| "./.demo-vault/records".to_owned()),
    );

    let kek_bytes = load_credential_32b(
        "server-kem.kek",
        "SG_KEM_KEK_PATH",
        "./.demo-vault/credentials/server-kem.kek",
    )?;
    let challenge_hmac_secret = load_credential_32b(
        "challenge-hmac.secret",
        "SG_CHALLENGE_SECRET_PATH",
        "./.demo-vault/credentials/challenge-hmac.secret",
    )?;

    let kek_secret = SecretBytes::<32>::try_from_slice(kek_bytes.as_slice(), "server_kem_kek")
        .map_err(|e| e.to_string())?;
    let csks_bytes = fs::read(server_dir.join("server-kem.csks"))
        .map_err(|e| format!("read server-kem.csks: {e}"))?;
    let rc = RustCryptoBackend::new();
    let kem_keyset =
        KemKeySet::from_sealed_bytes(&csks_bytes, &kek_secret, &rc).map_err(|e| e.to_string())?;

    let trust_bundle_path = server_dir.join("trust-bundle.json");
    let tb_check = fs::read_to_string(&trust_bundle_path)
        .map_err(|e| format!("read trust-bundle.json: {e}"))?;
    PublicTrustBundle::from_json_str(&tb_check).map_err(|e| e.to_string())?;

    fs::create_dir_all(&records_dir).map_err(|e| e.to_string())?;

    let sock = Path::new(&socket_path);
    prepare_socket_path(sock)?;

    let listener = UnixListener::bind(sock).map_err(|e| format!("bind {}: {e}", sock.display()))?;
    fs::set_permissions(sock, fs::Permissions::from_mode(0o660)).map_err(|e| e.to_string())?;

    let state = Arc::new(DaemonState {
        engine: build_nist_cat5_hybrid_engine()?,
        trust_bundle_path,
        kem_keyset,
        challenge_hmac_secret,
        records_dir,
        spent_nonces: Mutex::new(SpentNonceFilter::new()),
        storage_lock: Mutex::new(()),
        active_conns: AtomicUsize::new(0),
    });

    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else {
            continue;
        };
        let prev = state.active_conns.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_CONCURRENT_CONNECTIONS {
            state.active_conns.fetch_sub(1, Ordering::AcqRel);
            emit_audit_event(
                "connection_limit_reached",
                "high",
                None,
                "accept",
                None,
                503,
                "concurrent unix socket cap saturated",
            );
            let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
            write_plain_json_error(&mut stream, 503, "gateway busy");
            continue;
        }
        let st = Arc::clone(&state);
        thread::spawn(move || {
            let _guard = ConnGuard(&st.active_conns);
            let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
            let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
            match read_http(&mut stream) {
                Ok(req) => handle_request(&st, req, &mut stream),
                Err((code, msg)) => {
                    emit_audit_event("malformed_http_request", "medium", None, "http_parse", None, code, msg);
                    write_plain_json_error(&mut stream, code, "malformed http request");
                }
            }
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypshift_policy::{encode_base64, SigningKeySet};
    use shiftgate_protocol::canonical_record_signing_bytes;
    use std::io::Cursor;

    #[test]
    fn http_parser_blocks_smuggling_and_duplicate_headers() {
        let valid = b"POST /ping HTTP/1.1\r\nContent-Type: application/octet-stream\r\nX-Client-Ip: 127.0.0.1\r\nContent-Length: 4\r\n\r\nabcd";
        let req = read_http(&mut Cursor::new(valid.as_slice())).expect("valid");
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/ping");
        assert_eq!(req.body, b"abcd");

        // Duplicate Content-Type must fail
        let dup_ct = b"POST /ping HTTP/1.1\r\nContent-Type: application/json\r\nContent-Type: application/octet-stream\r\nContent-Length: 2\r\n\r\n{}";
        assert!(read_http(&mut Cursor::new(dup_ct.as_slice())).is_err());

        // Duplicate X-Client-Ip spoofing must fail
        let dup_ip = b"POST /ping HTTP/1.1\r\nX-Client-Ip: 1.2.3.4\r\nX-Client-Ip: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{}";
        assert!(read_http(&mut Cursor::new(dup_ip.as_slice())).is_err());

        // Space before colon smuggling must fail
        let smuggle = b"POST /ping HTTP/1.1\r\nContent-Length : 2\r\n\r\n{}";
        assert!(read_http(&mut Cursor::new(smuggle.as_slice())).is_err());
    }

    #[test]
    fn prepare_socket_path_protects_regular_files_and_unlinks_stale_sockets() {
        let tmp = PathBuf::from(format!("/tmp/sg-sock-guard-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir");

        let bait = tmp.join("regular.conf");
        fs::write(&bait, b"keep").expect("write");
        assert!(prepare_socket_path(&bait).is_err());
        assert!(bait.exists());

        let sock = tmp.join("api.sock");
        let l = UnixListener::bind(&sock).expect("bind");
        drop(l);
        prepare_socket_path(&sock).expect("unlink stale sock");
        assert!(fs::symlink_metadata(&sock).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn list_verified_records_excludes_unsigned_or_tampered_disk_files() {
        let tmp = PathBuf::from(format!("/tmp/sg-rec-guard-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir");

        let engine = build_nist_cat5_hybrid_engine().expect("engine");
        let mut sks = SigningKeySet::new();
        let kid = sks.generate_and_set_primary(&engine).expect("keygen").to_hex();
        let tb = sks.export_public_trust_bundle();

        let content = "Authentic quorum record";
        let mut good = SignedVaultRecord {
            id: "good-rec".to_owned(),
            title: "Good".to_owned(),
            classification: "RESTRICTED".to_owned(),
            content: content.to_owned(),
            content_sha256: hex_encode(&sha256_bytes(content.as_bytes())),
            updated_at_unix: 1_900_000_000,
            operator_kid: kid.clone(),
            signature_suite: "ed25519-mldsa87".to_owned(),
            signature_b64: String::new(),
        };
        let sig = engine
            .sign_with_keyset(&sks, &canonical_record_signing_bytes(&good))
            .expect("sign");
        good.signature_b64 = encode_base64(&sig);
        fs::write(
            tmp.join("good-rec.json"),
            serde_json::to_vec(&good).unwrap(),
        )
        .expect("write good");

        // Attacker writes a forged record on disk with matching SHA-256(content) but invalid ML-DSA-87 signature!
        let evil_content = "Tampered unauthorized record";
        let mut forged = good.clone();
        forged.id = "forged-rec".to_owned();
        forged.content = evil_content.to_owned();
        forged.content_sha256 = hex_encode(&sha256_bytes(evil_content.as_bytes()));
        fs::write(
            tmp.join("forged-rec.json"),
            serde_json::to_vec(&forged).unwrap(),
        )
        .expect("write forged");

        let listed = list_verified_records(&tmp, &engine, &tb).expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, "good-rec");

        let _ = fs::remove_dir_all(&tmp);
    }
}
