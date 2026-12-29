#![forbid(unsafe_code)]

use crypshift_core::{
    backends::rustcrypto::RustCryptoBackend, AeadSuite, KemSuite, SecretBytes, SigSuite,
};
use crypshift_policy::{KemKeySet, PolicyEngine, PublicTrustBundle, TokenValidationOptions};
use shiftgate_protocol::{
    atomic_write_with_dir_fsync, build_canonical_request_aad, build_nist_cat5_hybrid_engine,
    hex_decode, hex_encode, issue_stateless_challenge_ticket, seal_authenticated_response,
    sha256_bytes, validate_record_id, verify_signed_vault_record,
    verify_stateless_challenge_ticket, AuthTokenClaims, ChallengeHttpResponse, SealedRequestInner,
    SignedVaultRecord, VaultCommand, VaultHttpResponse, CHALLENGE_TTL_SECS, CLOCK_SKEW_SECS,
    TOKEN_AUDIENCE, TOKEN_ISSUER,
};
use std::collections::HashMap;
use std::env;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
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

    fn try_mark_spent(&mut self, nonce: [u8; 32], issued_unix: u64, now: u64) -> Result<(), &'static str> {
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
    if !t.is_empty() && t.len() <= 45 && t.bytes().all(|b| b.is_ascii_hexdigit() || b == b'.' || b == b':') {
        Some(t.to_owned())
    } else {
        None
    }
}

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

fn read_http(stream: &mut UnixStream) -> Result<ParsedHttp, (u16, &'static str)> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut chunk).map_err(|_| (400u16, "socket read error"))?;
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

    let header_str = std::str::from_utf8(&buf[..header_end]).map_err(|_| (400u16, "non-utf8 headers"))?;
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
    let mut client_ip = None;

    for line in lines {
        if line.is_empty() {
            return Err((400, "unexpected empty header line"));
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err((400, "malformed header"));
        };
        // RFC 9112 sec. 5.1 / 5.5: reject non-tchar in field-name and control chars in field-value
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
            content_type = Some(val.to_owned());
        } else if name.eq_ignore_ascii_case("x-client-ip") {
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
        let n = stream.read(&mut chunk[..cap]).map_err(|_| (400u16, "body read timeout"))?;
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

fn list_all_records(dir: &Path) -> Result<Vec<SignedVaultRecord>, String> {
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
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if !meta.file_type().is_file() || meta.len() > MAX_BODY_BYTES as u64 {
            continue;
        }
        let bytes = fs::read(&p).map_err(|e| e.to_string())?;
        if let Ok(rec) = serde_json::from_slice::<SignedVaultRecord>(&bytes) {
            let actual_hash = sha256_bytes(rec.content.as_bytes());
            if let Ok(claimed) = hex_decode(&rec.content_sha256) {
                if claimed.len() == 32 && bool::from(actual_hash.ct_eq(&claimed)) {
                    out.push(rec);
                }
            }
        }
    }
    out.sort_by(|a, b| b.updated_at_unix.cmp(&a.updated_at_unix));
    Ok(out)
}

fn fsync_dir(dir: &Path) {
    if let Ok(df) = File::open(dir) {
        let _ = df.sync_all();
    }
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

    let is_octet = req
        .content_type
        .as_deref()
        .map(|c| c.to_ascii_lowercase().starts_with("application/octet-stream"))
        .unwrap_or(false);
    if !is_octet || req.body.is_empty() {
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
        write_plain_json_error(stream, 401, "missing pqc token");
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
        write_plain_json_error(stream, 401, "post-quantum suite floor violation");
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
            write_plain_json_error(stream, 401, "pqc signature verification failed");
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
        write_plain_json_error(stream, 401, "downgraded suite rejected");
        return;
    }

    let authed_kid = verified.header.kid.unwrap_or_else(|| "unknown".to_owned());

    let Ok(claims) = serde_json::from_slice::<AuthTokenClaims>(&verified.payload) else {
        write_plain_json_error(stream, 401, "malformed token claims");
        return;
    };

    if claims.sub != authed_kid
        || claims.jti.len() < 16
        || claims.jti.len() > 64
        || claims.act != expected_action
        || claims.exp <= claims.iat
        || claims.exp.saturating_sub(claims.iat) > 60
    {
        write_plain_json_error(stream, 401, "token subject, action, or lifetime violation");
        return;
    }

    // 3. Constant-time SHA-256 binding between signed token and raw ML-KEM-1024 ciphertext bytes.
    let Ok(claimed_env_digest) = hex_decode(&claims.env_sha256) else {
        write_plain_json_error(stream, 401, "invalid env_sha256 hex");
        return;
    };
    let actual_env_digest = sha256_bytes(&req.body);
    if claimed_env_digest.len() != 32 || !bool::from(actual_env_digest.ct_eq(&claimed_env_digest)) {
        emit_audit_event(
            "auth_envelope_digest_mismatch",
            "critical",
            srcip,
            expected_action,
            Some(&authed_kid),
            401,
            "signed env_sha256 does not match envelope ciphertext",
        );
        write_plain_json_error(stream, 401, "envelope digest mismatch");
        return;
    }

    // 4. Verify stateless HMAC challenge ticket & commit nonce to post-auth anti-replay filter.
    let Ok(ticket_bytes) = hex_decode(&claims.chl) else {
        write_plain_json_error(stream, 401, "invalid challenge ticket hex");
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
            write_plain_json_error(stream, 401, "invalid or expired challenge ticket");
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
            write_plain_json_error(stream, 401, "replayed challenge rejected");
            return;
        }
    }

    // 5. Hard-pin X25519 + ML-KEM-1024 + AES-256-GCM envelope suites & decapsulate with length-prefixed AAD.
    let Ok(meta) = PolicyEngine::inspect_envelope(&req.body) else {
        write_plain_json_error(stream, 401, "malformed envelope header");
        return;
    };
    if meta.kem_suite != KemSuite::X25519MlKem1024 || meta.aead_suite != AeadSuite::Aes256Gcm {
        write_plain_json_error(stream, 401, "downgraded envelope suite rejected");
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
            write_plain_json_error(stream, 401, "envelope decapsulation failed");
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

    let Ok(resp_key_vec) = hex_decode(&inner_req.resp_key_hex) else {
        write_plain_json_error(stream, 400, "invalid resp_key_hex");
        return;
    };
    if resp_key_vec.len() != 32 {
        write_plain_json_error(stream, 400, "resp_key must be 32 bytes");
        return;
    }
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
            match list_all_records(&state.records_dir) {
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
                        error: Some("record operator_kid must match authenticated PoP session KeyId".to_owned()),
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
            let rec_bytes = match serde_json::to_vec_pretty(&record) {
                Ok(b) => b,
                Err(e) => {
                    write_plain_json_error(stream, 500, &e.to_string());
                    return;
                }
            };
            let dst = state.records_dir.join(format!("{}.json", record.id));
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
            let records = list_all_records(&state.records_dir).ok();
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
            if dst.exists() {
                let _ = fs::remove_file(&dst);
                fsync_dir(&state.records_dir);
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
            let records = list_all_records(&state.records_dir).ok();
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
fn load_credential_32b(cred_name: &str, env_fallback: &str, default_path: &str) -> Result<Zeroizing<[u8; 32]>, String> {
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
        fs::read(&resolved).map_err(|e| format!("failed to read secret {}: {e}", resolved.display()))?,
    );
    if raw.len() != 32 {
        return Err(format!("secret {} must be exactly 32 bytes", resolved.display()));
    }
    let mut arr = Zeroizing::new([0u8; 32]);
    arr.copy_from_slice(&raw);
    Ok(arr)
}

struct ConnGuard<'a>(&'a AtomicUsize);
impl Drop for ConnGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn main() -> Result<(), String> {
    let socket_path = env::var("SG_SOCKET_PATH").unwrap_or_else(|_| "/run/shiftgate/api.sock".to_owned());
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

    let kek_secret = SecretBytes::<32>::try_from_slice(&*kek_bytes, "server_kem_kek")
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
    if let Some(parent) = sock.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    if sock.exists() {
        fs::remove_file(sock).map_err(|e| e.to_string())?;
    }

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
                Err((code, msg)) => write_plain_json_error(&mut stream, code, msg),
            }
        });
    }

    Ok(())
}

