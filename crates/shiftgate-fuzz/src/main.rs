#![forbid(unsafe_code)]

use crypshift_policy::{encode_base64, KemKeySet, SigningKeySet};
use shiftgate_protocol::{
    build_canonical_request_aad, build_canonical_response_aad, build_nist_cat5_hybrid_engine,
    canonical_record_signing_bytes, hex_decode, hex_encode, issue_stateless_challenge_ticket,
    open_authenticated_response, seal_authenticated_response, seal_operator_keyfile, sha256_bytes,
    unseal_operator_keyfile, validate_record_id, verify_signed_vault_record,
    verify_stateless_challenge_ticket, AuthTokenClaims, ChallengeHttpResponse, SealedRequestInner,
    SignedVaultRecord, VaultCommand, VaultHttpResponse, CHALLENGE_TICKET_BYTES, TOKEN_AUDIENCE,
    TOKEN_ISSUER, TOKEN_TTL_SECS,
};
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// Fast deterministic + seeded Xoshiro256** PRNG for reproducible high-throughput fuzzing.
#[derive(Clone)]
struct Rng([u64; 4]);

impl Rng {
    fn from_seed(seed: u64) -> Self {
        let mut z = seed;
        let mut s = [0u64; 4];
        for slot in &mut s {
            z = z.wrapping_add(0x9e3779b97f4a7c15);
            let mut x = z;
            x = (x ^ (x >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94d049bb133111eb);
            *slot = x ^ (x >> 31);
        }
        Self(s)
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        let res = (self.0[1].wrapping_mul(5)).rotate_left(7).wrapping_mul(9);
        let t = self.0[1] << 17;
        self.0[2] ^= self.0[0];
        self.0[3] ^= self.0[1];
        self.0[1] ^= self.0[2];
        self.0[0] ^= self.0[3];
        self.0[2] ^= t;
        self.0[3] = self.0[3].rotate_left(45);
        res
    }

    #[inline]
    fn gen_range(&mut self, upper_exclusive: usize) -> usize {
        if upper_exclusive <= 1 {
            0
        } else {
            (self.next_u64() as usize) % upper_exclusive
        }
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let w = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
    }

    fn random_vec(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.gen_range(max_len + 1);
        let mut v = vec![0u8; len];
        self.fill_bytes(&mut v);
        v
    }

    fn mutate_bytes(&mut self, base: &[u8]) -> Vec<u8> {
        let mut out = base.to_vec();
        if out.is_empty() {
            return self.random_vec(64);
        }
        match self.gen_range(6) {
            0 => {
                // Single-bit flip
                let idx = self.gen_range(out.len());
                let bit = 1u8 << (self.gen_range(8) as u8);
                out[idx] ^= bit;
            }
            1 => {
                // Multi-byte overwrite
                let count = 1 + self.gen_range(8.min(out.len()));
                for _ in 0..count {
                    let idx = self.gen_range(out.len());
                    out[idx] = self.next_u64() as u8;
                }
            }
            2 => {
                // Truncation
                let new_len = self.gen_range(out.len());
                out.truncate(new_len);
            }
            3 => {
                // Splice / extension
                let extra = self.random_vec(64);
                let pos = self.gen_range(out.len() + 1);
                out.splice(pos..pos, extra);
            }
            4 => {
                // Boundary byte injection (0x00, 0xFF, ':', '|', '\r', '\n')
                let specials = [0x00u8, 0xff, b':', b'|', b'\r', b'\n', b'"', b'\\'];
                let idx = self.gen_range(out.len());
                out[idx] = specials[self.gen_range(specials.len())];
            }
            _ => {
                // Duplicate slice
                let a = self.gen_range(out.len());
                let b = (a + 1 + self.gen_range(32)).min(out.len());
                let slice = out[a..b].to_vec();
                out.extend_from_slice(&slice);
            }
        }
        out
    }
}

fn fuzz_hex_and_canonical_framing(rng: &mut Rng) -> usize {
    let iters = 250_000;
    let adversarial_strings = [
        "",
        "|",
        ":",
        "\n",
        "\r\n",
        "\0",
        "act:0000:ping",
        "../etc/passwd",
        "..\\..\\boot.ini",
        "valid-id_01",
        "UPPERCASE_ID",
        "id with spaces",
        "id/slash",
    ];

    for i in 0..iters {
        // 1. Hex encode/decode roundtrip + arbitrary malformed string fuzzing
        let raw = rng.random_vec(96);
        let enc = hex_encode(&raw);
        assert_eq!(hex_decode(&enc).expect("valid hex must decode"), raw);

        let garbage = rng.random_vec(96);
        if let Ok(s) = std::str::from_utf8(&garbage) {
            if let Ok(dec) = hex_decode(s) {
                assert_eq!(hex_encode(&dec), s.trim().to_ascii_lowercase());
            }
        }

        // 2. Canonical AAD collision-resistance fuzzing (delimiter injection test)
        let a1 = adversarial_strings[rng.gen_range(adversarial_strings.len())];
        let a2 = adversarial_strings[rng.gen_range(adversarial_strings.len())];
        let t1 = rng.random_vec(80);
        let t2 = rng.mutate_bytes(&t1);
        let ts1 = if i % 4 == 0 { u64::MAX } else { rng.next_u64() };
        let ts2 = ts1.wrapping_add(1);

        let req_aad_1 = build_canonical_request_aad(a1, &t1, ts1);
        let req_aad_2 = build_canonical_request_aad(a2, &t2, ts2);
        if (a1, t1.as_slice(), ts1) != (a2, t2.as_slice(), ts2) {
            assert_ne!(req_aad_1, req_aad_2, "canonical request AAD collision!");
        }

        let st1 = rng.next_u64() as u16;
        let st2 = st1.wrapping_add(1);
        let resp_aad_1 = build_canonical_response_aad(a1, &t1, st1);
        let resp_aad_2 = build_canonical_response_aad(a1, &t1, st2);
        assert_ne!(resp_aad_1, resp_aad_2, "canonical response AAD status collision!");

        // 3. Record ID path-traversal invariant check
        let candidate_bytes = rng.random_vec(80);
        if let Ok(candidate) = std::str::from_utf8(&candidate_bytes) {
            if validate_record_id(candidate).is_ok() {
                assert!(!candidate.contains('/') && !candidate.contains('\\') && !candidate.contains(".."));
                assert!((2..=64).contains(&candidate.len()));
            }
        }
    }
    for bad in ["", "a", "../x", "a/b", "a\\b", "a.b", "A_bc", "id\0null", &"x".repeat(65)] {
        assert!(validate_record_id(bad).is_err(), "accepted unsafe record id: {bad}");
    }
    iters
}

fn fuzz_stateless_challenge_tickets(rng: &mut Rng) -> usize {
    let iters = 150_000;
    let mut secret = [0u8; 32];
    rng.fill_bytes(&mut secret);
    let mut wrong_secret = secret;
    wrong_secret[0] ^= 0x01;

    let boundary_times = [0u64, 1, 10, 30, 1_900_000_000, u64::MAX - 50, u64::MAX - 1, u64::MAX];

    for i in 0..iters {
        let now = if i < boundary_times.len() * 100 {
            boundary_times[i % boundary_times.len()]
        } else {
            rng.next_u64()
        };

        let valid = issue_stateless_challenge_ticket(&secret, now).expect("ticket");
        assert!(verify_stateless_challenge_ticket(&secret, &valid, now).is_ok());
        assert!(verify_stateless_challenge_ticket(&wrong_secret, &valid, now).is_err());

        // Single-bit / multi-byte mutation on valid 72-byte ticket MUST fail MAC verification
        let mut mutated = valid.to_vec();
        let pos = rng.gen_range(CHALLENGE_TICKET_BYTES);
        let bit = 1u8 << (rng.gen_range(8) as u8);
        mutated[pos] ^= bit;
        assert!(
            verify_stateless_challenge_ticket(&secret, &mutated, now).is_err(),
            "forged challenge ticket accepted after bit flip at byte {pos}!"
        );

        // Arbitrary random buffer of length 0..=160
        let rand_buf = rng.random_vec(160);
        if rand_buf != valid {
            let _ = verify_stateless_challenge_ticket(&secret, &rand_buf, rng.next_u64());
        }
    }
    iters
}

fn fuzz_bidirectional_response_aead(rng: &mut Rng) -> usize {
    let iters = 75_000;
    let mut resp_key = [0u8; 32];
    rng.fill_bytes(&mut resp_key);
    let ticket = [0x5au8; CHALLENGE_TICKET_BYTES];
    let pt = br#"{"ok":true,"status":"authenticated"}"#;
    let valid_wire = seal_authenticated_response(&resp_key, "ping", &ticket, 200, pt).expect("seal");

    for _ in 0..iters {
        let mutated = rng.mutate_bytes(&valid_wire);
        if mutated != valid_wire {
            assert!(
                open_authenticated_response(&resp_key, "ping", &ticket, 200, &mutated).is_err(),
                "AEAD accepted mutated response wire bytes!"
            );
        }

        // Status tampering fuzzing (every status != 200 must fail)
        let status = (rng.next_u64() as u16) | 1;
        if status != 200 {
            assert!(open_authenticated_response(&resp_key, "ping", &ticket, status, &valid_wire).is_err());
        }

        // Completely arbitrary wire bytes (0..=128)
        let rand_wire = rng.random_vec(128);
        let _ = open_authenticated_response(&resp_key, "ping", &ticket, 200, &rand_wire);
    }
    iters
}

fn fuzz_argon2id_keyfile_parser(rng: &mut Rng) -> usize {
    let engine = build_nist_cat5_hybrid_engine().expect("engine");
    let mut sks = SigningKeySet::new();
    let op_kid = sks.generate_and_set_primary(&engine).expect("sks").to_hex();
    let mut kks = KemKeySet::new();
    let kem_kid = kks.generate_and_set_primary(&engine).expect("kks");
    let kem_pk = kks.public_key(kem_kid).expect("pk").to_vec();
    let seed = [0x33u8; 32];

    let valid_sgk = seal_operator_keyfile(
        "fuzzer",
        &op_kid,
        &kem_kid.to_hex(),
        &kem_pk,
        &seed,
        &sks,
        b"valid-fuzz-passphrase-2026",
    )
    .expect("seal");

    // 1. Oversized DoS guard checks (must fail O(1) without allocating or running Argon2id)
    let huge_json = "x".repeat(300 * 1024);
    assert!(unseal_operator_keyfile(&huge_json, b"pass").is_err());
    let huge_pass = vec![b'p'; 2048];
    assert!(unseal_operator_keyfile(&valid_sgk, &huge_pass).is_err());

    // 2. Out-of-bounds Argon2id parameter fuzzing (must reject before allocating Argon2 memory)
    let extreme_params = [
        (0u32, 2u32, 1u32),
        (1024, 2, 1),
        (512 * 1024, 2, 1),
        (u32::MAX, u32::MAX, u32::MAX),
        (19_456, 0, 1),
        (19_456, 99, 1),
        (19_456, 2, 0),
        (19_456, 2, 64),
    ];
    for (m, t, p) in extreme_params {
        let mut val: serde_json::Value = serde_json::from_str(&valid_sgk).unwrap();
        val["argon2_m_kib"] = serde_json::json!(m);
        val["argon2_t"] = serde_json::json!(t);
        val["argon2_p"] = serde_json::json!(p);
        let s = serde_json::to_string(&val).unwrap();
        assert!(unseal_operator_keyfile(&s, b"valid-fuzz-passphrase-2026").is_err());
    }

    // 3. 25,000 fast structural / JSON / Base64 / header mutations (no Argon2id cost when outer validation fails)
    let fast_iters = 25_000;
    for i in 0..fast_iters {
        let candidate_bytes = if i % 2 == 0 {
            rng.mutate_bytes(valid_sgk.as_bytes())
        } else {
            rng.random_vec(512)
        };
        if let Ok(s) = std::str::from_utf8(&candidate_bytes) {
            // Mutate version or salt length on valid JSON to exercise pre-Argon2id error branches quickly
            let tweaked = if s.contains("\"argon2id\"") && i % 10 != 0 {
                s.replacen("\"version\":2", "\"version\":99", 1)
            } else {
                s.to_owned()
            };
            let _ = unseal_operator_keyfile(&tweaked, b"wrong-pass");
        }
    }

    // 4. 25 full memory-hard Argon2id AEAD ciphertext bit-flip attempts with the REAL passphrase
    let mut val: serde_json::Value = serde_json::from_str(&valid_sgk).unwrap();
    let orig_ct = val["ciphertext_b64"].as_str().unwrap().to_owned();
    for i in 0..25 {
        let mut ct_bytes = orig_ct.clone().into_bytes();
        let idx = i % ct_bytes.len();
        ct_bytes[idx] = if ct_bytes[idx] == b'A' { b'B' } else { b'A' };
        val["ciphertext_b64"] = serde_json::Value::String(String::from_utf8(ct_bytes).unwrap());
        let tampered_sgk = serde_json::to_string(&val).unwrap();
        assert!(
            unseal_operator_keyfile(&tampered_sgk, b"valid-fuzz-passphrase-2026").is_err(),
            "tampered .sgk ciphertext unsealed!"
        );
    }

    fast_iters + 25
}

fn fuzz_detached_record_verifier(rng: &mut Rng) -> usize {
    let engine = build_nist_cat5_hybrid_engine().expect("engine");
    let mut sks = SigningKeySet::new();
    let op_kid = sks.generate_and_set_primary(&engine).expect("sks").to_hex();
    let tb = sks.export_public_trust_bundle();

    let content = "Attested NIST Category 5 Hybrid quorum state.";
    let mut valid_rec = SignedVaultRecord {
        id: "quorum-state-01".to_owned(),
        title: "Quorum State".to_owned(),
        classification: "RESTRICTED".to_owned(),
        content: content.to_owned(),
        content_sha256: hex_encode(&sha256_bytes(content.as_bytes())),
        updated_at_unix: 1_900_000_000,
        operator_kid: op_kid,
        signature_suite: "ed25519-mldsa87".to_owned(),
        signature_b64: String::new(),
    };
    let preimage = canonical_record_signing_bytes(&valid_rec);
    let sig = engine.sign_with_keyset(&sks, &preimage).expect("sign");
    valid_rec.signature_b64 = encode_base64(&sig);

    assert!(verify_signed_vault_record(&engine, &tb, &valid_rec).is_ok());

    let iters = 5_000;
    for i in 0..iters {
        let mut rec = valid_rec.clone();
        match i % 8 {
            0 => rec.id = format!("mutated-{}", i),
            1 => rec.title.push('!'),
            2 => rec.classification = "PUBLIC".to_owned(),
            3 => rec.content.push('\0'),
            4 => rec.content_sha256 = "00".repeat(32),
            5 => rec.updated_at_unix = rec.updated_at_unix.wrapping_add(1),
            6 => rec.operator_kid = "ffffffffffffffff".to_owned(),
            _ => {
                let mut mutated_sig = sig.clone();
                let idx = rng.gen_range(mutated_sig.len());
                mutated_sig[idx] ^= 1u8 << (rng.gen_range(8) as u8);
                rec.signature_b64 = encode_base64(&mutated_sig);
            }
        }
        assert!(
            verify_signed_vault_record(&engine, &tb, &rec).is_err(),
            "mutated SignedVaultRecord passed verification on arm {}",
            i % 8
        );
    }
    iters
}

struct DaemonGuard(Child, PathBuf);
impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = fs::remove_dir_all(&self.1);
    }
}

fn send_unix_raw(sock: &Path, payload: &[u8], trickle: bool) -> Option<Vec<u8>> {
    let mut s = UnixStream::connect(sock).ok()?;
    let _ = s.set_read_timeout(Some(Duration::from_millis(750)));
    let _ = s.set_write_timeout(Some(Duration::from_millis(750)));
    if trickle && payload.len() > 1 {
        let split = payload.len() / 2;
        let _ = s.write_all(&payload[..split]);
        let _ = s.flush();
        let _ = s.write_all(&payload[split..]);
    } else {
        let _ = s.write_all(payload);
    }
    let _ = s.shutdown(Shutdown::Write);
    let mut resp = Vec::new();
    let _ = s.read_to_end(&mut resp);
    Some(resp)
}

fn parse_http_response(raw: &[u8]) -> (u16, Vec<u8>) {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("daemon response missing CRLFCRLF");
    let head = std::str::from_utf8(&raw[..sep]).expect("utf8 response headers");
    let first = head.lines().next().expect("status line");
    let code: u16 = first
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric code");
    (code, raw[sep + 4..].to_vec())
}

fn fuzz_live_unix_socket_daemon(repo_root: &Path, seed: u64) -> usize {
    let keygen_bin = repo_root.join("target/release/shiftgate-keygen");
    let daemon_bin = repo_root.join("target/release/shiftgate-daemon");

    let tmp_dir = env::temp_dir().join(format!("shiftgate-fuzz-sock-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).expect("mkdir tmp");

    let server_dir = tmp_dir.join("server");
    let creds_dir = tmp_dir.join("creds");
    let ops_dir = tmp_dir.join("ops");
    let records_dir = tmp_dir.join("records");
    let sock_path = tmp_dir.join("api.sock");

    let st = Command::new(&keygen_bin)
        .args([
            "init",
            "--server-dir",
            server_dir.to_str().unwrap(),
            "--credentials-dir",
            creds_dir.to_str().unwrap(),
            "--operators-dir",
            ops_dir.to_str().unwrap(),
            "--operator",
            "auditor",
            "--socket-path",
            sock_path.to_str().unwrap(),
        ])
        .env("SHIFTGATE_PASSPHRASE", "auditor-fuzz-passphrase-2026")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run shiftgate-keygen");
    assert!(st.success(), "shiftgate-keygen init failed");

    let child = Command::new(&daemon_bin)
        .env("CREDENTIALS_DIRECTORY", &creds_dir)
        .env("SG_SOCKET_PATH", &sock_path)
        .env("SG_SERVER_DIR", &server_dir)
        .env("SG_RECORDS_DIR", &records_dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn shiftgate-daemon");

    let mut guard = DaemonGuard(child, tmp_dir.clone());
    for _ in 0..100 {
        if sock_path.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(sock_path.exists(), "daemon socket did not appear");

    // Prepare a real signed PQC request template so mutations hit deep ML-DSA-87 & ML-KEM-1024 parser paths!
    let sgk_json =
        fs::read_to_string(ops_dir.join("auditor/shiftgate-auditor.sgk")).expect("read sgk");
    let mat =
        unseal_operator_keyfile(&sgk_json, b"auditor-fuzz-passphrase-2026").expect("unseal sgk");

    let chl_raw = send_unix_raw(
        &sock_path,
        b"POST /challenge HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
        false,
    )
    .expect("challenge req");
    let (chl_code, chl_body) = parse_http_response(&chl_raw);
    assert_eq!(chl_code, 200);
    let chl: ChallengeHttpResponse = serde_json::from_slice(&chl_body).expect("parse challenge");
    let ticket_bytes = hex_decode(&chl.challenge_ticket_hex).expect("ticket hex");

    let inner = SealedRequestInner {
        action: "ping".to_owned(),
        resp_key_hex: "aa".repeat(32),
        command: VaultCommand::Ping,
    };
    let pt = serde_json::to_vec(&inner).unwrap();
    let aad = build_canonical_request_aad("ping", &ticket_bytes, chl.server_unix);
    let valid_env = mat
        .engine
        .seal_envelope(&mat.server_kem_pk, &aad, &pt)
        .expect("seal env");
    let claims = AuthTokenClaims {
        iss: TOKEN_ISSUER.to_owned(),
        aud: TOKEN_AUDIENCE.to_owned(),
        sub: mat.operator_kid.clone(),
        jti: "0123456789abcdef0123456789abcdef".to_owned(),
        iat: chl.server_unix,
        exp: chl.server_unix + TOKEN_TTL_SECS,
        act: "ping".to_owned(),
        chl: chl.challenge_ticket_hex.clone(),
        env_sha256: hex_encode(&sha256_bytes(&valid_env)),
    };
    let valid_token = mat
        .engine
        .issue_token_with_keyset(&mat.signing_keyset, &serde_json::to_vec(&claims).unwrap())
        .expect("sign token");

    let mut real_http_template = format!(
        "POST /ping HTTP/1.1\r\nContent-Type: application/octet-stream\r\nX-CrypShift-Token: {valid_token}\r\nContent-Length: {}\r\n\r\n",
        valid_env.len()
    )
    .into_bytes();
    real_http_template.extend_from_slice(&valid_env);

    let corpus: Arc<Vec<Vec<u8>>> = Arc::new(vec![
        b"".to_vec(),
        b"\r\n\r\n".to_vec(),
        b"GET /ping HTTP/1.1\r\n\r\n".to_vec(),
        b"POST /../../etc/passwd HTTP/1.1\r\nContent-Length: 0\r\n\r\n".to_vec(),
        b"POST /ping HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".to_vec(),
        b"POST /ping HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\ntest".to_vec(),
        b"POST /ping HTTP/1.1\r\nContent-Length : 4\r\n\r\ntest".to_vec(),
        b"POST /ping HTTP/1.1\r\nContent-Length: 18446744073709551615\r\n\r\n".to_vec(),
        b"POST /ping HTTP/1.1\r\nContent-Length: 99999999\r\n\r\nshort".to_vec(),
        b"POST /ping HTTP/1.1\r\nContent-Length: 2\r\n\r\novershoot_body_bytes".to_vec(),
        format!("POST /ping HTTP/1.1\r\nX-Filler: {}\r\n\r\n", "A".repeat(20_000)).into_bytes(),
        format!(
            "POST /ping HTTP/1.1\r\nContent-Type: application/octet-stream\r\nX-CrypShift-Token: {}.{}.{}\r\nContent-Length: 16\r\n\r\n0123456789abcdef",
            "A".repeat(64),
            "B".repeat(256),
            "C".repeat(6200)
        )
        .into_bytes(),
        real_http_template,
    ]);

    // Multi-threaded socket fuzzing (8 concurrent threads x 625 requests = 5,000 hostile requests)
    let threads = 8usize;
    let per_thread = 625usize;
    let mut handles = Vec::with_capacity(threads);
    for tid in 0..threads {
        let sock = sock_path.clone();
        let corp = Arc::clone(&corpus);
        let mut trng = Rng::from_seed(seed ^ ((tid as u64 + 1) * 0x9e3779b9));
        handles.push(thread::spawn(move || {
            for step in 0..per_thread {
                let payload = if step < corp.len() {
                    corp[step].clone()
                } else if step % 5 == 0 {
                    trng.random_vec(4096)
                } else {
                    let base = &corp[trng.gen_range(corp.len())];
                    trng.mutate_bytes(base)
                };
                let trickle = step % 7 == 0;
                if let Some(resp) = send_unix_raw(&sock, &payload, trickle) {
                    if !resp.is_empty() {
                        let (code, _) = parse_http_response(&resp);
                        // None of the hostile/replayed/mutated fuzz payloads may ever return 500 Internal Server Error!
                        assert_ne!(code, 500, "daemon returned HTTP 500 during socket fuzzing!");
                    }
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("fuzzer worker panicked");
    }

    // Verify daemon process is still running (did not crash/abort/panic!)
    assert!(
        guard.0.try_wait().expect("try_wait").is_none(),
        "shiftgate-daemon crashed during socket fuzzing!"
    );

    // Post-fuzz authentic PQC Proof-of-Possession health verification!
    let chl_after_raw = send_unix_raw(
        &sock_path,
        b"POST /challenge HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
        false,
    )
    .expect("post-fuzz challenge");
    let (code_c, body_c) = parse_http_response(&chl_after_raw);
    assert_eq!(code_c, 200);
    let chl_after: ChallengeHttpResponse = serde_json::from_slice(&body_c).unwrap();
    let t_bytes = hex_decode(&chl_after.challenge_ticket_hex).unwrap();

    let resp_key = [0x42u8; 32];
    let inner_ok = SealedRequestInner {
        action: "ping".to_owned(),
        resp_key_hex: hex_encode(&resp_key),
        command: VaultCommand::Ping,
    };
    let aad_ok = build_canonical_request_aad("ping", &t_bytes, chl_after.server_unix);
    let env_ok = mat
        .engine
        .seal_envelope(&mat.server_kem_pk, &aad_ok, &serde_json::to_vec(&inner_ok).unwrap())
        .unwrap();
    let claims_ok = AuthTokenClaims {
        iss: TOKEN_ISSUER.to_owned(),
        aud: TOKEN_AUDIENCE.to_owned(),
        sub: mat.operator_kid.clone(),
        jti: "fedcba9876543210fedcba9876543210".to_owned(),
        iat: chl_after.server_unix,
        exp: chl_after.server_unix + TOKEN_TTL_SECS,
        act: "ping".to_owned(),
        chl: chl_after.challenge_ticket_hex,
        env_sha256: hex_encode(&sha256_bytes(&env_ok)),
    };
    let tok_ok = mat
        .engine
        .issue_token_with_keyset(&mat.signing_keyset, &serde_json::to_vec(&claims_ok).unwrap())
        .unwrap();

    let mut req_ok = format!(
        "POST /ping HTTP/1.1\r\nContent-Type: application/octet-stream\r\nX-CrypShift-Token: {tok_ok}\r\nContent-Length: {}\r\n\r\n",
        env_ok.len()
    )
    .into_bytes();
    req_ok.extend_from_slice(&env_ok);

    let ping_after = send_unix_raw(&sock_path, &req_ok, false).expect("post-fuzz ping");
    let (ping_code, ping_wire) = parse_http_response(&ping_after);
    assert_eq!(ping_code, 200, "post-fuzz authenticated ping failed");
    let dec = open_authenticated_response(&resp_key, "ping", &t_bytes, 200, &ping_wire)
        .expect("mutual response verify");
    let parsed: VaultHttpResponse = serde_json::from_slice(&dec).unwrap();
    assert!(parsed.ok && parsed.status == "authenticated");

    threads * per_thread
}

fn main() {
    let seed: u64 = env::var("FUZZ_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0x51F7_6A7E_2026_C0DE);
    let mut rng = Rng::from_seed(seed);
    let repo_root = env::current_dir().expect("cwd");

    println!("==================================================================");
    println!(" ShiftGate Security Fuzzing Suite (seed = 0x{seed:016x})");
    println!("==================================================================");

    let t0 = Instant::now();
    let n1 = fuzz_hex_and_canonical_framing(&mut rng);
    println!("[PASS] Target 1: Canonical AAD collision & path-traversal fuzzing ({n1} cases)");

    let n2 = fuzz_stateless_challenge_tickets(&mut rng);
    println!("[PASS] Target 2: Stateless HMAC-SHA256 challenge ticket & clock overflow fuzzing ({n2} cases)");

    let n3 = fuzz_bidirectional_response_aead(&mut rng);
    println!("[PASS] Target 3: Bidirectional AES-256-GCM response anti-MITM fuzzing ({n3} cases)");

    let n4 = fuzz_argon2id_keyfile_parser(&mut rng);
    println!("[PASS] Target 4: Argon2id .sgk v2 parser, DoS bounds & ciphertext tamper fuzzing ({n4} cases)");

    let n5 = fuzz_detached_record_verifier(&mut rng);
    println!("[PASS] Target 5: Detached Ed25519 + ML-DSA-87 record signature mutation fuzzing ({n5} cases)");

    let n6 = fuzz_live_unix_socket_daemon(&repo_root, seed);
    println!("[PASS] Target 6: Live multi-threaded Unix-socket HTTP/PQC daemon fuzzing ({n6} hostile connections + liveness check)");

    let total = n1 + n2 + n3 + n4 + n5 + n6;
    println!("------------------------------------------------------------------");
    println!(
        " ALL 6 FUZZ TARGETS PASSED: {total} total fuzz executions in {:.2}s (0 panics, 0 HTTP 500s, 0 bypasses).",
        t0.elapsed().as_secs_f64()
    );
}

