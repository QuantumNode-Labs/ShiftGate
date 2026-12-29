#![forbid(unsafe_code)]

use crypshift_core::{backends::rustcrypto::RustCryptoBackend, SecretBytes};
use crypshift_policy::{encode_base64, KemKeySet, PublicTrustBundle, SigningKeySet};
use shiftgate_protocol::{
    atomic_write_with_dir_fsync, build_nist_cat5_hybrid_engine, derive_gateway_prefix,
    hex_decode_canonical_lower, seal_operator_keyfile, validate_unix_socket_path,
};
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

fn generate_passphrase() -> Result<Zeroizing<String>, String> {
    let mut raw = Zeroizing::new([0u8; 27]);
    getrandom::getrandom(raw.as_mut_slice()).map_err(|_| "csprng failure".to_owned())?;
    Ok(Zeroizing::new(encode_base64(raw.as_slice())))
}

fn sanitize_label(raw: &str) -> Result<String, String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.len() < 2 || s.len() > 32 {
        return Err("operator label must be 2..=32 characters".to_owned());
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err("operator label allows only [a-z0-9-_]".to_owned());
    }
    Ok(s)
}

fn render_nginx_snippet(gateway_prefix: &str, socket_path: &str) -> Result<String, String> {
    let clean_sock = validate_unix_socket_path(socket_path).map_err(|e| e.to_owned())?;
    Ok(format!(
        r#"# ShiftGate Auto-Generated Nginx Capability Gateway Snippet
# Note: Add `large_client_header_buffers 4 16k;` inside your `http {{ ... }}` block
# so hybrid Ed25519 + ML-DSA-87 CS-PQC+JWT headers (~6.5 KB) are never truncated.

location ^~ {gateway_prefix} {{
    access_log off;
    log_not_found off;
    error_log /dev/null crit;

    client_max_body_size 512k;
    if ($request_method != POST) {{
        return 405;
    }}

    proxy_http_version 1.1;
    proxy_pass_request_headers off;
    proxy_set_header Connection "";
    proxy_set_header Content-Type $content_type;
    proxy_set_header Content-Length $content_length;
    proxy_set_header X-Client-Ip $remote_addr;
    proxy_set_header X-CrypShift-Token $http_x_crypshift_token;
    proxy_connect_timeout 3s;
    proxy_send_timeout 15s;
    proxy_read_timeout 15s;
    proxy_pass http://unix:{clean_sock}:/;
}}
"#
    ))
}

fn parse_flag(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}

fn has_switch(args: &[String], switch: &str) -> bool {
    args.iter().any(|a| a == switch)
}

fn ensure_dir_0700(p: &Path) -> Result<(), String> {
    fs::create_dir_all(p).map_err(|e| e.to_string())?;
    fs::set_permissions(p, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())
}

fn load_server_kem_meta(server_dir: &Path, creds_dir: &Path) -> Result<(String, Vec<u8>), String> {
    let raw_kek = Zeroizing::new(
        fs::read(creds_dir.join("server-kem.kek"))
            .map_err(|e| format!("read server-kem.kek: {e}"))?,
    );
    let kek = SecretBytes::<32>::try_from_slice(&raw_kek, "server_kem_kek")
        .map_err(|e| e.to_string())?;
    let csks = fs::read(server_dir.join("server-kem.csks"))
        .map_err(|e| format!("read server-kem.csks: {e}"))?;
    let rc = RustCryptoBackend::new();
    let kks = KemKeySet::from_sealed_bytes(&csks, &kek, &rc).map_err(|e| e.to_string())?;
    let kid = kks
        .primary_key_id()
        .ok_or_else(|| "server KEM keyset has no primary key".to_owned())?;
    let pk = kks.public_key(kid).map_err(|e| e.to_string())?.to_vec();
    Ok((kid.to_hex(), pk))
}

type MintedOperatorBundle = (String, serde_json::Value, serde_json::Value, PathBuf);

fn mint_operator_bundle(
    label: &str,
    server_kem_kid: &str,
    server_kem_pk: &[u8],
    gateway_seed: &[u8; 32],
    operators_dir: &Path,
    passphrase_override: Option<String>,
) -> Result<MintedOperatorBundle, String> {
    let op_folder = operators_dir.join(label);
    let sgk_path = op_folder.join(format!("shiftgate-{label}.sgk"));
    if sgk_path.exists() {
        return Err(format!(
            "operator '{label}' already has an active keyfile at {}; choose a distinct operator label",
            sgk_path.display()
        ));
    }

    let engine = build_nist_cat5_hybrid_engine()?;
    let mut sks = SigningKeySet::new();
    let op_kid = sks
        .generate_and_set_primary(&engine)
        .map_err(|e| e.to_string())?
        .to_hex();

    let single_tb = sks.export_public_trust_bundle();
    let single_tb_json = single_tb.to_json_string().map_err(|e| e.to_string())?;
    let single_val: serde_json::Value =
        serde_json::from_str(&single_tb_json).map_err(|e| e.to_string())?;
    let key_entry = single_val
        .get("keys")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .cloned()
        .ok_or_else(|| "unexpected PublicTrustBundle schema".to_owned())?;

    let pass = match passphrase_override {
        Some(p) => Zeroizing::new(p),
        None => generate_passphrase()?,
    };

    let sgk_json = seal_operator_keyfile(
        label,
        &op_kid,
        server_kem_kid,
        server_kem_pk,
        gateway_seed,
        &sks,
        pass.as_bytes(),
    )?;

    ensure_dir_0700(&op_folder)?;
    let pass_path = op_folder.join("PASSPHRASE.txt");

    atomic_write_with_dir_fsync(&sgk_path, sgk_json.as_bytes(), 0o600)?;
    let note = format!(
        "Operator Label : {label}\nKeyId          : {op_kid}\nKeyfile        : {}\nPassphrase     : {}\n",
        sgk_path.display(),
        pass.as_str()
    );
    atomic_write_with_dir_fsync(&pass_path, note.as_bytes(), 0o600)?;

    Ok((op_kid, single_val, key_entry, sgk_path))
}

fn cmd_init(args: &[String]) -> Result<(), String> {
    let server_dir = PathBuf::from(
        parse_flag(args, "--server-dir").unwrap_or_else(|| "./.demo-vault/server".to_owned()),
    );
    let creds_dir = PathBuf::from(
        parse_flag(args, "--credentials-dir")
            .unwrap_or_else(|| "./.demo-vault/credentials".to_owned()),
    );
    let operators_dir = PathBuf::from(
        parse_flag(args, "--operators-dir")
            .unwrap_or_else(|| "./.demo-vault/operators".to_owned()),
    );
    let label = sanitize_label(
        &parse_flag(args, "--operator").unwrap_or_else(|| "admin".to_owned()),
    )?;
    let socket_path = parse_flag(args, "--socket-path")
        .unwrap_or_else(|| "/run/shiftgate/api.sock".to_owned());
    let _ = validate_unix_socket_path(&socket_path).map_err(|e| e.to_owned())?;
    let force = has_switch(args, "--force");
    let pass_override = env::var("SHIFTGATE_PASSPHRASE").ok();

    if server_dir.join("server-kem.csks").exists() && !force {
        return Err(format!(
            "vault already initialized at {}; pass --force to overwrite",
            server_dir.display()
        ));
    }

    fs::create_dir_all(&server_dir).map_err(|e| e.to_string())?;
    ensure_dir_0700(&creds_dir)?;
    ensure_dir_0700(&operators_dir)?;

    let engine = build_nist_cat5_hybrid_engine()?;
    let mut kks = KemKeySet::new();
    let kem_kid = kks
        .generate_and_set_primary(&engine)
        .map_err(|e| e.to_string())?;
    let kem_pk = kks.public_key(kem_kid).map_err(|e| e.to_string())?.to_vec();

    let mut raw_kek = Zeroizing::new([0u8; 32]);
    let mut challenge_secret = Zeroizing::new([0u8; 32]);
    let mut gateway_seed = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(raw_kek.as_mut_slice()).map_err(|_| "csprng failure".to_owned())?;
    getrandom::getrandom(challenge_secret.as_mut_slice())
        .map_err(|_| "csprng failure".to_owned())?;
    getrandom::getrandom(gateway_seed.as_mut_slice()).map_err(|_| "csprng failure".to_owned())?;

    let kek = SecretBytes::<32>::try_from_slice(raw_kek.as_slice(), "server_kem_kek")
        .map_err(|e| e.to_string())?;
    let rc = RustCryptoBackend::new();
    let sealed_kks = kks.to_sealed_bytes(&kek, &rc).map_err(|e| e.to_string())?;

    atomic_write_with_dir_fsync(&creds_dir.join("server-kem.kek"), raw_kek.as_slice(), 0o400)?;
    atomic_write_with_dir_fsync(
        &creds_dir.join("challenge-hmac.secret"),
        challenge_secret.as_slice(),
        0o400,
    )?;
    atomic_write_with_dir_fsync(
        &creds_dir.join("gateway.seed"),
        gateway_seed.as_slice(),
        0o400,
    )?;
    atomic_write_with_dir_fsync(&server_dir.join("server-kem.csks"), &sealed_kks, 0o600)?;

    let (op_kid, tb_doc, _key_entry, sgk_path) = mint_operator_bundle(
        &label,
        &kem_kid.to_hex(),
        &kem_pk,
        &gateway_seed,
        &operators_dir,
        pass_override,
    )?;

    let tb_str = serde_json::to_string_pretty(&tb_doc).map_err(|e| e.to_string())?;
    PublicTrustBundle::from_json_str(&tb_str).map_err(|e| e.to_string())?;
    atomic_write_with_dir_fsync(&server_dir.join("trust-bundle.json"), tb_str.as_bytes(), 0o644)?;

    let gw_prefix = derive_gateway_prefix(&gateway_seed);
    let nginx_conf = render_nginx_snippet(&gw_prefix, &socket_path)?;
    atomic_write_with_dir_fsync(
        &server_dir.join("nginx-shiftgate.conf"),
        nginx_conf.as_bytes(),
        0o640,
    )?;

    println!("ShiftGate Vault Initialized (NIST Category 5 Hybrid)");
    println!("  Server KEM KeyId   : {}", kem_kid.to_hex());
    println!("  Operator Label     : {label}");
    println!("  Operator KeyId     : {op_kid}");
    println!("  Operator Keyfile   : {}", sgk_path.display());
    println!("  Derived Gateway    : {gw_prefix}");
    println!("  Credentials Dir    : {} (0700, LoadCredential-ready)", creds_dir.display());
    println!("  Server Config Dir  : {}", server_dir.display());
    Ok(())
}

fn cmd_add_operator(args: &[String]) -> Result<(), String> {
    let server_dir = PathBuf::from(
        parse_flag(args, "--server-dir").unwrap_or_else(|| "./.demo-vault/server".to_owned()),
    );
    let creds_dir = PathBuf::from(
        parse_flag(args, "--credentials-dir")
            .unwrap_or_else(|| "./.demo-vault/credentials".to_owned()),
    );
    let operators_dir = PathBuf::from(
        parse_flag(args, "--operators-dir")
            .unwrap_or_else(|| "./.demo-vault/operators".to_owned()),
    );
    let raw_label =
        parse_flag(args, "--operator").ok_or_else(|| "--operator <label> is required".to_owned())?;
    let label = sanitize_label(&raw_label)?;
    let pass_override = env::var("SHIFTGATE_PASSPHRASE").ok();

    let (kem_kid, kem_pk) = load_server_kem_meta(&server_dir, &creds_dir)?;
    let seed_raw = Zeroizing::new(
        fs::read(creds_dir.join("gateway.seed")).map_err(|e| format!("read gateway.seed: {e}"))?,
    );
    if seed_raw.len() != 32 {
        return Err("gateway.seed must be 32 bytes".to_owned());
    }
    let mut seed_arr = Zeroizing::new([0u8; 32]);
    seed_arr.copy_from_slice(&seed_raw);

    let tb_path = server_dir.join("trust-bundle.json");
    let existing_str =
        fs::read_to_string(&tb_path).map_err(|e| format!("read trust-bundle.json: {e}"))?;
    let mut tb_val: serde_json::Value =
        serde_json::from_str(&existing_str).map_err(|e| e.to_string())?;

    let (op_kid, _single_doc, key_entry, sgk_path) = mint_operator_bundle(
        &label,
        &kem_kid,
        &kem_pk,
        &seed_arr,
        &operators_dir,
        pass_override,
    )?;

    let keys_arr = tb_val
        .get_mut("keys")
        .and_then(|v| v.as_array_mut())
        .ok_or_else(|| "malformed keys array in trust-bundle.json".to_owned())?;
    keys_arr.push(key_entry);

    let updated_str = serde_json::to_string_pretty(&tb_val).map_err(|e| e.to_string())?;
    PublicTrustBundle::from_json_str(&updated_str).map_err(|e| e.to_string())?;
    atomic_write_with_dir_fsync(&tb_path, updated_str.as_bytes(), 0o644)?;

    println!("Added Operator '{label}'");
    println!("  Operator KeyId   : {op_kid}");
    println!("  Operator Keyfile : {}", sgk_path.display());
    println!("  Trust Bundle     : {} (hot-reloaded automatically by daemon)", tb_path.display());
    Ok(())
}

fn cmd_revoke_key(args: &[String]) -> Result<(), String> {
    let server_dir = PathBuf::from(
        parse_flag(args, "--server-dir").unwrap_or_else(|| "./.demo-vault/server".to_owned()),
    );
    let target_kid = parse_flag(args, "--key-id")
        .ok_or_else(|| "--key-id <16-hex> is required".to_owned())?
        .trim()
        .to_ascii_lowercase();
    let _ = hex_decode_canonical_lower(&target_kid, 8)
        .map_err(|_| "--key-id must be exactly 16 hexadecimal characters".to_owned())?;

    let tb_path = server_dir.join("trust-bundle.json");
    let existing_str =
        fs::read_to_string(&tb_path).map_err(|e| format!("read trust-bundle.json: {e}"))?;
    let mut tb_val: serde_json::Value =
        serde_json::from_str(&existing_str).map_err(|e| e.to_string())?;

    let mut matched = false;
    {
        let keys_arr = tb_val
            .get_mut("keys")
            .and_then(|v| v.as_array_mut())
            .ok_or_else(|| "malformed keys array in trust-bundle.json".to_owned())?;
        let before = keys_arr.len();
        keys_arr.retain(|entry| {
            let kid = entry
                .get("key_id")
                .or_else(|| entry.get("kid"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            kid != target_kid
        });
        if keys_arr.len() < before {
            matched = true;
        }
    }

    if !matched {
        return Err(format!("KeyId '{target_kid}' not found in trust-bundle.json"));
    }

    let final_str = serde_json::to_string_pretty(&tb_val).map_err(|e| e.to_string())?;
    PublicTrustBundle::from_json_str(&final_str).map_err(|e| e.to_string())?;

    atomic_write_with_dir_fsync(&tb_path, final_str.as_bytes(), 0o644)?;
    println!("Revoked Operator KeyId '{target_kid}' from {}", tb_path.display());
    Ok(())
}

fn cmd_rotate_gateway(args: &[String]) -> Result<(), String> {
    let server_dir = PathBuf::from(
        parse_flag(args, "--server-dir").unwrap_or_else(|| "./.demo-vault/server".to_owned()),
    );
    let creds_dir = PathBuf::from(
        parse_flag(args, "--credentials-dir")
            .unwrap_or_else(|| "./.demo-vault/credentials".to_owned()),
    );
    let socket_path = parse_flag(args, "--socket-path")
        .unwrap_or_else(|| "/run/shiftgate/api.sock".to_owned());
    let _ = validate_unix_socket_path(&socket_path).map_err(|e| e.to_owned())?;

    let mut new_seed = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(new_seed.as_mut_slice()).map_err(|_| "csprng failure".to_owned())?;
    atomic_write_with_dir_fsync(&creds_dir.join("gateway.seed"), new_seed.as_slice(), 0o400)?;

    let new_prefix = derive_gateway_prefix(&new_seed);
    let nginx_conf = render_nginx_snippet(&new_prefix, &socket_path)?;
    atomic_write_with_dir_fsync(
        &server_dir.join("nginx-shiftgate.conf"),
        nginx_conf.as_bytes(),
        0o640,
    )?;

    println!("Rotated Gateway Capability Seed:");
    println!("  New Derived Gateway : {new_prefix}");
    println!("  Updated Nginx Conf  : {}", server_dir.join("nginx-shiftgate.conf").display());
    println!("  Note: Re-issue operator .sgk keyfiles via `add-operator` and reload Nginx.");
    Ok(())
}

fn cmd_inspect(args: &[String]) -> Result<(), String> {
    let server_dir = PathBuf::from(
        parse_flag(args, "--server-dir").unwrap_or_else(|| "./.demo-vault/server".to_owned()),
    );
    let tb_str = fs::read_to_string(server_dir.join("trust-bundle.json"))
        .map_err(|e| format!("read trust-bundle.json: {e}"))?;
    let val: serde_json::Value = serde_json::from_str(&tb_str).map_err(|e| e.to_string())?;
    println!("{}", serde_json::to_string_pretty(&val).unwrap_or(tb_str));
    Ok(())
}

fn print_usage() {
    eprintln!(
        "Usage: shiftgate-keygen <command> [options]\n\
         Commands:\n\
           init             Initialize server KEM vault, stateless HMAC secret, gateway seed, and first operator .sgk\n\
           add-operator     Mint an independent Argon2id-sealed .sgk for a new operator and append to trust-bundle.json\n\
           revoke-key       Revoke an operator KeyId (--key-id <16-hex>) atomically in trust-bundle.json\n\
           rotate-gateway   Rotate the 256-bit gateway capability seed and regenerate nginx-shiftgate.conf\n\
           inspect          Inspect registered public keys in trust-bundle.json"
    );
}

fn main() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        return Err("missing subcommand".to_owned());
    }
    match args[1].as_str() {
        "init" => cmd_init(&args[2..]),
        "add-operator" => cmd_add_operator(&args[2..]),
        "revoke-key" => cmd_revoke_key(&args[2..]),
        "rotate-gateway" => cmd_rotate_gateway(&args[2..]),
        "inspect" => cmd_inspect(&args[2..]),
        _ => {
            print_usage();
            Err(format!("unknown subcommand '{}'", args[1]))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nginx_socket_path_sanitization_blocks_directive_injection() {
        assert!(render_nginx_snippet("/__sgg_0123/", "/run/shiftgate/api.sock").is_ok());
        assert!(
            render_nginx_snippet("/__sgg_0123/", "/run/sg.sock:/;\nallow all;\n}").is_err(),
            "Nginx directive injection must be rejected"
        );
        assert!(render_nginx_snippet("/__sgg_0123/", "../relative.sock").is_err());
        assert!(render_nginx_snippet("/__sgg_0123/", &format!("/{}", "a".repeat(120))).is_err());
    }

    #[test]
    fn keygen_blocks_accidental_vault_and_duplicate_operator_overwrite() {
        let tmp = env::temp_dir().join(format!("shiftgate-keygen-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let sdir = tmp.join("server");
        let cdir = tmp.join("creds");
        let odir = tmp.join("ops");

        cmd_init(&[
            "--server-dir".to_owned(),
            sdir.to_str().unwrap().to_owned(),
            "--credentials-dir".to_owned(),
            cdir.to_str().unwrap().to_owned(),
            "--operators-dir".to_owned(),
            odir.to_str().unwrap().to_owned(),
            "--operator".to_owned(),
            "alice".to_owned(),
        ])
        .expect("initial init");

        // Second init without --force must be rejected
        assert!(cmd_init(&[
            "--server-dir".to_owned(),
            sdir.to_str().unwrap().to_owned(),
            "--credentials-dir".to_owned(),
            cdir.to_str().unwrap().to_owned(),
            "--operators-dir".to_owned(),
            odir.to_str().unwrap().to_owned(),
            "--operator".to_owned(),
            "alice".to_owned(),
        ])
        .is_err());

        // Duplicate operator label must be rejected so alice's existing keyfile is not overwritten
        assert!(cmd_add_operator(&[
            "--server-dir".to_owned(),
            sdir.to_str().unwrap().to_owned(),
            "--credentials-dir".to_owned(),
            cdir.to_str().unwrap().to_owned(),
            "--operators-dir".to_owned(),
            odir.to_str().unwrap().to_owned(),
            "--operator".to_owned(),
            "alice".to_owned(),
        ])
        .is_err());

        let _ = fs::remove_dir_all(&tmp);
    }
}
