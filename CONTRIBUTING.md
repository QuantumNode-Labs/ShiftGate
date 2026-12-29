# Contributing to ShiftGate

Thank you for contributing to **ShiftGate**. Because ShiftGate implements post-quantum authentication and sealed transport boundaries, every change must preserve strict cryptographic, memory-safety, and OPSEC invariants.

## Mandatory Engineering Standards

1. **No Unsafe Rust:** Every crate in `crates/` enforces `#![forbid(unsafe_code)]`. Pull requests removing or weakening this attribute will not be merged.
2. **Strict NIST Category 5 Hybrid Baseline:** Do not introduce classical-only fallback suites or lower `minimum_nist_level` below `5`. Use exact technical terminology (`NIST Category 5 Hybrid`, `FIPS 203 ML-KEM-1024`, `FIPS 204 ML-DSA-87`).
3. **Pure 7-Bit ASCII & Zero Emojis:** Source files, UI templates, comments, and documentation must remain clean, institutional, and free of emojis.
4. **Build OPSEC:** Release binaries and WebAssembly artifacts must compile cleanly through `scripts/build_wasm.py` and `--remap-path-prefix` with `0` host filesystem path leaks.

## Pre-Submission Verification Checklist

Run the full verification pipeline locally before opening a pull request:

```bash
# 1. Unit tests across protocol, CLI, and daemon
cargo test -p shiftgate-protocol -p shiftgate-keygen -p shiftgate-daemon

# 2. Release build + 510,000-case fuzzing campaign (parsers, AEAD, and live Unix socket)
cargo build --release -p shiftgate-keygen -p shiftgate-daemon -p shiftgate-fuzz
./target/release/shiftgate-fuzz

# 3. OPSEC-sanitized WebAssembly build + TypeScript strict build
python3 scripts/build_wasm.py
cd web && npm ci && npm run build && cd ..

# 4. End-to-end live protocol & anti-MITM integration suite
node scripts/verify_e2e.mjs
```

## Licensing

Unless explicitly stated otherwise, any contribution intentionally submitted for inclusion in ShiftGate shall be dual-licensed under `MIT OR Apache-2.0`, without additional terms or conditions.

