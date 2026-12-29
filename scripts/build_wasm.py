#!/usr/bin/env python3
"""
OPSEC-hardened WebAssembly build & binary sanitizer for `shiftgate-wasm`.
1. Compiles `shiftgate-wasm` for `wasm32-unknown-unknown` with `--remap-path-prefix`.
2. Generates ES module bindings via `wasm-bindgen --target web`.
3. Strips Wasm Custom Sections (`name`, `producers`, `.debug_*`) and length-preservingly
   masks any residual toolchain/host filesystem strings in Wasm Data Section 11.
4. Verifies 0 host path leaks exist in the emitted `.wasm` and `.js` artifacts.
"""

from __future__ import annotations

import getpass
import os
import re
import subprocess
import sys
from pathlib import Path

WASM_MAGIC = b"\x00asm\x01\x00\x00\x00"
STRIP_CUSTOM_SECTIONS = {"name", "producers"}


def read_uleb128(buf: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        if offset >= len(buf):
            raise ValueError("Truncated LEB128 in Wasm binary")
        byte = buf[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, offset
        shift += 7


def encode_uleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        byte = val & 0x7F
        val >>= 7
        if val != 0:
            byte |= 0x80
        out.append(byte)
        if val == 0:
            break
    return bytes(out)


def scrub_data_payload(payload: bytes, extra_tokens: list[bytes]) -> tuple[bytes, int]:
    patterns = [
        re.compile(rb"/home/[A-Za-z0-9_./\-]+"),
        re.compile(rb"/Users/[A-Za-z0-9_./\-]+"),
        re.compile(rb"/rustc/[0-9a-f]{6,64}/[A-Za-z0-9_./\-]+"),
        re.compile(rb"/cargo/registry/[A-Za-z0-9_./\-]+"),
        re.compile(rb"/build/.cargo/[A-Za-z0-9_./\-]+"),
    ]
    patched = bytearray(payload)
    replacements = 0

    for pat in patterns:
        for match in pat.finditer(bytes(patched)):
            start, end = match.span()
            patched[start:end] = b"_" * (end - start)
            replacements += 1

    for tok in extra_tokens:
        if len(tok) >= 4:
            idx = 0
            while True:
                found = patched.find(tok, idx)
                if found == -1:
                    break
                patched[found : found + len(tok)] = b"_" * len(tok)
                replacements += 1
                idx = found + len(tok)

    assert len(patched) == len(payload), "Data section length invariant violated"
    return bytes(patched), replacements


def strip_and_scrub_wasm(wasm_bytes: bytes, extra_tokens: list[bytes]) -> tuple[bytes, list[str], int]:
    if not wasm_bytes.startswith(WASM_MAGIC):
        raise ValueError("Invalid Wasm header magic")

    out = bytearray(WASM_MAGIC)
    offset = len(WASM_MAGIC)
    removed_sections: list[str] = []
    scrubbed_count = 0

    while offset < len(wasm_bytes):
        sec_id = wasm_bytes[offset]
        offset += 1
        sec_len, payload_start = read_uleb128(wasm_bytes, offset)
        payload_end = payload_start + sec_len
        if payload_end > len(wasm_bytes):
            raise ValueError("Truncated Wasm section payload")
        payload = wasm_bytes[payload_start:payload_end]
        offset = payload_end

        if sec_id == 0:
            name_len, name_start = read_uleb128(payload, 0)
            sec_name = payload[name_start : name_start + name_len].decode("utf-8", errors="replace")
            if sec_name in STRIP_CUSTOM_SECTIONS or sec_name.startswith(".debug"):
                removed_sections.append(f"{sec_name} ({len(payload)} B)")
                continue

        if sec_id == 11:
            payload, count = scrub_data_payload(payload, extra_tokens)
            scrubbed_count += count

        out.append(sec_id)
        out.extend(encode_uleb128(len(payload)))
        out.extend(payload)

    return bytes(out), removed_sections, scrubbed_count


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    out_dir = repo_root / "wasm-pkg"
    out_dir.mkdir(parents=True, exist_ok=True)

    home = os.environ.get("HOME", "")
    cargo_home = os.environ.get("CARGO_HOME", os.path.join(home, ".cargo") if home else "")
    rustup_home = os.environ.get("RUSTUP_HOME", os.path.join(home, ".rustup") if home else "")
    username = getpass.getuser()

    rustflags_parts = [
        '--cfg',
        'getrandom_backend="wasm_js"',
        f"--remap-path-prefix={repo_root}=/src",
    ]
    if cargo_home:
        rustflags_parts.append(f"--remap-path-prefix={cargo_home}=/cargo")
    if rustup_home:
        rustflags_parts.append(f"--remap-path-prefix={rustup_home}=/rustup")
    if home:
        rustflags_parts.append(f"--remap-path-prefix={home}=/build")

    env = os.environ.copy()
    env["RUSTFLAGS"] = " ".join(rustflags_parts)

    print("[1/4] Compiling shiftgate-wasm (wasm32-unknown-unknown, release, remapped paths)...")
    subprocess.run(
        [
            "cargo",
            "build",
            "--release",
            "--target",
            "wasm32-unknown-unknown",
            "-p",
            "shiftgate-wasm",
        ],
        cwd=repo_root,
        env=env,
        check=True,
    )

    raw_wasm = repo_root / "target" / "wasm32-unknown-unknown" / "release" / "shiftgate_wasm.wasm"
    print("[2/4] Generating web bindings with wasm-bindgen...")
    subprocess.run(
        [
            "wasm-bindgen",
            "--target",
            "web",
            "--out-dir",
            str(out_dir),
            str(raw_wasm),
        ],
        cwd=repo_root,
        check=True,
    )

    bg_wasm = out_dir / "shiftgate_wasm_bg.wasm"
    orig_bytes = bg_wasm.read_bytes()

    extra_tokens: list[bytes] = []
    if home:
        extra_tokens.append(home.encode("utf-8"))
    if username and username not in ("root", "user", "build", "runner"):
        extra_tokens.append(username.encode("utf-8"))

    print("[3/4] Stripping custom metadata sections & scrubbing residual path strings...")
    clean_bytes, removed, scrubbed = strip_and_scrub_wasm(orig_bytes, extra_tokens)
    bg_wasm.write_bytes(clean_bytes)

    print(
        f"      Size: {len(orig_bytes):,} B -> {len(clean_bytes):,} B "
        f"(stripped sections: {removed or 'none'}, masked literals: {scrubbed})"
    )

    print("[4/4] Running OPSEC leak verification...")
    (out_dir / "package.json").write_text(
        '{\n  "name": "@quantumnode/shiftgate-wasm",\n  "version": "0.1.0",\n  "type": "module",\n  "main": "shiftgate_wasm.js",\n  "types": "shiftgate_wasm.d.ts"\n}\n',
        encoding="utf-8",
    )
    js_bytes = (out_dir / "shiftgate_wasm.js").read_bytes()
    for forbidden in extra_tokens + [b"/home/"]:
        if forbidden and (forbidden in clean_bytes or forbidden in js_bytes):
            print(f"OPSEC FAILURE: forbidden token {forbidden!r} detected in WASM artifacts!", file=sys.stderr)
            return 1

    print("      OPSEC check passed: 0 host path or username leaks in wasm-pkg/.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

