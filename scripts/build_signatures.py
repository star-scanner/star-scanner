#!/usr/bin/env python3
"""
Validates signatures/signatures.json and compiles it into chunk-encrypted C++ header
scanner/src/generated/signatures_blob.hpp so no plaintext cheat signatures appear
in the compiled binary.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import secrets
import struct
import sys
from pathlib import Path

REQUIRED_MANDATED_WEAK = {
    "imgui.ini",
    "imgui_log.txt",
    "examplemod",
    "Catlean",
    "Osmium",
    "Novoware",
    "security.txt",
    "gradient_frame",
    "a/b/c/z",
    "SelfDestruct.java",
}

VALID_MODULES = {"memory", "mod", "forensics"}


def rotl32(v: int, c: int) -> int:
    return ((v << c) | (v >> (32 - c))) & 0xFFFFFFFF


def quarter_round(state: list[int], a: int, b: int, c: int, d: int) -> None:
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = rotl32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = rotl32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = rotl32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = rotl32(state[b] ^ state[c], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    assert len(key) == 32 and len(nonce) == 12
    constants = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
    key_words = struct.unpack("<8I", key)
    nonce_words = struct.unpack("<3I", nonce)
    state = list(constants) + list(key_words) + [counter & 0xFFFFFFFF] + list(nonce_words)
    working = list(state)
    for _ in range(10):
        quarter_round(working, 0, 4, 8, 12)
        quarter_round(working, 1, 5, 9, 13)
        quarter_round(working, 2, 6, 10, 14)
        quarter_round(working, 3, 7, 11, 15)
        quarter_round(working, 0, 5, 10, 15)
        quarter_round(working, 1, 6, 11, 12)
        quarter_round(working, 2, 7, 8, 13)
        quarter_round(working, 3, 4, 9, 14)
    out = [(working[i] + state[i]) & 0xFFFFFFFF for i in range(16)]
    return struct.pack("<16I", *out)


def chacha20_xor(key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    counter = 1
    offset = 0
    while offset < len(data):
        ks = chacha20_block(key, counter, nonce)
        chunk_len = min(64, len(data) - offset)
        for i in range(chunk_len):
            out[offset + i] = data[offset + i] ^ ks[i]
        offset += chunk_len
        counter += 1
    return bytes(out)


def validate_database(data: dict) -> list[str]:
    errors: list[str] = []
    if "signatures" not in data or not isinstance(data["signatures"], list):
        return ["Top-level 'signatures' list is missing."]

    seen_ids: set[str] = set()
    weak_covered: set[str] = set()

    for idx, sig in enumerate(data["signatures"]):
        prefix = f"signatures[{idx}]"
        for field in ("id", "name", "module", "patterns", "weak", "confidence", "last_verified", "fp_notes"):
            if field not in sig:
                errors.append(f"{prefix}: missing field '{field}'")

        sid = sig.get("id", "")
        if not isinstance(sid, str) or not re.match(r"^[a-z0-9_]+$", sid):
            errors.append(f"{prefix}: invalid id '{sid}'")
        elif sid in seen_ids:
            errors.append(f"{prefix}: duplicate id '{sid}'")
        seen_ids.add(sid)

        if sig.get("module") not in VALID_MODULES:
            errors.append(f"{prefix} ({sid}): invalid module '{sig.get('module')}'")

        pats = sig.get("patterns", [])
        rpats = sig.get("regex_patterns", [])
        if not isinstance(pats, list) or not isinstance(rpats, list) or (len(pats) == 0 and len(rpats) == 0):
            errors.append(f"{prefix} ({sid}): must define at least one pattern or regex_pattern")

        conf = sig.get("confidence", -1)
        if not isinstance(conf, int) or not (0 <= conf <= 100):
            errors.append(f"{prefix} ({sid}): confidence must be int 0..100")

        is_weak = sig.get("weak")
        if not isinstance(is_weak, bool):
            errors.append(f"{prefix} ({sid}): 'weak' must be boolean")
        elif is_weak and isinstance(conf, int) and conf > 40:
            errors.append(f"{prefix} ({sid}): weak signature confidence ({conf}) must be <= 40")

        for p in pats:
            if not isinstance(p, str) or len(p) < 3:
                errors.append(f"{prefix} ({sid}): pattern '{p}' is invalid or too short")
            if p in REQUIRED_MANDATED_WEAK:
                if not is_weak:
                    errors.append(f"{prefix} ({sid}): mandated weak string '{p}' MUST have weak=true")
                weak_covered.add(p)

        for rp in rpats:
            try:
                re.compile(rp)
            except re.error as exc:
                errors.append(f"{prefix} ({sid}): invalid regex '{rp}': {exc}")

        lv = sig.get("last_verified", "")
        try:
            datetime.date.fromisoformat(lv)
        except ValueError:
            errors.append(f"{prefix} ({sid}): invalid ISO date last_verified '{lv}'")

    missing_weak = REQUIRED_MANDATED_WEAK - weak_covered
    if missing_weak:
        errors.append(f"Missing mandated weak strings: {sorted(missing_weak)}")

    return errors


def pack_string(s: str) -> bytes:
    b = s.encode("utf-8")
    return struct.pack("<H", len(b)) + b


def pack_string_list(items: list[str]) -> bytes:
    out = bytearray(struct.pack("<H", len(items)))
    for s in items:
        out.extend(pack_string(s))
    return bytes(out)


def serialize_sig_chunk(sigs: list[dict]) -> bytes:
    out = bytearray(struct.pack("<H", len(sigs)))
    for s in sigs:
        out.extend(pack_string(s["id"]))
        out.extend(pack_string(s["name"]))
        out.extend(pack_string(s["module"]))
        out.append(1 if s["weak"] else 0)
        out.append(int(s["confidence"]) & 0xFF)
        out.extend(pack_string(s.get("min_mc", "")))
        out.extend(pack_string(s.get("max_mc", "")))
        out.extend(pack_string_list(s.get("patterns", [])))
        out.extend(pack_string_list(s.get("and_patterns", [])))
        out.extend(pack_string_list(s.get("regex_patterns", [])))
    return bytes(out)


def serialize_meta(data: dict) -> bytes:
    out = bytearray()
    clean_mods = data.get("known_clean_mods", [])
    out.extend(struct.pack("<H", len(clean_mods)))
    for m in clean_mods:
        out.extend(pack_string(m.get("name", "")))
        out.extend(pack_string(m.get("mod_id", "")))
        out.extend(pack_string(m.get("sha256", "").lower()))

    cheat_hashes = data.get("known_cheat_hashes", [])
    out.extend(struct.pack("<H", len(cheat_hashes)))
    for c in cheat_hashes:
        out.extend(pack_string(c.get("name", "")))
        out.extend(pack_string(c.get("sha256", "").lower()))

    out.extend(pack_string_list(data.get("allowlist_signers", [])))
    out.extend(pack_string_list(data.get("allowlist_processes_skip", [])))
    out.extend(pack_string_list(data.get("allowlist_dll_paths", [])))
    return bytes(out)


def format_byte_array(data: bytes, indent: str = "    ") -> str:
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i : i + 16]
        lines.append(indent + ", ".join(f"0x{b:02X}" for b in chunk))
    return ",\n".join(lines)


def emit_header(data: dict, out_path: Path) -> None:
    key = secrets.token_bytes(32)
    mask_a = secrets.token_bytes(32)
    mask_b = bytes(k ^ m for k, m in zip(key, mask_a))

    sigs = data["signatures"]
    chunk_size = 8
    chunks = [sigs[i : i + chunk_size] for i in range(0, len(sigs), chunk_size)]

    encrypted_chunks: list[tuple[bytes, bytes, int]] = []
    for idx, ch in enumerate(chunks):
        nonce = secrets.token_bytes(12)
        plain = serialize_sig_chunk(ch)
        cipher = chacha20_xor(key, nonce, plain)
        encrypted_chunks.append((nonce, cipher, len(ch)))

    meta_nonce = secrets.token_bytes(12)
    meta_plain = serialize_meta(data)
    meta_cipher = chacha20_xor(key, meta_nonce, meta_plain)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8", newline="\n") as f:
        f.write("// AUTO-GENERATED BY scripts/build_signatures.py - DO NOT EDIT\n")
        f.write("#pragma once\n")
        f.write("#include <cstddef>\n")
        f.write("#include <cstdint>\n\n")
        f.write("namespace star::generated {\n\n")
        f.write(f"inline constexpr uint32_t kTotalSignatures = {len(sigs)};\n")
        f.write(f"inline constexpr uint32_t kSigChunkCount = {len(encrypted_chunks)};\n\n")
        f.write("inline constexpr uint8_t kKeyMaskA[32] = {\n")
        f.write(format_byte_array(mask_a) + "\n};\n\n")
        f.write("inline constexpr uint8_t kKeyMaskB[32] = {\n")
        f.write(format_byte_array(mask_b) + "\n};\n\n")

        for idx, (nonce, cipher, count) in enumerate(encrypted_chunks):
            f.write(f"inline constexpr uint8_t kSigNonce_{idx}[12] = {{ ")
            f.write(", ".join(f"0x{b:02X}" for b in nonce) + " };\n")
            f.write(f"inline constexpr uint8_t kSigCipher_{idx}[{len(cipher)}] = {{\n")
            f.write(format_byte_array(cipher) + "\n};\n\n")

        f.write("struct EncryptedChunkRef {\n")
        f.write("    const uint8_t* nonce;\n")
        f.write("    const uint8_t* data;\n")
        f.write("    size_t size;\n")
        f.write("    uint32_t sig_count;\n")
        f.write("};\n\n")
        f.write("inline constexpr EncryptedChunkRef kSigChunks[] = {\n")
        for idx, (_, cipher, count) in enumerate(encrypted_chunks):
            f.write(f"    {{ kSigNonce_{idx}, kSigCipher_{idx}, sizeof(kSigCipher_{idx}), {count} }},\n")
        f.write("};\n\n")

        f.write("inline constexpr uint8_t kMetaNonce[12] = { ")
        f.write(", ".join(f"0x{b:02X}" for b in meta_nonce) + " };\n")
        f.write(f"inline constexpr uint8_t kMetaCipher[{len(meta_cipher)}] = {{\n")
        f.write(format_byte_array(meta_cipher) + "\n};\n\n")
        f.write("} // namespace star::generated\n")


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Validate & encrypt Star Scanner signatures.")
    parser.add_argument("--input", type=Path, default=root / "signatures" / "signatures.json")
    parser.add_argument("--output", type=Path, default=root / "scanner" / "src" / "generated" / "signatures_blob.hpp")
    parser.add_argument("--check-only", action="store_true", help="Validate only without emitting C++ header.")
    args = parser.parse_args()

    with args.input.open("r", encoding="utf-8") as f:
        data = json.load(f)

    errors = validate_database(data)
    if errors:
        print("Signature validation FAILED:", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    if not args.check_only:
        emit_header(data, args.output)
        print(f"Validated {len(data['signatures'])} signatures -> emitted {args.output}")
    else:
        print(f"Validated {len(data['signatures'])} signatures (check-only OK)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
