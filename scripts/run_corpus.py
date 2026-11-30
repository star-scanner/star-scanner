#!/usr/bin/env python3
"""
Clean-Corpus False-Positive Test Runner for Star Scanner.
Constructs clean Minecraft profiles (Vanilla, Fabric, Forge, Feather, Lunar, Badlion,
Modrinth + Overlays + ImmediatelyFast/Sodium/Lithium/Iris/ModMenu/FabricAPI) plus
a positive-control cheat JAR, runs StarScanner.exe --scan-dir --json-out, and reports
the False Positive Rate (must be 0.0% / 0 Detected on clean profiles).
"""

from __future__ import annotations

import json
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path


def make_class_bytes(internal_name: str, utf8_strings: list[str]) -> bytes:
    out = bytearray()
    out += struct.pack(">I", 0xCAFEBABE)
    out += struct.pack(">HH", 0, 65)
    cp_count = 5 + len(utf8_strings)
    out += struct.pack(">H", cp_count)

    def push_utf8(s: str) -> None:
        b = s.encode("utf-8")
        out.append(1)
        out.extend(struct.pack(">H", len(b)))
        out.extend(b)

    push_utf8(internal_name)
    out.append(7)
    out += struct.pack(">H", 1)
    push_utf8("java/lang/Object")
    out.append(7)
    out += struct.pack(">H", 3)
    for u in utf8_strings:
        push_utf8(u)

    out += struct.pack(">HHHH", 0x0021, 2, 4, 0)
    out += struct.pack(">HHH", 0, 0, 0)
    return bytes(out)


def write_jar(path: Path, files: dict[str, bytes]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)


def build_clean_modpack(mods_dir: Path) -> None:
    # 1. ImmediatelyFast-Fabric-1.14.31.21.11.jar (render-only mixins + nested Reflect using Unsafe)
    import io
    reflect_buf = io.BytesIO()
    with zipfile.ZipFile(reflect_buf, "w", compression=zipfile.ZIP_DEFLATED) as rz:
        rz.writestr(
            "net/lenni0451/reflect/Methods.class",
            make_class_bytes("net/lenni0451/reflect/Methods", ["sun/misc/Unsafe", "theUnsafe", "getDeclaredMethod"]),
        )
    write_jar(
        mods_dir / "ImmediatelyFast-Fabric-1.14.31.21.11.jar",
        {
            "fabric.mod.json": json.dumps({
                "schemaVersion": 1,
                "id": "immediatelyfast",
                "name": "ImmediatelyFast",
                "authors": ["RK_01"],
                "contact": {"homepage": "https://modrinth.com/mod/immediatelyfast"},
                "mixins": ["immediatelyfast.mixins.json"],
            }).encode(),
            "immediatelyfast.mixins.json": json.dumps({
                "package": "net.raphimc.immediatelyfast.injection.mixins",
                "client": ["core.MixinBufferBuilder", "core.MixinVertexBuffer", "hud_batching.MixinFontStorage"],
            }).encode(),
            "net/raphimc/immediatelyfast/ImmediatelyFast.class": make_class_bytes(
                "net/raphimc/immediatelyfast/ImmediatelyFast",
                ["net/minecraft/client/render/BufferBuilder", "net/minecraft/client/font/TextRenderer"],
            ),
            "META-INF/jars/Reflect-1.3.4.jar": reflect_buf.getvalue(),
        },
    )

    # 2. Sodium, Lithium, Iris, Mod Menu, Fabric API
    clean_mods = [
        ("sodium-fabric-0.6.0.jar", "sodium", "Sodium", "jellysquid3", "net/caffeinemc/mods/sodium/SodiumMod", ["MixinWorldRenderer", "MixinChunkBuilder"]),
        ("lithium-fabric-0.14.0.jar", "lithium", "Lithium", "jellysquid3", "net/caffeinemc/mods/lithium/LithiumMod", ["MixinWorldChunk", "MixinBlockState"]),
        ("iris-fabric-1.8.0.jar", "iris", "Iris", "coderbot", "net/irisshaders/iris/Iris", ["MixinShaderProgram", "MixinLightmapTextureManager"]),
        ("modmenu-11.0.3.jar", "modmenu", "Mod Menu", "Prospector", "com/terraformersmc/modmenu/ModMenu", ["MixinTitleScreen", "MixinGameMenuScreen"]),
        ("fabric-api-0.107.0.jar", "fabric-api", "Fabric API", "FabricMC", "net/fabricmc/fabric/impl/base/FabricApi", ["MixinMinecraftClientScreen"]),
    ]
    for fname, mod_id, name, author, cls_name, mixins in clean_mods:
        pkg = cls_name.rsplit("/", 1)[0].replace("/", ".") + ".mixin"
        write_jar(
            mods_dir / fname,
            {
                "fabric.mod.json": json.dumps({
                    "schemaVersion": 1,
                    "id": mod_id,
                    "name": name,
                    "authors": [author],
                    "contact": {"homepage": f"https://modrinth.com/mod/{mod_id}"},
                    "mixins": [f"{mod_id}.mixins.json"],
                }).encode(),
                f"{mod_id}.mixins.json": json.dumps({"package": pkg, "client": mixins}).encode(),
                f"{cls_name}.class": make_class_bytes(cls_name, ["net/minecraft/client/render/GameRenderer"]),
            },
        )


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    exe = root / "build" / "scanner" / "Release" / "StarScanner.exe"
    if not exe.exists():
        print(f"ERROR: Missing built executable at {exe}", file=sys.stderr)
        return 1

    tmp = Path(tempfile.mkdtemp(prefix="star_corpus_"))
    try:
        clean_profiles = [
            "vanilla_clean",
            "fabric_clean",
            "forge_clean",
            "feather_clean",
            "lunar_clean",
            "badlion_clean",
            "modrinth_clean",
            "overlays_discord_obs_steam_nvidia",
            "clean_opt_modpack",
        ]

        for p in clean_profiles:
            pdir = tmp / p
            pdir.mkdir(parents=True, exist_ok=True)
            if p in ("fabric_clean", "feather_clean", "modrinth_clean", "clean_opt_modpack"):
                build_clean_modpack(pdir)
            elif p == "forge_clean":
                write_jar(
                    pdir / "jei-1.21-forge.jar",
                    {
                        "META-INF/mods.toml": b'modId="jei"\ndisplayName="Just Enough Items"\nauthors="mezz"\ndisplayURL="https://modrinth.com/mod/jei"\n',
                        "mezz/jei/JeiMod.class": make_class_bytes("mezz/jei/JeiMod", ["net/minecraft/client/gui/screen/Screen"]),
                    },
                )
            elif p == "overlays_discord_obs_steam_nvidia":
                # Simulate benign mod + harmless imgui.ini weak marker (must NOT trigger Detected)
                build_clean_modpack(pdir)
                write_jar(
                    pdir / "overlay-helper.jar",
                    {
                        "fabric.mod.json": json.dumps({
                            "schemaVersion": 1, "id": "overlayhelper", "name": "OverlayHelper",
                            "authors": ["User"], "contact": {"homepage": "https://example.com"},
                        }).encode(),
                        "com/example/overlayhelper/Helper.class": make_class_bytes("com/example/overlayhelper/Helper", ["imgui.ini"]),
                    },
                )

        # Positive control cheat JAR (to ensure scanner genuinely catches cheats)
        pos_dir = tmp / "positive_control_cheat"
        write_jar(
            pos_dir / "ab92kd83f1.jar",
            {
                "fabric.mod.json": json.dumps({
                    "schemaVersion": 1, "id": "sodium", "name": "Sodium", "mixins": ["a.mixins.json"]
                }).encode(),
                "a.mixins.json": json.dumps({
                    "package": "a.b", "client": ["MixinClientPlayerInteractionManager"]
                }).encode(),
                "a/b/c.class": make_class_bytes("a/b/c", ["org/bleachhack/", "attackEntity"]),
                "a/b/d.class": make_class_bytes("a/b/d", ["sendPacket", "KillAura.class"]),
                "a/b/e.class": make_class_bytes("a/b/e", ["getBoundingBox"]),
                "a/b/f.class": make_class_bytes("a/b/f", ["timer"]),
                "a/b/g.class": make_class_bytes("a/b/g", ["clickMouse"]),
            },
        )

        clean_detected = 0
        print(f"{'Profile':<36} {'Verdict':<12} {'Detected':<9} {'Suspicious':<10}")
        print("-" * 70)
        for name in clean_profiles + ["positive_control_cheat"]:
            out_json = tmp / f"{name}.json"
            subprocess.run(
                [str(exe), "--scan-dir", str(tmp / name), "--json-out", str(out_json)],
                check=True,
                capture_output=True,
            )
            rep = json.loads(out_json.read_text(encoding="utf-8"))
            findings = rep.get("findings", [])
            det = sum(1 for f in findings if f["severity"] == "Detected")
            sus = sum(1 for f in findings if f["severity"] == "Suspicious")
            verdict = rep["verdict"]
            print(f"{name:<36} {verdict:<12} {det:<9} {sus:<10}")
            if name != "positive_control_cheat" and verdict == "Detected":
                clean_detected += 1
            if name == "positive_control_cheat" and verdict != "Detected":
                print("ERROR: positive_control_cheat was NOT Detected!", file=sys.stderr)
                return 1

        fp_rate = (clean_detected / len(clean_profiles)) * 100.0
        print("-" * 70)
        print(f"Clean Corpus False-Positive Rate: {fp_rate:.1f}% ({clean_detected}/{len(clean_profiles)} Detected)")
        return 0 if clean_detected == 0 else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
