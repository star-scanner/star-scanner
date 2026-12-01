#!/usr/bin/env python3
"""
Builds StarScanner.exe (Release x64), copies it to site/downloads/StarScanner.exe,
computes its SHA-256 and file size, and stamps them into site/verify.html and
site/download.html.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import re
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def format_size(num_bytes: int) -> str:
    if num_bytes >= 1024 * 1024:
        return f"{num_bytes / (1024 * 1024):.2f} MB ({num_bytes:,} bytes)"
    return f"{num_bytes / 1024:.1f} KB ({num_bytes:,} bytes)"


def stamp_hash_and_size(html_path: Path, digest: str, size_str: str) -> None:
    text = html_path.read_text(encoding="utf-8")
    text = text.replace("__PUBLISHED_SHA256__", digest)
    text = text.replace("__EXE_SIZE__", size_str)
    # Also support re-stamping after a previous release
    text = re.sub(
        r'(<div class="code-box" id="(?:publishedHash|dlHash)">)[0-9a-fA-F]{64}(</div>)',
        rf"\g<1>{digest}\g<2>",
        text,
    )
    text = re.sub(
        r'(<span id="exeSize">)[^<]+(</span>)',
        rf"\g<1>{size_str}\g<2>",
        text,
    )
    html_path.write_text(text, encoding="utf-8", newline="\n")


def stamp_github_readme(readme_path: Path, digest: str, size_str: str) -> None:
    if not readme_path.exists():
        return
    text = readme_path.read_text(encoding="utf-8")
    text = text.replace("__PUBLISHED_SHA256__", digest)
    text = text.replace("__EXE_SIZE__", size_str)
    text = re.sub(r"\b[0-9a-fA-F]{64}\b", digest, text)
    text = re.sub(r"\d[\d.,]*\s*(?:KB|MB)\s*\(\d[\d,]*\s*bytes\)", size_str, text)
    readme_path.write_text(text, encoding="utf-8", newline="\n")


def sync_github_upload(root: Path, exe_src: Path, digest: str, size_str: str) -> Path:
    gh_dir = root / "github-upload"
    gh_dir.mkdir(parents=True, exist_ok=True)

    shutil.copy2(root / "scan.ps1", gh_dir / "scan.ps1")
    shutil.copy2(exe_src, gh_dir / "StarScanner.exe")
    if (root / "star_emoji.png").exists():
        shutil.copy2(root / "star_emoji.png", gh_dir / "star_emoji.png")
    if (root / "CMakeLists.txt").exists():
        shutil.copy2(root / "CMakeLists.txt", gh_dir / "CMakeLists.txt")

    ignore_cache = shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo")
    for folder_name in ("scanner", "scripts", "signatures", "tests"):
        src_sub = root / folder_name
        dst_sub = gh_dir / folder_name
        if src_sub.exists():
            if dst_sub.exists():
                shutil.rmtree(dst_sub)
            shutil.copytree(src_sub, dst_sub, ignore=ignore_cache)

    stamp_github_readme(gh_dir / "README.md", digest, size_str)
    if (gh_dir / "README.md").exists():
        shutil.copy2(gh_dir / "README.md", root / "README.md")
    return gh_dir


def generate_single_file_ps1(ps1_path: Path, exe_src: Path, digest: str) -> None:
    raw = exe_src.read_bytes()
    gz = gzip.compress(raw, compresslevel=9)
    b64 = base64.b64encode(gz).decode("ascii")
    wrapped = "\n".join(textwrap.wrap(b64, 120))

    ps1 = f"""<#
  Star Scanner - Self-Contained Single-File Launcher
  https://github.com/star-scanner/star-scanner

  Run directly in Windows PowerShell:
    irm https://raw.githubusercontent.com/star-scanner/star-scanner/main/scan.ps1 | iex
#>

$ErrorActionPreference = 'Stop'
$ExpectedSha256 = '{digest}'

try {{
    $Host.UI.RawUI.BackgroundColor = 'Black'
    $Host.UI.RawUI.ForegroundColor = 'White'
}} catch {{}}

Write-Host ''
Write-Host '  STAR SCANNER' -ForegroundColor White
Write-Host '  Read-only screenshare forensics  |  Zero upload  |  Local HTML report' -ForegroundColor DarkGray
Write-Host '  ---------------------------------------------------------------------' -ForegroundColor DarkGray

$PayloadGzB64 = @'
{wrapped}
'@

$RunExe = Join-Path $env:TEMP ("StarScanner_" + $ExpectedSha256.Substring(0, 8) + ".exe")

try {{
    Write-Host '  [1/3] Extracting verified StarScanner.exe to %TEMP%...' -ForegroundColor White
    $gzBytes = [Convert]::FromBase64String(($PayloadGzB64 -replace '\\s+', ''))
    $msIn = New-Object System.IO.MemoryStream(, $gzBytes)
    $gzStream = New-Object System.IO.Compression.GzipStream($msIn, [System.IO.Compression.CompressionMode]::Decompress)
    $fsOut = [System.IO.File]::Create($RunExe)
    try {{
        $gzStream.CopyTo($fsOut)
    }} finally {{
        $fsOut.Dispose()
        $gzStream.Dispose()
        $msIn.Dispose()
    }}

    $ActualHash = (Get-FileHash -Path $RunExe -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualHash -ne $ExpectedSha256.ToLowerInvariant()) {{
        throw "SHA-256 mismatch! Expected $ExpectedSha256, got $ActualHash"
    }}
    Write-Host "  [2/3] SHA-256 verified: $ActualHash" -ForegroundColor Gray

    Write-Host '  [3/3] Launching Star Scanner (Desktop HTML report opens on finish)...' -ForegroundColor White
    $proc = Start-Process -FilePath $RunExe -PassThru -Wait
    Start-Sleep -Milliseconds 800
    $exeBase = [IO.Path]::GetFileNameWithoutExtension($RunExe)
    Wait-Process -Name $exeBase -ErrorAction SilentlyContinue
    Write-Host "  Done (exit $($proc.ExitCode)). Report saved to Desktop." -ForegroundColor White
}} catch {{
    Write-Host ''
    Write-Host "  ERROR: $($_.Exception.Message)" -ForegroundColor Red
    if ($Host.Name -eq 'ConsoleHost' -and -not [Console]::IsInputRedirected) {{
        Read-Host '  Press Enter to close'
    }}
}} finally {{
    if ($RunExe -and (Test-Path $RunExe)) {{
        Remove-Item -Force $RunExe -ErrorAction SilentlyContinue
    }}
}}
"""
    ps1_path.write_text(ps1, encoding="utf-8", newline="\n")


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    build_dir = root / "build"

    subprocess.run([sys.executable, str(root / "scripts" / "build_signatures.py")], check=True)
    if not (build_dir / "StarScanner.sln").exists() and not (build_dir / "StarScanner.slnx").exists():
        subprocess.run(
            ["cmake", "-S", str(root), "-B", str(build_dir), "-G", "Visual Studio 18 2026", "-A", "x64"],
            check=True,
        )
    subprocess.run(
        ["cmake", "--build", str(build_dir), "--config", "Release", "--target", "StarScanner"],
        check=True,
    )

    exe_src = build_dir / "scanner" / "Release" / "StarScanner.exe"
    if not exe_src.exists():
        print(f"ERROR: Built executable not found at {exe_src}", file=sys.stderr)
        return 1

    digest = sha256_file(exe_src)
    size_str = format_size(exe_src.stat().st_size)

    stamp_hash_and_size(root / "site" / "verify.html", digest, size_str)
    stamp_hash_and_size(root / "site" / "download.html", digest, size_str)
    generate_single_file_ps1(root / "scan.ps1", exe_src, digest)

    gh_dir = sync_github_upload(root, exe_src, digest, size_str)

    exe_dst = root / "site" / "downloads" / "StarScanner.exe"
    exe_dst.parent.mkdir(parents=True, exist_ok=True)
    try:
        shutil.copy2(exe_src, exe_dst)
        print(f"Release binary copied -> {exe_dst}")
    except PermissionError as exc:
        print(
            f"WARNING: Could not overwrite {exe_dst} ({exc}); close any running StarScanner.exe and re-run release.py to update site/downloads/.",
            file=sys.stderr,
        )

    print(f"Single-file script -> {root / 'scan.ps1'}")
    print(f"Size   : {size_str}")
    print(f"SHA-256: {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
