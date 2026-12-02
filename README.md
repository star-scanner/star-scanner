<div align="center">
  <img src="star_emoji.png" alt="Star Scanner" width="84" height="84" />
  <h1>Star Scanner</h1>
  <p><strong>Open-Source, Read-Only Windows Screenshare Forensics for Minecraft Java Edition</strong></p>
  <p>C++20 &middot; Win32 / Direct2D &middot; Zero Network Uploads &middot; Offline HTML Report &middot; AGPL-3.0 Licensed</p>
</div>

---

> [!CAUTION]
> **Security Warning — Verify Before Running:**
> - **Official `StarScanner.exe` should NEVER flag Windows Defender or your antivirus.** If your antivirus flags a `StarScanner.exe` someone sent you, **DO NOT RUN IT** — it is a fake/trojanized file (RAT/stealer) impersonating Star Scanner.
> - Only run Star Scanner from the official `star-scanner/star-scanner` GitHub repo (or the PowerShell one-liner below). Never trust random Discord/upload links or typosquatted URLs.
> - **Official `StarScanner.exe` Check:**
>   - **Size:** `1.02 MB (1,073,664 bytes)`
>   - **SHA-256:** `235253684b8d4fd90c6e2e80658a21c8074f50c1391b6632b3f91a2abdf8cd14`
>   - Verify in PowerShell before opening: `Get-FileHash .\StarScanner.exe -Algorithm SHA256`

---

## Quick Run

Choose whichever launch method works best on the machine being checked. Both options run the exact same verified binary (`StarScanner.exe`), perform read-only checks locally, and open a self-contained HTML report on the Desktop.

### Option 1 — PowerShell One-Liner (Recommended)

Open **Windows PowerShell** and run:

```powershell
irm https://raw.githubusercontent.com/star-scanner/star-scanner/main/scan.ps1 | iex
```

> Make sure you run this in **Windows PowerShell** (not CMD). If older Windows PowerShell 5.1 fails with a TLS/SSL error, run:
> ```powershell
> [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; irm https://raw.githubusercontent.com/star-scanner/star-scanner/main/scan.ps1 | iex
> ```

1. Extracts `StarScanner.exe` into `%TEMP%`.
2. Verifies its SHA-256 checksum automatically (`235253684b8d4fd90c6e2e80658a21c8074f50c1391b6632b3f91a2abdf8cd14`).
3. Launches the active Minecraft instance selector and opens the Desktop HTML report when finished.
4. Cleans up `%TEMP%` on exit.

### Option 2 — Standalone `.exe` (If PowerShell / CMD Is Disabled)

If PowerShell, `irm`, or CMD is restricted or not working:

- **Direct download:** [Download StarScanner.exe](https://github.com/star-scanner/star-scanner/raw/main/StarScanner.exe) *(or grab it from [Releases](https://github.com/star-scanner/star-scanner/releases/latest))*
- **Zero dependencies:** Standalone statically-linked Windows x64 binary — no VC++ Redistributable, .NET runtime, or extra DLLs needed.
- **How to run:** Double-click `StarScanner.exe`, accept the UAC elevation prompt (needed for `javaw.exe` memory inspection, Prefetch, and NTFS USN Journal access), select the running Minecraft instance, and click **Start Scan**.

> Optional manual integrity check:
> ```powershell
> Get-FileHash .\StarScanner.exe -Algorithm SHA256
> ```

---

## What It Checks

- **Active Instance Discovery** — automatically detects running `javaw.exe` / `java.exe` Minecraft sessions, launcher (Vanilla, Fabric, Forge, NeoForge, Dawn, Feather, Lunar, Badlion, Modrinth, Prism), account name, version, PID, PC boot time, and session uptime.
- **Process Memory & Injection Telemetry** — scans active instance memory with multi-pattern Aho-Corasick + guarded regex engines; detects unbacked PE manual maps, headerless memory regions, inline detour hooks (`wglSwapBuffers`, `SwapBuffers`, `GetAsyncKeyState`, `SendInput`, `mouse_event`), unloaded modules, and previously loaded `javaw.exe` DLLs with local timestamps.
- **Mod & Bytecode Analyzer** — inspects every `.jar` in the active mods folder for obfuscation anomalies, embedded JNI binaries, post-launch modification, internal ZIP timestamp tampering, and signature matches while whitelisting verified clean mods and clients.
- **NTFS USN Journal Timeline** — inspects deleted, replaced, and renamed `.jar`, `.exe`, and `.dll` files inside the active Minecraft directory and `Downloads` / `Desktop`, displaying exact local timestamps and relative timing against Minecraft startup.
- **Tampering & Bypass Evidence** — inspects the past 1 hour of PowerShell (`Event ID 4104`, `ConsoleHost_history.txt`) and `Win+R` (`RunMRU`) strictly for suspicious/bypass commands, and surfaces read-only Prefetch attributes, cleared Event Logs (`3079`, `1102`, `104`), disabled `eventlog`, or modified `hosts` entries.

---

## Build From Source (Open Source)

Star Scanner is completely open source (`scanner/`, `signatures/`, `scripts/`, `tests/`).

### Requirements

- Windows 10 / 11 x64
- Visual Studio 2022 or 2026 C++ Build Tools (MSVC x64, Windows SDK)
- CMake 3.20+
- Python 3.10+

### Compile Release Binary & Run Tests

```powershell
git clone https://github.com/star-scanner/star-scanner.git
cd star-scanner

# Generates encrypted signature blob, compiles Release StarScanner.exe, and builds scan.ps1
python scripts/release.py

# Build and run C++ unit tests
cmake --build build --config Release --target star_tests
.\build\tests\Release\star_tests.exe

# Run clean + positive corpus false-positive check
python scripts/run_corpus.py
```

### Dry-Run Mode (Zero Memory Read / Safe Smoke Test)

```powershell
.\StarScanner.exe --dry-run
```

---

## Repository Layout

| Path | Purpose |
|---|---|
| `scan.ps1` | Self-contained PowerShell launcher embedding the verified `StarScanner.exe` |
| `StarScanner.exe` | Standalone x64 release executable (for Option 2) |
| `scanner/` | C++20 engine, Direct2D/Win32 UI, HTML report generator, and forensic modules |
| `signatures/` | JSON signature rules & allowlists compiled into `signatures_blob.hpp` |
| `scripts/` | Build, signature packing, release automation, and corpus validation scripts |
| `tests/` | C++ unit tests (`test_aho_corasick`, `test_correlator`, `test_mod_analyzer`) |

---

## Release Integrity

| Property | Value |
|---|---|
| File | `StarScanner.exe` |
| Size | `1.02 MB (1,073,664 bytes)` |
| SHA-256 | `235253684b8d4fd90c6e2e80658a21c8074f50c1391b6632b3f91a2abdf8cd14` |

---

## License

Released under the [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE).
