#include "star/correlator.hpp"
#include "star/html_report.hpp"
#include "star/modules.hpp"
#include "star/ui_win32.hpp"
#include "star/win_utils.hpp"
#include <windows.h>
#include <shellapi.h>
#include <algorithm>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

namespace star {

void RunFullScan(ScanContext& ctx, ScanReport& report, const ProgressCallback& progress) {
    report.context = ctx;
    int last_pct = 0;
    auto emit = [&](int pct, const std::string& label) {
        int clamped = (std::max)(1, (std::min)(100, pct));
        if (clamped < last_pct) clamped = last_pct;
        last_pct = clamped;
        if (progress) progress(clamped, label);
    };
    auto sub_cb = [&](int start_pct, int end_pct) -> ProgressCallback {
        return [&emit, start_pct, end_pct](int local_pct, const std::string& label) {
            int clamped = (std::max)(0, (std::min)(100, local_pct));
            int mapped = start_pct + ((end_pct - start_pct) * clamped) / 100;
            emit(mapped, label);
        };
    };

    emit(1, "1/6: Detecting Minecraft Java environment & launcher...");
    RunEnvironmentModule(ctx, report);
    report.context.mc_instances = ctx.mc_instances;
    emit(5, "1/6: Environment detected.");

    RunMemoryModule(ctx, report, sub_cb(5, 55));
    RunInjectionModule(ctx, report, sub_cb(55, 70));
    RunJarModule(ctx, report, sub_cb(70, 86));
    RunForensicsModule(ctx, report, sub_cb(86, 95));
    RunTamperingModule(ctx, report, sub_cb(95, 98));

    emit(99, "Correlating findings & finalizing report...");
    CorrelateAndFinalize(ctx, report);
    report.context = ctx;

    emit(100, "Complete.");
}

std::string BuildDryRunSummary(const ScanContext& ctx) {
    std::ostringstream os;
    os << "Star Scanner --dry-run (NO memory read, NO files written, NO network calls)\n";
    os << "Self SHA-256: " << ctx.self_sha256 << "\n";
    os << "Active Window: " << FormatUtcIso(ctx.active_cutoff_utc_sec) << " -> " << FormatUtcIso(ctx.scan_start_utc_sec)
       << " (past 24h or since PC boot)\n";
    os << "Would inspect:\n";
    os << "  [1] Environment: Running javaw.exe / java.exe processes (PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)\n";
    os << "  [2] Memory: Minecraft PID(s) + dllhost.exe Image/Mapped/Private regions via VirtualQueryEx\n";
    os << "  [3] Injection: Unbacked executable regions, thread start addresses, loaded DLL Authenticode trust\n";
    os << "  [4] Mods & Versions: Auto-detected gameDir\\mods & \\versions, %APPDATA%\\.minecraft\\mods, Feather/Modrinth/Prism/CurseForge\n";
    os << "  [5] Forensics: %APPDATA%\\Microsoft\\Windows\\Recent, %USERPROFILE%\\Downloads, C:\\$Recycle.Bin\\<SID>\\$I*, "
          "C:\\Windows\\Prefetch\\*.pf, BAM/UserAssist/AppCompatCache registry, \\\\.\\C: USN Journal\n";
    os << "  [6] Bypass Evidence: Read-only Prefetch attrs, Event IDs 3079/1102/104, eventlog service state, hosts file\n";
    return os.str();
}

} // namespace star

namespace {

void AttachOrAllocConsole() {
    if (!AttachConsole(ATTACH_PARENT_PROCESS)) {
        AllocConsole();
    }
    FILE* f_out = nullptr;
    FILE* f_err = nullptr;
    freopen_s(&f_out, "CONOUT$", "w", stdout);
    freopen_s(&f_err, "CONOUT$", "w", stderr);
}

star::ScanContext InitScanContext() {
    star::ScanContext ctx;
    ctx.scan_start_utc_sec = star::GetCurrentUnixSeconds();
    ctx.boot_utc_sec = star::GetBootTimeUnixSeconds();
    uint64_t day_ago = (ctx.scan_start_utc_sec > 86400ULL) ? (ctx.scan_start_utc_sec - 86400ULL) : 0ULL;
    ctx.active_cutoff_utc_sec = (ctx.boot_utc_sec > 0) ? (std::min)(day_ago, ctx.boot_utc_sec) : day_ago;
    ctx.is_elevated = star::IsProcessElevated();
    ctx.self_pid = GetCurrentProcessId();
    ctx.username_lower = star::GetCurrentUsernameLower();
    ctx.self_sha256 = star::ComputeFileSha256(star::GetSelfExePath());
    return ctx;
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);

    bool dry_run = false;
    bool elevated_consented = false;
    DWORD selected_pid = 0;
    std::string scan_dir;
    std::string json_out;

    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--dry-run") {
            dry_run = true;
        } else if (a == L"--elevated-consented") {
            elevated_consented = true;
        } else if (a == L"--pid" && i + 1 < argc) {
            selected_pid = static_cast<DWORD>(_wtoi(argv[++i]));
        } else if (a == L"--scan-dir" && i + 1 < argc) {
            scan_dir = star::WideToUtf8(argv[++i]);
        } else if (a == L"--json-out" && i + 1 < argc) {
            json_out = star::WideToUtf8(argv[++i]);
        }
    }
    if (argv) LocalFree(argv);

    star::ScanContext ctx = InitScanContext();
    ctx.dry_run = dry_run;
    ctx.headless_scan_dir = scan_dir;
    ctx.selected_mc_pid = selected_pid;

    if (dry_run) {
        AttachOrAllocConsole();
        std::cout << star::BuildDryRunSummary(ctx) << std::flush;
        return 0;
    }

    if (!scan_dir.empty()) {
        star::ScanReport report;
        report.context = ctx;
        star::RunJarModule(ctx, report);
        star::CorrelateAndFinalize(ctx, report);
        std::string json = star::SerializeReportJson(report);
        if (!json_out.empty()) {
            std::ofstream ofs(star::Utf8ToWide(json_out), std::ios::binary | std::ios::trunc);
            ofs.write(json.data(), static_cast<std::streamsize>(json.size()));
        } else {
            AttachOrAllocConsole();
            std::cout << json << std::flush;
        }
        return 0;
    }

    return star::RunWin32Ui(hInstance, ctx, elevated_consented);
}
