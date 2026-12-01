#include "star/modules.hpp"
#include "star/crypto_sigs.hpp"
#include "star/win_utils.hpp"
#include <windows.h>
#include <tlhelp32.h>
#include <winternl.h>
#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <vector>

namespace star {

namespace {
namespace fs = std::filesystem;

using FnNtQueryInformationProcess = NTSTATUS(NTAPI*)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);
constexpr PROCESSINFOCLASS kProcessCommandLineInformation = static_cast<PROCESSINFOCLASS>(60);

bool ReadRemoteUnicodeString(HANDLE proc, const UNICODE_STRING& us, std::wstring& out) {
    if (us.Length == 0 || !us.Buffer) return false;
    out.resize(us.Length / sizeof(wchar_t));
    SIZE_T read = 0;
    if (!ReadProcessMemory(proc, us.Buffer, out.data(), us.Length, &read) || read == 0) {
        out.clear();
        return false;
    }
    out.resize(read / sizeof(wchar_t));
    return true;
}

bool GetProcessCommandLine(DWORD pid, std::string& out_cmd, std::string& out_exe_path, uint64_t& out_start_sec) {
    out_cmd.clear();
    out_exe_path.clear();
    out_start_sec = 0;

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto fn = ntdll ? reinterpret_cast<FnNtQueryInformationProcess>(GetProcAddress(ntdll, "NtQueryInformationProcess")) : nullptr;

    // Primary path: PROCESS_QUERY_LIMITED_INFORMATION + ProcessCommandLineInformation (handles >32KB command lines)
    UniqueHandle qlim(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (qlim.valid()) {
        FILETIME ct{}, et{}, kt{}, ut{};
        if (GetProcessTimes(qlim.get(), &ct, &et, &kt, &ut)) {
            out_start_sec = FileTimeToUnixSeconds(ct);
        }
        wchar_t exe_buf[MAX_PATH * 2]{};
        DWORD exe_len = MAX_PATH * 2;
        if (QueryFullProcessImageNameW(qlim.get(), 0, exe_buf, &exe_len)) {
            out_exe_path = WideToUtf8(std::wstring(exe_buf, exe_len));
        }

        if (fn) {
            ULONG needed = 4096;
            std::vector<uint8_t> buf(needed);
            NTSTATUS st = fn(qlim.get(), kProcessCommandLineInformation, buf.data(), needed, &needed);
            if ((st == static_cast<NTSTATUS>(0xC0000004L) || st == static_cast<NTSTATUS>(0xC0000023L)) && needed > 0 && needed < 1024 * 1024) {
                buf.resize(needed + 64);
                st = fn(qlim.get(), kProcessCommandLineInformation, buf.data(), static_cast<ULONG>(buf.size()), &needed);
            }
            if (st == 0 && buf.size() >= sizeof(UNICODE_STRING)) {
                const auto* us = reinterpret_cast<const UNICODE_STRING*>(buf.data());
                if (us->Length > 0 && us->Buffer) {
                    out_cmd = WideToUtf8(std::wstring(us->Buffer, us->Length / sizeof(wchar_t)));
                    return true;
                }
            }
        }
    }

    // Fallback path: PEB CommandLine read via PROCESS_QUERY_INFORMATION | PROCESS_VM_READ (full USHORT up to 65534 bytes)
    UniqueHandle proc(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid));
    if (!proc.valid()) return false;

    if (out_start_sec == 0) {
        FILETIME ct{}, et{}, kt{}, ut{};
        if (GetProcessTimes(proc.get(), &ct, &et, &kt, &ut)) {
            out_start_sec = FileTimeToUnixSeconds(ct);
        }
    }
    if (!fn) return false;

    PROCESS_BASIC_INFORMATION pbi{};
    ULONG ret = 0;
    if (fn(proc.get(), ProcessBasicInformation, &pbi, sizeof(pbi), &ret) != 0 || !pbi.PebBaseAddress) {
        return false;
    }

    PEB peb{};
    SIZE_T bytes_read = 0;
    if (!ReadProcessMemory(proc.get(), pbi.PebBaseAddress, &peb, sizeof(peb), &bytes_read) || !peb.ProcessParameters) {
        return false;
    }

    RTL_USER_PROCESS_PARAMETERS params{};
    if (!ReadProcessMemory(proc.get(), peb.ProcessParameters, &params, sizeof(params), &bytes_read)) {
        return false;
    }

    std::wstring wcmd;
    if (!ReadRemoteUnicodeString(proc.get(), params.CommandLine, wcmd)) return false;
    out_cmd = WideToUtf8(wcmd);
    return true;
}

bool GetProcessWorkingDirectory(DWORD pid, std::string& out_cwd) {
    out_cwd.clear();
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto fn = ntdll ? reinterpret_cast<FnNtQueryInformationProcess>(GetProcAddress(ntdll, "NtQueryInformationProcess")) : nullptr;
    if (!fn) return false;

    UniqueHandle proc(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid));
    if (!proc.valid()) return false;

    PROCESS_BASIC_INFORMATION pbi{};
    ULONG ret = 0;
    if (fn(proc.get(), ProcessBasicInformation, &pbi, sizeof(pbi), &ret) != 0 || !pbi.PebBaseAddress) {
        return false;
    }

    PEB peb{};
    SIZE_T bytes_read = 0;
    if (!ReadProcessMemory(proc.get(), pbi.PebBaseAddress, &peb, sizeof(peb), &bytes_read) || !peb.ProcessParameters) {
        return false;
    }

    // x64 RTL_USER_PROCESS_PARAMETERS holds CurrentDirectory.DosPath at offset 0x38.
    uint8_t raw_params[128]{};
    if (!ReadProcessMemory(proc.get(), peb.ProcessParameters, raw_params, sizeof(raw_params), &bytes_read) || bytes_read < 0x48) {
        return false;
    }
    const auto* dos_path = reinterpret_cast<const UNICODE_STRING*>(raw_params + 0x38);
    if (dos_path->Length == 0 || dos_path->Length > 2048 || (dos_path->Length % sizeof(wchar_t)) != 0 || !dos_path->Buffer) {
        return false;
    }

    std::wstring wcwd;
    if (!ReadRemoteUnicodeString(proc.get(), *dos_path, wcwd) || wcwd.empty()) return false;
    while (wcwd.size() > 3 && (wcwd.back() == L'\\' || wcwd.back() == L'/')) {
        wcwd.pop_back();
    }
    out_cwd = WideToUtf8(wcwd);
    return !out_cwd.empty();
}

std::string ReadHeadBytesUtf8(const fs::path& p, size_t max_bytes) {
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs.is_open()) return {};
    std::string buf(max_bytes, '\0');
    ifs.read(buf.data(), static_cast<std::streamsize>(max_bytes));
    buf.resize(static_cast<size_t>(ifs.gcount()));
    return buf;
}

bool IsPlausibleMcUsername(const std::string& s) {
    if (s.empty() || s.size() > 32) return false;
    for (unsigned char c : s) {
        if (std::isalnum(c) || c == '_' || c == '.' || c == '-') continue;
        return false;
    }
    return true;
}

std::string ExtractMmcMinecraftVersion(const fs::path& instance_root) {
    std::error_code ec;
    fs::path mmc = instance_root / L"mmc-pack.json";
    if (!fs::exists(mmc, ec)) return {};
    std::string txt = ReadHeadBytesUtf8(mmc, 64 * 1024);
    if (txt.empty()) return {};

    size_t uid_pos = txt.find("\"net.minecraft\"");
    if (uid_pos == std::string::npos) return {};
    size_t obj_start = txt.rfind('{', uid_pos);
    size_t obj_end = txt.find('}', uid_pos);
    if (obj_start == std::string::npos || obj_end == std::string::npos || obj_end <= obj_start) return {};

    std::string slice = txt.substr(obj_start, obj_end - obj_start);
    size_t vkey = slice.find("\"version\"");
    if (vkey == std::string::npos) return {};
    size_t colon = slice.find(':', vkey + 9);
    if (colon == std::string::npos) return {};
    size_t q1 = slice.find('"', colon + 1);
    if (q1 == std::string::npos) return {};
    size_t q2 = slice.find('"', q1 + 1);
    if (q2 == std::string::npos || q2 <= q1 + 1) return {};
    std::string ver = slice.substr(q1 + 1, q2 - q1 - 1);
    return (ver.size() <= 32) ? ver : std::string();
}

void EnrichFromLatestLog(const fs::path& game_dir, EnvironmentInfo& env) {
    if (env.account_name != "Unknown Account" && !env.mc_version.empty()) return;
    std::error_code ec;
    fs::path log_p = game_dir / L"logs" / L"latest.log";
    if (!fs::exists(log_p, ec)) return;
    std::string head = ReadHeadBytesUtf8(log_p, 16 * 1024);
    if (head.empty()) return;

    auto extract_token_after = [&](const char* marker) -> std::string {
        size_t pos = head.find(marker);
        if (pos == std::string::npos) return {};
        pos += std::strlen(marker);
        while (pos < head.size() && (head[pos] == ' ' || head[pos] == '\t')) ++pos;
        size_t end = pos;
        while (end < head.size() && head[end] != '\r' && head[end] != '\n' &&
               head[end] != ' ' && head[end] != '\t' && head[end] != ')' && head[end] != ',') {
            ++end;
        }
        return (end > pos) ? head.substr(pos, end - pos) : std::string();
    };

    if (env.account_name == "Unknown Account") {
        std::string user = extract_token_after("Setting user: ");
        if (IsPlausibleMcUsername(user)) env.account_name = user;
    }
    if (env.mc_version.empty()) {
        std::string ver = extract_token_after("Loading Minecraft ");
        if (ver.empty()) ver = extract_token_after("Minecraft Version: ");
        if (!ver.empty() && ver.size() <= 32) env.mc_version = ver;
    }
}

std::vector<std::string> SplitArgs(const std::string& cmd) {
    std::vector<std::string> args;
    std::string cur;
    bool in_quote = false;
    for (char c : cmd) {
        if (c == '"') {
            in_quote = !in_quote;
        } else if (!in_quote && (c == ' ' || c == '\t')) {
            if (!cur.empty()) {
                args.push_back(cur);
                cur.clear();
            }
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) args.push_back(cur);
    return args;
}

std::string DetectLauncher(const std::string& cmd_lower, const std::string& game_dir_lower, const std::string& exe_lower) {
    auto has_dir = [&](const char* needle) {
        return game_dir_lower.find(needle) != std::string::npos ||
               exe_lower.find(needle) != std::string::npos;
    };
    // Check gameDir and executable path FIRST so mod jars on classpath never misidentify launcher
    if (has_dir("\\.dawn\\") || has_dir("/dawn/")) return "Dawn Client";
    if (has_dir("\\.feather\\") || has_dir("/feather/")) return "Feather Client";
    if (has_dir("\\oneclient\\") || has_dir("/oneclient/")) return "OneClient";
    if (has_dir("\\modrinthapp\\") || has_dir("/modrinthapp/")) return "Modrinth App";
    if (has_dir("\\.lunarclient\\") || has_dir("/.lunarclient/")) return "Lunar Client";
    if (has_dir("\\badlion") || has_dir("/badlion")) return "Badlion Client";
    if (has_dir("\\prismlauncher\\") || has_dir("/prismlauncher/")) return "Prism Launcher";
    if (has_dir("\\multimc\\") || has_dir("/multimc/")) return "MultiMC";
    if (has_dir("\\curseforge\\") || has_dir("/curseforge/")) return "CurseForge";
    if (has_dir("\\atlauncher\\") || has_dir("/atlauncher/")) return "ATLauncher";
    if (has_dir("\\sklauncher\\") || has_dir("/sklauncher/")) return "SKlauncher";
    if (has_dir("\\technic\\") || has_dir("/technic/")) return "Technic";
    if (has_dir("\\gdlauncher\\") || has_dir("/gdlauncher/")) return "GDLauncher";

    // Fallback to command-line tokens (launcher brand properties / paths beat loader names,
    // otherwise every Prism + Fabric launch would be labelled "Fabric (Vanilla Launcher)").
    if (cmd_lower.find("modrinth") != std::string::npos) return "Modrinth App";
    if (cmd_lower.find("oneclient") != std::string::npos) return "OneClient";
    if (cmd_lower.find("lunar") != std::string::npos) return "Lunar Client";
    if (cmd_lower.find("badlion") != std::string::npos) return "Badlion Client";
    if (cmd_lower.find("prismlauncher") != std::string::npos) return "Prism Launcher";
    if (cmd_lower.find("multimc") != std::string::npos) return "MultiMC";
    if (cmd_lower.find("sklauncher") != std::string::npos) return "SKlauncher";
    if (cmd_lower.find("curseforge") != std::string::npos) return "CurseForge";
    if (cmd_lower.find("atlauncher") != std::string::npos) return "ATLauncher";
    if (cmd_lower.find("gdlauncher") != std::string::npos) return "GDLauncher";
    if (cmd_lower.find("technic") != std::string::npos) return "Technic";
    if (cmd_lower.find("fabric") != std::string::npos) return "Fabric (Vanilla Launcher)";
    if (cmd_lower.find("neoforge") != std::string::npos) return "NeoForge";
    if (cmd_lower.find("forge") != std::string::npos) return "Forge";
    return "Vanilla Launcher";
}

bool IsAllowlistedAgent(const std::string& agent_arg, const DecryptedMetadata& meta) {
    std::string lower = ToLowerAscii(agent_arg);
    if (lower.find("feather") != std::string::npos ||
        lower.find("dawn") != std::string::npos ||
        lower.find("lunar") != std::string::npos ||
        lower.find("badlion") != std::string::npos ||
        lower.find("modrinth") != std::string::npos ||
        lower.find("jetbrains") != std::string::npos ||
        lower.find("jdwp") != std::string::npos) {
        return true;
    }
    size_t colon = agent_arg.find(':');
    if (colon != std::string::npos) {
        std::string path_part = agent_arg.substr(colon + 1);
        size_t eq = path_part.find('=');
        if (eq != std::string::npos) path_part = path_part.substr(0, eq);
        std::wstring wp = Utf8ToWide(path_part);
        std::string signer;
        if (VerifyAuthenticodeSigner(wp, signer)) {
            std::string sl = ToLowerAscii(signer);
            for (const auto& allowed : meta.allowlist_signers) {
                if (sl.find(ToLowerAscii(allowed)) != std::string::npos) return true;
            }
        }
    }
    return false;
}

} // namespace

bool IsMinecraftClientCommandLine(const std::string& cmd_lower) {
    std::string norm = ToLowerAscii(cmd_lower);
    // Dedicated servers and other JVM processes routinely carry "minecraft" tokens
    // (e.g. Paper sets -Dminecraft.api.*), so a bare "minecraft" match is not enough.
    static const char* kServerMarkers[] = {
        "net.minecraft.server", "org.bukkit", "craftbukkit", "paperclip",
        " nogui", "--nogui", "forgeserver", "neoforgeserver", "fabricserverlauncher",
        "net.minecraftforge.server"
    };
    for (const char* m : kServerMarkers) {
        if (norm.find(m) != std::string::npos) return false;
    }

    // Genuine client launches: launcher-provided game arguments or a client main class.
    static const char* kClientMarkers[] = {
        "--gamedir", "--assetindex", "--username", "--uuid",
        "net.minecraft.client", "knotclient",
        "net.minecraft.launchwrapper.launch",
        "forgeclient", "fabricclient", "neoforgeclient", "quiltclient",
        "org.prismlauncher.entrypoint", "org.multimc.entrypoint",
        "org.polymc.entrypoint", "newlaunch.jar"
    };
    for (const char* m : kClientMarkers) {
        if (norm.find(m) != std::string::npos) return true;
    }
    return false;
}

std::vector<EnvironmentInfo> DiscoverMinecraftInstances(const ScanContext& ctx, std::vector<std::string>* out_notes,
                                                        int* out_ignored_java) {
    std::vector<EnvironmentInfo> found;
    if (ctx.is_elevated) EnableDebugPrivilege();

    UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap.valid()) {
        if (out_notes) out_notes->push_back("Environment: CreateToolhelp32Snapshot failed.");
        return found;
    }

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (!Process32FirstW(snap.get(), &pe)) return found;

    uint64_t now_sec = GetCurrentUnixSeconds();
    int ignored_java = 0;

    do {
        std::string exe_lower = ToLowerAscii(WideToUtf8(pe.szExeFile));
        if (exe_lower != "javaw.exe" && exe_lower != "java.exe") continue;

        std::string cmd, exe_path;
        uint64_t start_sec = 0;
        if (!GetProcessCommandLine(pe.th32ProcessID, cmd, exe_path, start_sec)) {
            if (out_notes) {
                out_notes->push_back("Java PID " + std::to_string(pe.th32ProcessID) + " (" + exe_lower + ") could not be queried (access denied).");
            }
            continue;
        }

        std::string cmd_lower = ToLowerAscii(cmd);
        if (!IsMinecraftClientCommandLine(cmd_lower)) {
            ++ignored_java;
            continue;
        }

        EnvironmentInfo env;
        env.mc_pid = pe.th32ProcessID;
        env.mc_start_utc_sec = start_sec;
        env.start_time_str = FormatLocalTime(start_sec) + " (" + FormatUptimeDuration(start_sec, now_sec) + ")";

        auto args = SplitArgs(cmd);
        std::string lib_path;
        for (size_t i = 0; i < args.size(); ++i) {
            const std::string& a = args[i];
            std::string a_low = ToLowerAscii(a);
            auto take_kv = [&](const char* key_lower, std::string& out) -> bool {
                std::string pref = std::string(key_lower) + "=";
                if (out.empty() && a_low.rfind(pref, 0) == 0) {
                    out = a.substr(pref.size());
                    return true;
                }
                return false;
            };
            if (a_low == "--username" && i + 1 < args.size()) {
                env.account_name = args[++i];
            } else if (take_kv("--username", env.account_name)) {
            } else if (a_low == "--version" && i + 1 < args.size()) {
                env.mc_version = args[++i];
            } else if (take_kv("--version", env.mc_version)) {
            } else if (a_low == "--assetindex" && i + 1 < args.size() && env.mc_version.empty()) {
                env.mc_version = args[++i];
            } else if (take_kv("--assetindex", env.mc_version)) {
            } else if (a_low == "--gamedir" && i + 1 < args.size()) {
                env.game_dir = args[++i];
            } else if (take_kv("--gamedir", env.game_dir)) {
            } else if (take_kv("-djava.library.path", lib_path)) {
            } else if (!a.empty() && a[0] == '-') {
                bool always_keep = (a_low.rfind("-javaagent:", 0) == 0 ||
                                    a_low.rfind("-agentpath:", 0) == 0 ||
                                    a_low.rfind("-agentlib:", 0) == 0 ||
                                    a_low.rfind("-dfabric.addmods=", 0) == 0);
                if (always_keep || env.jvm_args.size() < 48) {
                    env.jvm_args.push_back(a);
                }
            }
        }

        if (env.account_name.empty()) env.account_name = "Unknown Account";
        if (env.game_dir.empty()) {
            std::string cwd;
            std::error_code ec;
            if (GetProcessWorkingDirectory(pe.th32ProcessID, cwd)) {
                fs::path cp = fs::path(Utf8ToWide(cwd));
                std::string cwd_low = ToLowerAscii(cwd);
                std::string leaf_low = ToLowerAscii(WideToUtf8(cp.filename().wstring()));
                bool looks_like_game_dir =
                    fs::exists(cp / L"mods", ec) ||
                    fs::exists(cp / L"logs", ec) ||
                    fs::exists(cp / L"options.txt", ec) ||
                    leaf_low == ".minecraft" || leaf_low == "minecraft" ||
                    cwd_low.find("prismlauncher") != std::string::npos ||
                    cwd_low.find("multimc") != std::string::npos ||
                    cwd_low.find("polymc") != std::string::npos ||
                    cwd_low.find("\\instances\\") != std::string::npos;
                if (fs::exists(cp, ec) && looks_like_game_dir) {
                    env.game_dir = cwd;
                }
            }
            if (env.game_dir.empty() && !lib_path.empty()) {
                fs::path lp_parent = fs::path(Utf8ToWide(lib_path)).parent_path();
                if (!lp_parent.empty()) {
                    fs::path cand1 = lp_parent / L".minecraft";
                    fs::path cand2 = lp_parent / L"minecraft";
                    if (fs::exists(cand1, ec)) env.game_dir = WideToUtf8(cand1.wstring());
                    else if (fs::exists(cand2, ec)) env.game_dir = WideToUtf8(cand2.wstring());
                }
            }
            if (env.game_dir.empty()) {
                std::string appdata_mc = ExpandEnvVarsUtf8(L"%APPDATA%\\.minecraft");
                if (!appdata_mc.empty()) env.game_dir = appdata_mc;
            }
        }

        if (!env.game_dir.empty()) {
            std::error_code ec;
            fs::path gd = fs::path(Utf8ToWide(env.game_dir));
            fs::path mp = gd / L"mods";
            fs::path vp = gd / L"versions";
            if (fs::exists(mp, ec)) env.mods_dir = WideToUtf8(mp.wstring());
            if (fs::exists(vp, ec)) env.versions_dir = WideToUtf8(vp.wstring());
            if (env.mc_version.empty()) {
                env.mc_version = ExtractMmcMinecraftVersion(gd.parent_path());
            }
            EnrichFromLatestLog(gd, env);
        }

        env.launcher = DetectLauncher(cmd_lower, ToLowerAscii(env.game_dir), ToLowerAscii(exe_path));
        found.push_back(std::move(env));
    } while (Process32NextW(snap.get(), &pe));

    if (out_notes && ignored_java > 0) {
        out_notes->push_back("Environment: ignored " + std::to_string(ignored_java) +
            " Java process(es) that are dedicated servers, launchers, or unrelated tools (not Minecraft clients).");
    }
    if (out_ignored_java) *out_ignored_java = ignored_java;
    return found;
}

void RunEnvironmentModule(ScanContext& ctx, ScanReport& report) {
    std::vector<std::string> notes;
    auto all = DiscoverMinecraftInstances(ctx, &notes);
    for (const auto& n : notes) report.notes.push_back(n);

    if (ctx.selected_mc_pid != 0) {
        ctx.mc_instances.clear();
        for (const auto& inst : all) {
            if (inst.mc_pid == ctx.selected_mc_pid) {
                ctx.mc_instances.push_back(inst);
                break;
            }
        }
        if (ctx.mc_instances.empty() && !all.empty()) {
            report.notes.push_back("Selected Minecraft PID " + std::to_string(ctx.selected_mc_pid) + " closed before scan; falling back to open instance.");
            ctx.mc_instances.push_back(all.front());
        }
    } else {
        ctx.mc_instances = std::move(all);
    }

    DecryptedMetadata meta = LoadMetadataAllowlists();

    for (const auto& env : ctx.mc_instances) {
        for (const auto& a : env.jvm_args) {
            std::string al = ToLowerAscii(a);
            if (al.rfind("-javaagent:", 0) == 0 || al.rfind("-agentpath:", 0) == 0 || al.rfind("-agentlib:", 0) == 0) {
                if (!IsAllowlistedAgent(a, meta)) {
                    Finding f;
                    f.module = "Environment";
                    f.signature_id = "env_unknown_javaagent";
                    f.name = "Unknown JVM Agent Flag";
                    f.severity = Severity::Suspicious;
                    f.confidence = 75;
                    f.evidence = "PID " + std::to_string(env.mc_pid) + " (" + env.account_name + ") launched with non-allowlisted agent: " + a;
                    f.timestamp = FormatLocalIso(env.mc_start_utc_sec ? env.mc_start_utc_sec : ctx.scan_start_utc_sec);
                    f.timestamp_unix = env.mc_start_utc_sec;
                    report.findings.push_back(std::move(f));
                }
            }
        }

        Finding info_f;
        info_f.module = "Environment";
        info_f.signature_id = "env_mc_instance";
        info_f.name = "Scanned Minecraft Instance: " + env.account_name + " (" + env.launcher + ")";
        info_f.severity = Severity::Info;
        info_f.confidence = 100;
        info_f.evidence = "PID " + std::to_string(env.mc_pid) +
            " | Account: " + env.account_name +
            " | Launcher: " + env.launcher +
            " | Version: " + (env.mc_version.empty() ? "unknown" : env.mc_version) +
            " | Started: " + env.start_time_str +
            (env.mods_dir.empty() ? "" : (" | Mods Folder: " + env.mods_dir));
        info_f.timestamp = FormatLocalIso(env.mc_start_utc_sec ? env.mc_start_utc_sec : ctx.scan_start_utc_sec);
        report.findings.push_back(std::move(info_f));
    }

    if (ctx.mc_instances.empty()) {
        report.notes.push_back("No running Minecraft Java instance detected; memory, injection, and active mod-folder checks skipped.");
    }
}

} // namespace star
