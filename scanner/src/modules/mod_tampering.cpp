#include "star/modules.hpp"
#include "star/win_utils.hpp"
#include <windows.h>
#include <winevt.h>
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>
#include <string>
#include <vector>
#include <ctime>

namespace star {

namespace {
namespace fs = std::filesystem;

struct UniqueEvtHandle {
    EVT_HANDLE h = nullptr;
    ~UniqueEvtHandle() { if (h) EvtClose(h); }
};

void CheckReadOnlyPrefetch(const ScanContext& ctx, ScanReport& report) {
    std::wstring pf_dir = L"C:\\Windows\\Prefetch";
    std::error_code ec;
    if (!fs::exists(pf_dir, ec) || !fs::is_directory(pf_dir, ec)) return;

    std::vector<std::string> ro_files;
    for (const auto& entry : fs::directory_iterator(pf_dir, fs::directory_options::skip_permission_denied, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        DWORD attrs = GetFileAttributesW(entry.path().wstring().c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY)) {
            ro_files.push_back(WideToUtf8(entry.path().filename().wstring()));
            if (ro_files.size() >= 10) break;
        }
    }
    if (!ro_files.empty()) {
        Finding f;
        f.module = "BypassDetection";
        f.signature_id = "tamper_readonly_prefetch";
        f.name = "Read-Only Prefetch File(s)";
        f.severity = Severity::Suspicious;
        f.category = FindingCategory::TamperingEvidence;
        f.confidence = 75;
        std::string list;
        for (size_t i = 0; i < ro_files.size(); ++i) {
            if (i > 0) list += ", ";
            list += ro_files[i];
        }
        f.evidence = "Read-only attribute set in C:\\Windows\\Prefetch: " + list + " (evidence only; no auto-verdict).";
        f.timestamp = FormatLocalIso(ctx.scan_start_utc_sec);
        report.findings.push_back(std::move(f));
    }
}

uint64_t ParseIsoUtcToUnix(const std::string& iso) {
    // Format: YYYY-MM-DDTHH:MM:SS...
    if (iso.size() < 19) return 0;
    std::tm tm_utc{};
    if (std::sscanf(iso.c_str(), "%d-%d-%dT%d:%d:%d",
            &tm_utc.tm_year, &tm_utc.tm_mon, &tm_utc.tm_mday,
            &tm_utc.tm_hour, &tm_utc.tm_min, &tm_utc.tm_sec) != 6) {
        return 0;
    }
    tm_utc.tm_year -= 1900;
    tm_utc.tm_mon -= 1;
    time_t t = _mkgmtime(&tm_utc);
    return (t > 0) ? static_cast<uint64_t>(t) : 0;
}

void QueryEventId(
    const wchar_t* channel,
    const wchar_t* xpath,
    const std::string& sig_id,
    const std::string& title,
    const ScanContext& ctx,
    ScanReport& report) {
    UniqueEvtHandle query;
    query.h = EvtQuery(nullptr, channel, xpath, EvtQueryChannelPath | EvtQueryReverseDirection);
    if (!query.h) return;

    EVT_HANDLE events[5]{};
    DWORD returned = 0;
    if (!EvtNext(query.h, 5, events, 500, 0, &returned) || returned == 0) return;

    for (DWORD i = 0; i < returned; ++i) {
        if (i == 0) {
            DWORD buf_used = 0, prop_count = 0;
            EvtRender(nullptr, events[i], EvtRenderEventXml, 0, nullptr, &buf_used, &prop_count);
            std::string ts_str = FormatLocalIso(ctx.scan_start_utc_sec);
            uint64_t ts_unix = 0;
            if (buf_used > 0 && buf_used < 65536) {
                std::wstring xml(buf_used / sizeof(wchar_t), L'\0');
                if (EvtRender(nullptr, events[i], EvtRenderEventXml, buf_used, xml.data(), &buf_used, &prop_count)) {
                    std::string x8 = WideToUtf8(xml);
                    auto pos = x8.find("SystemTime='");
                    if (pos != std::string::npos) {
                        pos += 12;
                        auto end = x8.find('\'', pos);
                        if (end != std::string::npos) {
                            ts_unix = ParseIsoUtcToUnix(x8.substr(pos, end - pos));
                            if (ts_unix > 0) ts_str = FormatLocalIso(ts_unix);
                        }
                    }
                }
            }
            Finding f;
            f.module = "BypassDetection";
            f.signature_id = sig_id;
            f.name = title;
            f.severity = Severity::Suspicious;
            f.category = FindingCategory::TamperingEvidence;
            f.confidence = 75;
            f.evidence = "Windows Event Log matched (" + WideToUtf8(channel) + " " + WideToUtf8(xpath) + ") [" + std::to_string(returned) + "+ event(s), evidence only].";
            f.timestamp = ts_str;
            f.timestamp_unix = ts_unix;
            report.findings.push_back(std::move(f));
        }
        EvtClose(events[i]);
    }
}

void CheckEventLogService(const ScanContext& ctx, ScanReport& report) {
    UniqueScHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm.valid()) return;
    UniqueScHandle svc(OpenServiceW(scm.get(), L"eventlog", SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG));
    if (!svc.valid()) return;

    SERVICE_STATUS_PROCESS ssp{};
    DWORD needed = 0;
    if (QueryServiceStatusEx(svc.get(), SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed)) {
        if (ssp.dwCurrentState != SERVICE_RUNNING) {
            Finding f;
            f.module = "BypassDetection";
            f.signature_id = "tamper_eventlog_stopped";
            f.name = "Windows Event Log Service Not Running";
            f.severity = Severity::Suspicious;
            f.category = FindingCategory::TamperingEvidence;
            f.confidence = 80;
            f.evidence = "Service 'eventlog' current state = " + std::to_string(ssp.dwCurrentState) + " (evidence only; no auto-verdict).";
            f.timestamp = FormatLocalIso(ctx.scan_start_utc_sec);
            report.findings.push_back(std::move(f));
        }
    }
}

void CheckHostsFile(const ScanContext& ctx, ScanReport& report) {
    std::ifstream ifs("C:\\Windows\\System32\\drivers\\etc\\hosts");
    if (!ifs.is_open()) return;

    static const char* kBlockedDomains[] = {
        "star-scanner", "starscanner", "raw.githubusercontent.com"
    };
    std::string line;
    std::vector<std::string> hits;
    while (std::getline(ifs, line)) {
        auto hash = line.find('#');
        if (hash != std::string::npos) line = line.substr(0, hash);
        std::string low = ToLowerAscii(TrimAscii(line));
        if (low.empty()) continue;
        for (const char* d : kBlockedDomains) {
            if (low.find(d) != std::string::npos) {
                hits.push_back(TrimAscii(line));
                break;
            }
        }
    }
    if (!hits.empty()) {
        Finding f;
        f.module = "BypassDetection";
        f.signature_id = "tamper_hosts_blocker";
        f.name = "Hosts File Blocking Screenshare Domain(s)";
        f.severity = Severity::Suspicious;
        f.category = FindingCategory::TamperingEvidence;
        f.confidence = 85;
        std::string ev = "C:\\Windows\\System32\\drivers\\etc\\hosts contains screenshare-domain entries: ";
        for (size_t i = 0; i < hits.size() && i < 5; ++i) {
            if (i > 0) ev += " | ";
            ev += hits[i];
        }
        ev += " (evidence only; no auto-verdict).";
        f.evidence = ev;
        f.timestamp = FormatLocalIso(ctx.scan_start_utc_sec);
        report.findings.push_back(std::move(f));
    }
}

std::string DecodeCmdHex(const char* hex) {
    std::string out;
    for (size_t i = 0; hex[i] && hex[i + 1]; i += 2) {
        auto nib = [](char c) -> uint8_t {
            return (c >= '0' && c <= '9') ? static_cast<uint8_t>(c - '0') : static_cast<uint8_t>(c - 'a' + 10);
        };
        out.push_back(static_cast<char>((nib(hex[i]) << 4) | nib(hex[i + 1])));
    }
    return out;
}

std::string NormalizeCmdSpace(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    bool prev_sp = true;
    for (unsigned char c : raw) {
        if (c == '\r' || c == '\n' || c == '\t' || c == ' ') {
            if (!prev_sp) {
                out.push_back(' ');
                prev_sp = true;
            }
        } else if (c >= 0x20) {
            out.push_back(static_cast<char>(c));
            prev_sp = false;
        }
    }
    if (!out.empty() && out.back() == ' ') out.pop_back();
    return out;
}

std::string UnescapeXmlSimple(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    for (size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '&') {
            if (in.compare(i, 5, "&amp;") == 0) { out.push_back('&'); i += 4; continue; }
            if (in.compare(i, 4, "&lt;") == 0) { out.push_back('<'); i += 3; continue; }
            if (in.compare(i, 4, "&gt;") == 0) { out.push_back('>'); i += 3; continue; }
            if (in.compare(i, 6, "&quot;") == 0) { out.push_back('"'); i += 5; continue; }
            if (in.compare(i, 6, "&apos;") == 0) { out.push_back('\''); i += 5; continue; }
        }
        out.push_back(in[i]);
    }
    return out;
}

bool ClassifySuspiciousCommand(
    const std::string& norm_cmd,
    std::string& out_sig_id,
    std::string& out_title,
    Severity& out_sev,
    int& out_conf) {
    if (norm_cmd.size() < 4) return false;
    std::string low = ToLowerAscii(norm_cmd);

    if (low.find("starscanner") != std::string::npos ||
        low.find("star-scanner/star-scanner") != std::string::npos ||
        low.find("$payloadgzb64") != std::string::npos) {
        return false;
    }

    auto has = [&](const char* needle) -> bool {
        return low.find(needle) != std::string::npos;
    };

    if (has("fsutil") && has("usn") && has("deletejournal")) {
        out_sig_id = "cmd_usn_clear";
        out_title = "Bypass Command Executed: USN Journal Deletion";
        out_sev = Severity::Detected;
        out_conf = 92;
        return true;
    }
    if ((has("wevtutil") && (has(" cl ") || has("clear-log"))) || has("clear-eventlog")) {
        out_sig_id = "cmd_evtx_clear";
        out_title = "Bypass Command Executed: Windows Event Log Clear";
        out_sev = Severity::Detected;
        out_conf = 92;
        return true;
    }
    if (has("vssadmin") && has("delete") && has("shadows")) {
        out_sig_id = "cmd_vss_clear";
        out_title = "Bypass Command Executed: Shadow Copy Deletion";
        out_sev = Severity::Detected;
        out_conf = 90;
        return true;
    }
    if ((has("remove-item") || has("del ") || has("rm ") || has("erase ") || has("rmdir ")) &&
        (has("prefetch") || has("consolehost_history") || has("amcache") ||
         has("userassist") || has("appcompatcache") || has("$recycle.bin"))) {
        out_sig_id = "cmd_forensic_wipe";
        out_title = "Bypass Command Executed: Forensic Trace Deletion";
        out_sev = Severity::Detected;
        out_conf = 92;
        return true;
    }
    if (has("reg delete") &&
        (has("bam") || has("userassist") || has("appcompatcache") ||
         has("runmru") || has("typedpaths") || has("muicache"))) {
        out_sig_id = "cmd_reg_wipe";
        out_title = "Bypass Command Executed: Registry Execution History Wipe";
        out_sev = Severity::Detected;
        out_conf = 92;
        return true;
    }
    bool stop_verb = has("sc stop") || has("net stop") || has("stop-service") ||
                     (has("sc config") && has("disabled"));
    if (stop_verb &&
        (has("eventlog") || has("sysmain") || has("diagtrack") ||
         has("dps") || has("pcasvc") || has("bam") || has("windefend"))) {
        out_sig_id = "cmd_service_stop";
        out_title = "Bypass Command Executed: Forensic / Logging Service Disabled";
        out_sev = Severity::Detected;
        out_conf = 90;
        return true;
    }
    if ((has("set-mppreference") || has("add-mppreference")) &&
        (has("disable") || has("exclusion"))) {
        out_sig_id = "cmd_defender_tamper";
        out_title = "Bypass Command Executed: Windows Defender Tampering";
        out_sev = Severity::Detected;
        out_conf = 88;
        return true;
    }
    if (has("attrib") && has("+r") && has("prefetch")) {
        out_sig_id = "cmd_prefetch_ro";
        out_title = "Bypass Command Executed: Prefetch Set Read-Only";
        out_sev = Severity::Detected;
        out_conf = 90;
        return true;
    }
    if (has("set-date ") ||
        ((has(".creationtime") || has(".lastwritetime")) && has("="))) {
        out_sig_id = "cmd_timestomp";
        out_title = "Bypass Command Executed: Clock / File Timestomp";
        out_sev = Severity::Detected;
        out_conf = 88;
        return true;
    }
    if (has("cipher /w") || has("sdelete")) {
        out_sig_id = "cmd_secure_wipe";
        out_title = "Bypass Command Executed: Free-Space Secure Wipe";
        out_sev = Severity::Detected;
        out_conf = 90;
        return true;
    }

    // Suspicious commands (lower severity than direct forensic wipe)
    bool has_web_fetch = has("irm ") || has("iwr ") || has("invoke-webrequest") ||
                         has("invoke-restmethod") || has("downloadstring") || has("curl ");
    bool has_exec_pipe = has("| iex") || has("|iex") || has("invoke-expression");
    if (has_web_fetch && has_exec_pipe) {
        if (!has("winget") && !has("chocolatey") && !has("scoop.sh") && !has("rustup") &&
            !has("get.pnpm.io") && !has("ohmyposh") && !has("pyenv") && !has("get.docker") && !has("brew.sh")) {
            out_sig_id = "cmd_remote_iex";
            out_title = "Suspicious Remote PowerShell Execution (irm/iex)";
            out_sev = Severity::Suspicious;
            out_conf = 80;
            return true;
        }
    }
    if ((has("powershell") || has("pwsh")) &&
        (has(" -enc ") || has(" -encodedcommand ") ||
         ((has("-w hidden") || has("-windowstyle hidden")) &&
          (has("-ep bypass") || has("-executionpolicy bypass"))))) {
        out_sig_id = "cmd_encoded_ps";
        out_title = "Suspicious Encoded / Hidden PowerShell Command";
        out_sev = Severity::Suspicious;
        out_conf = 82;
        return true;
    }

    static const char* kToolHex[] = {
        "696e6a6563746f72",         // injector
        "6175746f636c69636b6572", // autoclicker
        "646f6f6d73646179",         // doomsday
        "736c696e6b79",             // slinky
        "647269706c697465",         // driplite
        "6a6e6174697665686f6f6b"    // jnativehook
    };
    for (const char* h : kToolHex) {
        if (low.find(DecodeCmdHex(h)) != std::string::npos) {
            out_sig_id = "cmd_suspicious_tool";
            out_title = "Suspicious Tool Referenced in Recent Command";
            out_sev = Severity::Suspicious;
            out_conf = 80;
            return true;
        }
    }
    return false;
}

void CheckRecentSuspiciousCommands(const ScanContext& ctx, ScanReport& report) {
    uint64_t now_sec = ctx.scan_start_utc_sec ? ctx.scan_start_utc_sec : GetCurrentUnixSeconds();
    uint64_t cutoff_1h = (now_sec > 3600ULL) ? (now_sec - 3600ULL) : 0ULL;

    std::set<std::string> seen_cmds;
    int emitted = 0;

    auto try_emit_cmd = [&](const std::string& raw_line, uint64_t ts_sec, const std::string& source) {
        if (emitted >= 15) return;
        std::string norm = NormalizeCmdSpace(raw_line);
        std::string sig_id, title;
        Severity sev = Severity::Suspicious;
        int conf = 78;
        if (!ClassifySuspiciousCommand(norm, sig_id, title, sev, conf)) return;

        std::string key = sig_id + "|" + ToLowerAscii(norm.substr(0, 120));
        if (!seen_cmds.insert(key).second) return;
        ++emitted;

        std::string snippet = norm;
        if (snippet.size() > 220) snippet = snippet.substr(0, 217) + "...";

        Finding f;
        f.module = "BypassDetection";
        f.signature_id = sig_id;
        f.name = title;
        f.severity = sev;
        f.category = FindingCategory::General;
        f.confidence = conf;
        f.timestamp_unix = ts_sec ? ts_sec : now_sec;
        f.timestamp = FormatLocalIso(f.timestamp_unix);
        f.evidence = source + " | Command: " + RedactPath(snippet, ctx.username_lower);
        report.findings.push_back(std::move(f));
    };

    // 1) PowerShell Operational Event ID 4104 (strictly past 1 hour)
    {
        UniqueEvtHandle query;
        query.h = EvtQuery(
            nullptr,
            L"Microsoft-Windows-PowerShell/Operational",
            L"*[System[(EventID=4104) and TimeCreated[timediff(@SystemTime) <= 3600000]]]",
            EvtQueryChannelPath | EvtQueryReverseDirection);
        if (query.h) {
            EVT_HANDLE events[20]{};
            DWORD returned = 0;
            while (emitted < 15 && EvtNext(query.h, 20, events, 500, 0, &returned) && returned > 0) {
                for (DWORD i = 0; i < returned; ++i) {
                    if (emitted < 15) {
                        DWORD buf_used = 0, prop_count = 0;
                        EvtRender(nullptr, events[i], EvtRenderEventXml, 0, nullptr, &buf_used, &prop_count);
                        if (buf_used > 0 && buf_used < 131072) {
                            std::wstring xml(buf_used / sizeof(wchar_t), L'\0');
                            if (EvtRender(nullptr, events[i], EvtRenderEventXml, buf_used, xml.data(), &buf_used, &prop_count)) {
                                std::string x8 = WideToUtf8(xml);
                                uint64_t ev_ts = now_sec;
                                auto tpos = x8.find("SystemTime='");
                                if (tpos != std::string::npos) {
                                    tpos += 12;
                                    auto tend = x8.find('\'', tpos);
                                    if (tend != std::string::npos) {
                                        uint64_t parsed = ParseIsoUtcToUnix(x8.substr(tpos, tend - tpos));
                                        if (parsed > 0) ev_ts = parsed;
                                    }
                                }
                                size_t spos = x8.find("Name='ScriptBlockText'>");
                                size_t slen = 23;
                                if (spos == std::string::npos) {
                                    spos = x8.find("Name=\"ScriptBlockText\">");
                                }
                                if (spos != std::string::npos) {
                                    spos += slen;
                                    size_t send = x8.find("</Data>", spos);
                                    if (send != std::string::npos) {
                                        std::string script = UnescapeXmlSimple(x8.substr(spos, send - spos));
                                        std::istringstream iss(script);
                                        std::string line;
                                        while (std::getline(iss, line) && emitted < 15) {
                                            try_emit_cmd(line, ev_ts, "PowerShell Event 4104 (past 1h)");
                                        }
                                    }
                                }
                            }
                        }
                    }
                    EvtClose(events[i]);
                }
            }
        }
    }

    // 2) PSReadLine ConsoleHost_history.txt (only if modified in the past 1 hour)
    {
        std::wstring hist_w = Utf8ToWide(ExpandEnvVarsUtf8(L"%APPDATA%\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt"));
        WIN32_FILE_ATTRIBUTE_DATA fad{};
        if (!hist_w.empty() && GetFileAttributesExW(hist_w.c_str(), GetFileExInfoStandard, &fad)) {
            uint64_t mtime = FileTimeToUnixSeconds(fad.ftLastWriteTime);
            if (mtime >= cutoff_1h) {
                std::ifstream hfs(hist_w);
                if (hfs.is_open()) {
                    std::vector<std::string> lines;
                    std::string line;
                    while (std::getline(hfs, line)) {
                        if (!line.empty()) lines.push_back(line);
                    }
                    size_t start = (lines.size() > 80) ? (lines.size() - 80) : 0;
                    for (size_t i = lines.size(); i > start && emitted < 15; --i) {
                        try_emit_cmd(lines[i - 1], mtime, "PowerShell History (modified past 1h)");
                    }
                }
            }
        }
    }

    // 3) Win+R RunMRU (only if key modified in the past 1 hour)
    {
        UniqueHKey rk;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU", 0, KEY_READ, rk.put()) == ERROR_SUCCESS) {
            FILETIME ft_write{};
            if (RegQueryInfoKeyW(rk.get(), nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &ft_write) == ERROR_SUCCESS) {
                uint64_t ktime = FileTimeToUnixSeconds(ft_write);
                if (ktime >= cutoff_1h) {
                    wchar_t mru_list[64]{};
                    DWORD mru_bytes = sizeof(mru_list);
                    if (RegQueryValueExW(rk.get(), L"MRUList", nullptr, nullptr, reinterpret_cast<LPBYTE>(mru_list), &mru_bytes) == ERROR_SUCCESS) {
                        std::wstring order(mru_list);
                        size_t limit = (std::min)(order.size(), size_t{10});
                        for (size_t i = 0; i < limit && emitted < 15; ++i) {
                            wchar_t vname[2] = { order[i], L'\0' };
                            wchar_t val[512]{};
                            DWORD vbytes = sizeof(val);
                            if (RegQueryValueExW(rk.get(), vname, nullptr, nullptr, reinterpret_cast<LPBYTE>(val), &vbytes) == ERROR_SUCCESS) {
                                std::string cmd = WideToUtf8(val);
                                auto slash1 = cmd.rfind("\\1");
                                if (slash1 != std::string::npos && slash1 + 2 == cmd.size()) {
                                    cmd.resize(slash1);
                                }
                                try_emit_cmd(cmd, ktime, "Win+R RunMRU (past 1h)");
                            }
                        }
                    }
                }
            }
        }
    }
}

} // namespace

void RunTamperingModule(const ScanContext& ctx, ScanReport& report, const ProgressCallback& progress) {
    if (progress) progress(15, "6/6: Checking Prefetch file attributes...");
    CheckReadOnlyPrefetch(ctx, report);
    if (progress) progress(30, "6/6: Querying Application Event ID 3079...");
    QueryEventId(L"Application", L"*[System[(EventID=3079) and TimeCreated[timediff(@SystemTime) <= 86400000]]]",
                 "tamper_usn_deleted_3079", "USN Journal Deleted (Event ID 3079)", ctx, report);
    if (progress) progress(50, "6/6: Querying Security Event ID 1102...");
    QueryEventId(L"Security", L"*[System[(EventID=1102) and TimeCreated[timediff(@SystemTime) <= 86400000]]]",
                 "tamper_seclog_cleared_1102", "Security Event Log Cleared (Event ID 1102)", ctx, report);
    if (progress) progress(65, "6/6: Querying System Event ID 104...");
    QueryEventId(L"System", L"*[System[(EventID=104) and TimeCreated[timediff(@SystemTime) <= 86400000]]]",
                 "tamper_syslog_cleared_104", "System Event Log Cleared (Event ID 104)", ctx, report);
    if (progress) progress(80, "6/6: Checking EventLog service & hosts file...");
    CheckEventLogService(ctx, report);
    CheckHostsFile(ctx, report);
    if (progress) progress(90, "6/6: Checking recent 1h suspicious & bypass commands...");
    CheckRecentSuspiciousCommands(ctx, report);
    if (progress) progress(100, "6/6: Bypass & tampering checks complete.");
}

} // namespace star
