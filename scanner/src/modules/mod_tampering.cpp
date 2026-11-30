#include "star/modules.hpp"
#include "star/win_utils.hpp"
#include <windows.h>
#include <winevt.h>
#include <filesystem>
#include <fstream>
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

} // namespace

void RunTamperingModule(const ScanContext& ctx, ScanReport& report, const ProgressCallback& progress) {
    if (progress) progress(15, "6/6: Checking Prefetch file attributes...");
    CheckReadOnlyPrefetch(ctx, report);
    if (progress) progress(35, "6/6: Querying Application Event ID 3079...");
    QueryEventId(L"Application", L"*[System[(EventID=3079) and TimeCreated[timediff(@SystemTime) <= 86400000]]]",
                 "tamper_usn_deleted_3079", "USN Journal Deleted (Event ID 3079)", ctx, report);
    if (progress) progress(55, "6/6: Querying Security Event ID 1102...");
    QueryEventId(L"Security", L"*[System[(EventID=1102) and TimeCreated[timediff(@SystemTime) <= 86400000]]]",
                 "tamper_seclog_cleared_1102", "Security Event Log Cleared (Event ID 1102)", ctx, report);
    if (progress) progress(75, "6/6: Querying System Event ID 104...");
    QueryEventId(L"System", L"*[System[(EventID=104) and TimeCreated[timediff(@SystemTime) <= 86400000]]]",
                 "tamper_syslog_cleared_104", "System Event Log Cleared (Event ID 104)", ctx, report);
    if (progress) progress(90, "6/6: Checking EventLog service & hosts file...");
    CheckEventLogService(ctx, report);
    CheckHostsFile(ctx, report);
    if (progress) progress(100, "6/6: Bypass & tampering checks complete.");
}

} // namespace star
