#include "star/win_utils.hpp"
#include <bcrypt.h>
#include <sddl.h>
#include <shlobj.h>
#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <winternl.h>
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <ctime>
#include <mutex>
#include <vector>

namespace star {

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), needed);
    return out;
}

std::string ToLowerAscii(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

std::string TrimAscii(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(start, end - start);
}

namespace {
struct BcryptAlgGuard {
    BCRYPT_ALG_HANDLE h = nullptr;
    ~BcryptAlgGuard() { if (h) BCryptCloseAlgorithmProvider(h, 0); }
};
struct BcryptHashGuard {
    BCRYPT_HASH_HANDLE h = nullptr;
    ~BcryptHashGuard() { if (h) BCryptDestroyHash(h); }
};
std::string BytesToHex(const uint8_t* bytes, size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(bytes[i] >> 4) & 0xF]);
        out.push_back(kHex[bytes[i] & 0xF]);
    }
    return out;
}
} // namespace

std::string ComputeBufferSha256(const uint8_t* data, size_t len) {
    BcryptAlgGuard alg;
    if (BCryptOpenAlgorithmProvider(&alg.h, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return {};
    DWORD obj_len = 0, cb = 0;
    if (BCryptGetProperty(alg.h, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &cb, 0) != 0) return {};
    std::vector<uint8_t> hash_obj(obj_len);
    BcryptHashGuard hash;
    if (BCryptCreateHash(alg.h, &hash.h, hash_obj.data(), obj_len, nullptr, 0, 0) != 0) return {};

    if (data && len > 0) {
        // BCryptHashData takes PUCHAR; chunk to avoid ULONG overflow and preserve constness cleanly.
        size_t off = 0;
        std::vector<uint8_t> scratch;
        while (off < len) {
            size_t chunk = (std::min)(len - off, size_t{1024 * 1024});
            scratch.assign(data + off, data + off + chunk);
            if (BCryptHashData(hash.h, scratch.data(), static_cast<ULONG>(chunk), 0) != 0) return {};
            off += chunk;
        }
    }
    uint8_t digest[32]{};
    if (BCryptFinishHash(hash.h, digest, sizeof(digest), 0) != 0) return {};
    return BytesToHex(digest, sizeof(digest));
}

std::string ComputeFileSha256(const std::wstring& path) {
    UniqueHandle f(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!f.valid()) return {};

    BcryptAlgGuard alg;
    if (BCryptOpenAlgorithmProvider(&alg.h, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return {};
    DWORD obj_len = 0, cb = 0;
    if (BCryptGetProperty(alg.h, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &cb, 0) != 0) return {};
    std::vector<uint8_t> hash_obj(obj_len);
    BcryptHashGuard hash;
    if (BCryptCreateHash(alg.h, &hash.h, hash_obj.data(), obj_len, nullptr, 0, 0) != 0) return {};

    std::vector<uint8_t> buf(65536);
    DWORD read_bytes = 0;
    while (ReadFile(f.get(), buf.data(), static_cast<DWORD>(buf.size()), &read_bytes, nullptr) && read_bytes > 0) {
        if (BCryptHashData(hash.h, buf.data(), read_bytes, 0) != 0) return {};
    }
    uint8_t digest[32]{};
    if (BCryptFinishHash(hash.h, digest, sizeof(digest), 0) != 0) return {};
    return BytesToHex(digest, sizeof(digest));
}

std::wstring GetSelfExePath() {
    std::wstring buf(MAX_PATH, L'\0');
    for (;;) {
        DWORD len = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (len == 0) return {};
        if (len < buf.size() - 1) {
            buf.resize(len);
            return buf;
        }
        buf.resize(buf.size() * 2);
    }
}

bool IsProcessElevated() {
    UniqueHandle tok;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok.h)) return false;
    TOKEN_ELEVATION elev{};
    DWORD ret = 0;
    if (!GetTokenInformation(tok.get(), TokenElevation, &elev, sizeof(elev), &ret)) return false;
    return elev.TokenIsElevated != 0;
}

void EnableDebugPrivilege() {
    UniqueHandle tok;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok.h)) return;
    LUID luid{};
    if (!LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid)) return;
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    AdjustTokenPrivileges(tok.get(), FALSE, &tp, sizeof(tp), nullptr, nullptr);
}

std::string GetCurrentUsernameLower() {
    wchar_t buf[256]{};
    DWORD len = 256;
    if (GetUserNameW(buf, &len) && len > 1) {
        return ToLowerAscii(WideToUtf8(std::wstring(buf, len - 1)));
    }
    wchar_t* env = _wgetenv(L"USERNAME");
    if (env) return ToLowerAscii(WideToUtf8(env));
    return {};
}

std::string GetCurrentUserSidString() {
    UniqueHandle tok;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok.h)) return {};
    DWORD needed = 0;
    GetTokenInformation(tok.get(), TokenUser, nullptr, 0, &needed);
    if (needed == 0) return {};
    std::vector<uint8_t> buf(needed);
    if (!GetTokenInformation(tok.get(), TokenUser, buf.data(), needed, &needed)) return {};
    auto* tu = reinterpret_cast<TOKEN_USER*>(buf.data());
    LPWSTR sid_str = nullptr;
    if (!ConvertSidToStringSidW(tu->User.Sid, &sid_str)) return {};
    std::string res = WideToUtf8(sid_str);
    LocalFree(sid_str);
    return res;
}

uint64_t FileTimeToUnixSeconds(const FILETIME& ft) {
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    constexpr uint64_t kEpochDiff100Ns = 116444736000000000ULL;
    if (uli.QuadPart < kEpochDiff100Ns) return 0;
    return (uli.QuadPart - kEpochDiff100Ns) / 10000000ULL;
}

uint64_t GetCurrentUnixSeconds() {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    return FileTimeToUnixSeconds(ft);
}

uint64_t GetBootTimeUnixSeconds() {
    uint64_t now = GetCurrentUnixSeconds();
    uint64_t uptime_sec = GetTickCount64() / 1000ULL;
    return (now > uptime_sec) ? (now - uptime_sec) : 0;
}

std::string FormatUtcIso(uint64_t unix_sec) {
    if (unix_sec == 0) return "";
    std::time_t t = static_cast<std::time_t>(unix_sec);
    std::tm utc{};
    if (gmtime_s(&utc, &t) != 0) return "";
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d UTC",
        utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday,
        utc.tm_hour, utc.tm_min, utc.tm_sec);
    return buf;
}

std::string FormatLocalTime(uint64_t unix_sec) {
    if (unix_sec == 0) return "unknown";
    std::time_t t = static_cast<std::time_t>(unix_sec);
    std::tm loc{};
    if (localtime_s(&loc, &t) != 0) return "unknown";
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "%02d:%02d:%02d", loc.tm_hour, loc.tm_min, loc.tm_sec);
    return buf;
}

std::string FormatLocalIso(uint64_t unix_sec) {
    if (unix_sec == 0) return "";
    std::time_t t = static_cast<std::time_t>(unix_sec);
    std::tm loc{};
    if (localtime_s(&loc, &t) != 0) return "";
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d",
        loc.tm_year + 1900, loc.tm_mon + 1, loc.tm_mday,
        loc.tm_hour, loc.tm_min, loc.tm_sec);
    return buf;
}

std::string FormatUptimeDuration(uint64_t start_sec, uint64_t now_sec) {
    if (start_sec == 0 || now_sec <= start_sec) return "just started";
    uint64_t diff = now_sec - start_sec;
    uint64_t hrs = diff / 3600;
    uint64_t mins = (diff % 3600) / 60;
    uint64_t secs = diff % 60;
    if (hrs > 0) return std::to_string(hrs) + "h " + std::to_string(mins) + "m";
    if (mins > 0) return std::to_string(mins) + "m " + std::to_string(secs) + "s";
    return std::to_string(secs) + "s";
}

std::string FormatRelativeToMc(uint64_t event_sec, uint64_t mc_start_sec) {
    if (event_sec == 0 || mc_start_sec == 0) return "";
    if (event_sec == mc_start_sec) return "at MC start";
    bool after = event_sec > mc_start_sec;
    uint64_t diff = after ? (event_sec - mc_start_sec) : (mc_start_sec - event_sec);
    uint64_t hrs = diff / 3600;
    uint64_t mins = (diff % 3600) / 60;
    uint64_t secs = diff % 60;
    std::string dur;
    if (hrs > 0) dur = std::to_string(hrs) + "h " + std::to_string(mins) + "m";
    else if (mins > 0) dur = std::to_string(mins) + "m " + std::to_string(secs) + "s";
    else dur = std::to_string(secs) + "s";
    return dur + (after ? " after MC start" : " before MC start");
}

bool IsTimestampRecent(uint64_t unix_sec, const ScanContext& ctx) {
    if (unix_sec == 0) return false;
    return unix_sec >= ctx.active_cutoff_utc_sec;
}

std::string RedactPath(const std::string& path, const std::string& username_lower) {
    if (path.empty() || username_lower.empty()) return path;
    std::string out = path;
    std::string lower = ToLowerAscii(out);

    // Match \Users\<user>, /Users/<user>, or truncated memory fragments rs\<user> / rs/<user>
    const std::string needles[4] = {
        "\\users\\" + username_lower,
        "/users/" + username_lower,
        "rs\\" + username_lower,
        "rs/" + username_lower
    };

    for (size_t ni = 0; ni < 4; ++ni) {
        const auto& needle = needles[ni];
        size_t prefix_len = (ni < 2) ? 7 : 3; // "\users\" (7) or "rs\" (3)
        size_t pos = 0;
        while ((pos = lower.find(needle, pos)) != std::string::npos) {
            size_t end_pos = pos + needle.size();
            bool valid_boundary = (end_pos == lower.size()) ||
                                  (lower[end_pos] == '\\') ||
                                  (lower[end_pos] == '/') ||
                                  (lower[end_pos] == ' ') ||
                                  (lower[end_pos] == '"') ||
                                  (lower[end_pos] == ';');
            if (valid_boundary) {
                size_t name_start = pos + prefix_len;
                std::string rep = "<redacted>";
                out.replace(name_start, username_lower.size(), rep);
                lower.replace(name_start, username_lower.size(), rep);
                pos = name_start + rep.size();
            } else {
                pos += needle.size();
            }
        }
    }
    return out;
}

std::string ExpandEnvVarsUtf8(const std::wstring& unexpanded) {
    DWORD needed = ExpandEnvironmentStringsW(unexpanded.c_str(), nullptr, 0);
    if (needed == 0) return {};
    std::wstring buf(needed, L'\0');
    DWORD written = ExpandEnvironmentStringsW(unexpanded.c_str(), buf.data(), needed);
    if (written == 0) return {};
    if (!buf.empty() && buf.back() == L'\0') buf.pop_back();
    return WideToUtf8(buf);
}

bool VerifyAuthenticodeSigner(const std::wstring& path, std::string& out_signer_cn) {
    out_signer_cn.clear();
    if (path.empty()) return false;

    WINTRUST_FILE_INFO file_info{};
    file_info.cbStruct = sizeof(WINTRUST_FILE_INFO);
    file_info.pcwszFilePath = path.c_str();

    GUID policy_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wt{};
    wt.cbStruct = sizeof(WINTRUST_DATA);
    wt.dwUIChoice = WTD_UI_NONE;
    wt.fdwRevocationChecks = WTD_REVOKE_NONE; // Strictly offline, no network checks
    wt.dwUnionChoice = WTD_CHOICE_FILE;
    wt.dwStateAction = WTD_STATEACTION_VERIFY;
    wt.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    wt.pFile = &file_info;

    LONG status = WinVerifyTrust(nullptr, &policy_guid, &wt);
    wt.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policy_guid, &wt);
    if (status != ERROR_SUCCESS) return false;

    // Extract signer Subject CN from embedded signature
    HCERTSTORE store = nullptr;
    HCRYPTMSG msg = nullptr;
    DWORD encoding = 0, content_type = 0, format_type = 0;
    if (CryptQueryObject(CERT_QUERY_OBJECT_FILE, path.c_str(),
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY, 0, &encoding, &content_type, &format_type,
            &store, &msg, nullptr)) {
        DWORD signer_size = 0;
        if (CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &signer_size) && signer_size > 0) {
            std::vector<uint8_t> signer_buf(signer_size);
            if (CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, signer_buf.data(), &signer_size)) {
                auto* si = reinterpret_cast<CMSG_SIGNER_INFO*>(signer_buf.data());
                CERT_INFO ci{};
                ci.Issuer = si->Issuer;
                ci.SerialNumber = si->SerialNumber;
                PCCERT_CONTEXT cert = CertFindCertificateInStore(store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SUBJECT_CERT, &ci, nullptr);
                if (cert) {
                    wchar_t cn[256]{};
                    DWORD cn_len = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, cn, 256);
                    if (cn_len > 1) {
                        out_signer_cn = WideToUtf8(std::wstring(cn, cn_len - 1));
                    }
                    CertFreeCertificateContext(cert);
                }
            }
        }
        if (msg) CryptMsgClose(msg);
        if (store) CertCloseStore(store, 0);
    }
    return true;
}

std::wstring GetDesktopReportPath() {
    PWSTR desktop = nullptr;
    std::wstring dir;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Desktop, 0, nullptr, &desktop)) && desktop) {
        dir = desktop;
        CoTaskMemFree(desktop);
    } else {
        wchar_t* up = _wgetenv(L"USERPROFILE");
        dir = up ? (std::wstring(up) + L"\\Desktop") : L".";
    }
    SYSTEMTIME st{};
    GetLocalTime(&st);
    wchar_t fname[96]{};
    std::swprintf(fname, 96, L"\\StarScanner_Report_%04d%02d%02d_%02d%02d%02d.html",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return dir + fname;
}

std::wstring NtDevicePathToDosPath(const std::wstring& nt_path) {
    if (nt_path.empty()) return {};
    if (nt_path.size() >= 2 && nt_path[1] == L':') return nt_path;

    static std::mutex s_mtx;
    static std::vector<std::pair<std::wstring, std::wstring>> s_map;
    static bool s_init = false;
    {
        std::lock_guard<std::mutex> lk(s_mtx);
        if (!s_init) {
            wchar_t drives[512]{};
            DWORD len = GetLogicalDriveStringsW(static_cast<DWORD>(_countof(drives)), drives);
            for (const wchar_t* p = drives; len > 0 && *p; p += std::wcslen(p) + 1) {
                wchar_t dos_drv[3] = { p[0], L':', L'\0' };
                wchar_t dev[MAX_PATH * 2]{};
                if (QueryDosDeviceW(dos_drv, dev, static_cast<DWORD>(_countof(dev))) > 0) {
                    std::wstring dev_w(dev);
                    if (!dev_w.empty()) {
                        s_map.emplace_back(std::move(dev_w), std::wstring(dos_drv));
                    }
                }
            }
            s_init = true;
        }
        for (const auto& [dev, dos] : s_map) {
            if (nt_path.size() >= dev.size() &&
                _wcsnicmp(nt_path.c_str(), dev.c_str(), dev.size()) == 0 &&
                (nt_path.size() == dev.size() || nt_path[dev.size()] == L'\\')) {
                return dos + nt_path.substr(dev.size());
            }
        }
    }
    return nt_path;
}

bool GetProcessCommandLineUtf8(DWORD pid, std::string& out_cmd) {
    out_cmd.clear();
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    using FnNtQueryInformationProcess = NTSTATUS(NTAPI*)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);
    auto fn = ntdll ? reinterpret_cast<FnNtQueryInformationProcess>(GetProcAddress(ntdll, "NtQueryInformationProcess")) : nullptr;
    if (!fn) return false;

    UniqueHandle qlim(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!qlim.valid()) return false;

    constexpr PROCESSINFOCLASS kProcessCommandLineInfo = static_cast<PROCESSINFOCLASS>(60);
    ULONG needed = 4096;
    std::vector<uint8_t> buf(needed);
    NTSTATUS st = fn(qlim.get(), kProcessCommandLineInfo, buf.data(), needed, &needed);
    if ((st == static_cast<NTSTATUS>(0xC0000004L) || st == static_cast<NTSTATUS>(0xC0000023L)) &&
        needed > 0 && needed < 1024 * 1024) {
        buf.resize(needed + 64);
        st = fn(qlim.get(), kProcessCommandLineInfo, buf.data(), static_cast<ULONG>(buf.size()), &needed);
    }
    if (st == 0 && buf.size() >= sizeof(UNICODE_STRING)) {
        const auto* us = reinterpret_cast<const UNICODE_STRING*>(buf.data());
        if (us->Length > 0 && us->Buffer) {
            out_cmd = WideToUtf8(std::wstring(us->Buffer, us->Length / sizeof(wchar_t)));
            return true;
        }
    }
    return false;
}

DWORD GetServiceProcessId(const wchar_t* service_name) {
    if (!service_name || !*service_name) return 0;
    UniqueScHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm.valid()) return 0;
    UniqueScHandle svc(OpenServiceW(scm.get(), service_name, SERVICE_QUERY_STATUS));
    if (!svc.valid()) return 0;

    SERVICE_STATUS_PROCESS ssp{};
    DWORD needed = 0;
    if (!QueryServiceStatusEx(svc.get(), SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed)) {
        return 0;
    }
    return ssp.dwProcessId;
}

} // namespace star
