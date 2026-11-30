#pragma once

#include "star/types.hpp"
#include <windows.h>
#include <cstdint>
#include <string>

namespace star {

struct UniqueHandle {
    HANDLE h = nullptr;
    UniqueHandle() = default;
    explicit UniqueHandle(HANDLE handle) : h(handle) {}
    ~UniqueHandle() { reset(); }
    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    UniqueHandle(UniqueHandle&& other) noexcept : h(other.h) { other.h = nullptr; }
    UniqueHandle& operator=(UniqueHandle&& other) noexcept {
        if (this != &other) {
            reset();
            h = other.h;
            other.h = nullptr;
        }
        return *this;
    }
    void reset(HANDLE nh = nullptr) {
        if (h && h != INVALID_HANDLE_VALUE) {
            CloseHandle(h);
        }
        h = nh;
    }
    bool valid() const { return h != nullptr && h != INVALID_HANDLE_VALUE; }
    HANDLE get() const { return h; }
};

struct UniqueHKey {
    HKEY k = nullptr;
    UniqueHKey() = default;
    explicit UniqueHKey(HKEY key) : k(key) {}
    ~UniqueHKey() { reset(); }
    UniqueHKey(const UniqueHKey&) = delete;
    UniqueHKey& operator=(const UniqueHKey&) = delete;
    void reset(HKEY nk = nullptr) {
        if (k) RegCloseKey(k);
        k = nk;
    }
    HKEY* put() { reset(); return &k; }
    HKEY get() const { return k; }
    bool valid() const { return k != nullptr; }
};

struct UniqueScHandle {
    SC_HANDLE s = nullptr;
    UniqueScHandle() = default;
    explicit UniqueScHandle(SC_HANDLE sc) : s(sc) {}
    ~UniqueScHandle() { reset(); }
    UniqueScHandle(const UniqueScHandle&) = delete;
    UniqueScHandle& operator=(const UniqueScHandle&) = delete;
    void reset(SC_HANDLE ns = nullptr) {
        if (s) CloseServiceHandle(s);
        s = ns;
    }
    SC_HANDLE get() const { return s; }
    bool valid() const { return s != nullptr; }
};

std::string WideToUtf8(const std::wstring& w);
std::wstring Utf8ToWide(const std::string& s);
std::string ToLowerAscii(std::string s);
std::string TrimAscii(const std::string& s);

std::string ComputeBufferSha256(const uint8_t* data, size_t len);
std::string ComputeFileSha256(const std::wstring& path);

std::wstring GetSelfExePath();
bool IsProcessElevated();
void EnableDebugPrivilege();
std::string GetCurrentUsernameLower();
std::string GetCurrentUserSidString();

uint64_t GetCurrentUnixSeconds();
uint64_t GetBootTimeUnixSeconds();
uint64_t FileTimeToUnixSeconds(const FILETIME& ft);
std::string FormatUtcIso(uint64_t unix_sec);
std::string FormatLocalTime(uint64_t unix_sec);
std::string FormatLocalIso(uint64_t unix_sec);
std::string FormatUptimeDuration(uint64_t start_sec, uint64_t now_sec);
std::string FormatRelativeToMc(uint64_t event_sec, uint64_t mc_start_sec);
bool IsTimestampRecent(uint64_t unix_sec, const ScanContext& ctx);

// Replaces C:\Users\<username> (any slash style, case-insensitive) with C:\Users\<redacted>.
std::string RedactPath(const std::string& path, const std::string& username_lower);
std::string ExpandEnvVarsUtf8(const std::wstring& unexpanded);

// Checks Authenticode signature + extracts Subject CN (returns true if signed & valid).
bool VerifyAuthenticodeSigner(const std::wstring& path, std::string& out_signer_cn);

// Generates a timestamped report path on the user's Desktop.
std::wstring GetDesktopReportPath();

// Resolves \Device\HarddiskVolumeX\... NT path to C:\... DOS path (read-only).
std::wstring NtDevicePathToDosPath(const std::wstring& nt_path);

// Queries another process's command line using PROCESS_QUERY_LIMITED_INFORMATION only.
bool GetProcessCommandLineUtf8(DWORD pid, std::string& out_cmd);

// Returns the PID hosting a Windows service via read-only SCM query (or 0 if unavailable).
DWORD GetServiceProcessId(const wchar_t* service_name);

} // namespace star
