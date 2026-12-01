#include "star/modules.hpp"
#include "star/win_utils.hpp"
#include <windows.h>
#include <winternl.h>
#include <winioctl.h>
#include <algorithm>
#include <cctype>
#include <cstring>
#include <filesystem>
#include <map>
#include <string>
#include <unordered_map>
#include <vector>

namespace star {

namespace {
namespace fs = std::filesystem;

using FnRtlGetCompressionWorkSpaceSize = NTSTATUS(NTAPI*)(USHORT, PULONG, PULONG);
using FnRtlDecompressBufferEx = NTSTATUS(NTAPI*)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, PULONG, PVOID);

bool HasInterestingExt(const std::string& name_lower) {
    static const char* kExts[] = { ".jar", ".exe", ".zip", ".bat", ".cmd", ".dll" };
    for (const char* e : kExts) {
        size_t elen = std::strlen(e);
        if (name_lower.size() >= elen && name_lower.compare(name_lower.size() - elen, elen, e) == 0) {
            return true;
        }
    }
    return false;
}

bool IsBenignJavaInstallerToken(const std::string& lower_name) {
    static const char* kBenign[] = {
        "installer", "optifine", "forge", "neoforge", "fabric", "quilt",
        "iris", "sodium", "lunar", "badlion", "feather", "modrinth",
        "prism", "curseforge", "minecraft"
    };
    for (const char* b : kBenign) {
        if (lower_name.find(b) != std::string::npos) return true;
    }
    return false;
}

std::string DecodeXor5A(const uint8_t* row, size_t max_len) {
    std::string k;
    for (size_t i = 0; i < max_len && row[i] != 0; ++i) {
        k.push_back(static_cast<char>(row[i] ^ 0x5Au));
    }
    return k;
}

bool LooksLikeKnownSuspiciousName(const std::string& name_lower) {
    // Exclude server-side anticheat plugin names and benign log/memory-cleaner utility mods.
    if (name_lower.find("grimac") != std::string::npos ||
        name_lower.find("grim-anticheat") != std::string::npos ||
        name_lower.find("grim_anticheat") != std::string::npos ||
        name_lower.find("logcleaner") != std::string::npos ||
        name_lower.find("cachecleaner") != std::string::npos ||
        name_lower.find("crashcleaner") != std::string::npos ||
        name_lower.find("memorycleaner") != std::string::npos) {
        return false;
    }
    static const uint8_t kSusXor[][16] = {
        {0x2D,0x2F,0x28,0x29,0x2E,0x00},                                     // wurst
        {0x37,0x3F,0x2E,0x3F,0x35,0x28,0x00},                                // meteor
        {0x38,0x36,0x3F,0x3B,0x39,0x32,0x32,0x3B,0x39,0x31,0x00},            // bleachhack
        {0x3E,0x35,0x35,0x37,0x29,0x3E,0x3B,0x23,0x00},                      // doomsday
        {0x2E,0x32,0x2F,0x34,0x3E,0x3F,0x28,0x32,0x3B,0x39,0x31,0x00},       // thunderhack
        {0x3B,0x28,0x3D,0x35,0x34,0x00},                                     // argon
        {0x29,0x31,0x36,0x33,0x3D,0x3D,0x3B,0x00},                           // skligga
        {0x36,0x3B,0x2E,0x2E,0x33,0x3B,0x00},                                // lattia
        {0x2A,0x28,0x3F,0x29,0x2E,0x33,0x3D,0x3F,0x00},                      // prestige
        {0x2C,0x3B,0x2A,0x3F,0x00},                                          // vape
        {0x33,0x34,0x30,0x3F,0x39,0x2E,0x35,0x28,0x00},                      // injector
        {0x3B,0x2F,0x2E,0x35,0x39,0x36,0x33,0x39,0x31,0x3F,0x28,0x00},       // autoclicker
        {0x39,0x36,0x33,0x39,0x31,0x3F,0x28,0x00},                           // clicker
        {0x2E,0x28,0x33,0x3D,0x3D,0x3F,0x28,0x38,0x35,0x2E,0x00},            // triggerbot
        {0x38,0x23,0x2A,0x3B,0x29,0x29,0x00},                                // bypass
        {0x39,0x36,0x3F,0x3B,0x34,0x3F,0x28,0x00},                           // cleaner
        {0x3D,0x28,0x33,0x37,0x39,0x36,0x33,0x3F,0x34,0x2E,0x00},            // grimclient
        {0x3D,0x28,0x33,0x37,0x36,0x35,0x3B,0x3E,0x3F,0x28,0x00},            // grimloader
        {0x3D,0x28,0x33,0x37,0x05,0x39,0x36,0x33,0x3F,0x34,0x2E,0x00},       // grim_client
        {0x29,0x36,0x33,0x34,0x31,0x23,0x00},                                // slinky
        {0x3E,0x28,0x33,0x2A,0x36,0x33,0x2E,0x3F,0x00},                      // driplite
        {0x29,0x33,0x36,0x3F,0x34,0x2E,0x39,0x3B,0x2E,0x00},                 // silentcat
        {0x2D,0x32,0x33,0x2E,0x3F,0x35,0x2F,0x2E,0x00},                      // whiteout
        {0x31,0x35,0x33,0x3E,0x00},                                          // koid
        {0x3F,0x34,0x2E,0x28,0x35,0x2A,0x23,0x00},                           // entropy
        {0x3E,0x28,0x3F,0x3B,0x37,0x39,0x36,0x33,0x3F,0x34,0x2E,0x00},       // dreamclient
        {0x31,0x3B,0x28,0x37,0x3B,0x39,0x36,0x33,0x3F,0x34,0x2E,0x00}        // karmaclient
    };
    for (const auto& row : kSusXor) {
        std::string k = DecodeXor5A(row, sizeof(row));
        if (!k.empty() && name_lower.find(k) != std::string::npos) return true;
    }
    return false;
}

std::string Rot13(std::string s) {
    for (char& c : s) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>('a' + (c - 'a' + 13) % 26);
        else if (c >= 'A' && c <= 'Z') c = static_cast<char>('A' + (c - 'A' + 13) % 26);
    }
    return s;
}

void InspectDownloadsAndRecent(const ScanContext& ctx, ScanReport& report) {
    std::wstring downloads = Utf8ToWide(ExpandEnvVarsUtf8(L"%USERPROFILE%\\Downloads"));
    std::wstring recent = Utf8ToWide(ExpandEnvVarsUtf8(L"%APPDATA%\\Microsoft\\Windows\\Recent"));
    std::error_code ec;

    auto scan_folder = [&](const std::wstring& dir, const char* label, bool strip_lnk) {
        if (!fs::exists(dir, ec) || !fs::is_directory(dir, ec)) return;
        for (const auto& entry : fs::directory_iterator(dir, fs::directory_options::skip_permission_denied, ec)) {
            if (!entry.is_regular_file(ec)) continue;
            std::string fname = WideToUtf8(entry.path().filename().wstring());
            std::string fl = ToLowerAscii(fname);
            if (strip_lnk && fl.size() > 4 && fl.compare(fl.size() - 4, 4, ".lnk") == 0) {
                fl.resize(fl.size() - 4);
            }
            if (!HasInterestingExt(fl)) continue;

            WIN32_FILE_ATTRIBUTE_DATA fad{};
            uint64_t ts = 0;
            if (GetFileAttributesExW(entry.path().wstring().c_str(), GetFileExInfoStandard, &fad)) {
                ts = (std::max)(FileTimeToUnixSeconds(fad.ftCreationTime), FileTimeToUnixSeconds(fad.ftLastWriteTime));
            }
            bool recent_hit = IsTimestampRecent(ts, ctx);

            Finding f;
            f.module = "Forensics";
            f.signature_id = std::string("for_") + label;
            f.name = std::string(label) + " Artifact: " + fname;
            f.severity = Severity::Info;
            f.confidence = recent_hit ? 30 : 15;
            f.evidence = std::string(label) + ": " + WideToUtf8(entry.path().wstring());
            f.timestamp_unix = ts;
            f.timestamp = FormatUtcIso(ts);
            report.findings.push_back(std::move(f));
        }
    };

    scan_folder(downloads, "Downloads", false);
    scan_folder(recent, "Recent", true);
}

void InspectRecycleBin(const ScanContext& ctx, ScanReport& report) {
    std::string sid = GetCurrentUserSidString();
    if (sid.empty()) return;
    std::wstring rb_dir = L"C:\\$Recycle.Bin\\" + Utf8ToWide(sid);
    std::error_code ec;
    if (!fs::exists(rb_dir, ec) || !fs::is_directory(rb_dir, ec)) return;

    // Read ONLY $I* metadata header files (never $R* file contents)
    for (const auto& entry : fs::directory_iterator(rb_dir, fs::directory_options::skip_permission_denied, ec)) {
        std::string fname = WideToUtf8(entry.path().filename().wstring());
        if (fname.rfind("$I", 0) != 0) continue;

        UniqueHandle fh(CreateFileW(entry.path().wstring().c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr));
        if (!fh.valid()) continue;

        uint8_t buf[1024]{};
        DWORD got = 0;
        if (!ReadFile(fh.get(), buf, sizeof(buf), &got, nullptr) || got < 28) continue;

        uint64_t version = *reinterpret_cast<const uint64_t*>(buf);
        FILETIME del_ft{};
        del_ft.dwLowDateTime = *reinterpret_cast<const DWORD*>(buf + 16);
        del_ft.dwHighDateTime = *reinterpret_cast<const DWORD*>(buf + 20);
        uint64_t del_sec = FileTimeToUnixSeconds(del_ft);

        std::wstring orig_path;
        if (version == 2 && got >= 30) {
            uint32_t chars = *reinterpret_cast<const uint32_t*>(buf + 24);
            size_t bytes_avail = got - 28;
            size_t max_chars = (std::min)(static_cast<size_t>(chars), bytes_avail / sizeof(wchar_t));
            orig_path.assign(reinterpret_cast<const wchar_t*>(buf + 28), max_chars);
            while (!orig_path.empty() && orig_path.back() == L'\0') orig_path.pop_back();
        } else if (version == 1 && got >= 26) {
            size_t max_chars = (got - 24) / sizeof(wchar_t);
            orig_path.assign(reinterpret_cast<const wchar_t*>(buf + 24), max_chars);
            auto nul = orig_path.find(L'\0');
            if (nul != std::wstring::npos) orig_path.resize(nul);
        }

        std::string orig_utf8 = WideToUtf8(orig_path);
        std::string orig_low = ToLowerAscii(orig_utf8);
        bool recent = IsTimestampRecent(del_sec, ctx);

        if (HasInterestingExt(orig_low) && (recent || LooksLikeKnownSuspiciousName(orig_low))) {
            DeletedFileEntry dr;
            dr.path = orig_utf8.empty() ? fname : orig_utf8;
            dr.action = "Deleted (Recycle Bin)";
            dr.source = "$Recycle.Bin";
            dr.timestamp = FormatUtcIso(del_sec);
            dr.recent = recent;
            report.deleted_renamed.push_back(dr);

            Finding f;
            f.module = "Forensics";
            f.signature_id = "for_recycle_bin";
            f.name = "Deleted Executable/Archive in Recycle Bin";
            f.severity = recent ? Severity::Suspicious : Severity::Info;
            f.confidence = recent ? 65 : 15;
            f.evidence = "Recycled item: " + dr.path;
            f.timestamp_unix = del_sec;
            f.timestamp = dr.timestamp;
            report.findings.push_back(std::move(f));
        }
    }
}

void InspectPrefetch(const ScanContext& ctx, ScanReport& report) {
    std::wstring pf_dir = L"C:\\Windows\\Prefetch";
    std::error_code ec;
    if (!fs::exists(pf_dir, ec) || !fs::is_directory(pf_dir, ec)) return;

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto fn_ws = ntdll ? reinterpret_cast<FnRtlGetCompressionWorkSpaceSize>(GetProcAddress(ntdll, "RtlGetCompressionWorkSpaceSize")) : nullptr;
    auto fn_decomp = ntdll ? reinterpret_cast<FnRtlDecompressBufferEx>(GetProcAddress(ntdll, "RtlDecompressBufferEx")) : nullptr;

    for (const auto& entry : fs::directory_iterator(pf_dir, fs::directory_options::skip_permission_denied, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        std::string fname = WideToUtf8(entry.path().filename().wstring());
        std::string fl = ToLowerAscii(fname);
        if (fl.size() < 4 || fl.compare(fl.size() - 3, 3, ".pf") != 0) continue;

        UniqueHandle fh(CreateFileW(entry.path().wstring().c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr));
        if (!fh.valid()) continue;

        LARGE_INTEGER sz{};
        if (!GetFileSizeEx(fh.get(), &sz) || sz.QuadPart < 84 || sz.QuadPart > 4 * 1024 * 1024) continue;
        std::vector<uint8_t> raw(static_cast<size_t>(sz.QuadPart));
        DWORD got = 0;
        if (!ReadFile(fh.get(), raw.data(), static_cast<DWORD>(raw.size()), &got, nullptr) || got < 84) continue;
        raw.resize(got);

        std::vector<uint8_t> pf_data;
        if (raw.size() >= 8 && raw[0] == 'M' && raw[1] == 'A' && raw[2] == 'M' && raw[3] == 0x04) {
            if (!fn_ws || !fn_decomp) continue;
            uint32_t uncomp_sz = *reinterpret_cast<const uint32_t*>(raw.data() + 4);
            if (uncomp_sz == 0 || uncomp_sz > 16 * 1024 * 1024) continue;
            ULONG ws_buf = 0, ws_frag = 0;
            constexpr USHORT kXpressHuff = 4;
            if (fn_ws(kXpressHuff, &ws_buf, &ws_frag) != 0) continue;
            std::vector<uint8_t> ws(ws_buf);
            pf_data.resize(uncomp_sz);
            ULONG final_sz = 0;
            if (fn_decomp(kXpressHuff, pf_data.data(), uncomp_sz,
                    raw.data() + 8, static_cast<ULONG>(raw.size() - 8), &final_sz, ws.data()) != 0) {
                continue;
            }
            pf_data.resize(final_sz);
        } else {
            pf_data = std::move(raw);
        }

        if (pf_data.size() < 0xD4 || std::memcmp(pf_data.data() + 4, "SCCA", 4) != 0) continue;
        uint32_t version = *reinterpret_cast<const uint32_t*>(pf_data.data());
        std::wstring exe_w(reinterpret_cast<const wchar_t*>(pf_data.data() + 0x10), 29);
        auto nul = exe_w.find(L'\0');
        if (nul != std::wstring::npos) exe_w.resize(nul);
        std::string exe_name = WideToUtf8(exe_w);
        std::string exe_low = ToLowerAscii(exe_name);

        // Win10/11 Prefetch v30/v31: last run time at 0x80 (8 bytes), run count at 0xD0 (v30) / 0xC8 (v26)
        FILETIME last_run_ft{};
        uint32_t run_count = 0;
        if (version >= 30 && pf_data.size() >= 0xD4) {
            std::memcpy(&last_run_ft, pf_data.data() + 0x80, sizeof(FILETIME));
            run_count = *reinterpret_cast<const uint32_t*>(pf_data.data() + 0xD0);
        } else if (pf_data.size() >= 0x9C) {
            std::memcpy(&last_run_ft, pf_data.data() + 0x80, sizeof(FILETIME));
            run_count = *reinterpret_cast<const uint32_t*>(pf_data.data() + 0x98);
        }
        uint64_t last_run_sec = FileTimeToUnixSeconds(last_run_ft);
        bool recent = IsTimestampRecent(last_run_sec, ctx);
        bool sus_name = LooksLikeKnownSuspiciousName(exe_low);

        if ((recent && sus_name) || (recent && (exe_low == "fsutil.exe" || exe_low == "javaw.exe" || exe_low == "java.exe"))) {
            Finding f;
            f.module = "Forensics";
            f.signature_id = "for_prefetch";
            f.name = "Prefetch Execution: " + (exe_name.empty() ? fname : exe_name);
            f.severity = sus_name ? Severity::Suspicious : Severity::Info;
            f.confidence = sus_name ? 70 : 20;
            f.evidence = "Prefetch " + fname + " | Run count: " + std::to_string(run_count);
            f.timestamp_unix = last_run_sec;
            f.timestamp = FormatUtcIso(last_run_sec);
            report.findings.push_back(std::move(f));
        }

        // Parse Prefetch filename strings (section C: offset 0x64, byte length 0x68) for recent java/javaw
        if (recent && (exe_low == "java.exe" || exe_low == "javaw.exe") && pf_data.size() >= 0x70) {
            uint32_t str_off = *reinterpret_cast<const uint32_t*>(pf_data.data() + 0x64);
            uint32_t str_len = *reinterpret_cast<const uint32_t*>(pf_data.data() + 0x68);
            if (str_off < pf_data.size() && str_len <= pf_data.size() - str_off && str_len >= 4) {
                const uint8_t* p = pf_data.data() + str_off;
                size_t total_wchars = str_len / sizeof(wchar_t);
                const wchar_t* wp = reinterpret_cast<const wchar_t*>(p);
                size_t i = 0;
                int pf_hits = 0;
                while (i < total_wchars && pf_hits < 6) {
                    size_t start = i;
                    while (i < total_wchars && wp[i] != L'\0') ++i;
                    if (i > start) {
                        std::string item = WideToUtf8(std::wstring(wp + start, i - start));
                        std::string low = ToLowerAscii(item);
                        bool is_jar = (low.size() > 4 && low.compare(low.size() - 4, 4, ".jar") == 0);
                        bool is_dll = (low.size() > 4 && low.compare(low.size() - 4, 4, ".dll") == 0);
                        if (is_jar || is_dll) {
                            auto slash = low.find_last_of("\\/");
                            std::string fn_low = (slash == std::string::npos) ? low : low.substr(slash + 1);
                            std::string fn_raw = (slash == std::string::npos) ? item : item.substr(slash + 1);
                            if (LooksLikeKnownSuspiciousName(fn_low)) {
                                ++pf_hits;
                                Finding pf;
                                pf.module = "Forensics";
                                pf.signature_id = "for_prefetch_cheat_file";
                                pf.name = "Prefetch Java Referenced Cheat File: " + fn_raw;
                                pf.severity = Severity::Detected;
                                pf.confidence = 90;
                                pf.evidence = "Prefetch " + fname + " logged access to " + item;
                                pf.timestamp_unix = last_run_sec;
                                pf.timestamp = FormatUtcIso(last_run_sec);
                                report.findings.push_back(std::move(pf));
                            } else if (is_jar &&
                                (low.find("\\downloads\\") != std::string::npos ||
                                 low.find("\\desktop\\") != std::string::npos ||
                                 low.find("\\temp\\") != std::string::npos) &&
                                !IsBenignJavaInstallerToken(fn_low)) {
                                ++pf_hits;
                                Finding pf;
                                pf.module = "Forensics";
                                pf.signature_id = "for_prefetch_external_jar";
                                pf.name = "Prefetch Java Executed External JAR: " + fn_raw;
                                pf.severity = Severity::Suspicious;
                                pf.confidence = 76;
                                pf.evidence = "Prefetch " + fname + " referenced external JAR: " + item;
                                pf.timestamp_unix = last_run_sec;
                                pf.timestamp = FormatUtcIso(last_run_sec);
                                report.findings.push_back(std::move(pf));
                            }
                        }
                    }
                    ++i;
                }
            }
        }
    }
}

void InspectBamAndUserAssist(const ScanContext& ctx, ScanReport& report) {
    std::string sid = GetCurrentUserSidString();
    if (!sid.empty()) {
        std::wstring bam_path = L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings\\" + Utf8ToWide(sid);
        UniqueHKey key;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, bam_path.c_str(), 0, KEY_READ, key.put()) == ERROR_SUCCESS) {
            wchar_t val_name[1024]{};
            uint8_t val_data[64]{};
            for (DWORD idx = 0; ; ++idx) {
                DWORD vn_len = 1024, vd_len = sizeof(val_data), type = 0;
                LONG rc = RegEnumValueW(key.get(), idx, val_name, &vn_len, nullptr, &type, val_data, &vd_len);
                if (rc == ERROR_NO_MORE_ITEMS) break;
                if (rc != ERROR_SUCCESS || type != REG_BINARY || vd_len < 8) continue;

                FILETIME ft{};
                std::memcpy(&ft, val_data, 8);
                uint64_t ts = FileTimeToUnixSeconds(ft);
                std::string p = WideToUtf8(std::wstring(val_name, vn_len));
                std::string pl = ToLowerAscii(p);
                bool recent = IsTimestampRecent(ts, ctx);
                if (recent && LooksLikeKnownSuspiciousName(pl)) {
                    Finding f;
                    f.module = "Forensics";
                    f.signature_id = "for_bam_exec";
                    f.name = "BAM Recent Execution";
                    f.severity = Severity::Suspicious;
                    f.confidence = 72;
                    f.evidence = "BAM executed path: " + p;
                    f.timestamp_unix = ts;
                    f.timestamp = FormatUtcIso(ts);
                    report.findings.push_back(std::move(f));
                }
            }
        }
    }

    // UserAssist (ROT13 encoded paths)
    UniqueHKey ua_root;
    const wchar_t* ua_base = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist";
    if (RegOpenKeyExW(HKEY_CURRENT_USER, ua_base, 0, KEY_READ, ua_root.put()) == ERROR_SUCCESS) {
        wchar_t guid_name[128]{};
        for (DWORD gi = 0; ; ++gi) {
            DWORD g_len = 128;
            if (RegEnumKeyExW(ua_root.get(), gi, guid_name, &g_len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            std::wstring count_sub = std::wstring(ua_base) + L"\\" + guid_name + L"\\Count";
            UniqueHKey ckey;
            if (RegOpenKeyExW(HKEY_CURRENT_USER, count_sub.c_str(), 0, KEY_READ, ckey.put()) != ERROR_SUCCESS) continue;
            wchar_t vname[1024]{};
            uint8_t vdata[128]{};
            for (DWORD vi = 0; ; ++vi) {
                DWORD vn_len = 1024, vd_len = sizeof(vdata), type = 0;
                LONG rc = RegEnumValueW(ckey.get(), vi, vname, &vn_len, nullptr, &type, vdata, &vd_len);
                if (rc == ERROR_NO_MORE_ITEMS) break;
                if (rc != ERROR_SUCCESS || type != REG_BINARY || vd_len < 68) continue;

                std::string decoded = Rot13(WideToUtf8(std::wstring(vname, vn_len)));
                std::string dl = ToLowerAscii(decoded);
                if (!LooksLikeKnownSuspiciousName(dl)) continue;

                FILETIME ft{};
                std::memcpy(&ft, vdata + 60, 8);
                uint64_t ts = FileTimeToUnixSeconds(ft);
                bool recent = IsTimestampRecent(ts, ctx);

                Finding f;
                f.module = "Forensics";
                f.signature_id = "for_userassist";
                f.name = "UserAssist Execution Entry";
                f.severity = recent ? Severity::Suspicious : Severity::Info;
                f.confidence = recent ? 65 : 15;
                f.evidence = "UserAssist target: " + decoded;
                f.timestamp_unix = ts;
                f.timestamp = FormatUtcIso(ts);
                report.findings.push_back(std::move(f));
            }
        }
    }
}

void InspectShimCacheAndAmcache(const ScanContext& ctx, ScanReport& report) {
    // ShimCache (AppCompatCache) presence & timestamp check
    UniqueHKey key;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache",
            0, KEY_READ, key.put()) == ERROR_SUCCESS) {
        DWORD sz = 0, type = 0;
        if (RegQueryValueExW(key.get(), L"AppCompatCache", nullptr, &type, nullptr, &sz) == ERROR_SUCCESS && sz > 128) {
            std::vector<uint8_t> buf(sz);
            if (RegQueryValueExW(key.get(), L"AppCompatCache", nullptr, &type, buf.data(), &sz) == ERROR_SUCCESS) {
                // Scan Win10/11 '10ts' records for suspicious executable paths
                int hits = 0;
                for (size_t i = 0; i + 16 < buf.size() && hits < 5; ++i) {
                    if (buf[i] == '1' && buf[i + 1] == '0' && buf[i + 2] == 't' && buf[i + 3] == 's') {
                        uint32_t entry_len = *reinterpret_cast<const uint32_t*>(buf.data() + i + 8);
                        if (i + 14 + entry_len > buf.size() || entry_len < 6) continue;
                        uint16_t path_bytes = *reinterpret_cast<const uint16_t*>(buf.data() + i + 12);
                        if (i + 14 + path_bytes > buf.size()) continue;
                        std::wstring wp(reinterpret_cast<const wchar_t*>(buf.data() + i + 14), path_bytes / 2);
                        std::string p = WideToUtf8(wp);
                        if (LooksLikeKnownSuspiciousName(ToLowerAscii(p))) {
                            uint64_t ts = 0;
                            if (i + 14 + path_bytes + 8 <= buf.size()) {
                                FILETIME ft{};
                                std::memcpy(&ft, buf.data() + i + 14 + path_bytes, 8);
                                ts = FileTimeToUnixSeconds(ft);
                            }
                            Finding f;
                            f.module = "Forensics";
                            f.signature_id = "for_shimcache";
                            f.name = "ShimCache Executable Reference";
                            f.severity = IsTimestampRecent(ts, ctx) ? Severity::Suspicious : Severity::Info;
                            f.confidence = IsTimestampRecent(ts, ctx) ? 62 : 15;
                            f.evidence = "AppCompatCache entry: " + p;
                            f.timestamp_unix = ts;
                            f.timestamp = FormatUtcIso(ts);
                            report.findings.push_back(std::move(f));
                            ++hits;
                        }
                    }
                }
            }
        }
    }

    // Amcache.hve metadata timestamp (read-only attribute query)
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (GetFileAttributesExW(L"C:\\Windows\\AppCompat\\Programs\\Amcache.hve", GetFileExInfoStandard, &fad)) {
        uint64_t ts = FileTimeToUnixSeconds(fad.ftLastWriteTime);
        Finding f;
        f.module = "Forensics";
        f.signature_id = "for_amcache_meta";
        f.name = "Amcache Hive Present";
        f.severity = Severity::Info;
        f.confidence = 100;
        f.evidence = "C:\\Windows\\AppCompat\\Programs\\Amcache.hve last updated " + FormatUtcIso(ts);
        f.timestamp_unix = ts;
        f.timestamp = FormatUtcIso(ts);
        report.findings.push_back(std::move(f));
    }
}

bool DeviceIoControlWithTimeout(
    HANDLE vol,
    DWORD ioctl,
    LPVOID in_buf,
    DWORD in_sz,
    LPVOID out_buf,
    DWORD out_sz,
    DWORD* out_bytes,
    DWORD timeout_ms) {
    if (out_bytes) *out_bytes = 0;
    UniqueHandle ev(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!ev.valid()) return false;

    OVERLAPPED ov{};
    ov.hEvent = ev.get();
    DWORD bytes = 0;
    if (DeviceIoControl(vol, ioctl, in_buf, in_sz, out_buf, out_sz, &bytes, &ov)) {
        if (out_bytes) *out_bytes = bytes;
        return true;
    }
    if (GetLastError() != ERROR_IO_PENDING) {
        return false;
    }
    DWORD wait_rc = WaitForSingleObject(ev.get(), timeout_ms);
    if (wait_rc == WAIT_OBJECT_0) {
        if (GetOverlappedResult(vol, &ov, &bytes, FALSE)) {
            if (out_bytes) *out_bytes = bytes;
            return true;
        }
        return false;
    }
    CancelIoEx(vol, &ov);
    DWORD dummy = 0;
    GetOverlappedResult(vol, &ov, &dummy, TRUE);
    return false;
}

bool GetDirFrn48(const std::wstring& dir_path, DWORDLONG& out_frn48) {
    UniqueHandle h(CreateFileW(dir_path.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    if (!h.valid()) return false;
    BY_HANDLE_FILE_INFORMATION bhfi{};
    if (!GetFileInformationByHandle(h.get(), &bhfi)) return false;
    DWORDLONG full = (static_cast<DWORDLONG>(bhfi.nFileIndexHigh) << 32) | bhfi.nFileIndexLow;
    out_frn48 = full & 0x0000FFFFFFFFFFFFULL;
    return out_frn48 != 0;
}

void InspectUsnJournal(const ScanContext& ctx, ScanReport& report, const ProgressCallback& progress) {
    std::unordered_map<DWORDLONG, std::string> active_frn_to_dir;
    std::unordered_map<DWORDLONG, std::string> drop_frn_to_dir;
    std::wstring vol_root = L"\\\\.\\C:";
    uint64_t mc_start_sec = 0;
    std::error_code ec;

    auto register_dir_into = [&](std::unordered_map<DWORDLONG, std::string>& target, const fs::path& p, bool set_vol) {
        if (p.empty() || !fs::exists(p, ec) || !fs::is_directory(p, ec)) return;
        std::wstring ws = p.wstring();
        if (set_vol && ws.size() >= 2 && ws[1] == L':') {
            wchar_t drv = ws[0];
            if ((drv >= L'A' && drv <= L'Z') || (drv >= L'a' && drv <= L'z')) {
                vol_root = std::wstring(L"\\\\.\\") + drv + L":";
            }
        }
        if (!set_vol && ws.size() >= 2 && ws[1] == L':') {
            wchar_t d1 = static_cast<wchar_t>(towupper(ws[0]));
            wchar_t d2 = static_cast<wchar_t>(towupper(vol_root[4]));
            if (d1 != d2) return;
        }
        DWORDLONG frn = 0;
        if (GetDirFrn48(ws, frn)) {
            target[frn] = WideToUtf8(ws);
        }
    };

    for (const auto& mc : ctx.mc_instances) {
        if (mc.mc_start_utc_sec > 0 && (mc_start_sec == 0 || mc.mc_start_utc_sec < mc_start_sec)) {
            mc_start_sec = mc.mc_start_utc_sec;
        }
        if (!mc.game_dir.empty()) register_dir_into(active_frn_to_dir, fs::path(Utf8ToWide(mc.game_dir)), true);
        if (!mc.versions_dir.empty()) register_dir_into(active_frn_to_dir, fs::path(Utf8ToWide(mc.versions_dir)), true);
        if (!mc.mods_dir.empty()) {
            fs::path mdir(Utf8ToWide(mc.mods_dir));
            register_dir_into(active_frn_to_dir, mdir, true);
            if (fs::exists(mdir, ec) && fs::is_directory(mdir, ec)) {
                for (const auto& sub : fs::directory_iterator(mdir, fs::directory_options::skip_permission_denied, ec)) {
                    if (sub.is_directory(ec)) register_dir_into(active_frn_to_dir, sub.path(), true);
                }
            }
        }
    }

    if (active_frn_to_dir.empty()) {
        return;
    }

    // Also monitor %USERPROFILE%\Downloads and %USERPROFILE%\Desktop for deleted/renamed .exe & .dll
    {
        std::wstring dl = Utf8ToWide(ExpandEnvVarsUtf8(L"%USERPROFILE%\\Downloads"));
        std::wstring dt = Utf8ToWide(ExpandEnvVarsUtf8(L"%USERPROFILE%\\Desktop"));
        if (!dl.empty()) register_dir_into(drop_frn_to_dir, fs::path(dl), false);
        if (!dt.empty()) register_dir_into(drop_frn_to_dir, fs::path(dt), false);
    }

    UniqueHandle vol(CreateFileW(vol_root.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr));
    if (!vol.valid()) {
        report.notes.push_back("USN Journal check skipped (requires Administrator privileges).");
        return;
    }

    USN_JOURNAL_DATA_V0 journal{};
    DWORD br = 0;
    if (!DeviceIoControlWithTimeout(vol.get(), FSCTL_QUERY_USN_JOURNAL, nullptr, 0,
            &journal, sizeof(journal), &br, 800)) {
        report.notes.push_back("USN Journal query failed or timed out.");
        return;
    }

    READ_USN_JOURNAL_DATA_V0 req{};
    req.ReasonMask = USN_REASON_FILE_DELETE | USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME | USN_REASON_DATA_OVERWRITE;
    req.ReturnOnlyOnClose = 0;
    req.Timeout = 0;
    req.BytesToWaitFor = 0;
    req.UsnJournalID = journal.UsnJournalID;

    constexpr USN kMaxDirectWindow = 64LL * 1024LL * 1024LL;
    constexpr USN kTailWindow = 32LL * 1024LL * 1024LL;
    if (journal.NextUsn > journal.FirstUsn && (journal.NextUsn - journal.FirstUsn) <= kMaxDirectWindow) {
        req.StartUsn = journal.FirstUsn;
    } else {
        req.StartUsn = (journal.NextUsn > kTailWindow) ? (journal.NextUsn - kTailWindow) : journal.FirstUsn;
        if (req.StartUsn < journal.FirstUsn) req.StartUsn = journal.FirstUsn;
    }

    std::vector<uint8_t> buf(262144);
    std::map<DWORDLONG, std::string> rename_old_names;
    std::map<std::string, bool> seen_entries;
    std::vector<DeletedFileEntry> usn_entries;

    auto is_noise_binary = [](const std::string& nl) {
        static const char* kNoise[] = {
            "crashpad", "msedge", "chrome", "setup", "update", "vc_redist",
            "msbuild", "cl.exe", "link.exe", "conhost", "starscanner",
            "installer", "uninst", "tmp", "~"
        };
        if (nl.size() > 4 && nl.compare(nl.size() - 4, 4, ".jar") == 0) return false;
        if (LooksLikeKnownSuspiciousName(nl)) return false;
        for (const char* n : kNoise) {
            if (nl.find(n) != std::string::npos) return true;
        }
        return false;
    };

    USN initial_start_usn = req.StartUsn;
    int last_usn_pct = 5;
    int iterations = 0;
    const ULONGLONG deadline_ms = GetTickCount64() + 2500ULL;

    while (iterations < 512) {
        if (req.StartUsn >= journal.NextUsn || GetTickCount64() >= deadline_ms) break;
        ++iterations;

        if (progress && journal.NextUsn > initial_start_usn) {
            double frac = static_cast<double>(req.StartUsn - initial_start_usn) /
                          static_cast<double>(journal.NextUsn - initial_start_usn);
            int usn_pct = 5 + static_cast<int>((std::min)(94.0, (std::max)(0.0, frac * 94.0)));
            if (usn_pct > last_usn_pct) {
                last_usn_pct = usn_pct;
                progress(usn_pct, "5/6: Reading active-instance NTFS USN Journal...");
            }
        }

        DWORD bytes_ret = 0;
        if (!DeviceIoControlWithTimeout(vol.get(), FSCTL_READ_USN_JOURNAL, &req, sizeof(req),
                buf.data(), static_cast<DWORD>(buf.size()), &bytes_ret, 800)) {
            if (iterations == 1 && req.StartUsn > journal.FirstUsn) {
                req.StartUsn = journal.FirstUsn;
                initial_start_usn = req.StartUsn;
                if (!DeviceIoControlWithTimeout(vol.get(), FSCTL_READ_USN_JOURNAL, &req, sizeof(req),
                        buf.data(), static_cast<DWORD>(buf.size()), &bytes_ret, 800)) {
                    break;
                }
            } else {
                break;
            }
        }
        if (bytes_ret <= sizeof(USN)) break;
        USN next_usn = *reinterpret_cast<const USN*>(buf.data());
        if (next_usn <= req.StartUsn) break;
        req.StartUsn = next_usn;

        DWORD off = sizeof(USN);
        while (off + sizeof(USN_RECORD_V2) <= bytes_ret) {
            auto* rec = reinterpret_cast<const USN_RECORD_V2*>(buf.data() + off);
            if (rec->RecordLength == 0 || off + rec->RecordLength > bytes_ret) break;

            DWORDLONG parent_frn48 = rec->ParentFileReferenceNumber & 0x0000FFFFFFFFFFFFULL;
            bool in_active = false;
            std::string parent_dir;
            auto it_active = active_frn_to_dir.find(parent_frn48);
            if (it_active != active_frn_to_dir.end()) {
                in_active = true;
                parent_dir = it_active->second;
            } else {
                auto it_drop = drop_frn_to_dir.find(parent_frn48);
                if (it_drop != drop_frn_to_dir.end()) {
                    parent_dir = it_drop->second;
                } else {
                    off += rec->RecordLength;
                    continue;
                }
            }

            if (rec->MajorVersion == 2 && rec->FileNameLength > 0 &&
                static_cast<DWORD>(rec->FileNameOffset) + static_cast<DWORD>(rec->FileNameLength) <= rec->RecordLength) {
                std::wstring wname(reinterpret_cast<const wchar_t*>(
                    reinterpret_cast<const uint8_t*>(rec) + rec->FileNameOffset),
                    rec->FileNameLength / sizeof(wchar_t));
                std::string name = WideToUtf8(wname);
                std::string nl = ToLowerAscii(name);

                FILETIME ft{};
                ft.dwLowDateTime = rec->TimeStamp.LowPart;
                ft.dwHighDateTime = static_cast<DWORD>(rec->TimeStamp.HighPart);
                uint64_t ts = FileTimeToUnixSeconds(ft);

                if (IsTimestampRecent(ts, ctx)) {
                    bool is_jar = (nl.size() > 4 && nl.compare(nl.size() - 4, 4, ".jar") == 0);
                    bool is_exe_dll = (nl.size() > 4 &&
                        (nl.compare(nl.size() - 4, 4, ".exe") == 0 ||
                         nl.compare(nl.size() - 4, 4, ".dll") == 0));
                    bool is_jar_or_bin = in_active ? (is_jar || is_exe_dll) : is_exe_dll;

                    if ((rec->Reason & USN_REASON_RENAME_OLD_NAME) && is_jar_or_bin) {
                        rename_old_names[rec->FileReferenceNumber] = name;
                    }

                    bool had_old_bin = rename_old_names.count(rec->FileReferenceNumber) > 0;
                    bool is_del_ren = (rec->Reason & USN_REASON_FILE_DELETE) || (rec->Reason & USN_REASON_RENAME_NEW_NAME);
                    bool is_overwrite_jar = in_active && is_jar && (rec->Reason & USN_REASON_DATA_OVERWRITE);

                    if ((is_del_ren && (is_jar_or_bin || had_old_bin) && !is_noise_binary(nl)) ||
                        is_overwrite_jar) {
                        if (!in_active && (IsBenignJavaInstallerToken(nl) || (nl.rfind("jna", 0) == 0 && nl.size() <= 16))) {
                            off += rec->RecordLength;
                            continue;
                        }

                        std::string action;
                        std::string display_path = name;
                        std::string old_name_low;
                        if (rec->Reason & USN_REASON_FILE_DELETE) {
                            action = "Deleted";
                        } else if (rec->Reason & USN_REASON_RENAME_NEW_NAME) {
                            action = "Renamed";
                            auto it = rename_old_names.find(rec->FileReferenceNumber);
                            if (it != rename_old_names.end()) {
                                old_name_low = ToLowerAscii(it->second);
                                if (old_name_low == nl) action.clear();
                                else display_path = it->second + " -> " + name;
                            }
                        } else if (is_overwrite_jar) {
                            action = "Replaced";
                        }

                        if (!parent_dir.empty()) {
                            display_path = parent_dir + "\\" + display_path;
                        }
                        bool after_launch = (mc_start_sec > 0 && ts > mc_start_sec + 15);

                        // Skip routine pre-launch and startup-second launcher staging/toggles (.jar <-> .jar.disabled)
                        bool is_disabled_toggle = in_active && !after_launch && action == "Renamed" && !old_name_low.empty() &&
                            ((nl == old_name_low + ".disabled") || (old_name_low == nl + ".disabled"));
                        if (is_disabled_toggle) {
                            off += rec->RecordLength;
                            continue;
                        }

                        std::string ts_str = FormatLocalIso(ts);
                        std::string rel_mc = FormatRelativeToMc(ts, mc_start_sec);
                        bool sus_drop_name = LooksLikeKnownSuspiciousName(nl) || LooksLikeKnownSuspiciousName(old_name_low);

                        // Skip pre-launch & startup-window (<= 15s after MC launch) launcher staging/renames/replaces
                        // so OneClient/Modrinth/Prism modpack syncs at MC launch never flag 155 clean mods as High-Risk.
                        if (!after_launch && !sus_drop_name && !(in_active && action == "Deleted")) {
                            off += rec->RecordLength;
                            continue;
                        }

                        std::string dedup_key = action + "|" + ToLowerAscii(display_path) + "|" + ts_str.substr(0, 16);
                        if (!action.empty() && !seen_entries.count(dedup_key)) {
                            seen_entries[dedup_key] = true;
                            DeletedFileEntry dr;
                            dr.path = display_path;
                            dr.action = action;
                            dr.source = in_active ? "Active Instance USN" : "Downloads / Desktop USN";
                            dr.timestamp = ts_str;
                            dr.timestamp_unix = ts;
                            dr.relative_to_mc = rel_mc;
                            dr.recent = true;
                            dr.in_active_instance = in_active;
                            dr.after_mc_launch = after_launch;
                            usn_entries.push_back(dr);

                            if (in_active && (is_jar || display_path.find(".jar") != std::string::npos)) {
                                if (after_launch || sus_drop_name) {
                                    Finding f;
                                    f.module = "Forensics";
                                    f.signature_id = "for_active_instance_jar_" + ToLowerAscii(action);
                                    f.name = "Active Instance JAR " + action + (after_launch ? " (After MC Launch!): " : ": ") + name;
                                    f.severity = after_launch ? Severity::Detected : Severity::Suspicious;
                                    f.confidence = after_launch ? 88 : 78;
                                    f.evidence = "USN Journal inside open Minecraft instance (" + action + "): " + display_path;
                                    f.timestamp_unix = ts;
                                    f.timestamp = ts_str;
                                    report.findings.push_back(std::move(f));
                                }
                            } else if (in_active && is_exe_dll) {
                                if (after_launch || sus_drop_name) {
                                    Finding f;
                                    f.module = "Forensics";
                                    f.signature_id = "for_active_instance_bin_" + ToLowerAscii(action);
                                    f.name = "Active Instance Binary " + action + (after_launch ? " (After MC Launch!): " : ": ") + name;
                                    f.severity = after_launch ? Severity::Detected : Severity::Suspicious;
                                    f.confidence = after_launch ? 90 : 80;
                                    f.evidence = "USN Journal inside open Minecraft instance (" + action + " .exe/.dll): " + display_path;
                                    f.timestamp_unix = ts;
                                    f.timestamp = ts_str;
                                    report.findings.push_back(std::move(f));
                                }
                            } else if (!in_active && (after_launch || sus_drop_name)) {
                                Finding f;
                                f.module = "Forensics";
                                f.signature_id = "for_drop_bin_" + ToLowerAscii(action);
                                f.name = "Downloads/Desktop Binary " + action + (after_launch ? " (After MC Launch): " : ": ") + name;
                                f.severity = (after_launch && sus_drop_name) ? Severity::Detected : Severity::Suspicious;
                                f.confidence = (after_launch && sus_drop_name) ? 88 : 72;
                                f.evidence = "USN Journal (" + dr.source + ", " + action + "): " + display_path;
                                f.timestamp_unix = ts;
                                f.timestamp = ts_str;
                                report.findings.push_back(std::move(f));
                            }
                        }
                    }
                }
            }
            off += rec->RecordLength;
        }
    }

    // Keep the most recent 60 USN entries (newest first)
    size_t start_idx = (usn_entries.size() > 60) ? (usn_entries.size() - 60) : 0;
    for (size_t i = usn_entries.size(); i > start_idx; --i) {
        report.deleted_renamed.push_back(std::move(usn_entries[i - 1]));
    }
}

void InspectOracleJavaUsage(const ScanContext& ctx, ScanReport& report) {
    std::wstring usage_dir = L"C:\\ProgramData\\Oracle\\Java\\.oracle_jre_usage";
    std::error_code ec;
    if (!fs::exists(usage_dir, ec) || !fs::is_directory(usage_dir, ec)) return;

    int hits = 0;
    for (const auto& entry : fs::directory_iterator(usage_dir, fs::directory_options::skip_permission_denied, ec)) {
        if (!entry.is_regular_file(ec) || hits >= 5) continue;
        WIN32_FILE_ATTRIBUTE_DATA fad{};
        if (!GetFileAttributesExW(entry.path().wstring().c_str(), GetFileExInfoStandard, &fad)) continue;
        uint64_t ts = FileTimeToUnixSeconds(fad.ftLastWriteTime);
        if (!IsTimestampRecent(ts, ctx)) continue;

        UniqueHandle fh(CreateFileW(entry.path().wstring().c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr));
        if (!fh.valid()) continue;

        LARGE_INTEGER sz{};
        if (!GetFileSizeEx(fh.get(), &sz) || sz.QuadPart <= 0) continue;
        size_t to_read = static_cast<size_t>((std::min<LONGLONG>)(sz.QuadPart, 65536));
        std::string txt(to_read, '\0');
        DWORD got = 0;
        if (!ReadFile(fh.get(), txt.data(), static_cast<DWORD>(to_read), &got, nullptr) || got == 0) continue;
        txt.resize(got);

        size_t start = 0;
        while (start < txt.size() && hits < 5) {
            size_t nl_pos = txt.find('\n', start);
            std::string line = (nl_pos == std::string::npos) ? txt.substr(start) : txt.substr(start, nl_pos - start);
            start = (nl_pos == std::string::npos) ? txt.size() : (nl_pos + 1);
            std::string low = ToLowerAscii(line);
            bool sus_kw = LooksLikeKnownSuspiciousName(low);
            bool drop_jar = (low.find(".jar") != std::string::npos) &&
                (low.find("\\downloads\\") != std::string::npos || low.find("\\temp\\") != std::string::npos) &&
                !IsBenignJavaInstallerToken(low);
            if (sus_kw || drop_jar) {
                ++hits;
                Finding f;
                f.module = "Forensics";
                f.signature_id = "for_oracle_jre_usage";
                f.name = sus_kw ? "Oracle JRE Usage Logged Cheat Execution" : "Oracle JRE Usage Logged External JAR";
                f.severity = sus_kw ? Severity::Detected : Severity::Suspicious;
                f.confidence = sus_kw ? 88 : 74;
                f.evidence = WideToUtf8(entry.path().filename().wstring()) + ": " + line;
                f.timestamp_unix = ts;
                f.timestamp = FormatLocalIso(ts);
                report.findings.push_back(std::move(f));
            }
        }
    }
}

void InspectDnsCache(const ScanContext& ctx, ScanReport& report) {
    struct DnsCacheEntryNode {
        DnsCacheEntryNode* pNext;
        PWSTR pszName;
        USHORT wType;
        USHORT wDataLength;
        ULONG dwFlags;
    };
    using FnDnsGetCacheDataTable = BOOL(WINAPI*)(DnsCacheEntryNode**);
    using FnDnsFree = VOID(WINAPI*)(PVOID, int);

    HMODULE h_dns = LoadLibraryW(L"dnsapi.dll");
    if (!h_dns) return;
    auto fn_table = reinterpret_cast<FnDnsGetCacheDataTable>(GetProcAddress(h_dns, "DnsGetCacheDataTable"));
    auto fn_free = reinterpret_cast<FnDnsFree>(GetProcAddress(h_dns, "DnsFree"));
    if (!fn_table || !fn_free) {
        FreeLibrary(h_dns);
        return;
    }

    static const uint8_t kCheatDomXor[][24] = {
        {0x3D,0x28,0x33,0x37,0x39,0x36,0x33,0x3F,0x34,0x2E,0x74,0x2A,0x36,0x00}, // grimclient.pl
        {0x3D,0x28,0x33,0x37,0x39,0x36,0x33,0x3F,0x34,0x2E,0x74,0x3F,0x2F,0x00}, // grimclient.eu
        {0x2C,0x3B,0x2A,0x3F,0x74,0x3D,0x3D,0x00},                               // vape.gg
        {0x35,0x34,0x36,0x33,0x34,0x3F,0x74,0x2C,0x3B,0x2A,0x3F,0x74,0x3D,0x3D,0x00}, // online.vape.gg
        {0x3E,0x28,0x33,0x2A,0x74,0x3D,0x3D,0x00},                               // drip.gg
        {0x34,0x3F,0x2C,0x3F,0x28,0x36,0x3B,0x39,0x31,0x74,0x33,0x34,0x00},      // neverlack.in
        {0x29,0x36,0x33,0x34,0x31,0x23,0x74,0x3D,0x3D,0x00},                     // slinky.gg
        {0x3E,0x35,0x35,0x37,0x29,0x3E,0x3B,0x23,0x39,0x36,0x33,0x3F,0x34,0x2E,0x74,0x39,0x35,0x37,0x00}, // doomsdayclient.com
        {0x3E,0x35,0x35,0x37,0x29,0x3E,0x3B,0x23,0x39,0x36,0x33,0x3F,0x34,0x2E,0x74,0x34,0x3F,0x2E,0x00}, // doomsdayclient.net
        {0x2A,0x28,0x3F,0x29,0x2E,0x33,0x3D,0x3F,0x39,0x36,0x33,0x3F,0x34,0x2E,0x74,0x2C,0x33,0x2A,0x00}, // prestigeclient.vip
        {0x3F,0x34,0x2E,0x28,0x35,0x2A,0x23,0x74,0x39,0x36,0x2F,0x38,0x00},      // entropy.club
        {0x3E,0x28,0x3F,0x3B,0x37,0x39,0x36,0x33,0x3F,0x34,0x2E,0x74,0x22,0x23,0x20,0x00}, // dreamclient.xyz
        {0x2D,0x32,0x33,0x2E,0x3F,0x35,0x2F,0x2E,0x74,0x36,0x35,0x36,0x00},      // whiteout.lol
        {0x38,0x35,0x20,0x3F,0x74,0x3E,0x3F,0x2C,0x00},                          // boze.dev
        {0x3C,0x2F,0x2E,0x2F,0x28,0x3F,0x39,0x36,0x33,0x3F,0x34,0x2E,0x74,0x34,0x3F,0x2E,0x00}, // futureclient.net
        {0x31,0x3B,0x28,0x37,0x3B,0x74,0x28,0x33,0x2A,0x00},                     // karma.rip
        {0x28,0x2F,0x29,0x32,0x3F,0x28,0x32,0x3B,0x39,0x31,0x74,0x35,0x28,0x3D,0x00} // rusherhack.org
    };

    std::vector<std::string> domains;
    domains.reserve(std::size(kCheatDomXor));
    for (const auto& row : kCheatDomXor) {
        domains.push_back(DecodeXor5A(row, sizeof(row)));
    }

    DnsCacheEntryNode* head = nullptr;
    if (!fn_table(&head) || !head) {
        FreeLibrary(h_dns);
        return;
    }

    std::vector<std::string> seen;
    DnsCacheEntryNode* cur = head;
    while (cur) {
        DnsCacheEntryNode* next = cur->pNext;
        if (cur->pszName) {
            std::string name_low = ToLowerAscii(WideToUtf8(cur->pszName));
            if (seen.size() < 15) {
                for (const auto& dom : domains) {
                    bool exact = (name_low == dom);
                    bool sub = (name_low.size() > dom.size() + 1 &&
                                name_low.compare(name_low.size() - dom.size(), dom.size(), dom) == 0 &&
                                name_low[name_low.size() - dom.size() - 1] == '.');
                    if (exact || sub) {
                        if (std::find(seen.begin(), seen.end(), name_low) == seen.end()) {
                            seen.push_back(name_low);
                            Finding f;
                            f.module = "Forensics";
                            f.signature_id = "for_dns_cache_cheat";
                            f.name = "Cached Cheat Domain Lookup: " + name_low;
                            f.severity = Severity::Detected;
                            f.confidence = 92;
                            f.evidence = "Local Windows DNS resolver cache contains query for known client/loader domain: " + name_low;
                            f.timestamp = FormatLocalIso(ctx.scan_start_utc_sec);
                            report.findings.push_back(std::move(f));
                        }
                        break;
                    }
                }
            }
            fn_free(cur->pszName, 0); // DnsFreeFlat = 0
        }
        fn_free(cur, 0);
        cur = next;
    }
    FreeLibrary(h_dns);
}

bool IsBenignDeletedRuntimeExe(const std::string& low) {
    static const char* kBenign[] = {
        "setup", "install", "update", "unins", "chrome", "msedge", "firefox",
        "discord", "steam", "nvidia", "amd", "intel", "microsoft", "windows",
        "msiexec", "vcredist", "vc_redist", "dotnet", "java", "javaw",
        "prism", "lunar", "badlion", "feather", "modrinth", "curseforge",
        "obs", "medal", "overwolf", "rtss", "7z", "winrar", "starscanner",
        "winget", "choco", "npm", "node", "python", "git", "code", "cmake",
        "cl.exe", "link.exe", "msbuild"
    };
    for (const char* b : kBenign) {
        if (low.find(b) != std::string::npos) return true;
    }
    return false;
}

void InspectBamExecutions(const ScanContext& ctx, ScanReport& report) {
    HKEY h_root = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings",
                      0, KEY_READ, &h_root) != ERROR_SUCCESS) {
        return;
    }

    uint64_t mc_start = 0;
    if (!ctx.mc_instances.empty()) mc_start = ctx.mc_instances[0].mc_start_utc_sec;
    int cheat_hits = 0;
    int del_hits = 0;
    std::error_code ec;

    for (DWORD sub_i = 0; sub_i < 64 && (cheat_hits < 10 || del_hits < 10); ++sub_i) {
        wchar_t sub_name[256]{};
        DWORD sub_len = 256;
        if (RegEnumKeyExW(h_root, sub_i, sub_name, &sub_len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
            break;
        }
        HKEY h_sid = nullptr;
        if (RegOpenKeyExW(h_root, sub_name, 0, KEY_READ, &h_sid) != ERROR_SUCCESS) continue;

        for (DWORD val_i = 0; val_i < 1024 && (cheat_hits < 10 || del_hits < 10); ++val_i) {
            wchar_t val_name[1024]{};
            DWORD val_len = 1024;
            DWORD reg_type = 0;
            uint8_t val_data[64]{};
            DWORD data_len = sizeof(val_data);
            LSTATUS st = RegEnumValueW(h_sid, val_i, val_name, &val_len, nullptr, &reg_type, val_data, &data_len);
            if (st == ERROR_NO_MORE_ITEMS) break;
            if (st != ERROR_SUCCESS || reg_type != REG_BINARY || data_len < 8 || val_len < 4) continue;

            FILETIME ft{};
            std::memcpy(&ft.dwLowDateTime, val_data, 4);
            std::memcpy(&ft.dwHighDateTime, val_data + 4, 4);
            uint64_t ts = FileTimeToUnixSeconds(ft);
            if (!IsTimestampRecent(ts, ctx)) continue;

            std::wstring raw_path(val_name, val_len);
            std::wstring dos_path = NtDevicePathToDosPath(raw_path);
            if (dos_path.empty()) dos_path = raw_path;

            std::string display_path = RedactPath(WideToUtf8(dos_path), ctx.username_lower);
            std::string path_low = ToLowerAscii(WideToUtf8(dos_path));
            std::string fname = WideToUtf8(fs::path(dos_path).filename().wstring());
            std::string fname_low = ToLowerAscii(fname);
            if (fname_low.rfind("starscanner_", 0) == 0 || path_low.rfind("c:\\windows\\", 0) == 0) continue;

            if (LooksLikeKnownSuspiciousName(fname_low) && cheat_hits < 10) {
                ++cheat_hits;
                Finding f;
                f.module = "Forensics";
                f.signature_id = "for_bam_cheat_exe";
                f.name = "BAM Executed Known Client/Loader: " + fname;
                f.severity = Severity::Detected;
                f.confidence = 92;
                f.evidence = "Windows BAM execution record: " + display_path;
                f.timestamp_unix = ts;
                f.timestamp = FormatRelativeToMc(ts, mc_start);
                report.findings.push_back(std::move(f));
                continue;
            }

            if (del_hits < 10 && mc_start > 0 && ts >= mc_start &&
                !dos_path.empty() && dos_path.size() > 2 && dos_path[1] == L':' &&
                !fs::exists(dos_path, ec) && !IsBenignDeletedRuntimeExe(path_low)) {
                ++del_hits;
                Finding f;
                f.module = "Forensics";
                f.signature_id = "for_bam_deleted_exe";
                f.name = "Self-Deleted Executable After MC Launch: " + fname;
                f.severity = Severity::Suspicious;
                f.confidence = 80;
                f.evidence = "Executed via Windows BAM after MC launch and no longer exists on disk: " + display_path;
                f.timestamp_unix = ts;
                f.timestamp = FormatRelativeToMc(ts, mc_start);
                report.findings.push_back(std::move(f));
            }
        }
        RegCloseKey(h_sid);
    }
    RegCloseKey(h_root);
}

} // namespace

void RunForensicsModule(const ScanContext& ctx, ScanReport& report, const ProgressCallback& progress) {
    if (!ctx.mc_instances.empty()) {
        if (progress) progress(5, "5/6: Reading active-instance NTFS USN Journal...");
        InspectUsnJournal(ctx, report, progress);
    } else {
        if (progress) progress(65, "5/6: Active-instance journal skipped.");
    }
    if (progress) progress(75, "5/6: Inspecting local DNS cache for client lookups...");
    InspectDnsCache(ctx, report);
    if (progress) progress(88, "5/6: Checking Windows BAM execution records...");
    InspectBamExecutions(ctx, report);
    if (progress) progress(95, "5/6: Checking Oracle JRE usage logs...");
    InspectOracleJavaUsage(ctx, report);
    if (progress) progress(100, "5/6: Forensics complete.");
}

} // namespace star
