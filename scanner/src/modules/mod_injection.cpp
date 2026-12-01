#include "star/modules.hpp"
#include "star/aho_corasick.hpp"
#include "star/crypto_sigs.hpp"
#include "star/win_utils.hpp"
#include <windows.h>
#include <winternl.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <algorithm>
#include <cstring>
#include <filesystem>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace star {

namespace {
namespace fs = std::filesystem;

using FnNtQueryInformationThread = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
using FnNtQuerySystemInformation = NTSTATUS(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
using FnRtlGetCompressionWorkSpaceSize = NTSTATUS(NTAPI*)(USHORT, PULONG, PULONG);
using FnRtlDecompressBufferEx = NTSTATUS(NTAPI*)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, PULONG, PVOID);
constexpr ULONG kThreadQuerySetWin32StartAddress = 9;
constexpr ULONG kSystemExtendedHandleInformation = 64;

std::string DecodeHexLit(const char* hex) {
    std::string s;
    for (size_t i = 0; hex[i] && hex[i + 1]; i += 2) {
        auto nib = [](char c) -> uint8_t {
            return (c >= '0' && c <= '9') ? static_cast<uint8_t>(c - '0') : static_cast<uint8_t>(c - 'a' + 10);
        };
        s.push_back(static_cast<char>((nib(hex[i]) << 4) | nib(hex[i + 1])));
    }
    return s;
}

struct SystemHandleTableEntryInfoEx {
    PVOID Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
};

struct SystemHandleInformationEx {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    SystemHandleTableEntryInfoEx Handles[1];
};

bool IsExecutableProtect(DWORD protect) {
    DWORD p = protect & 0xFF;
    return p == PAGE_EXECUTE || p == PAGE_EXECUTE_READ ||
           p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
}

template <typename T>
bool ReadLe(const uint8_t* data, size_t size, size_t off, T& out) {
    if (!data || off > size || sizeof(T) > size - off) return false;
    std::memcpy(&out, data + off, sizeof(T));
    return true;
}

bool HasValidPeHeader(HANDLE proc, LPCVOID base) {
    uint8_t hdr[4096]{};
    SIZE_T got = 0;
    if (!ReadProcessMemory(proc, base, hdr, sizeof(hdr), &got) || got < 256) return false;
    if (hdr[0] != 'M' || hdr[1] != 'Z') return false;
    uint32_t e_lfanew = 0;
    if (!ReadLe(hdr, got, 0x3C, e_lfanew)) return false;
    if (e_lfanew < 0x40 || e_lfanew > got - sizeof(IMAGE_NT_HEADERS64)) return false;
    uint32_t pe_sig = 0;
    return ReadLe(hdr, got, e_lfanew, pe_sig) && pe_sig == IMAGE_NT_SIGNATURE;
}

bool HasPackedSectionOnDisk(const std::wstring& path) {
    UniqueHandle f(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, 0, nullptr));
    if (!f.valid()) return false;
    uint8_t hdr[4096]{};
    DWORD got = 0;
    if (!ReadFile(f.get(), hdr, sizeof(hdr), &got, nullptr) || got < 256) return false;
    if (hdr[0] != 'M' || hdr[1] != 'Z') return false;
    uint32_t e_lfanew = 0;
    if (!ReadLe(hdr, got, 0x3C, e_lfanew)) return false;
    if (e_lfanew < 0x40 || e_lfanew > got - sizeof(IMAGE_NT_HEADERS64)) return false;
    IMAGE_NT_HEADERS64 nt{};
    if (!ReadLe(hdr, got, e_lfanew, nt) || nt.Signature != IMAGE_NT_SIGNATURE) return false;
    size_t sec_off = static_cast<size_t>(e_lfanew) + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + nt.FileHeader.SizeOfOptionalHeader;
    if (sec_off > got) return false;
    for (WORD s = 0; s < nt.FileHeader.NumberOfSections && sec_off + sizeof(IMAGE_SECTION_HEADER) <= got; ++s) {
        IMAGE_SECTION_HEADER sh{};
        if (!ReadLe(hdr, got, sec_off, sh)) break;
        sec_off += sizeof(IMAGE_SECTION_HEADER);
        char nm[9]{};
        std::memcpy(nm, sh.Name, 8);
        std::string sl = ToLowerAscii(nm);
        if (sl.find("vmp") != std::string::npos || sl.find("themida") != std::string::npos ||
            sl.find("winlice") != std::string::npos || sl.find("upx") != std::string::npos) {
            return true;
        }
    }
    return false;
}

std::string FilenameLowerFromPath(const std::string& path_lower) {
    auto slash = path_lower.find_last_of("\\/");
    return (slash == std::string::npos) ? path_lower : path_lower.substr(slash + 1);
}

// JNA extracts its jnidispatch native next to Java code as %TEMP%\jna<digits>.dll or
// %TEMP%\jna-<random>/jna<digits>.dll. It is unsigned by design and loaded by many
// mods, launchers and Discord integrations, so it must never be treated as a drop.
bool IsJnaExtractedNative(const std::string& path_lower) {
    std::string fn = FilenameLowerFromPath(path_lower);
    if (fn.find("jnidispatch") != std::string::npos) return true;
    if (fn.rfind("jna", 0) != 0 || fn.size() < 8) return false;
    if (fn.compare(fn.size() - 4, 4, ".dll") != 0) return false;
    bool has_digit = false;
    for (size_t i = 3; i + 4 < fn.size(); ++i) {
        char c = fn[i];
        if (c >= '0' && c <= '9') {
            has_digit = true;
        } else if (c != '-' && c != '_') {
            return false;
        }
    }
    return has_digit;
}

bool IsAllowlistedPathOrLauncher(const std::string& path_lower, const std::string& game_dir_lower, const DecryptedMetadata& meta) {
    if (IsJnaExtractedNative(path_lower)) return true;
    for (const auto& ap : meta.allowlist_dll_paths) {
        if (path_lower.find(ToLowerAscii(ap)) != std::string::npos) return true;
    }
    static const char* kTrustedPathTokens[] = {
        "\\java\\", "\\jdk", "\\jre", "\\zulu", "\\temurin", "\\corretto", "\\graalvm",
        "\\.dawn\\", "\\.feather\\", "\\oneclient\\", "\\metadata\\natives\\", "\\.djl.ai\\",
        "\\modrinthapp\\", "\\.lunarclient\\", "\\badlion",
        "\\prismlauncher\\", "\\multimc\\", "\\curseforge\\",
        "\\nvidia", "\\amd\\", "\\intel\\", "\\discord\\", "\\steam\\",
        "\\obs-studio\\", "\\medal\\", "\\medal.tv", "\\overwolf\\", "\\rivatuner", "\\rtss",
        "\\msi afterburner", "\\nvidia share", "\\epic games\\", "\\program files\\windowsapps\\",
        "eos-jni-shim", "eos_jni.dll", "tokenizers.dll", "libwinpthread-1.dll", "libgcc_s_seh-1.dll", "libstdc++-6.dll",
        "libopus4j", "librnnoise4j", "libspeex4j", "liblame4j", "c2me-opts-natives",
        "lwjgl", "jnidispatch", "sqlite", "openal", "glfw", "jemalloc",
        "shaderc", "discord_game_sdk", "jansi", "netty_transport", "vulkan",
        "tracy_native", "dawn-profiling-agent"
    };
    for (const char* tok : kTrustedPathTokens) {
        if (path_lower.find(tok) != std::string::npos) return true;
    }
    if (!game_dir_lower.empty()) {
        auto pos = game_dir_lower.find("\\profiles\\");
        if (pos != std::string::npos) {
            std::string root = game_dir_lower.substr(0, pos + 1);
            if (path_lower.rfind(root, 0) == 0) return true;
        }
    }
    return false;
}

bool IsSignerAllowlisted(const std::string& signer_cn, const DecryptedMetadata& meta) {
    if (signer_cn.empty()) return false;
    std::string sl = ToLowerAscii(signer_cn);
    for (const auto& a : meta.allowlist_signers) {
        if (sl.find(ToLowerAscii(a)) != std::string::npos) return true;
    }
    return false;
}

bool IsHighRiskDropLocation(const std::string& path_lower) {
    return path_lower.find("\\downloads\\") != std::string::npos ||
           path_lower.find("\\desktop\\") != std::string::npos ||
           path_lower.find("\\appdata\\local\\temp\\") != std::string::npos ||
           path_lower.find("\\users\\public\\") != std::string::npos;
}

bool IsSafeMappedJarLocation(const std::string& path_lower, const EnvironmentInfo& mc) {
    auto starts_with_nonempty = [&](const std::string& dir_utf8) -> bool {
        if (dir_utf8.empty()) return false;
        std::string dl = ToLowerAscii(dir_utf8);
        return path_lower.rfind(dl, 0) == 0;
    };
    if (starts_with_nonempty(mc.game_dir) || starts_with_nonempty(mc.mods_dir) || starts_with_nonempty(mc.versions_dir)) {
        return true;
    }
    if (!mc.game_dir.empty()) {
        std::string gl = ToLowerAscii(mc.game_dir);
        auto pos = gl.find("\\profiles\\");
        if (pos != std::string::npos) {
            std::string root = gl.substr(0, pos + 1);
            if (path_lower.rfind(root, 0) == 0) return true;
        }
    }
    static const char* kSafeJarTokens[] = {
        "\\java\\", "\\jdk", "\\jre", "\\zulu", "\\temurin", "\\corretto", "\\graalvm",
        "\\.minecraft\\libraries\\", "\\.minecraft\\versions\\", "\\.dawn\\", "\\.feather\\",
        "\\oneclient\\", "\\modrinthapp\\", "\\.lunarclient\\", "\\badlion", "\\prismlauncher\\",
        "\\multimc\\", "\\curseforge\\"
    };
    for (const char* tok : kSafeJarTokens) {
        if (path_lower.find(tok) != std::string::npos) return true;
    }
    return false;
}

struct CompiledMemSigs {
    struct Entry {
        SignatureDef def;
        std::vector<uint32_t> primary_tags;
        std::vector<uint32_t> and_tags;
    };
    std::vector<Entry> entries;
    std::vector<AndRule> and_rules;
    AhoCorasick ac;
};

bool IsBenignJavaInstallerJar(const std::string& path_lower) {
    static const char* kSafeInstallers[] = {
        "fabric-installer", "optifine", "forge", "neoforge", "iris-installer", "quilt-installer"
    };
    for (const char* k : kSafeInstallers) {
        if (path_lower.find(k) != std::string::npos) return true;
    }
    return false;
}

void InspectDeletedMappedJarBytes(
    HANDLE proc,
    uintptr_t base,
    size_t region_size,
    const std::string& jar_name,
    const std::string& red_path,
    const CompiledMemSigs& sig_eng,
    const std::string& now_str,
    ScanReport& report) {
    auto decode_pat = [](const uint8_t* enc, size_t n) -> std::string {
        std::string s(n, '\0');
        for (size_t i = 0; i < n; ++i) s[i] = static_cast<char>(enc[i] ^ 0x5Au);
        return s;
    };
    static const uint8_t kP1[] = { 0x36, 0x74, 0x2A, 0x34, 0x3D, 0x2F, 0x2E }; // 7 bytes
    static const uint8_t kP2[] = { 0x3B, 0x3D, 0x3F, 0x34, 0x2E, 0x77, 0x39, 0x36, 0x3B, 0x29, 0x29 };
    static const uint8_t kP3[] = { 0x39, 0x3B, 0x34, 0x77, 0x28, 0x3F, 0x2E, 0x28, 0x3B, 0x34, 0x29, 0x3C, 0x35, 0x28, 0x37, 0x77, 0x39, 0x36, 0x3B, 0x29, 0x29, 0x3F, 0x29 };
    static const uint8_t kP4[] = { 0x36, 0x34, 0x3F, 0x2E, 0x75, 0x30, 0x3B, 0x2C, 0x3B, 0x75 };
    AhoCorasick agent_ac;
    agent_ac.AddPattern(decode_pat(kP1, sizeof(kP1)), 1);
    agent_ac.AddPattern(decode_pat(kP2, sizeof(kP2)), 2);
    agent_ac.AddPattern(decode_pat(kP3, sizeof(kP3)), 3);
    agent_ac.AddPattern(decode_pat(kP4, sizeof(kP4)), 4);
    agent_ac.Build();

    MatchCollector ahits, shits;
    shits.SetAndRules(sig_eng.and_rules);

    size_t scan_sz = (std::min)(region_size, size_t{32ULL * 1024ULL * 1024ULL});
    constexpr size_t kChunk = 512 * 1024;
    std::vector<uint8_t> buf(kChunk + 512);
    std::vector<uint8_t> tail;
    for (size_t off = 0; off < scan_sz; off += kChunk) {
        size_t to_read = (std::min)(kChunk, scan_sz - off);
        size_t prefix = tail.size();
        if (prefix > 0) std::memcpy(buf.data(), tail.data(), prefix);
        SIZE_T got = 0;
        if (!ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(base + off), buf.data() + prefix, to_read, &got) || got == 0) {
            break;
        }
        size_t total = prefix + got;
        ExtractStringsAndScan(buf.data(), total, agent_ac, ahits, 4);
        ExtractStringsAndScan(buf.data(), total, sig_eng.ac, shits, 4);
        if (got > 512) tail.assign(buf.data() + total - 512, buf.data() + total);
        else tail.clear();
    }

    std::string extra;
    if (ahits.HasTag(1)) {
        extra += " ";
        extra += decode_pat(kP1, sizeof(kP1));
    }
    if (ahits.HasTag(2) || ahits.HasTag(3)) extra += " Agent-Manifest";
    if (ahits.HasTag(4)) extra += " net/java/*";
    for (size_t idx = 0; idx < sig_eng.entries.size(); ++idx) {
        const auto& se = sig_eng.entries[idx];
        if (se.def.weak) continue;
        bool hit = !se.and_tags.empty() ? shits.HasAndRule(static_cast<uint32_t>(idx)) : false;
        if (!hit && se.and_tags.empty()) {
            for (uint32_t t : se.primary_tags) {
                if (shits.HasTag(t)) { hit = true; break; }
            }
        }
        if (hit) { extra += " Sig:" + se.def.name; break; }
    }

    Finding f;
    f.module = "Injection";
    f.signature_id = "inj_deleted_mapped_jar";
    f.name = "External Injected JAR Mapped in Minecraft (Deleted From Disk): " + jar_name;
    f.severity = Severity::Detected;
    f.confidence = 95;
    f.evidence = red_path + " is still mapped in Minecraft memory after deletion from disk" +
        (extra.empty() ? "." : (" | Markers:" + extra));
    f.timestamp = now_str;
    report.findings.push_back(std::move(f));
}

bool HasSuspiciousExeKeyword(const std::string& path_lower) {
    static const uint8_t kSusXor[][12] = {
        {0x3B,0x2F,0x2E,0x35,0x39,0x36,0x33,0x39,0x31,0x3F,0x28,0x00},
        {0x39,0x36,0x33,0x39,0x31,0x3F,0x28,0x00,0,0,0,0},
        {0x33,0x34,0x30,0x3F,0x39,0x2E,0x35,0x28,0x00,0,0,0},
        {0x33,0x34,0x30,0x3D,0x3F,0x34,0x00,0,0,0,0,0},
        {0x2C,0x3B,0x2A,0x3F,0x00,0,0,0,0,0,0,0},
        {0x3E,0x35,0x35,0x37,0x29,0x3E,0x3B,0x23,0x00,0,0,0},
        {0x2D,0x2F,0x28,0x29,0x2E,0x00,0,0,0,0,0,0},
        {0x37,0x3F,0x2E,0x3F,0x35,0x28,0x00,0,0,0,0,0},
        {0x3D,0x28,0x33,0x37,0x00,0,0,0,0,0,0,0},
        {0x3D,0x32,0x35,0x29,0x2E,0x00,0,0,0,0,0,0},
        {0x31,0x33,0x36,0x36,0x3B,0x2F,0x28,0x3B,0x00,0,0,0},
        {0x2E,0x28,0x33,0x3D,0x3D,0x3F,0x28,0x38,0x35,0x2E,0x00,0},
        {0x28,0x3F,0x3B,0x39,0x32,0x00,0,0,0,0,0,0},
        {0x2C,0x3F,0x36,0x35,0x39,0x33,0x2E,0x23,0x00,0,0,0},
        {0x3B,0x33,0x37,0x3B,0x29,0x29,0x33,0x29,0x2E,0x00,0,0},
        {0x38,0x23,0x2A,0x3B,0x29,0x29,0x00,0,0,0,0,0}
    };
    for (const auto& row : kSusXor) {
        std::string s;
        for (size_t i = 0; i < 12 && row[i] != 0; ++i) s.push_back(static_cast<char>(row[i] ^ 0x5Au));
        if (!s.empty() && path_lower.find(s) != std::string::npos) return true;
    }
    return false;
}

std::string ReadRemoteAsciiZ(HANDLE proc, uintptr_t addr, size_t max_len = 128) {
    if (addr == 0) return {};
    std::string buf(max_len, '\0');
    SIZE_T got = 0;
    if (!ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(addr), buf.data(), max_len, &got) || got == 0) return {};
    buf.resize(got);
    auto nul = buf.find('\0');
    if (nul != std::string::npos) buf.resize(nul);
    for (char c : buf) {
        if (static_cast<unsigned char>(c) < 0x20 || static_cast<unsigned char>(c) > 0x7E) return {};
    }
    return buf;
}

struct ThreadTimingSample {
    uintptr_t start_addr = 0;
    uint64_t created_unix = 0;
};

std::vector<ThreadTimingSample> CollectProcessThreadTimings(DWORD pid, FnNtQueryInformationThread fn_qthread) {
    std::vector<ThreadTimingSample> out;
    if (!fn_qthread) return out;
    UniqueHandle tsnap(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0));
    if (!tsnap.valid()) return out;

    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    if (Thread32First(tsnap.get(), &te)) {
        do {
            if (te.th32OwnerProcessID != pid) continue;
            UniqueHandle th(OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, te.th32ThreadID));
            if (!th.valid()) continue;
            PVOID sa = nullptr;
            ULONG ret = 0;
            if (fn_qthread(th.get(), kThreadQuerySetWin32StartAddress, &sa, sizeof(sa), &ret) == 0 && sa) {
                FILETIME ct{}, et{}, kt{}, ut{};
                uint64_t csec = 0;
                if (GetThreadTimes(th.get(), &ct, &et, &kt, &ut)) {
                    csec = FileTimeToUnixSeconds(ct);
                }
                out.push_back({ reinterpret_cast<uintptr_t>(sa), csec });
            }
        } while (Thread32Next(tsnap.get(), &te));
    }
    return out;
}

CompiledMemSigs BuildDllSignatureEngine() {
    CompiledMemSigs eng;
    uint32_t next_tag = 1;
    ForEachSignatureChunk("memory", [&](const std::vector<SignatureDef>& chunk) {
        for (const auto& s : chunk) {
            CompiledMemSigs::Entry e;
            e.def = s;
            size_t idx = eng.entries.size();
            for (const auto& p : s.patterns) {
                uint32_t t = next_tag++;
                eng.ac.AddPattern(p, t);
                e.primary_tags.push_back(t);
            }
            for (const auto& ap : s.and_patterns) {
                uint32_t t = next_tag++;
                eng.ac.AddPattern(ap, t);
                e.and_tags.push_back(t);
            }
            if (!e.primary_tags.empty() && !e.and_tags.empty()) {
                for (uint32_t pt : e.primary_tags) {
                    for (uint32_t at : e.and_tags) {
                        eng.and_rules.push_back({ static_cast<uint32_t>(idx), pt, at });
                    }
                }
            }
            eng.entries.push_back(std::move(e));
        }
    });
    eng.ac.Build();
    return eng;
}

InjectedDllInfo InspectRemoteDllImage(
    HANDLE proc,
    const EnvironmentInfo& mc,
    uintptr_t base,
    size_t fallback_region_size,
    const std::wstring& disk_path,
    const std::string& method,
    const std::vector<ThreadTimingSample>& threads,
    const CompiledMemSigs& sig_eng,
    const std::string& username_lower,
    uint64_t now_sec) {

    InjectedDllInfo info;
    info.injection_method = method;

    char base_hex[32]{};
    std::snprintf(base_hex, sizeof(base_hex), "0x%llX", static_cast<unsigned long long>(base));

    if (!disk_path.empty()) {
        std::string p8 = WideToUtf8(disk_path);
        info.path_or_base = RedactPath(p8, username_lower);
        info.dll_name = WideToUtf8(fs::path(disk_path).filename().wstring());
        std::error_code ec;
        if (fs::exists(disk_path, ec)) {
            info.sha256 = ComputeFileSha256(disk_path);
        }
    } else {
        info.path_or_base = std::string(base_hex) + " (Unbacked Memory)";
    }

    uint8_t hdr[4096]{};
    SIZE_T hdr_got = 0;
    uint32_t img_size = static_cast<uint32_t>(fallback_region_size);
    uint32_t e_lfanew = 0;
    if (ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(base), hdr, sizeof(hdr), &hdr_got) && hdr_got >= 256 &&
        hdr[0] == 'M' && hdr[1] == 'Z' &&
        ReadLe(hdr, hdr_got, 0x3C, e_lfanew) &&
        e_lfanew >= 0x40 && e_lfanew <= hdr_got - sizeof(IMAGE_NT_HEADERS64)) {
        IMAGE_NT_HEADERS64 nt{};
        if (ReadLe(hdr, hdr_got, e_lfanew, nt) && nt.Signature == IMAGE_NT_SIGNATURE) {
            info.pe_compile_time = FormatLocalIso(nt.FileHeader.TimeDateStamp);
            if (nt.OptionalHeader.SizeOfImage > 0) {
                img_size = nt.OptionalHeader.SizeOfImage;
            }

            size_t sec_off = static_cast<size_t>(e_lfanew) + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + nt.FileHeader.SizeOfOptionalHeader;
            WORD nsec = nt.FileHeader.NumberOfSections;
            for (WORD s = 0; s < nsec && sec_off <= hdr_got && sec_off + sizeof(IMAGE_SECTION_HEADER) <= hdr_got; ++s) {
                IMAGE_SECTION_HEADER sh{};
                if (!ReadLe(hdr, hdr_got, sec_off, sh)) break;
                sec_off += sizeof(IMAGE_SECTION_HEADER);
                char sname[9]{};
                std::memcpy(sname, sh.Name, 8);
                std::string sl = ToLowerAscii(sname);
                if (sl.find("vmp") != std::string::npos || sl.find("themida") != std::string::npos ||
                    sl.find("winlice") != std::string::npos || sl.find("upx") != std::string::npos) {
                    info.is_packed = true;
                }
            }

            const auto& exp_dir_ref = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
            if (exp_dir_ref.VirtualAddress > 0 && exp_dir_ref.Size >= sizeof(IMAGE_EXPORT_DIRECTORY)) {
                IMAGE_EXPORT_DIRECTORY exp_dir{};
                SIZE_T eg = 0;
                if (ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(base + exp_dir_ref.VirtualAddress), &exp_dir, sizeof(exp_dir), &eg) && eg == sizeof(exp_dir)) {
                    std::string ename = ReadRemoteAsciiZ(proc, base + exp_dir.Name);
                    if (!ename.empty() && info.dll_name.empty()) {
                        info.dll_name = ename;
                    }
                }
            }

            const auto& dbg_dir_ref = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
            if (info.dll_name.empty() && dbg_dir_ref.VirtualAddress > 0 && dbg_dir_ref.Size >= sizeof(IMAGE_DEBUG_DIRECTORY)) {
                IMAGE_DEBUG_DIRECTORY dd{};
                SIZE_T dg = 0;
                if (ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(base + dbg_dir_ref.VirtualAddress), &dd, sizeof(dd), &dg) &&
                    dg == sizeof(dd) && dd.Type == IMAGE_DEBUG_TYPE_CODEVIEW && dd.AddressOfRawData > 0) {
                    uint8_t cv[300]{};
                    SIZE_T cg = 0;
                    if (ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(base + dd.AddressOfRawData), cv, sizeof(cv), &cg) &&
                        cg > 25 && std::memcmp(cv, "RSDS", 4) == 0) {
                        std::string pdb(reinterpret_cast<const char*>(cv + 24), cg - 24);
                        auto nul = pdb.find('\0');
                        if (nul != std::string::npos) pdb.resize(nul);
                        if (!pdb.empty()) {
                            info.dll_name = WideToUtf8(fs::path(Utf8ToWide(pdb)).filename().wstring());
                        }
                    }
                }
            }
        }
    }

    if (info.dll_name.empty()) {
        info.dll_name = std::string("unbacked_") + base_hex + ".dll";
    }
    info.image_size = img_size;

    uint64_t earliest_thread_sec = 0;
    for (const auto& t : threads) {
        if (t.start_addr >= base && t.start_addr < base + img_size && t.created_unix > 0) {
            if (earliest_thread_sec == 0 || t.created_unix < earliest_thread_sec) {
                earliest_thread_sec = t.created_unix;
            }
        }
    }

    auto format_delta = [&](uint64_t ev_sec) -> std::string {
        if (ev_sec == 0) return "Unknown";
        std::string res = FormatLocalIso(ev_sec);
        std::string rel = FormatRelativeToMc(ev_sec, mc.mc_start_utc_sec);
        if (!rel.empty()) res += " (" + rel + ")";
        return res;
    };

    if (earliest_thread_sec > 0) {
        info.injected_time = format_delta(earliest_thread_sec) + " [via active thread]";
    } else if (!disk_path.empty()) {
        WIN32_FILE_ATTRIBUTE_DATA fad{};
        if (GetFileAttributesExW(disk_path.c_str(), GetFileExInfoStandard, &fad)) {
            uint64_t fsec = (std::max)(FileTimeToUnixSeconds(fad.ftCreationTime), FileTimeToUnixSeconds(fad.ftLastWriteTime));
            info.injected_time = format_delta(fsec) + " [from disk timestamp]";
        }
    }
    if (info.injected_time.empty()) {
        info.injected_time = FormatLocalIso(now_sec) + " [active in memory; entry thread exited]";
    }

    size_t scan_limit = (std::min)(static_cast<size_t>(img_size), size_t{16ULL * 1024ULL * 1024ULL});
    AhoCorasick trait_ac;
    trait_ac.AddPattern("imgui.ini", 1);
    trait_ac.AddPattern("dear imgui", 2);
    trait_ac.AddPattern("imgui::begin", 3);
    trait_ac.AddPattern("imdrawlist", 4);
    trait_ac.AddPattern("imguicontext", 5);
    trait_ac.AddPattern("wglswapbuffers", 6);
    trait_ac.AddPattern("idxgiswapchain", 7);
    trait_ac.AddPattern("mh_createhook", 8);
    trait_ac.AddPattern("minhook", 9);
    trait_ac.AddPattern("detourattach", 10);
    trait_ac.AddPattern("jni_getcreatedjavavms", 11);
    trait_ac.AddPattern("jvmti", 12);
    trait_ac.AddPattern("redefineclasses", 13);
    trait_ac.AddPattern("keyauth", 14);
    trait_ac.AddPattern(DecodeHexLit("6465762f6a6e6963"), 15);
    trait_ac.AddPattern(DecodeHexLit("6a6e69636c6f61646572"), 16);
    trait_ac.AddPattern(DecodeHexLit("246a6e6963636c696e6974"), 17);
    trait_ac.AddPattern(DecodeHexLit("6a6e69632e646576"), 18);
    trait_ac.AddPattern("jni_onload", 19);
    trait_ac.AddPattern("registernatives", 20);
    trait_ac.AddPattern("getallloadedclasses", 21);
    trait_ac.AddPattern("knotclassloader", 22);
    trait_ac.AddPattern(DecodeHexLit("6a6e6174697665686f6f6b"), 23);
    trait_ac.Build();

    MatchCollector trait_hits;
    MatchCollector sig_hits;
    sig_hits.SetAndRules(sig_eng.and_rules);

    constexpr size_t kChunk = 512 * 1024;
    std::vector<uint8_t> buf(kChunk + 512);
    std::vector<uint8_t> tail;
    for (size_t off = 0; off < scan_limit; off += kChunk) {
        size_t to_read = (std::min)(kChunk, scan_limit - off);
        size_t prefix = tail.size();
        if (prefix > 0) std::memcpy(buf.data(), tail.data(), prefix);
        SIZE_T got = 0;
        if (!ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(base + off), buf.data() + prefix, to_read, &got) || got == 0) {
            continue;
        }
        size_t total = prefix + got;
        ExtractStringsAndScan(buf.data(), total, trait_ac, trait_hits, 4);
        ExtractStringsAndScan(buf.data(), total, sig_eng.ac, sig_hits, 4);
        if (got > 512) tail.assign(buf.data() + total - 512, buf.data() + total);
        else tail.clear();
    }

    if (trait_hits.HasTag(1) || trait_hits.HasTag(2) || trait_hits.HasTag(3) ||
        trait_hits.HasTag(4) || trait_hits.HasTag(5)) {
        info.has_imgui = true;
        info.detected_traits.push_back("Dear ImGui");
    }
    if (trait_hits.HasTag(6) || trait_hits.HasTag(7)) {
        info.has_hooks = true;
        info.detected_traits.push_back("OpenGL/DX Render Hook");
    }
    if (trait_hits.HasTag(8) || trait_hits.HasTag(9) || trait_hits.HasTag(10)) {
        info.has_hooks = true;
        info.detected_traits.push_back("MinHook / Detours");
    }
    if (trait_hits.HasTag(11) || trait_hits.HasTag(12) || trait_hits.HasTag(13)) {
        info.has_jni_jvmti = true;
        info.detected_traits.push_back("JNI / JVMTI Hook");
    }
    if (trait_hits.HasTag(14)) {
        info.detected_traits.push_back("KeyAuth");
    }
    if (info.is_packed) {
        info.detected_traits.push_back("Packed (VMP/Themida/UPX)");
    }

    bool sig_matched = false;
    bool jnic_detected = false;
    bool jnh_detected = trait_hits.HasTag(23) ||
        (ToLowerAscii(info.dll_name).find(DecodeHexLit("6a6e6174697665686f6f6b")) != std::string::npos);
    bool drop_loc = !disk_path.empty() && IsHighRiskDropLocation(ToLowerAscii(WideToUtf8(disk_path)));
    if (jnh_detected) {
        info.has_hooks = true;
        info.detected_traits.push_back("Generic Clicker (" + DecodeHexLit("4a4e6174697665486f6f6b") + ")");
    }
    if (trait_hits.HasTag(15) || trait_hits.HasTag(16) || trait_hits.HasTag(17) || trait_hits.HasTag(18)) {
        info.has_jni_jvmti = true;
        jnic_detected = true;
        info.detected_traits.push_back("JNIC Native Protector");
    } else if (drop_loc && trait_hits.HasTag(19) && trait_hits.HasTag(20)) {
        info.has_jni_jvmti = true;
        jnic_detected = true;
        info.detected_traits.push_back("Temp JNI Native DLL (JNIC-style)");
    }
    if (trait_hits.HasTag(22) && (trait_hits.HasTag(21) || trait_hits.HasTag(11))) {
        info.has_jni_jvmti = true;
        jnic_detected = true;
        info.detected_traits.push_back("Fabric KnotClassLoader JNI Hijack");
    }
    for (size_t idx = 0; idx < sig_eng.entries.size(); ++idx) {
        const auto& se = sig_eng.entries[idx];
        if (se.def.weak) continue;
        bool hit = false;
        if (!se.and_tags.empty()) hit = sig_hits.HasAndRule(static_cast<uint32_t>(idx));
        else {
            for (uint32_t t : se.primary_tags) {
                if (sig_hits.HasTag(t)) { hit = true; break; }
            }
        }
        if (hit) {
            sig_matched = true;
            info.detected_traits.push_back("Sig: " + se.def.name);
            if (info.detected_traits.size() >= 8) break;
        }
    }

    // A risky folder alone (Downloads/Temp) must never produce a Detected verdict:
    // JNA/LWJGL-style native extraction and portable apps routinely live there.
    bool is_manual = method.find("Manual Map") != std::string::npos ||
                     method.find("Deleted") != std::string::npos;
    bool has_cheat_traits = sig_matched || jnic_detected || jnh_detected ||
        (info.has_imgui && (info.has_hooks || info.has_jni_jvmti)) ||
        (info.has_jni_jvmti && info.has_hooks);
    if (is_manual || has_cheat_traits) {
        info.severity = Severity::Detected;
        info.confidence = sig_matched ? 98
            : (jnic_detected ? 95 : (jnh_detected ? 95 : (is_manual ? 90 : 86)));
    } else {
        info.severity = Severity::Suspicious;
        info.confidence = (info.has_imgui || info.has_hooks || info.has_jni_jvmti || info.is_packed)
            ? 72 : (drop_loc ? 62 : 55);
    }

    return info;
}

bool TryResolveDetourAtOffset(HANDLE proc, uintptr_t addr, const uint8_t* op, size_t avail, uintptr_t& out_target) {
    out_target = 0;
    if (avail < 5) return false;

    // 1. E9 rel32 (near JMP)
    if (op[0] == 0xE9) {
        int32_t rel = *reinterpret_cast<const int32_t*>(op + 1);
        out_target = static_cast<uintptr_t>(static_cast<intptr_t>(addr) + 5 + rel);
        return true;
    }
    // 2. FF 25 disp32 (x64 RIP-relative indirect JMP)
    if (avail >= 6 && op[0] == 0xFF && op[1] == 0x25) {
        int32_t disp = *reinterpret_cast<const int32_t*>(op + 2);
        uintptr_t ptr_addr = static_cast<uintptr_t>(static_cast<intptr_t>(addr) + 6 + disp);
        uint64_t val = 0;
        SIZE_T pg = 0;
        if (ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(ptr_addr), &val, sizeof(val), &pg) && pg == sizeof(val)) {
            out_target = static_cast<uintptr_t>(val);
            return true;
        }
    }
    // 3. 48 B8 <imm64> FF E0 (mov rax, addr; jmp rax)
    if (avail >= 12 && op[0] == 0x48 && op[1] == 0xB8 && op[10] == 0xFF && op[11] == 0xE0) {
        out_target = static_cast<uintptr_t>(*reinterpret_cast<const uint64_t*>(op + 2));
        return true;
    }
    // 4. 49 BB <imm64> 41 FF E3 (mov r11, addr; jmp r11)
    if (avail >= 13 && op[0] == 0x49 && op[1] == 0xBB && op[10] == 0x41 && op[11] == 0xFF && op[12] == 0xE3) {
        out_target = static_cast<uintptr_t>(*reinterpret_cast<const uint64_t*>(op + 2));
        return true;
    }
    return false;
}

bool TryResolveDetourTarget(HANDLE proc, uintptr_t func_addr, uintptr_t& out_target) {
    out_target = 0;
    uint8_t op[16]{};
    SIZE_T got = 0;
    if (!ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(func_addr), op, sizeof(op), &got) || got < 12) return false;
    return TryResolveDetourAtOffset(proc, func_addr, op, got, out_target);
}

bool TryScanTrampolineForJump(HANDLE proc, uintptr_t tramp_addr, uintptr_t& out_target) {
    out_target = 0;
    uint8_t buf[64]{};
    SIZE_T got = 0;
    if (!ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(tramp_addr), buf, sizeof(buf), &got) || got < 6) return false;
    for (size_t off = 0; off + 5 <= got && off <= 48; ++off) {
        if (TryResolveDetourAtOffset(proc, tramp_addr + off, buf + off, got - off, out_target) && out_target != 0) {
            return true;
        }
    }
    return false;
}

// Detour targets are frequently tiny trampolines; follow a short jump chain until it
// lands in a backed image so overlays can be attributed to the DLL that owns them.
bool FollowDetourToDiskModule(HANDLE proc, uintptr_t start_addr, int max_hops, std::wstring& out_dos_path) {
    uintptr_t cur = start_addr;
    for (int hop = 0; hop <= max_hops; ++hop) {
        wchar_t mapped[MAX_PATH * 2]{};
        DWORD n = GetMappedFileNameW(proc, reinterpret_cast<LPVOID>(cur), mapped, MAX_PATH * 2);
        if (n > 4) {
            std::wstring raw(mapped, n);
            std::wstring dos = NtDevicePathToDosPath(raw);
            out_dos_path = dos.empty() ? raw : dos;
            return true;
        }
        if (hop == max_hops) break;
        uintptr_t next = 0;
        if (!TryResolveDetourTarget(proc, cur, next) || next == 0 || next == cur) {
            if (!TryScanTrampolineForJump(proc, cur, next) || next == 0 || next == cur) break;
        }
        cur = next;
    }
    return false;
}

void CheckInlineHooks(
    HANDLE proc,
    const EnvironmentInfo& mc,
    const std::unordered_map<std::string, uintptr_t>& remote_mods,
    const std::string& game_dir_lower,
    const DecryptedMetadata& meta,
    const std::vector<ThreadTimingSample>& threads,
    const CompiledMemSigs& sig_eng,
    std::set<uintptr_t>& inspected_bases,
    const std::string& username_lower,
    const std::function<void(const InjectedDllInfo&, const std::string&)>& emit_fn) {

    struct HookTargetSpec {
        const wchar_t* local_dll;
        const char* mod_key;
        const char* proc_name;
        const char* label;
    };
    static const HookTargetSpec kHooks[] = {
        { L"opengl32.dll", "opengl32.dll", "wglSwapBuffers",   "opengl32!wglSwapBuffers" },
        { L"gdi32.dll",    "gdi32.dll",    "SwapBuffers",      "gdi32!SwapBuffers" },
        { L"user32.dll",   "user32.dll",   "GetAsyncKeyState", "user32!GetAsyncKeyState" },
        { L"user32.dll",   "user32.dll",   "SendInput",        "user32!SendInput" },
        { L"user32.dll",   "user32.dll",   "mouse_event",      "user32!mouse_event" }
    };

    for (const auto& hk : kHooks) {
        auto it = remote_mods.find(hk.mod_key);
        if (it == remote_mods.end()) continue;
        HMODULE hloc = GetModuleHandleW(hk.local_dll);
        if (!hloc) hloc = LoadLibraryW(hk.local_dll);
        if (!hloc) continue;
        FARPROC lproc = GetProcAddress(hloc, hk.proc_name);
        if (!lproc) continue;

        uintptr_t rva = reinterpret_cast<uintptr_t>(lproc) - reinterpret_cast<uintptr_t>(hloc);
        uintptr_t remote_func = it->second + rva;

        uintptr_t target = 0;
        if (!TryResolveDetourTarget(proc, remote_func, target) || target == 0) continue;

        // Overlays commonly start with a small trampoline in private memory that bounces
        // into their real module. Follow it before judging the hook.
        std::wstring origin_dos;
        bool origin_on_disk = FollowDetourToDiskModule(proc, target, 4, origin_dos);
        std::string origin_low = origin_on_disk ? ToLowerAscii(WideToUtf8(origin_dos)) : std::string();

        if (origin_on_disk) {
            if (origin_low.find(hk.mod_key) != std::string::npos) continue; // internal jump inside own DLL
            if (IsAllowlistedPathOrLauncher(origin_low, game_dir_lower, meta)) continue;
            // A normal LoadLibrary'ed module is already vetted by the module sweep above;
            // reporting the same DLL again as an "injection" is noise (overlays hook render/input).
            std::string origin_file = ToLowerAscii(WideToUtf8(fs::path(origin_dos).filename().wstring()));
            if (remote_mods.count(origin_file)) continue;
            // Discord, Medal, OBS, NVIDIA Share, Steam, RTSS/Afterburner etc. are validly
            // signed and hook the render/input path by design during normal screen capture.
            std::string signer;
            if (VerifyAuthenticodeSigner(origin_dos, signer)) continue;
        }

        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQueryEx(proc, reinterpret_cast<LPCVOID>(target), &mbi, sizeof(mbi)) != sizeof(mbi)) continue;
        uintptr_t alloc_base = reinterpret_cast<uintptr_t>(mbi.AllocationBase ? mbi.AllocationBase : mbi.BaseAddress);
        if (inspected_bases.count(alloc_base)) continue;
        inspected_bases.insert(alloc_base);

        InjectedDllInfo dll = InspectRemoteDllImage(
            proc, mc, alloc_base, mbi.RegionSize,
            origin_on_disk ? origin_dos : std::wstring(),
            std::string("Inline Detour Hook (") + hk.label + ")",
            threads, sig_eng, username_lower, mc.mc_start_utc_sec);

        const bool render_hook = std::string(hk.proc_name) == "wglSwapBuffers" ||
                                 std::string(hk.proc_name) == "SwapBuffers";
        const bool named_origin = dll.dll_name.rfind("unbacked_", 0) != 0;
        if (origin_on_disk) {
            // Unsigned but backed module hooking the render/input path: noteworthy, not an accusation.
            dll.severity = Severity::Suspicious;
            dll.confidence = 62;
        } else if (dll.has_imgui || dll.has_hooks || dll.has_jni_jvmti || dll.is_packed || named_origin) {
            dll.severity = Severity::Detected;
            dll.confidence = 90;
        } else if (render_hook) {
            // Trait-less JIT/trampoline code is how many legitimate overlays hook; keep it informational.
            dll.severity = Severity::Info;
            dll.confidence = 30;
        } else {
            dll.severity = Severity::Suspicious;
            dll.confidence = 55;
        }
        emit_fn(dll, "inj_inline_detour");
    }
}

struct OverlayCheckState {
    DWORD target_pid = 0;
    bool found = false;
};

BOOL CALLBACK EnumOverlayWinProc(HWND hwnd, LPARAM lp) {
    auto* st = reinterpret_cast<OverlayCheckState*>(lp);
    if (!st || st->found) return FALSE;
    DWORD wpid = 0;
    GetWindowThreadProcessId(hwnd, &wpid);
    if (wpid != st->target_pid) return TRUE;
    if (!IsWindowVisible(hwnd)) return TRUE;

    LONG_PTR ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
    constexpr LONG_PTR kOverlayFlags = WS_EX_TOPMOST | WS_EX_LAYERED | WS_EX_TRANSPARENT;
    if ((ex & kOverlayFlags) != kOverlayFlags) return TRUE;

    RECT rc{};
    if (GetWindowRect(hwnd, &rc) && (rc.right - rc.left) >= 300 && (rc.bottom - rc.top) >= 200) {
        st->found = true;
        return FALSE;
    }
    return TRUE;
}

bool ProcessHasTransparentTopmostOverlay(DWORD pid) {
    OverlayCheckState st{ pid, false };
    EnumWindows(EnumOverlayWinProc, reinterpret_cast<LPARAM>(&st));
    return st.found;
}

void ScanExternalHandlesToMc(
    const ScanContext& ctx,
    const DecryptedMetadata& meta,
    ScanReport& report,
    const std::string& now_str) {
    if (ctx.mc_instances.empty()) return;

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto fn_qsys = ntdll
        ? reinterpret_cast<FnNtQuerySystemInformation>(GetProcAddress(ntdll, "NtQuerySystemInformation"))
        : nullptr;
    if (!fn_qsys) return;

    // Open a benign handle to ourselves to dynamically determine Process ObjectTypeIndex on this OS build
    UniqueHandle self_h(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, ctx.self_pid));
    if (!self_h.valid()) return;

    ULONG buf_sz = 1024 * 1024;
    std::vector<uint8_t> buf(buf_sz);
    ULONG ret_len = 0;
    NTSTATUS st = 0;
    for (int attempt = 0; attempt < 6; ++attempt) {
        st = fn_qsys(kSystemExtendedHandleInformation, buf.data(), buf_sz, &ret_len);
        if (st == 0) break;
        if (st == static_cast<NTSTATUS>(0xC0000004L)) { // STATUS_INFO_LENGTH_MISMATCH
            buf_sz = (std::max)(buf_sz * 2, ret_len + 262144);
            if (buf_sz > 64 * 1024 * 1024) return;
            buf.resize(buf_sz);
        } else {
            return;
        }
    }
    if (st != 0) return;

    const auto* info = reinterpret_cast<const SystemHandleInformationEx*>(buf.data());
    USHORT proc_obj_type = 0xFFFF;
    for (ULONG_PTR i = 0; i < info->NumberOfHandles; ++i) {
        const auto& h = info->Handles[i];
        if (h.UniqueProcessId == ctx.self_pid && h.HandleValue == reinterpret_cast<ULONG_PTR>(self_h.get())) {
            proc_obj_type = h.ObjectTypeIndex;
            break;
        }
    }
    if (proc_obj_type == 0xFFFF) return;

    std::set<DWORD> mc_pids;
    for (const auto& mc : ctx.mc_instances) mc_pids.insert(mc.mc_pid);

    std::set<DWORD> flagged_owners;

    // Resolve the kernel Object pointer for each target Minecraft PID using our own PROCESS_QUERY_LIMITED_INFORMATION handle
    std::unordered_map<PVOID, DWORD> mc_obj_to_pid;
    // Keep each probe handle paired with its PID: failed OpenProcess calls must not
    // shift the index into ctx.mc_instances.
    std::vector<std::pair<UniqueHandle, DWORD>> mc_probes;
    for (const auto& mc : ctx.mc_instances) {
        UniqueHandle ph(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, mc.mc_pid));
        if (ph.valid()) mc_probes.emplace_back(std::move(ph), mc.mc_pid);
    }
    for (ULONG_PTR i = 0; i < info->NumberOfHandles; ++i) {
        const auto& h = info->Handles[i];
        if (h.UniqueProcessId == ctx.self_pid && h.ObjectTypeIndex == proc_obj_type) {
            for (auto& probe : mc_probes) {
                if (h.HandleValue == reinterpret_cast<ULONG_PTR>(probe.first.get())) {
                    mc_obj_to_pid[h.Object] = probe.second;
                }
            }
        }
    }
    if (mc_obj_to_pid.empty()) return;

    for (ULONG_PTR i = 0; i < info->NumberOfHandles; ++i) {
        const auto& h = info->Handles[i];
        if (h.ObjectTypeIndex != proc_obj_type) continue;
        if ((h.GrantedAccess & (PROCESS_VM_READ | PROCESS_VM_WRITE)) == 0) continue;

        auto mit = mc_obj_to_pid.find(h.Object);
        if (mit == mc_obj_to_pid.end()) continue;

        DWORD owner_pid = static_cast<DWORD>(h.UniqueProcessId);
        if (owner_pid <= 4 || owner_pid == ctx.self_pid || mc_pids.count(owner_pid) || flagged_owners.count(owner_pid)) continue;
        flagged_owners.insert(owner_pid);

        UniqueHandle owner(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, owner_pid));
        if (!owner.valid()) continue;

        wchar_t path_buf[MAX_PATH * 2]{};
        DWORD plen = MAX_PATH * 2;
        if (!QueryFullProcessImageNameW(owner.get(), 0, path_buf, &plen)) continue;

        std::wstring wp(path_buf, plen);
        std::string p8 = WideToUtf8(wp);
        std::string pl = ToLowerAscii(p8);
        std::string exe_low = ToLowerAscii(WideToUtf8(fs::path(wp).filename().wstring()));

        // Skip OS processes, diagnostic tools, and allowlisted signed launchers/overlays
        if (pl.rfind("c:\\windows\\system32\\", 0) == 0 ||
            pl.rfind("c:\\program files\\windows defender\\", 0) == 0 ||
            pl.rfind("c:\\programdata\\microsoft\\windows defender\\", 0) == 0 ||
            exe_low == "msmpeng.exe" || exe_low == "csrss.exe" || exe_low == "lsass.exe" ||
            exe_low == "svchost.exe" || exe_low == "explorer.exe" || exe_low == "dwm.exe") {
            continue;
        }
        bool skip_tool = false;
        for (const auto& s : meta.allowlist_processes_skip) {
            if (exe_low == ToLowerAscii(s)) { skip_tool = true; break; }
        }
        if (skip_tool) continue;

        std::string signer;
        if (VerifyAuthenticodeSigner(wp, signer) && IsSignerAllowlisted(signer, meta)) continue;
        if (IsAllowlistedPathOrLauncher(pl, "", meta)) continue;

        char acc_hex[24]{};
        std::snprintf(acc_hex, sizeof(acc_hex), "0x%08lX", h.GrantedAccess);

        bool has_write_or_inject = (h.GrantedAccess & (PROCESS_VM_WRITE | PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION)) != 0;
        bool drop_loc = IsHighRiskDropLocation(pl);
        bool sus_kw = HasSuspiciousExeKeyword(pl);
        bool packed = HasPackedSectionOnDisk(wp);
        bool has_overlay = ProcessHasTransparentTopmostOverlay(owner_pid);
        bool is_high_risk = has_write_or_inject || drop_loc || sus_kw || packed || has_overlay;

        Finding f;
        f.module = "Injection";
        f.signature_id = has_write_or_inject ? "inj_external_vm_handle" : "inj_external_vm_read_handle";
        f.name = (has_write_or_inject ? "External Process Holding Write/Inject Handle to Minecraft: "
                                      : "External Process Holding Read Handle to Minecraft: ") +
                 WideToUtf8(fs::path(wp).filename().wstring());
        f.severity = is_high_risk ? Severity::Detected : Severity::Suspicious;
        f.confidence = (has_write_or_inject || has_overlay) ? 92 : (is_high_risk ? 88 : 72);
        f.evidence = "External PID " + std::to_string(owner_pid) + " holds " + acc_hex +
            (has_write_or_inject ? " (VM_WRITE/INJECT)" : " (VM_READ)") +
            " handle to MC PID " + std::to_string(mit->second) +
            " | Path: " + p8 + (signer.empty() ? " (unsigned)" : (" (signer: " + signer + ")")) +
            (has_overlay ? " | Transparent Topmost Overlay Window" : "");
        f.timestamp = now_str;
        report.findings.push_back(std::move(f));
    }
}

void ScanExternalRunningExes(const ScanContext& ctx, const DecryptedMetadata& meta, ScanReport& report, const std::string& now_str) {
    UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap.valid()) return;

    std::set<DWORD> mc_pids;
    for (const auto& mc : ctx.mc_instances) {
        mc_pids.insert(mc.mc_pid);
    }

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (!Process32FirstW(snap.get(), &pe)) return;

    int reported = 0;
    int ext_java_reported = 0;
    do {
        if (pe.th32ProcessID <= 4 || pe.th32ProcessID == ctx.self_pid) continue;
        std::string exe_name = WideToUtf8(pe.szExeFile);
        std::string exe_low = ToLowerAscii(exe_name);
        if (exe_low == "javaw.exe" || exe_low == "java.exe") {
            if (mc_pids.count(pe.th32ProcessID)) continue;
            std::string cmd;
            if (GetProcessCommandLineUtf8(pe.th32ProcessID, cmd) && !cmd.empty()) {
                std::string cmd_low = ToLowerAscii(cmd);
                size_t jpos = cmd_low.find("-jar");
                if (jpos != std::string::npos && !IsBenignJavaInstallerJar(cmd_low)) {
                    size_t jar_end = cmd_low.find(".jar", jpos);
                    std::string jar_arg;
                    if (jar_end != std::string::npos) {
                        size_t s = jar_end;
                        while (s > jpos + 4 && cmd[s - 1] != '"' && cmd[s - 1] != ' ' && cmd[s - 1] != '\t') {
                            // Keep scanning left if inside quotes, break only on unquoted space
                            --s;
                        }
                        if (s > 0 && cmd[s - 1] == '"') {
                            // Re-scan forward from opening quote if quoted path contains spaces
                            size_t q = cmd_low.find('"', jpos);
                            if (q != std::string::npos && q < jar_end) s = q + 1;
                        }
                        jar_arg = cmd.substr(s, jar_end + 4 - s);
                    }
                    std::string jar_low = ToLowerAscii(jar_arg);
                    bool sus_java = HasSuspiciousExeKeyword(cmd_low) || IsHighRiskDropLocation(jar_low);
                    if (sus_java && ext_java_reported < 4) {
                        ++ext_java_reported;
                        if (!jar_arg.empty()) {
                            AnalyzeExternalMappedJar(Utf8ToWide(jar_arg), ctx, 0, report);
                        }
                        Finding jf;
                        jf.module = "Injection";
                        jf.signature_id = "inj_external_java_loader";
                        jf.name = "External Java Loader Process Running (" + exe_name + ")";
                        jf.severity = Severity::Suspicious;
                        jf.confidence = 78;
                        jf.evidence = "Non-Minecraft Java PID " + std::to_string(pe.th32ProcessID) + " running external JAR: " +
                            RedactPath(jar_arg.empty() ? cmd : jar_arg, ctx.username_lower);
                        jf.timestamp = now_str;
                        report.findings.push_back(std::move(jf));
                    }
                }
            }
            continue;
        }

        bool skip = false;
        for (const auto& s : meta.allowlist_processes_skip) {
            if (exe_low == ToLowerAscii(s)) { skip = true; break; }
        }
        if (skip) continue;

        UniqueHandle qlim(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID));
        if (!qlim.valid()) continue;

        wchar_t path_buf[MAX_PATH * 2]{};
        DWORD plen = MAX_PATH * 2;
        if (!QueryFullProcessImageNameW(qlim.get(), 0, path_buf, &plen)) continue;

        std::wstring wp(path_buf, plen);
        std::string p8 = WideToUtf8(wp);
        std::string pl = ToLowerAscii(p8);

        // Process masquerading check: critical Windows exe names running outside Windows dir
        if ((exe_low == "svchost.exe" || exe_low == "csrss.exe" || exe_low == "lsass.exe" ||
             exe_low == "explorer.exe" || exe_low == "dwm.exe" || exe_low == "runtimebroker.exe") &&
            pl.rfind("c:\\windows\\", 0) != 0) {
            Finding f;
            f.module = "Injection";
            f.signature_id = "inj_process_masquerade";
            f.name = "Process Masquerading Outside Windows Folder: " + exe_name;
            f.severity = Severity::Detected;
            f.confidence = 92;
            f.evidence = "PID " + std::to_string(pe.th32ProcessID) + " masquerading as " + exe_name + " at " + p8;
            f.timestamp = now_str;
            report.findings.push_back(std::move(f));
            continue;
        }

        if (pl.rfind("c:\\windows\\", 0) == 0 ||
            pl.rfind("c:\\program files\\", 0) == 0 ||
            pl.rfind("c:\\program files (x86)\\", 0) == 0) {
            continue;
        }

        bool sus_name = HasSuspiciousExeKeyword(pl);
        bool risk_dir = IsHighRiskDropLocation(pl);
        bool packed = false;
        if (sus_name || risk_dir) {
            packed = HasPackedSectionOnDisk(wp);
        }
        if (!sus_name && !risk_dir && !packed) continue;

        std::string signer;
        if (VerifyAuthenticodeSigner(wp, signer) && IsSignerAllowlisted(signer, meta)) {
            continue;
        }

        if (reported < 8) {
            ++reported;
            Finding f;
            f.module = "Injection";
            f.signature_id = packed ? "inj_packed_unsigned_exe" : (sus_name ? "inj_suspicious_external_exe" : "inj_unsigned_temp_exe");
            f.name = packed ? ("Packed Unsigned EXE Running: " + exe_name)
                : (sus_name ? ("Suspicious External EXE Running: " + exe_name) : ("Unsigned EXE Running From Downloads/Temp: " + exe_name));
            f.severity = Severity::Suspicious;
            f.confidence = (sus_name || packed) ? 78 : 62;
            f.evidence = "PID " + std::to_string(pe.th32ProcessID) + " | Path: " + p8 +
                (packed ? " [Packed: VMP/Themida/UPX]" : "") +
                (signer.empty() ? " (unsigned)" : (" (signer: " + signer + ")"));
            f.timestamp = now_str;
            report.findings.push_back(std::move(f));
        }
    } while (Process32NextW(snap.get(), &pe));
}

std::unordered_map<std::string, std::wstring> BuildVolumeSerialMap() {
    std::unordered_map<std::string, std::wstring> out;
    DWORD mask = GetLogicalDrives();
    for (int d = 0; d < 26; ++d) {
        if ((mask & (1u << d)) == 0) continue;
        wchar_t root[4] = { static_cast<wchar_t>(L'A' + d), L':', L'\\', L'\0' };
        DWORD serial = 0;
        if (GetVolumeInformationW(root, nullptr, 0, &serial, nullptr, nullptr, nullptr, 0)) {
            char hex[16]{};
            std::snprintf(hex, sizeof(hex), "%08x", static_cast<unsigned int>(serial));
            out[hex] = std::wstring(1, root[0]) + L":";
        }
    }
    return out;
}

std::wstring TranslatePrefetchDevicePath(
    const std::wstring& raw,
    const std::unordered_map<std::string, std::wstring>& vol_map) {
    if (raw.empty()) return raw;
    std::string raw_low = ToLowerAscii(WideToUtf8(raw));
    if (raw_low.rfind("\\volume{", 0) == 0) {
        auto rbrace = raw.find(L'}');
        if (rbrace != std::wstring::npos && rbrace > 8) {
            std::wstring inside = raw.substr(8, rbrace - 8);
            auto dash = inside.rfind(L'-');
            std::string ser_low = ToLowerAscii(WideToUtf8(
                (dash != std::wstring::npos) ? inside.substr(dash + 1) : inside));
            while (ser_low.size() < 8) ser_low.insert(ser_low.begin(), '0');
            auto it = vol_map.find(ser_low);
            std::wstring drive = (it != vol_map.end()) ? it->second : L"C:";
            return drive + raw.substr(rbrace + 1);
        }
    }
    if (raw_low.rfind("\\device\\", 0) == 0) {
        return NtDevicePathToDosPath(raw);
    }
    return raw;
}

bool IsJnaTempDllName(const std::string& fn_low) {
    if (fn_low.rfind("jna", 0) != 0 || fn_low.size() <= 7) return false;
    if (fn_low.compare(fn_low.size() - 4, 4, ".dll") != 0) return false;
    bool has_digit = false;
    for (size_t i = 3; i + 4 < fn_low.size(); ++i) {
        char c = fn_low[i];
        if (c >= '0' && c <= '9') {
            has_digit = true;
        } else if (c != '-' && c != '_') {
            return false;
        }
    }
    return has_digit;
}

bool IsAllowlistedPrefetchDll(
    const std::string& path_low,
    const std::string& fn_low,
    const ScanContext& ctx,
    const DecryptedMetadata& meta) {
    if (fn_low.empty()) return true;

    for (const auto& mc : ctx.mc_instances) {
        auto has_dir_prefix = [&](const std::string& d) {
            if (d.empty()) return false;
            std::string dl = ToLowerAscii(d);
            return path_low.rfind(dl, 0) == 0;
        };
        if (has_dir_prefix(mc.game_dir) || has_dir_prefix(mc.mods_dir) || has_dir_prefix(mc.versions_dir)) {
            return true;
        }
    }

    std::string gdl = ctx.mc_instances.empty() ? std::string{} : ToLowerAscii(ctx.mc_instances[0].game_dir);
    if (IsAllowlistedPathOrLauncher(path_low, gdl, meta)) return true;

    static const char* kSafePathTokens[] = {
        "\\windows\\", "\\program files\\", "\\program files (x86)\\", "\\programdata\\",
        "\\appdata\\local\\packages\\", "\\appdata\\local\\microsoft\\", "\\appdata\\local\\programs\\",
        "\\appdata\\local\\nvidia", "\\appdata\\local\\amd\\", "\\appdata\\local\\intel\\",
        "\\appdata\\local\\discord", "\\appdata\\local\\medal", "\\appdata\\local\\overwolf\\",
        "\\appdata\\local\\steam\\", "\\appdata\\local\\curseforge\\", "\\appdata\\local\\modrinthapp\\",
        "\\appdata\\local\\prismlauncher\\", "\\appdata\\local\\atlauncher\\", "\\appdata\\local\\feather\\",
        "\\appdata\\local\\dawn\\", "\\appdata\\roaming\\.minecraft\\", "\\appdata\\roaming\\.feather\\",
        "\\appdata\\roaming\\.dawn\\", "\\appdata\\roaming\\modrinthapp\\", "\\appdata\\roaming\\prismlauncher\\",
        "\\appdata\\roaming\\badlion", "\\appdata\\roaming\\discord\\", "\\appdata\\roaming\\.lunarclient\\",
        "\\.minecraft\\", "\\.lunarclient\\", "\\.feather\\", "\\.dawn\\", "\\oneclient\\", "\\.djl.ai\\",
        "\\metadata\\natives\\", "\\eos-jni-shim", "\\labymod", "\\multimc", "\\technic", "\\gdlauncher",
        "\\appdata\\local\\temp\\jna-", "\\appdata\\local\\temp\\jna", "\\temp\\jna-", "\\temp\\jna", "\\appdata\\local\\temp\\lwjgl",
        "\\.gradle\\", "\\.m2\\", "\\.jdks\\", "\\.sdkman\\", "\\.idea\\",
        "\\jetbrains\\", "\\intellij", "\\android\\", "\\.android\\",
        "\\vscode\\", "\\.vscode\\", "\\eclipse\\", "\\netbeans\\", "\\apache-maven",
        "\\scoop\\", "\\chocolatey\\", "\\miniconda", "\\anaconda",
        "\\.cargo\\", "\\.rustup\\", "\\nodejs\\", "\\npm\\", "\\yarn\\", "\\pnpm\\"
    };
    for (const char* tok : kSafePathTokens) {
        if (path_low.find(tok) != std::string::npos) return true;
    }

    if (IsJnaTempDllName(fn_low)) return true;

    static const char* kSafeStems[] = {
        "jnidispatch", "lwjgl", "glfw", "openal", "jemalloc", "shaderc", "sqlite",
        "jansi", "netty", "libopus4j", "librnnoise4j", "libspeex4j", "liblame4j",
        "c2me", "discord_game_sdk", "vulkan", "tracy", "jcef", "libcef",
        "ffmpeg", "avcodec", "avutil", "swresample", "fmod", "jinput",
        "zstd-jni", "snappy", "lz4-java", "rocksdbjni", "skiko", "oshi",
        "jacob", "sapi", "imgui-java", "freetype", "fontmanager", "awt",
        "gradle-fileevents", "native-platform", "jffi", "pty4j", "winpty", "conpty",
        "jline", "javafx", "prism_d3d", "decora_sse", "jfxwebkit", "sqlite-jdbc",
        "msvcp", "vcruntime", "ucrtbase", "concrt", "api-ms-win", "ext-ms-win",
        "vcomp", "dbghelp", "symsrv", "nvoglv", "atio6axx", "amdvlk",
        "ig9icd", "ig11icd", "igxe", "d3d", "dxgi", "opengl", "gdi32",
        "user32", "kernel", "ntdll", "ws2_32", "winhttp", "wininet",
        "crypt32", "bcrypt", "secur32", "advapi32", "ole32", "shell32",
        "shlwapi", "combase", "rpcrt4", "ucrt"
    };
    for (const char* st : kSafeStems) {
        if (fn_low.find(st) != std::string::npos) return true;
    }
    return false;
}

std::string FormatPrevInjectedTime(uint64_t ts_sec, uint64_t mc_start_sec) {
    if (ts_sec == 0) return "Unknown";
    std::string res = FormatLocalIso(ts_sec);
    std::string rel = FormatRelativeToMc(ts_sec, mc_start_sec);
    if (!rel.empty()) res += " (" + rel + ")";
    return res;
}

void InspectJavawPreviouslyInjectedDlls(
    const ScanContext& ctx,
    const DecryptedMetadata& meta,
    const std::set<std::string>& loaded_dll_names_lower,
    ScanReport& report) {

    std::wstring pf_dir = L"C:\\Windows\\Prefetch";
    std::error_code ec;
    if (!fs::exists(pf_dir, ec) || !fs::is_directory(pf_dir, ec)) return;

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto fn_ws = ntdll
        ? reinterpret_cast<FnRtlGetCompressionWorkSpaceSize>(GetProcAddress(ntdll, "RtlGetCompressionWorkSpaceSize"))
        : nullptr;
    auto fn_decomp = ntdll
        ? reinterpret_cast<FnRtlDecompressBufferEx>(GetProcAddress(ntdll, "RtlDecompressBufferEx"))
        : nullptr;

    auto vol_map = BuildVolumeSerialMap();
    const std::string jnh_tok = DecodeHexLit("6a6e6174697665686f6f6b");
    uint64_t now_sec = ctx.scan_start_utc_sec ? ctx.scan_start_utc_sec : GetCurrentUnixSeconds();
    uint64_t mc_start_sec = ctx.mc_instances.empty() ? 0ULL : ctx.mc_instances[0].mc_start_utc_sec;

    std::unordered_map<std::string, PreviouslyInjectedDll> by_name;
    bool jnh_loaded_already = false;
    bool allow_java_exe = false;
    for (const auto& mc : ctx.mc_instances) {
        UniqueHandle ql(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, mc.mc_pid));
        if (!ql.valid()) continue;
        wchar_t ibuf[MAX_PATH * 2]{};
        DWORD ilen = MAX_PATH * 2;
        if (QueryFullProcessImageNameW(ql.get(), 0, ibuf, &ilen)) {
            std::string ex = ToLowerAscii(WideToUtf8(fs::path(std::wstring(ibuf, ilen)).filename().wstring()));
            if (ex == "java.exe") allow_java_exe = true;
        }
    }

    for (const auto& entry : fs::directory_iterator(pf_dir, fs::directory_options::skip_permission_denied, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        std::string fname = WideToUtf8(entry.path().filename().wstring());
        std::string fl = ToLowerAscii(fname);
        if (fl.size() < 4 || fl.compare(fl.size() - 3, 3, ".pf") != 0) continue;
        // Strict javaw.exe Prefetch filter (only include java.exe if active MC instance runs java.exe)
        bool is_javaw_pf = (fl.rfind("javaw.exe-", 0) == 0);
        bool is_java_pf = allow_java_exe && (fl.rfind("java.exe-", 0) == 0);
        if (!is_javaw_pf && !is_java_pf) continue;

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
            uint32_t uncomp_sz = 0;
            if (!ReadLe(raw.data(), raw.size(), 4, uncomp_sz) || uncomp_sz == 0 || uncomp_sz > 16 * 1024 * 1024) continue;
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
        wchar_t exe_buf[29]{};
        std::memcpy(exe_buf, pf_data.data() + 0x10, sizeof(exe_buf));
        std::wstring exe_w(exe_buf, 29);
        auto nul = exe_w.find(L'\0');
        if (nul != std::wstring::npos) exe_w.resize(nul);
        std::string exe_low = ToLowerAscii(WideToUtf8(exe_w));
        if (exe_low != "javaw.exe" && !(allow_java_exe && exe_low == "java.exe")) continue;

        uint32_t version = 0;
        if (!ReadLe(pf_data.data(), pf_data.size(), 0, version)) continue;
        uint64_t pf_run_sec = 0;
        size_t max_runs = (version >= 26 && pf_data.size() >= 0xC0) ? 8 : 1;
        for (size_t r = 0; r < max_runs; ++r) {
            FILETIME ft{};
            if (!ReadLe(pf_data.data(), pf_data.size(), 0x80 + r * sizeof(FILETIME), ft)) break;
            uint64_t s = FileTimeToUnixSeconds(ft);
            if (s > pf_run_sec) pf_run_sec = s;
        }
        if (pf_run_sec == 0) continue;
        if (ctx.boot_utc_sec > 0 && pf_run_sec < ctx.boot_utc_sec) continue;

        uint32_t str_off = 0, str_len = 0;
        if (!ReadLe(pf_data.data(), pf_data.size(), 0x64, str_off) ||
            !ReadLe(pf_data.data(), pf_data.size(), 0x68, str_len)) {
            continue;
        }
        if (str_off >= pf_data.size() || str_len < 4 || str_len > pf_data.size() - str_off) continue;

        size_t total_wchars = str_len / sizeof(wchar_t);
        std::wstring sec_c(total_wchars, L'\0');
        std::memcpy(sec_c.data(), pf_data.data() + str_off, total_wchars * sizeof(wchar_t));
        const wchar_t* wp = sec_c.data();
        size_t i = 0;
        while (i < total_wchars) {
            size_t start = i;
            while (i < total_wchars && wp[i] != L'\0') ++i;
            if (i > start) {
                std::wstring raw_w(wp + start, i - start);
                std::wstring dos_w = TranslatePrefetchDevicePath(raw_w, vol_map);
                std::string dos_utf8 = WideToUtf8(dos_w);
                std::string path_low = ToLowerAscii(dos_utf8);
                if (path_low.size() > 4 && path_low.compare(path_low.size() - 4, 4, ".dll") == 0) {
                    std::string dll_name = WideToUtf8(fs::path(dos_w).filename().wstring());
                    std::string fn_low = ToLowerAscii(dll_name);
                    bool is_jnh = (fn_low.find(jnh_tok) != std::string::npos);

                    if (loaded_dll_names_lower.count(fn_low)) {
                        if (is_jnh && !jnh_loaded_already) {
                            jnh_loaded_already = true;
                            Finding jf;
                            jf.module = "Injection";
                            jf.signature_id = "generic_clicker_" + jnh_tok;
                            jf.name = "Generic Clicker (" + DecodeHexLit("4a4e6174697665486f6f6b") + "): " + dll_name;
                            jf.severity = Severity::Detected;
                            jf.confidence = 92;
                            jf.evidence = "Loaded inside active javaw.exe | " + RedactPath(dos_utf8, ctx.username_lower);
                            jf.timestamp_unix = pf_run_sec;
                            jf.timestamp = FormatLocalIso(pf_run_sec);
                            report.findings.push_back(std::move(jf));
                        }
                        ++i;
                        continue;
                    }

                    if (!is_jnh && IsAllowlistedPrefetchDll(path_low, fn_low, ctx, meta)) {
                        ++i;
                        continue;
                    }

                    std::error_code fe;
                    bool exists = fs::exists(dos_w, fe) && fs::is_regular_file(dos_w, fe);
                    bool drop_loc = IsHighRiskDropLocation(path_low);
                    bool sus_kw = HasSuspiciousExeKeyword(path_low);

                    std::string signer;
                    if (exists && VerifyAuthenticodeSigner(dos_w, signer)) {
                        if (IsSignerAllowlisted(signer, meta) || !drop_loc) {
                            ++i;
                            continue;
                        }
                    }

                    uint64_t best_ts = pf_run_sec;
                    if (exists) {
                        WIN32_FILE_ATTRIBUTE_DATA fad{};
                        if (GetFileAttributesExW(dos_w.c_str(), GetFileExInfoStandard, &fad)) {
                            uint64_t candidates[3] = {
                                FileTimeToUnixSeconds(fad.ftCreationTime),
                                FileTimeToUnixSeconds(fad.ftLastWriteTime),
                                FileTimeToUnixSeconds(fad.ftLastAccessTime)
                            };
                            uint64_t disk_best = 0;
                            for (uint64_t c : candidates) {
                                if (c >= ctx.boot_utc_sec && c <= now_sec + 60ULL && c > disk_best) {
                                    disk_best = c;
                                }
                            }
                            if (disk_best > 0) best_ts = disk_best;
                        }
                    }

                    auto prev_it = by_name.find(fn_low);
                    if (prev_it == by_name.end() || best_ts > prev_it->second.timestamp_unix) {
                        PreviouslyInjectedDll item;
                        item.dll_name = dll_name;
                        item.full_path = RedactPath(dos_utf8, ctx.username_lower);
                        item.timestamp_unix = best_ts;
                        item.since_boot = true;
                        item.after_mc_launch = (mc_start_sec > 0 && best_ts >= mc_start_sec);
                        item.injected_time = FormatPrevInjectedTime(best_ts, mc_start_sec) +
                            (exists ? "" : " [javaw.exe session]");
                        item.status = exists ? "Previously Loaded (Unloaded)" : "Unloaded & Deleted";
                        item.source = exe_low + " Prefetch (Since Boot)";
                        if (!exists || drop_loc || sus_kw || is_jnh) {
                            item.severity = Severity::Detected;
                            item.confidence = (!exists || is_jnh) ? 90 : 84;
                        } else {
                            item.severity = Severity::Suspicious;
                            item.confidence = 74;
                        }
                        by_name[fn_low] = std::move(item);
                    }
                }
            }
            ++i;
        }
    }

    if (by_name.empty()) return;

    std::vector<PreviouslyInjectedDll> items;
    items.reserve(by_name.size());
    for (auto& kv : by_name) items.push_back(std::move(kv.second));
    std::sort(items.begin(), items.end(), [](const PreviouslyInjectedDll& a, const PreviouslyInjectedDll& b) {
        if (a.severity != b.severity) return static_cast<int>(a.severity) > static_cast<int>(b.severity);
        return a.timestamp_unix > b.timestamp_unix;
    });
    if (items.size() > 32) items.resize(32);

    Severity top_sev = Severity::Suspicious;
    int top_conf = 74;
    std::string ev;
    for (size_t idx = 0; idx < items.size(); ++idx) {
        const auto& it = items[idx];
        if (it.severity == Severity::Detected) {
            top_sev = Severity::Detected;
            top_conf = (std::max)(top_conf, it.confidence);
        }
        if (idx < 6) {
            if (idx > 0) ev += " ; ";
            ev += it.dll_name + " (" + it.status + ", " + it.injected_time + ")";
        }
        report.previously_injected_dlls.push_back(it);
    }
    if (items.size() > 6) {
        ev += " (+" + std::to_string(items.size() - 6) + " more)";
    }

    Finding f;
    f.module = "Injection";
    f.signature_id = "inj_prev_injected_dll";
    f.name = "Previously Injected Dll (" + std::to_string(items.size()) + " in javaw.exe)";
    f.severity = top_sev;
    f.confidence = top_conf;
    f.evidence = ev;
    f.timestamp_unix = items.front().timestamp_unix;
    f.timestamp = FormatLocalIso(f.timestamp_unix);
    report.findings.push_back(std::move(f));
}

} // namespace

void RunInjectionModule(const ScanContext& ctx, ScanReport& report, const ProgressCallback& progress) {
    DecryptedMetadata meta = LoadMetadataAllowlists();
    uint64_t now_sec = ctx.scan_start_utc_sec ? ctx.scan_start_utc_sec : GetCurrentUnixSeconds();
    const std::string now_str = FormatLocalIso(now_sec);

    if (progress) progress(10, "3/6: Checking external handles to Minecraft...");
    ScanExternalHandlesToMc(ctx, meta, report, now_str);

    std::set<std::string> loaded_dll_names_lower;
    if (!ctx.mc_instances.empty()) {
        CompiledMemSigs sig_eng = BuildDllSignatureEngine();
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        auto fn_qthread = ntdll
            ? reinterpret_cast<FnNtQueryInformationThread>(GetProcAddress(ntdll, "NtQueryInformationThread"))
            : nullptr;

        for (const auto& mc : ctx.mc_instances) {
            UniqueHandle proc(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, mc.mc_pid));
            if (!proc.valid()) continue;

            std::string launcher_lower = ToLowerAscii(mc.launcher);
            std::string game_dir_lower = ToLowerAscii(mc.game_dir);
            bool known_overlay_launcher =
                launcher_lower.find("modrinth") != std::string::npos ||
                launcher_lower.find("badlion") != std::string::npos ||
                launcher_lower.find("lunar") != std::string::npos ||
                launcher_lower.find("feather") != std::string::npos ||
                launcher_lower.find("dawn") != std::string::npos;

            auto threads = CollectProcessThreadTimings(mc.mc_pid, fn_qthread);
            std::set<uintptr_t> inspected_bases;

            auto emit_dll_finding = [&](const InjectedDllInfo& dll, const std::string& sig_id) {
                report.injected_dlls.push_back(dll);

                const std::string jnh_disp = DecodeHexLit("4a4e6174697665486f6f6b");
                std::string trait_summary;
                bool is_jnh = false;
                for (size_t i = 0; i < dll.detected_traits.size(); ++i) {
                    if (i > 0) trait_summary += ", ";
                    trait_summary += dll.detected_traits[i];
                    if (dll.detected_traits[i].find(jnh_disp) != std::string::npos) is_jnh = true;
                }

                std::string generic_prefix = "Generic Cheat Injection";
                if (sig_id == "inj_manual_map_pe" || sig_id == "inj_headerless_manual_map") {
                    generic_prefix = "Generic ManualMap Injection";
                } else if (sig_id == "inj_inline_detour") {
                    generic_prefix = "Generic Detour Hooking";
                } else if (is_jnh) {
                    generic_prefix = "Generic Clicker (" + jnh_disp + ")";
                } else if (dll.has_imgui || dll.has_hooks) {
                    generic_prefix = "Generic Cheat Render";
                }

                Finding f;
                f.module = "Injection";
                f.signature_id = sig_id;
                f.name = generic_prefix + ": " + dll.dll_name + " [" + dll.injection_method +
                    (trait_summary.empty() ? "]" : (" | " + trait_summary + "]"));
                f.severity = dll.severity;
                f.confidence = dll.confidence;
                f.evidence = "How: " + dll.injection_method +
                    " | When: " + dll.injected_time +
                    (dll.pe_compile_time.empty() ? "" : (" | PE Built: " + dll.pe_compile_time)) +
                    " | Traits: " + (trait_summary.empty() ? "none matched" : trait_summary) +
                    " | Target: " + dll.path_or_base;
                f.timestamp = now_str;
                report.findings.push_back(std::move(f));
            };

            // 1) Loaded DLLs + Dynamic Java Attach check + module map for detour/unlinked verification
            std::vector<HMODULE> mods(1024);
            DWORD needed = 0;
            std::unordered_map<std::string, uintptr_t> remote_mod_map;
            std::set<uintptr_t> loaded_mod_bases;
            bool has_instrument_dll = false;
            bool has_attach_dll = false;
            if (EnumProcessModulesEx(proc.get(), mods.data(), static_cast<DWORD>(mods.size() * sizeof(HMODULE)), &needed, LIST_MODULES_ALL)) {
                size_t count = (std::min)(mods.size(), static_cast<size_t>(needed / sizeof(HMODULE)));
                int unsigned_reported = 0;
                int last_mod_pct = -1;
                for (size_t i = 0; i < count; ++i) {
                    if (progress && count > 0) {
                        int mpct = 20 + static_cast<int>((30ULL * (i + 1)) / count);
                        if (mpct > last_mod_pct) {
                            last_mod_pct = mpct;
                            progress(mpct, "3/6: Verifying DLL signatures (" + std::to_string(i + 1) + "/" + std::to_string(count) + ")...");
                        }
                    }
                    wchar_t wpath[MAX_PATH * 2]{};
                    if (GetModuleFileNameExW(proc.get(), mods[i], wpath, MAX_PATH * 2) == 0) continue;

                    std::wstring wp(wpath);
                    std::string path_utf8 = WideToUtf8(wp);
                    std::string path_low = ToLowerAscii(path_utf8);
                    uintptr_t mod_base = reinterpret_cast<uintptr_t>(mods[i]);

                    std::string mod_file_low = ToLowerAscii(WideToUtf8(fs::path(wp).filename().wstring()));
                    remote_mod_map[mod_file_low] = mod_base;
                    loaded_mod_bases.insert(mod_base);
                    loaded_dll_names_lower.insert(mod_file_low);
                    if (mod_file_low == "instrument.dll") has_instrument_dll = true;
                    if (mod_file_low == "attach.dll") has_attach_dll = true;

                    std::error_code ec;
                    if (!fs::exists(wp, ec)) {
                        if (!inspected_bases.count(mod_base)) {
                            inspected_bases.insert(mod_base);
                            InjectedDllInfo dll = InspectRemoteDllImage(
                                proc.get(), mc, mod_base, 0x100000, wp, "LoadLibrary (Deleted From Disk)",
                                threads, sig_eng, ctx.username_lower, now_sec);
                            emit_dll_finding(dll, "inj_missing_dll");
                        }
                        continue;
                    }

                    if (IsAllowlistedPathOrLauncher(path_low, game_dir_lower, meta)) continue;

                    std::string signer;
                    if (VerifyAuthenticodeSigner(wp, signer) && IsSignerAllowlisted(signer, meta)) continue;

                    if (unsigned_reported < 6 && !inspected_bases.count(mod_base)) {
                        inspected_bases.insert(mod_base);
                        std::string how = IsHighRiskDropLocation(path_low)
                            ? "LoadLibrary (Unsigned From Downloads/Temp)"
                            : "LoadLibrary (Unsigned External DLL)";
                        InjectedDllInfo dll = InspectRemoteDllImage(
                            proc.get(), mc, mod_base, 0x100000, wp, how,
                            threads, sig_eng, ctx.username_lower, now_sec);
                        bool from_downloads_desktop =
                            path_low.find("\\downloads\\") != std::string::npos ||
                            path_low.find("\\desktop\\") != std::string::npos;
                        bool has_real_signal =
                            dll.severity == Severity::Detected ||
                            dll.has_imgui || dll.has_hooks || dll.has_jni_jvmti ||
                            dll.is_packed || !dll.detected_traits.empty() ||
                            from_downloads_desktop;
                        if (has_real_signal) {
                            ++unsigned_reported;
                            emit_dll_finding(dll, "inj_unsigned_dll");
                        }
                    }
                }
            }

            // 2) Unbacked executable private memory, external mapped JARs, and unlinked MEM_IMAGE DLLs
            if (progress) progress(55, "3/6: Inspecting unbacked memory & unloaded modules...");
            MEMORY_BASIC_INFORMATION mbi{};
            uintptr_t addr = 0;
            std::vector<std::pair<uintptr_t, uintptr_t>> small_unbacked_exec_ranges;
            std::vector<std::pair<uintptr_t, uintptr_t>> pe_ranges;
            std::set<std::string> seen_mapped_jars;
            std::set<uintptr_t> seen_unlinked_bases;
            int manual_map_hits = 0;
            int headerless_hits = 0;

            while (VirtualQueryEx(proc.get(), reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == sizeof(mbi)) {
                uintptr_t end = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
                if (end <= addr) break;
                addr = end;

                if (mbi.State != MEM_COMMIT) continue;

                if (mbi.Type == MEM_IMAGE && !loaded_mod_bases.empty()) {
                    uintptr_t abase = reinterpret_cast<uintptr_t>(mbi.AllocationBase ? mbi.AllocationBase : mbi.BaseAddress);
                    if (!loaded_mod_bases.count(abase) && seen_unlinked_bases.insert(abase).second) {
                        wchar_t img_raw[MAX_PATH * 2]{};
                        DWORD ilen = GetMappedFileNameW(proc.get(), reinterpret_cast<LPVOID>(abase), img_raw, MAX_PATH * 2);
                        if (ilen > 4) {
                            std::wstring dos_p = NtDevicePathToDosPath(std::wstring(img_raw, ilen));
                            std::string p8 = WideToUtf8(dos_p);
                            std::string plow = ToLowerAscii(p8);
                            if (plow.size() > 4 && plow.compare(plow.size() - 4, 4, ".dll") == 0) {
                                std::string dll_name = WideToUtf8(fs::path(dos_p).filename().wstring());
                                std::string fn_low = ToLowerAscii(dll_name);
                                if (!loaded_dll_names_lower.count(fn_low) &&
                                    !IsAllowlistedPathOrLauncher(plow, game_dir_lower, meta)) {
                                    std::string signer;
                                    std::error_code iec;
                                    bool on_disk = fs::exists(dos_p, iec);
                                    bool trusted = on_disk && VerifyAuthenticodeSigner(dos_p, signer) && IsSignerAllowlisted(signer, meta);
                                    if (!trusted) {
                                        PreviouslyInjectedDll item;
                                        item.dll_name = dll_name;
                                        item.full_path = RedactPath(p8, ctx.username_lower);
                                        item.timestamp_unix = mc.mc_start_utc_sec ? mc.mc_start_utc_sec : now_sec;
                                        item.injected_time = FormatPrevInjectedTime(item.timestamp_unix, mc.mc_start_utc_sec);
                                        item.status = "Hidden / Unlinked in javaw.exe";
                                        item.source = "javaw.exe Unlinked Image";
                                        item.since_boot = true;
                                        item.after_mc_launch = true;
                                        item.severity = Severity::Detected;
                                        item.confidence = 92;
                                        report.previously_injected_dlls.push_back(item);

                                        Finding uf;
                                        uf.module = "Injection";
                                        uf.signature_id = "inj_unloaded_module";
                                        uf.name = "Suspicious Unloaded Module: " + dll_name;
                                        uf.severity = Severity::Detected;
                                        uf.confidence = 92;
                                        uf.evidence = "MEM_IMAGE DLL mapped in MC PID " + std::to_string(mc.mc_pid) +
                                            " but unlinked from loader module list: " + item.full_path;
                                        uf.timestamp = now_str;
                                        report.findings.push_back(std::move(uf));
                                    }
                                }
                            }
                        }
                    }
                    continue;
                }

                if (mbi.Type == MEM_MAPPED) {
                    wchar_t mapped_raw[MAX_PATH * 2]{};
                    DWORD mlen = GetMappedFileNameW(proc.get(), mbi.BaseAddress, mapped_raw, MAX_PATH * 2);
                    if (mlen > 4) {
                        std::wstring dos_path = NtDevicePathToDosPath(std::wstring(mapped_raw, mlen));
                        std::string p8 = WideToUtf8(dos_path);
                        std::string plow = ToLowerAscii(p8);
                        if (plow.size() > 4 && plow.compare(plow.size() - 4, 4, ".jar") == 0 &&
                            seen_mapped_jars.insert(plow).second &&
                            !IsSafeMappedJarLocation(plow, mc)) {
                            std::string jar_name = WideToUtf8(fs::path(dos_path).filename().wstring());
                            std::string red_path = RedactPath(p8, ctx.username_lower);
                            std::error_code ec;
                            if (fs::exists(dos_path, ec) && fs::is_regular_file(dos_path, ec)) {
                                size_t before_f = report.findings.size();
                                AnalyzeExternalMappedJar(dos_path, ctx, mc.mc_start_utc_sec, report);
                                bool already_detected = false;
                                for (size_t fi = before_f; fi < report.findings.size(); ++fi) {
                                    if (report.findings[fi].severity == Severity::Detected && !report.findings[fi].weak) {
                                        already_detected = true;
                                        break;
                                    }
                                }
                                if (!already_detected) {
                                    bool high_risk = IsHighRiskDropLocation(plow) || HasSuspiciousExeKeyword(plow);
                                    Finding mf;
                                    mf.module = "Injection";
                                    mf.signature_id = "inj_external_mapped_jar";
                                    mf.name = "External JAR Mapped Into Running Minecraft: " + jar_name;
                                    mf.severity = high_risk ? Severity::Detected : Severity::Suspicious;
                                    mf.confidence = high_risk ? 88 : 76;
                                    mf.evidence = "External JAR mapped into MC PID " + std::to_string(mc.mc_pid) + " outside mods/libraries: " + red_path;
                                    mf.timestamp = now_str;
                                    report.findings.push_back(std::move(mf));
                                }
                            } else {
                                InspectDeletedMappedJarBytes(
                                    proc.get(), reinterpret_cast<uintptr_t>(mbi.BaseAddress), mbi.RegionSize,
                                    jar_name, red_path, sig_eng, now_str, report);
                            }
                        }
                    }
                    continue;
                }

                if (mbi.Type != MEM_PRIVATE) continue;
                if (!IsExecutableProtect(mbi.Protect)) continue;

                wchar_t mapped_name[MAX_PATH]{};
                if (GetMappedFileNameW(proc.get(), mbi.BaseAddress, mapped_name, MAX_PATH) > 0) continue;

                uintptr_t base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
                if (HasValidPeHeader(proc.get(), mbi.BaseAddress)) {
                    pe_ranges.emplace_back(base, end);
                    if (manual_map_hits < 4 && !inspected_bases.count(base)) {
                        inspected_bases.insert(base);
                        ++manual_map_hits;
                        InjectedDllInfo dll = InspectRemoteDllImage(
                            proc.get(), mc, base, mbi.RegionSize, L"", "Manual Map (Unbacked PE)",
                            threads, sig_eng, ctx.username_lower, now_sec);
                        emit_dll_finding(dll, "inj_manual_map_pe");
                    }
                } else if (mbi.RegionSize >= 16384 && mbi.RegionSize <= 32ULL * 1024ULL * 1024ULL) {
                    small_unbacked_exec_ranges.emplace_back(base, end);
                    if (headerless_hits < 3 && !inspected_bases.count(base)) {
                        InjectedDllInfo probe = InspectRemoteDllImage(
                            proc.get(), mc, base, mbi.RegionSize, L"", "Headerless Manual Map (Wiped PE)",
                            threads, sig_eng, ctx.username_lower, now_sec);
                        if (probe.detected_traits.size() >= 2 ||
                            (probe.has_imgui && (probe.has_hooks || probe.has_jni_jvmti))) {
                            inspected_bases.insert(base);
                            ++headerless_hits;
                            probe.severity = Severity::Detected;
                            probe.confidence = 94;
                            emit_dll_finding(probe, "inj_headerless_manual_map");
                        }
                    }
                }
            }

            // 3) Thread start addresses inside unbacked executable shellcode (outside known launcher JITs)
            if (progress) progress(76, "3/6: Auditing thread start addresses...");
            if (!known_overlay_launcher && !small_unbacked_exec_ranges.empty()) {
                int unbacked_threads = 0;
                uint64_t earliest_sc_ts = 0;
                for (const auto& t : threads) {
                    bool in_pe = false;
                    for (const auto& r : pe_ranges) {
                        if (t.start_addr >= r.first && t.start_addr < r.second) { in_pe = true; break; }
                    }
                    if (in_pe) continue;
                    for (const auto& r : small_unbacked_exec_ranges) {
                        if (t.start_addr >= r.first && t.start_addr < r.second) {
                            wchar_t mod_name[MAX_PATH]{};
                            if (GetMappedFileNameW(proc.get(), reinterpret_cast<LPVOID>(t.start_addr), mod_name, MAX_PATH) == 0) {
                                ++unbacked_threads;
                                if (t.created_unix > 0 && (earliest_sc_ts == 0 || t.created_unix < earliest_sc_ts)) {
                                    earliest_sc_ts = t.created_unix;
                                }
                            }
                            break;
                        }
                    }
                }
                if (unbacked_threads > 0) {
                    Finding f;
                    f.module = "Injection";
                    f.signature_id = "inj_unbacked_thread";
                    f.name = "Thread Starting in Unbacked Private Memory";
                    f.severity = Severity::Suspicious;
                    f.confidence = 65;
                    f.evidence = "PID " + std::to_string(mc.mc_pid) + " has " + std::to_string(unbacked_threads) +
                        " thread(s) starting in unbacked MEM_PRIVATE memory (earliest: " +
                        (earliest_sc_ts ? FormatLocalIso(earliest_sc_ts) : "unknown") + ").";
                    f.timestamp = now_str;
                    report.findings.push_back(std::move(f));
                }
            }

            // 4) Dynamic Java Attach / JVMTI agent detection
            bool has_cmd_javaagent = false;
            for (const auto& jarg : mc.jvm_args) {
                if (ToLowerAscii(jarg).find("-javaagent") != std::string::npos) {
                    has_cmd_javaagent = true;
                    break;
                }
            }
            if (has_instrument_dll && !has_cmd_javaagent) {
                Finding df;
                df.module = "Injection";
                df.signature_id = "inj_dynamic_java_agent";
                df.name = "Runtime Java Agent Support Loaded (instrument.dll)";
                df.severity = Severity::Info;
                df.confidence = 30;
                df.evidence = "MC PID " + std::to_string(mc.mc_pid) +
                    " loaded instrument.dll at runtime without a startup -javaagent flag. "
                    "Note: profiling/launcher mods such as Spark (ByteBuddy) and OneClient also load instrument.dll legitimately.";
                df.timestamp = now_str;
                report.findings.push_back(std::move(df));
            }
            if (has_attach_dll) {
                Finding af;
                af.module = "Injection";
                af.signature_id = "inj_attach_dll_loaded";
                af.name = "JVM Attach API Loaded in Minecraft (attach.dll)";
                af.severity = Severity::Suspicious;
                af.confidence = 78;
                af.evidence = "MC PID " + std::to_string(mc.mc_pid) + " loaded attach.dll.";
                af.timestamp = now_str;
                report.findings.push_back(std::move(af));
            }

            // 5) Inline Detour Hook verification on wglSwapBuffers / SwapBuffers / GetAsyncKeyState / SendInput / mouse_event
            if (progress) progress(86, "3/6: Checking inline detour hooks...");
            CheckInlineHooks(proc.get(), mc, remote_mod_map, game_dir_lower, meta, threads, sig_eng,
                inspected_bases, ctx.username_lower, emit_dll_finding);
        }
    }

    if (progress) progress(92, "3/6: Checking javaw.exe previously injected DLLs...");
    InspectJavawPreviouslyInjectedDlls(ctx, meta, loaded_dll_names_lower, report);

    if (progress) progress(100, "3/6: Injection check complete.");
}

} // namespace star
