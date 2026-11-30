#pragma once

#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

namespace star {

enum class Severity {
    Info = 0,
    Suspicious = 1,
    Detected = 2
};

enum class FindingCategory {
    General = 0,
    TamperingEvidence = 1,
    DeletedRenamed = 2
};

enum class Verdict {
    Clean = 0,
    Suspicious = 1,
    Detected = 2
};

struct Finding {
    std::string module;
    std::string signature_id;
    std::string name;
    Severity severity = Severity::Info;
    FindingCategory category = FindingCategory::General;
    int confidence = 0; // 0..100
    std::string evidence;
    std::string timestamp; // ISO-8601 UTC or empty
    bool weak = false;
    bool stale = false;
    uint64_t timestamp_unix = 0; // optional raw UTC seconds for downgrading
};

struct DeletedFileEntry {
    std::string path;
    std::string action;    // Deleted / Renamed / Replaced
    std::string source;    // Active Instance USN / Downloads / Desktop USN
    std::string timestamp; // Local PC time YYYY-MM-DD HH:MM:SS
    uint64_t timestamp_unix = 0;
    std::string relative_to_mc;
    bool recent = false;
    bool in_active_instance = false;
    bool after_mc_launch = false;
};

struct ScannedModInfo {
    std::string filename;
    std::string full_path;
    std::string mod_id;
    std::string sha256;
    std::string status;    // Clean / Verified Clean / Obfuscated / Tampered / Suspicious / Cheat
    std::string details;
    std::vector<std::string> flag_reasons;
    uint64_t file_size_bytes = 0;
    int class_count = 0;
    int obfuscation_score = 0;
    bool modified_after_mc_launch = false;
    bool internal_tamper_detected = false;
    std::string last_modified;
};

struct InjectedDllInfo {
    std::string dll_name;          // filename, PE export name, or PDB stem
    std::string path_or_base;      // redacted disk path or "0x... (Unbacked PE)"
    std::string injection_method;  // Manual Map / Deleted DLL / Unsigned External DLL / Thread in Unbacked PE
    std::string injected_time;     // thread creation / load timestamp + delta after MC launch
    std::string pe_compile_time;   // PE TimeDateStamp UTC
    uint64_t image_size = 0;
    std::string sha256;            // disk hash if present
    bool has_imgui = false;
    bool has_hooks = false;        // MinHook / Detours / wglSwapBuffers / Present
    bool has_jni_jvmti = false;    // JNI_GetCreatedJavaVMs / jvmti / RedefineClasses
    bool is_packed = false;        // VMProtect / Themida / UPX sections
    std::vector<std::string> detected_traits;
    Severity severity = Severity::Suspicious;
    int confidence = 75;
};

struct PreviouslyInjectedDll {
    std::string dll_name;
    std::string full_path;
    std::string injected_time;
    uint64_t timestamp_unix = 0;
    std::string status;
    std::string source;
    bool since_boot = true;
    bool after_mc_launch = false;
    Severity severity = Severity::Suspicious;
    int confidence = 75;
};

struct EnvironmentInfo {
    DWORD mc_pid = 0;
    std::string account_name;
    std::string mc_version;
    std::string launcher;
    std::string game_dir;
    std::string mods_dir;
    std::string versions_dir;
    std::string start_time_str;
    std::vector<std::string> jvm_args;
    uint64_t mc_start_utc_sec = 0;
};

struct ScanContext {
    uint64_t scan_start_utc_sec = 0;
    uint64_t boot_utc_sec = 0;
    uint64_t active_cutoff_utc_sec = 0;
    bool is_elevated = false;
    std::string self_sha256;
    DWORD self_pid = 0;
    DWORD selected_mc_pid = 0;
    bool scan_only_selected_instance = true;
    std::string username_lower;
    std::vector<EnvironmentInfo> mc_instances;
    std::vector<std::string> extra_mod_dirs;
    bool dry_run = false;
    std::string headless_scan_dir;
};

struct ScanReport {
    Verdict verdict = Verdict::Clean;
    ScanContext context;
    std::vector<Finding> findings;
    std::vector<DeletedFileEntry> deleted_renamed;
    std::vector<ScannedModInfo> scanned_mods;
    std::vector<InjectedDllInfo> injected_dlls;
    std::vector<PreviouslyInjectedDll> previously_injected_dlls;
    std::vector<std::string> notes;
};

inline const char* SeverityToString(Severity s) {
    switch (s) {
        case Severity::Info: return "Info";
        case Severity::Suspicious: return "Suspicious";
        case Severity::Detected: return "Detected";
    }
    return "Info";
}

inline const char* VerdictToString(Verdict v) {
    switch (v) {
        case Verdict::Clean: return "Clean";
        case Verdict::Suspicious: return "Suspicious";
        case Verdict::Detected: return "Detected";
    }
    return "Clean";
}

} // namespace star
