#include "star/modules.hpp"
#include "star/aho_corasick.hpp"
#include "star/class_parser.hpp"
#include "star/correlator.hpp"
#include "star/crypto_sigs.hpp"
#include "star/mini_json.hpp"
#include "star/win_utils.hpp"
#include "star/zip_reader.hpp"
#include <algorithm>
#include <cctype>
#include <filesystem>
#include <set>
#include <string>
#include <vector>

namespace star {

namespace {
namespace fs = std::filesystem;

struct JarAnalysisState {
    std::string mod_id;
    std::string mod_name;
    bool has_metadata = false;
    bool is_official_fabric_or_opt = false;
    bool is_dawn_or_feather = false;
    bool has_agent_class = false;

    int class_count = 0;
    int single_letter_classes = 0;
    int unicode_obf_classes = 0;
    int high_entropy_payload_classes = 0;
    int net_java_single_letter_classes = 0;

    std::vector<std::string> sensitive_mixin_targets;
    std::vector<std::string> timer_attack_or_packet_hits;
    std::vector<std::string> embedded_native_bins;
    std::vector<std::string> robot_automation_hits;
    std::vector<std::string> dynamic_loader_hits;

    std::vector<std::string> strong_sig_hits;
    std::vector<std::string> weak_sig_hits;
    std::vector<std::string> jnic_explicit_markers;
    std::vector<std::string> embedded_jni_pe_blobs;
    uint32_t total_native_methods = 0;
    uint32_t classes_with_native_methods = 0;
    bool has_system_load_call = false;
    bool spoofed_known_opt_mod = false;
    bool duplicate_zip_entry = false;
    std::string duplicate_entry_name;
};

std::string DecodeHexAscii(const char* hex) {
    std::string s;
    for (size_t i = 0; hex[i] && hex[i + 1]; i += 2) {
        auto nib = [](char c) -> uint8_t {
            return (c >= '0' && c <= '9') ? static_cast<uint8_t>(c - '0') : static_cast<uint8_t>(c - 'a' + 10);
        };
        s.push_back(static_cast<char>((nib(hex[i]) << 4) | nib(hex[i + 1])));
    }
    return s;
}

bool BufferContainsAsciiICase(const uint8_t* data, size_t len, const std::string& needle_low) {
    if (needle_low.empty() || len < needle_low.size()) return false;
    const size_t nlen = needle_low.size();
    const char first = needle_low[0];
    for (size_t i = 0; i <= len - nlen; ++i) {
        uint8_t b = data[i];
        if (b >= 'A' && b <= 'Z') b = static_cast<uint8_t>(b - 'A' + 'a');
        if (static_cast<char>(b) != first) continue;
        size_t j = 1;
        for (; j < nlen; ++j) {
            uint8_t c = data[i + j];
            if (c >= 'A' && c <= 'Z') c = static_cast<uint8_t>(c - 'A' + 'a');
            if (static_cast<char>(c) != needle_low[j]) break;
        }
        if (j == nlen) return true;
    }
    return false;
}

void InspectEmbeddedPeForJni(const std::vector<uint8_t>& data, bool& out_has_jni, bool& out_has_jnic) {
    out_has_jni = false;
    out_has_jnic = false;
    if (data.size() < 256 || data[0] != 'M' || data[1] != 'Z') return;
    uint32_t e_lfanew = static_cast<uint32_t>(data[0x3C]) |
                        (static_cast<uint32_t>(data[0x3D]) << 8) |
                        (static_cast<uint32_t>(data[0x3E]) << 16) |
                        (static_cast<uint32_t>(data[0x3F]) << 24);
    if (e_lfanew < 0x40 || static_cast<size_t>(e_lfanew) + 4 > data.size()) return;
    if (data[e_lfanew] != 'P' || data[e_lfanew + 1] != 'E' ||
        data[e_lfanew + 2] != 0 || data[e_lfanew + 3] != 0) return;

    size_t scan_len = (std::min)(data.size(), size_t{4ULL * 1024ULL * 1024ULL});
    static const std::string kJnicPath   = DecodeHexAscii("6465762f6a6e6963");
    static const std::string kJnicLoader = DecodeHexAscii("6a6e69636c6f61646572");
    static const std::string kJnicClinit = DecodeHexAscii("246a6e6963636c696e6974");
    static const std::string kJnicDev    = DecodeHexAscii("6a6e69632e646576");
    if (BufferContainsAsciiICase(data.data(), scan_len, kJnicPath) ||
        BufferContainsAsciiICase(data.data(), scan_len, kJnicLoader) ||
        BufferContainsAsciiICase(data.data(), scan_len, kJnicClinit) ||
        BufferContainsAsciiICase(data.data(), scan_len, kJnicDev)) {
        out_has_jnic = true;
        out_has_jni = true;
        return;
    }
    if (BufferContainsAsciiICase(data.data(), scan_len, "jni_onload") ||
        BufferContainsAsciiICase(data.data(), scan_len, "registernatives")) {
        out_has_jni = true;
    }
}

int DosDateToDays(uint16_t dos_date) {
    int year = ((dos_date >> 9) & 0x7F) + 1980;
    int month = (dos_date >> 5) & 0x0F;
    int day = dos_date & 0x1F;
    if (year < 2010 || year > 2035 || month < 1 || month > 12 || day < 1 || day > 31) {
        return 0;
    }
    return year * 366 + month * 31 + day;
}

bool IsRandomJarStem(const std::string& filename_lower) {
    std::string stem = filename_lower;
    if (stem.size() > 4 && stem.compare(stem.size() - 4, 4, ".jar") == 0) {
        stem.resize(stem.size() - 4);
    }
    if (stem.size() < 8 || stem.size() > 12) return false;
    bool has_alpha = false, has_digit = false;
    int transitions = 0;
    bool prev_d = false;
    for (size_t i = 0; i < stem.size(); ++i) {
        char c = stem[i];
        bool d = (c >= '0' && c <= '9');
        bool a = (c >= 'a' && c <= 'z');
        if (!d && !a) return false;
        if (d) has_digit = true;
        if (a) has_alpha = true;
        if (i > 0 && d != prev_d) ++transitions;
        prev_d = d;
    }
    return has_alpha && has_digit && transitions >= 3;
}

bool IsPopularOptModId(const std::string& id_low) {
    return id_low == "sodium" || id_low == "lithium" || id_low == "immediatelyfast" ||
           id_low == "iris" || id_low == "modmenu" || id_low == "fabric-api" ||
           id_low == "ferritecore" || id_low == "entityculling";
}

bool IsOfficialFabricOrCoreModId(const std::string& id_low) {
    return id_low.rfind("fabric-", 0) == 0 || id_low == "fabric" ||
           id_low == "fabricloader" || id_low.rfind("quilt", 0) == 0 ||
           IsPopularOptModId(id_low) || id_low == "indium" ||
           id_low == "sodium-extra" || id_low == "reeses-sodium-options" ||
           id_low == "cloth-config" || id_low == "yet_another_config_lib_v3";
}

bool IsExemptLibraryClass(const std::string& cls_low) {
    return cls_low.rfind("net/lenni0451/reflect/", 0) == 0 ||
           cls_low.rfind("net/fabricmc/fabric/", 0) == 0 ||
           cls_low.rfind("net/fabricmc/loader/", 0) == 0 ||
           cls_low.rfind("org/quiltmc/", 0) == 0 ||
           cls_low.rfind("com/google/", 0) == 0 ||
           cls_low.rfind("io/netty/", 0) == 0 ||
           cls_low.rfind("org/lwjgl/", 0) == 0 ||
           cls_low.rfind("org/objectweb/asm/", 0) == 0 ||
           cls_low.rfind("org/spongepowered/", 0) == 0 ||
           cls_low.rfind("it/unimi/dsi/", 0) == 0;
}

bool IsKnownSafeNativeInJar(const std::string& fname_low) {
    static const char* kSafeNatives[] = {
        "lwjgl", "jna", "jnidispatch", "sqlite", "opus", "rnnoise", "openal",
        "glfw", "jemalloc", "stb", "tinyfd", "freetype", "discord_game_sdk", "shaderc",
        "libopus4j", "librnnoise4j", "libspeex4j", "liblame4j", "c2me-opts-natives",
        "jansi", "netty_transport", "oshi", "vulkan", "tracy_native", "dawn-profiling-agent",
        "attach_hotspot_windows.dll", "libgcc_s_seh-1.dll", "libstdc++-6.dll",
        "libwinpthread-1.dll", "tokenizers.dll", "eos_jni.dll"
    };
    for (const char* s : kSafeNatives) {
        if (fname_low.find(s) != std::string::npos) return true;
    }
    return false;
}

bool IsOfficialBenignMixinPackage(const std::string& full_low) {
    static const char* kTrustedMixinPrefixes[] = {
        "net/fabricmc/", "org/quiltmc/", "com/natamus/collective/",
        "dev/isxander/", "net/caffeinemc/", "me/jellysquid/",
        "net/irisshaders/", "com/terraformersmc/", "net/raphimc/",
        "net/lenni0451/", "com/dawn/", "net/dawn/", "gg/dawn/", "org/dawn/",
        "net/digitalingot/feather/", "dev/tr7zw/", "mod/crend/libbamboo/"
    };
    for (const char* p : kTrustedMixinPrefixes) {
        if (full_low.rfind(p, 0) == 0) return true;
    }
    return false;
}

bool IsDawnOrFeatherOwnClass(const std::string& cls_low) {
    return cls_low.rfind("net/digitalingot/feather/", 0) == 0 ||
           cls_low.rfind("gg/dawn/", 0) == 0 ||
           cls_low.rfind("com/dawn/", 0) == 0 ||
           cls_low.rfind("net/dawn/", 0) == 0 ||
           cls_low.rfind("org/dawn/", 0) == 0;
}

bool ContainsMethodToken(const std::string& haystack, const char* token) {
    size_t tlen = std::strlen(token);
    size_t pos = haystack.find(token);
    while (pos != std::string::npos) {
        size_t after = pos + tlen;
        if (after >= haystack.size() || haystack[after] < '0' || haystack[after] > '9') {
            return true;
        }
        pos = haystack.find(token, pos + 1);
    }
    return false;
}

bool HasNonAsciiOrWeirdName(const std::string& s) {
    for (unsigned char c : s) {
        if (c > 0x7E || (c < 0x20 && c != 0)) return true;
    }
    return false;
}

bool HasSuspiciousEncryptedStrings(const std::vector<std::string>& utf8_constants) {
    int high_ent_literals = 0;
    for (const auto& s : utf8_constants) {
        if (s.size() < 40) continue;
        if (s[0] == '(' || s[0] == '[' || (s[0] == 'L' && s.find(';') != std::string::npos)) continue;
        if (s.find("://") != std::string::npos || s.find("net/minecraft/") != std::string::npos) continue;
        double ent = ComputeStringsEntropy({ s });
        if (ent >= 5.8) {
            ++high_ent_literals;
            if (high_ent_literals >= 4) return true;
        }
    }
    return false;
}

bool ShouldSkipCachePath(const std::string& path_lower) {
    return path_lower.find("\\.fabric\\") != std::string::npos ||
           path_lower.find("/.fabric/") != std::string::npos ||
           path_lower.find("\\processedmods\\") != std::string::npos ||
           path_lower.find("/processedmods/") != std::string::npos ||
           path_lower.find("\\remappedjars\\") != std::string::npos ||
           path_lower.find("\\libraries\\") != std::string::npos;
}

struct CompiledJarSigs {
    struct Entry {
        SignatureDef def;
        std::vector<uint32_t> primary_tags;
        std::vector<uint32_t> and_tags;
    };
    std::vector<Entry> entries;
    std::vector<AndRule> and_rules;
    AhoCorasick ac;
};

CompiledJarSigs BuildJarSignatureEngine() {
    CompiledJarSigs engine;
    uint32_t next_tag = 1;
    ForEachSignatureChunk("", [&](const std::vector<SignatureDef>& chunk) {
        for (const auto& s : chunk) {
            if (s.module != "memory" && s.module != "mod") continue;
            CompiledJarSigs::Entry e;
            e.def = s;
            size_t sig_idx = engine.entries.size();
            for (const auto& p : s.patterns) {
                uint32_t t = next_tag++;
                engine.ac.AddPattern(p, t);
                e.primary_tags.push_back(t);
            }
            for (const auto& ap : s.and_patterns) {
                uint32_t t = next_tag++;
                engine.ac.AddPattern(ap, t);
                e.and_tags.push_back(t);
            }
            if (!e.primary_tags.empty() && !e.and_tags.empty()) {
                for (uint32_t pt : e.primary_tags) {
                    for (uint32_t at : e.and_tags) {
                        engine.and_rules.push_back({ static_cast<uint32_t>(sig_idx), pt, at });
                    }
                }
            }
            engine.entries.push_back(std::move(e));
        }
    });
    engine.ac.Build();
    return engine;
}

void InspectMixinJson(const std::string& json_text, JarAnalysisState& state) {
    JsonValue root;
    if (!ParseJson(json_text, root)) return;

    std::string pkg = root.Get("package") ? root.Get("package")->AsString() : "";
    std::string pkg_slash = pkg;
    std::replace(pkg_slash.begin(), pkg_slash.end(), '.', '/');
    if (IsOfficialBenignMixinPackage(ToLowerAscii(pkg_slash))) return;

    auto collect_list = [&](const char* key) {
        const JsonValue* v = root.Get(key);
        if (!v || !v->IsArray()) return;
        for (const auto& item : *v->AsArray()) {
            std::string mname = item.AsString();
            if (mname.empty()) continue;
            std::string full = pkg_slash.empty() ? mname : (pkg_slash + "/" + mname);
            std::replace(full.begin(), full.end(), '.', '/');
            if (IsOfficialBenignMixinPackage(ToLowerAscii(full))) continue;
            std::string mname_slash = mname;
            std::replace(mname_slash.begin(), mname_slash.end(), '.', '/');
            if (ClassifyMixinTarget(mname_slash) == MixinTargetRisk::SuspiciousCombatOrInput) {
                state.sensitive_mixin_targets.push_back("mixin:" + full);
            }
        }
    };
    collect_list("mixins");
    collect_list("client");
    collect_list("server");
}

void AnalyzeZipEntriesRecursive(
    const std::vector<ZipEntry>& entries,
    const CompiledJarSigs& sig_engine,
    const DecryptedMetadata& meta,
    JarAnalysisState& state,
    MatchCollector& hits,
    bool signatures_only,
    int depth) {
    if (depth > 3) return;

    if (depth == 0) {
        for (const auto& ze : entries) {
            std::string fl = ToLowerAscii(ze.filename);
            if ((fl == "fabric.mod.json" || fl == "quilt.mod.json") && !ze.data.empty()) {
                std::string txt(reinterpret_cast<const char*>(ze.data.data()), ze.data.size());
                JsonValue j;
                if (ParseJson(txt, j)) {
                    state.has_metadata = true;
                    if (auto* id = j.Get("id")) state.mod_id = id->AsString();
                    if (auto* nm = j.Get("name")) state.mod_name = nm->AsString();
                    std::string id_low = ToLowerAscii(state.mod_id);
                    if (IsOfficialFabricOrCoreModId(id_low)) state.is_official_fabric_or_opt = true;
                    if (id_low == "dawn" || id_low == "feather") state.is_dawn_or_feather = true;
                }
                break;
            }
        }
    }

    std::set<std::string> seen_zip_names;
    for (const auto& ze : entries) {
        std::string fname_low = ToLowerAscii(ze.filename);
        if (depth == 0 && !ze.filename.empty() &&
            ((fname_low.size() > 6 && fname_low.compare(fname_low.size() - 6, 6, ".class") == 0) ||
             (fname_low.size() > 5 && fname_low.compare(fname_low.size() - 5, 5, ".json") == 0))) {
            if (!seen_zip_names.insert(fname_low).second) {
                state.duplicate_zip_entry = true;
                if (state.duplicate_entry_name.empty()) state.duplicate_entry_name = ze.filename;
            }
        }
        ScanStringDirect(ze.filename, sig_engine.ac, hits);

        static const std::string kJnicPathLow   = DecodeHexAscii("6465762f6a6e69632f");
        static const std::string kJnicLoaderLow = DecodeHexAscii("6a6e69636c6f61646572");
        static const std::string kJnicClinitLow = DecodeHexAscii("246a6e6963636c696e6974");
        static const std::string kJnicDevLow    = DecodeHexAscii("6a6e69632e646576");

        if ((fname_low.find(kJnicPathLow) != std::string::npos ||
             fname_low.find(kJnicLoaderLow) != std::string::npos) &&
            state.jnic_explicit_markers.size() < 4) {
            state.jnic_explicit_markers.push_back(ze.filename);
        }

        // Embedded native binaries inside JAR (.dll / .exe OR disguised PE blob for JNIC)
        auto ends_with = [](const std::string& s, const char* suf) {
            size_t n = std::strlen(suf);
            return s.size() >= n && s.compare(s.size() - n, n, suf) == 0;
        };
        if (!signatures_only && !IsKnownSafeNativeInJar(fname_low)) {
            bool is_dll_exe = ends_with(fname_low, ".dll") || ends_with(fname_low, ".exe");
            if (is_dll_exe && state.embedded_native_bins.size() < 5) {
                state.embedded_native_bins.push_back(ze.filename);
            }
            bool skip_non_pe_ext = ends_with(fname_low, ".class") || ends_with(fname_low, ".json") ||
                ends_with(fname_low, ".txt") || ends_with(fname_low, ".mcmeta") ||
                ends_with(fname_low, ".lang") || ends_with(fname_low, ".ogg") ||
                ends_with(fname_low, ".wav") || ends_with(fname_low, ".jar");
            if (!skip_non_pe_ext && ze.data.size() >= 256) {
                bool has_jni = false, has_jnic = false;
                InspectEmbeddedPeForJni(ze.data, has_jni, has_jnic);
                if (has_jnic && state.jnic_explicit_markers.size() < 4) {
                    state.jnic_explicit_markers.push_back("Embedded JNIC PE: " + ze.filename);
                }
                if (has_jni) {
                    if (state.embedded_jni_pe_blobs.size() < 5) {
                        state.embedded_jni_pe_blobs.push_back(ze.filename);
                    }
                    if (!is_dll_exe && state.embedded_native_bins.size() < 5) {
                        state.embedded_native_bins.push_back(ze.filename + " (hidden PE)");
                    }
                }
            }
        }

        // Nested JARs (META-INF/jars/*.jar)
        if (depth < 3 && fname_low.size() > 4 &&
            fname_low.compare(fname_low.size() - 4, 4, ".jar") == 0 &&
            !ze.data.empty()) {
            std::string nested_sha = ComputeBufferSha256(ze.data.data(), ze.data.size());
            bool nested_known_clean = false;
            for (const auto& cm : meta.clean_mods) {
                if (!cm.sha256.empty() && cm.sha256 == nested_sha) {
                    nested_known_clean = true;
                    break;
                }
            }
            if (!nested_known_clean) {
                std::vector<ZipEntry> nested_entries;
                if (ParseZipFromMemory(ze.data.data(), ze.data.size(), nested_entries)) {
                    AnalyzeZipEntriesRecursive(nested_entries, sig_engine, meta, state, hits, signatures_only, depth + 1);
                }
            }
            continue;
        }

        if (depth == 0 && (fname_low == "fabric.mod.json" || fname_low == "quilt.mod.json") && !ze.data.empty()) {
            std::string txt(reinterpret_cast<const char*>(ze.data.data()), ze.data.size());
            JsonValue j;
            if (ParseJson(txt, j)) {
                state.has_metadata = true;
                if (auto* id = j.Get("id")) state.mod_id = id->AsString();
                if (auto* nm = j.Get("name")) state.mod_name = nm->AsString();
                if (IsOfficialFabricOrCoreModId(ToLowerAscii(state.mod_id))) {
                    state.is_official_fabric_or_opt = true;
                }
            }
        } else if (depth == 0 && (fname_low == "meta-inf/mods.toml" || fname_low == "meta-inf/neoforge.mods.toml") && !ze.data.empty()) {
            std::string txt(reinterpret_cast<const char*>(ze.data.data()), ze.data.size());
            TomlModInfo tm = ParseModsToml(txt);
            state.has_metadata = true;
            state.mod_id = tm.mod_id;
            state.mod_name = tm.display_name;
        } else if (fname_low == "meta-inf/manifest.mf" && !ze.data.empty()) {
            std::string mf_low = ToLowerAscii(std::string(reinterpret_cast<const char*>(ze.data.data()), ze.data.size()));
            if (mf_low.find("agent-class:") != std::string::npos ||
                mf_low.find("can-retransform-classes: true") != std::string::npos ||
                mf_low.find("can-redefine-classes: true") != std::string::npos) {
                state.has_agent_class = true;
            }
        }

        if (!signatures_only &&
            fname_low.find("mixins") != std::string::npos &&
            fname_low.size() > 5 &&
            fname_low.compare(fname_low.size() - 5, 5, ".json") == 0 &&
            !ze.data.empty()) {
            std::string txt(reinterpret_cast<const char*>(ze.data.data()), ze.data.size());
            InspectMixinJson(txt, state);
        }

        if (fname_low.size() > 6 && fname_low.compare(fname_low.size() - 6, 6, ".class") == 0 && !ze.data.empty()) {
            ParsedClassInfo cls = ParseJavaClass(ze.data.data(), ze.data.size());
            if (!cls.valid) continue;

            std::string cls_low = ToLowerAscii(cls.class_name);
            bool exempt_lib = IsExemptLibraryClass(cls_low);
            bool skip_dawn_heuristics = (state.is_dawn_or_feather && IsDawnOrFeatherOwnClass(cls_low));

            if (cls_low.rfind("net/java/", 0) == 0 && cls_low.size() == 10 &&
                cls_low[9] >= 'a' && cls_low[9] <= 'z') {
                ++state.net_java_single_letter_classes;
            }

            if (!signatures_only && !exempt_lib) {
                ++state.class_count;
                if (!skip_dawn_heuristics) {
                    if (cls.single_letter_tree) ++state.single_letter_classes;
                    if (HasNonAsciiOrWeirdName(cls.class_name)) ++state.unicode_obf_classes;
                    if (HasSuspiciousEncryptedStrings(cls.utf8_constants)) {
                        ++state.high_entropy_payload_classes;
                    }
                }
                if (cls.has_jnic_clinit && state.jnic_explicit_markers.size() < 4) {
                    state.jnic_explicit_markers.push_back("JNIC static-init hook in " + cls.class_name);
                }
                if (cls.native_methods > 0) {
                    state.total_native_methods += cls.native_methods;
                    ++state.classes_with_native_methods;
                }
            }

            bool is_mixin_class = (cls_low.find("mixin") != std::string::npos);
            bool has_timer = false;
            bool has_attack_or_packet = false;
            bool has_robot = false;
            bool has_define_class = false;
            bool has_crypto = false;
            bool has_java_system = false;
            bool has_load_sym = false;

            bool has_modify_or_cancel = false;
            bool has_reach_target = false;
            std::string reach_sym;
            bool has_velocity_target = false;
            std::string vel_sym;
            bool has_auto_attack_trigger = false;
            bool has_aim_rot = false;
            bool has_aim_math = false;
            bool has_click_slot = false;
            bool has_combat_item = false;

            for (const auto& u : cls.utf8_constants) {
                ScanStringDirect(u, sig_engine.ac, hits);
                if (signatures_only || exempt_lib) continue;

                std::string ul = ToLowerAscii(u);
                if ((ul.find(kJnicPathLow) != std::string::npos ||
                     ul.find(kJnicLoaderLow) != std::string::npos ||
                     ul.find(kJnicClinitLow) != std::string::npos ||
                     ul.find(kJnicDevLow) != std::string::npos) &&
                    state.jnic_explicit_markers.size() < 4) {
                    state.jnic_explicit_markers.push_back(cls.class_name + " -> " + u);
                }
                if (ul.find("java/lang/system") != std::string::npos) has_java_system = true;
                if (ul == "load" || ul == "loadlibrary" || ul.find("system.load") != std::string::npos) has_load_sym = true;
                if (ul.find("scheduledexecutor") != std::string::npos ||
                    ul.find("java/util/timer") != std::string::npos) {
                    has_timer = true;
                }
                if (ul.find("attackentity") != std::string::npos ||
                    ul.find("sendpacket") != std::string::npos ||
                    ul.find("playerinteractentity") != std::string::npos ||
                    ContainsMethodToken(ul, "method_2918") ||
                    ContainsMethodToken(ul, "method_1536") ||
                    ContainsMethodToken(ul, "method_55754") ||
                    ul.find("getentityinteractionrange") != std::string::npos) {
                    has_attack_or_packet = true;
                }
                if (ul.find("java/awt/robot") != std::string::npos) {
                    has_robot = true;
                }
                if (ul.find("defineclass") != std::string::npos) {
                    has_define_class = true;
                }
                if (ul.find("javax/crypto/cipher") != std::string::npos) {
                    has_crypto = true;
                }

                // Concrete bytecode modification / automation markers
                if (ul.find("setreturnvalue") != std::string::npos ||
                    ul.find("modifyreturnvalue") != std::string::npos ||
                    ul.find("modifyconstant") != std::string::npos ||
                    ul.find("modifyvariable") != std::string::npos ||
                    ul.find("modifyarg") != std::string::npos ||
                    ul.find("redirect") != std::string::npos ||
                    ul.find("cancel") != std::string::npos ||
                    ul.find("expand") != std::string::npos ||
                    ul.find("inflate") != std::string::npos) {
                    has_modify_or_cancel = true;
                }
                if (ContainsMethodToken(ul, "method_55754") ||
                    ul.find("getentityinteractionrange") != std::string::npos ||
                    ContainsMethodToken(ul, "method_5871") ||
                    ul.find("gettargetingmargin") != std::string::npos ||
                    ul.find("gettargetmargain") != std::string::npos ||
                    ul.find("getboundingbox") != std::string::npos) {
                    has_reach_target = true;
                    if (reach_sym.empty()) reach_sym = u;
                }
                if (ul.find("setvelocity") != std::string::npos ||
                    ul.find("lerpmotion") != std::string::npos ||
                    ul.find("knockback") != std::string::npos ||
                    ul.find("class_2743") != std::string::npos ||
                    ul.find("entityvelocityupdates2cpacket") != std::string::npos) {
                    has_velocity_target = true;
                    if (vel_sym.empty()) vel_sym = u;
                }
                if (ul.find("crosshairtarget") != std::string::npos ||
                    ul.find("entityhitresult") != std::string::npos ||
                    ul.find("class_3966") != std::string::npos ||
                    ul.find("gettargetedentity") != std::string::npos ||
                    ul.find("ontick") != std::string::npos ||
                    ul.find("scheduledexecutor") != std::string::npos ||
                    ul.find("java/util/timer") != std::string::npos) {
                    has_auto_attack_trigger = true;
                }
                if (ul.find("setyaw") != std::string::npos ||
                    ul.find("setpitch") != std::string::npos ||
                    ul.find("changelookdirection") != std::string::npos) {
                    has_aim_rot = true;
                }
                if (ul.find("atan2") != std::string::npos ||
                    ul.find("hypot") != std::string::npos ||
                    ul.find("getentities") != std::string::npos ||
                    ul.find("entityhitresult") != std::string::npos) {
                    has_aim_math = true;
                }
                if (ul.find("clickslot") != std::string::npos ||
                    ContainsMethodToken(ul, "method_2906")) {
                    has_click_slot = true;
                }
                if (ul.find("totem_of_undying") != std::string::npos ||
                    ul.find("end_crystal") != std::string::npos ||
                    ul.find("respawn_anchor") != std::string::npos) {
                    has_combat_item = true;
                }
            }

            if (!signatures_only && !exempt_lib && !state.is_official_fabric_or_opt) {
                if (has_java_system && has_load_sym) state.has_system_load_call = true;
                if (!skip_dawn_heuristics && !IsOfficialBenignMixinPackage(cls_low)) {
                    bool skip_debug_or_render =
                        cls_low.find("debug") != std::string::npos ||
                        cls_low.find("render") != std::string::npos ||
                        cls_low.find("hud") != std::string::npos ||
                        cls_low.find("event") != std::string::npos;

                    if (is_mixin_class && has_reach_target && has_modify_or_cancel &&
                        !skip_debug_or_render && state.sensitive_mixin_targets.size() < 12) {
                        state.sensitive_mixin_targets.push_back(
                            "Reach / Hitbox modification (" + cls.class_name + " -> " + reach_sym + ")");
                    }
                    if (is_mixin_class && has_velocity_target && has_modify_or_cancel &&
                        !skip_debug_or_render && state.sensitive_mixin_targets.size() < 12) {
                        state.sensitive_mixin_targets.push_back(
                            "Velocity / Knockback modification (" + cls.class_name + " -> " + vel_sym + ")");
                    }
                    bool has_attack_method_ref = false;
                    for (const auto& u : cls.utf8_constants) {
                        std::string ul = ToLowerAscii(u);
                        if (ContainsMethodToken(ul, "method_2918") ||
                            ContainsMethodToken(ul, "method_1536") ||
                            ContainsMethodToken(ul, "class_2824") ||
                            ul.find("playerinteractentityc2spacket") != std::string::npos ||
                            ((ul.find("clientplayerinteractionmanager") != std::string::npos ||
                              ul.find("class_636") != std::string::npos) &&
                             ul.find("attackentity") != std::string::npos)) {
                            has_attack_method_ref = true;
                            break;
                        }
                    }
                    bool has_auto_trigger_only = false;
                    for (const auto& u : cls.utf8_constants) {
                        std::string ul = ToLowerAscii(u);
                        if (ul.find("crosshairtarget") != std::string::npos ||
                            ul.find("class_1765") != std::string::npos || // HitResult
                            ul.find("class_3966") != std::string::npos || // EntityHitResult
                            ul.find("entityhitresult") != std::string::npos ||
                            ul.find("scheduledexecutor") != std::string::npos ||
                            ul.find("java/util/timer") != std::string::npos) {
                            has_auto_trigger_only = true;
                            break;
                        }
                    }
                    // Plain combat mixin target when no specific modifier was already recorded
                    if (is_mixin_class &&
                        has_attack_method_ref && !has_auto_trigger_only &&
                        !has_reach_target && !has_velocity_target &&
                        !skip_debug_or_render &&
                        state.sensitive_mixin_targets.size() < 12) {
                        state.sensitive_mixin_targets.push_back(
                            "Combat / Input mixin (" + cls.class_name + ")");
                    }
                    // MissPenalty / Animation mixins only inspect entityHit + fakeAttackParticles without calling method_2918/class_2824
                    if (has_attack_method_ref && has_auto_trigger_only &&
                        cls_low.find("misspenalty") == std::string::npos &&
                        cls_low.find("animation") == std::string::npos &&
                        state.timer_attack_or_packet_hits.size() < 6) {
                        state.timer_attack_or_packet_hits.push_back(
                            "Auto-Attack / TriggerBot behavior (" + cls.class_name + ")");
                    } else if (has_timer && has_attack_or_packet && state.timer_attack_or_packet_hits.size() < 6) {
                        state.timer_attack_or_packet_hits.push_back(
                            "Auto-Attack / TriggerBot behavior (" + cls.class_name + ")");
                    }
                    if (has_aim_rot && has_aim_math && state.sensitive_mixin_targets.size() < 12) {
                        state.sensitive_mixin_targets.push_back(
                            "AimAssist / Rotation manipulation (" + cls.class_name + ")");
                    }
                }
                if (has_robot && state.robot_automation_hits.size() < 4) {
                    state.robot_automation_hits.push_back(
                        "Macro / Auto-Totem / Crystal automation (" + cls.class_name + ")");
                } else if (has_click_slot && has_combat_item && state.robot_automation_hits.size() < 4) {
                    state.robot_automation_hits.push_back(
                        "Macro / Auto-Totem / Crystal automation (" + cls.class_name + ")");
                }
                if (has_define_class && has_crypto && state.dynamic_loader_hits.size() < 4) {
                    state.dynamic_loader_hits.push_back(cls.class_name);
                }
            }
        }
    }
}

void AnalyzeSingleJar(
    const fs::path& jar_path,
    const CompiledJarSigs& sig_engine,
    const DecryptedMetadata& meta,
    const ScanContext& ctx,
    uint64_t mc_launch_sec,
    ScanReport& report,
    bool signatures_only = false) {
    std::error_code ec;
    if (!fs::exists(jar_path, ec) || !fs::is_regular_file(jar_path, ec)) return;

    std::string jar_utf8 = WideToUtf8(jar_path.wstring());
    if (ShouldSkipCachePath(ToLowerAscii(jar_utf8))) return;

    std::string jar_name = WideToUtf8(jar_path.filename().wstring());
    std::string jar_name_low = ToLowerAscii(jar_name);

    uint64_t mod_time_sec = 0;
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (GetFileAttributesExW(jar_path.wstring().c_str(), GetFileExInfoStandard, &fad)) {
        mod_time_sec = FileTimeToUnixSeconds(fad.ftLastWriteTime);
    }
    const std::string ts_str = FormatLocalIso(mod_time_sec ? mod_time_sec : ctx.scan_start_utc_sec);

    std::vector<ZipEntry> entries;
    std::vector<uint8_t> raw_bytes;
    if (!ParseZipFromFile(jar_path.wstring(), entries, &raw_bytes)) {
        return;
    }

    std::string sha256 = ComputeBufferSha256(raw_bytes.data(), raw_bytes.size());
    bool mod_after_launch = (mc_launch_sec > 0 && mod_time_sec > mc_launch_sec + 5);

    ScannedModInfo inv;
    inv.filename = jar_name;
    inv.full_path = RedactPath(jar_utf8, ctx.username_lower);
    inv.sha256 = sha256;
    inv.file_size_bytes = raw_bytes.size();
    inv.last_modified = ts_str;
    inv.modified_after_mc_launch = mod_after_launch;

    // 1. Known-clean SHA-256 allowlist
    for (const auto& cm : meta.clean_mods) {
        if (!cm.sha256.empty() && cm.sha256 == sha256) {
            inv.mod_id = cm.mod_id;
            inv.status = mod_after_launch ? "Tampered" : "Verified Clean";
            inv.details = mod_after_launch ? "Verified hash but file timestamp is after MC launch" : ("Matched official " + cm.name);
            if (!signatures_only) report.scanned_mods.push_back(inv);
            Finding f;
            f.module = "ModAnalyzer";
            f.signature_id = "mod_known_clean";
            f.name = "Verified Clean Mod: " + cm.name;
            f.severity = Severity::Info;
            f.confidence = 100;
            f.evidence = jar_utf8 + " (SHA-256 " + sha256 + " verified allowlist)";
            f.timestamp = ts_str;
            report.findings.push_back(std::move(f));
            return;
        }
    }

    // 2. Known-cheat SHA-256
    for (const auto& ch : meta.cheat_hashes) {
        if (!ch.sha256.empty() && ch.sha256 == sha256 &&
            ch.sha256 != "0000000000000000000000000000000000000000000000000000000000000000") {
            inv.status = "Cheat";
            inv.details = "Matched known cheat SHA-256: " + ch.name;
            if (!signatures_only) report.scanned_mods.push_back(inv);
            Finding f;
            f.module = "ModAnalyzer";
            f.signature_id = "mod_known_cheat_hash";
            f.name = "Cheat Detected: " + ch.name + " (" + jar_name + ")";
            f.severity = Severity::Detected;
            f.confidence = 99;
            f.evidence = jar_utf8 + " matched known cheat SHA-256 " + sha256;
            f.timestamp = ts_str;
            report.findings.push_back(std::move(f));
            return;
        }
    }

    JarAnalysisState state;
    MatchCollector hits;
    hits.SetAndRules(sig_engine.and_rules);
    AnalyzeZipEntriesRecursive(entries, sig_engine, meta, state, hits, signatures_only, 0);
    inv.mod_id = state.mod_id.empty() ? "-" : state.mod_id;
    inv.class_count = state.class_count;

    if (state.net_java_single_letter_classes >= 2) {
        state.strong_sig_hits.push_back("Doomsday Client Bytecode (net/java/*)");
        Finding df;
        df.module = "ModAnalyzer";
        df.signature_id = "doomsday_net_java_bytecode";
        df.name = "Cheat Detected: Doomsday Client Bytecode (net/java/*) (" + jar_name + ")";
        df.severity = Severity::Detected;
        df.confidence = 94;
        df.evidence = jar_utf8 + " contains " + std::to_string(state.net_java_single_letter_classes) +
            " net/java/<single-letter> injector classes (SHA-256: " + sha256.substr(0, 16) + "...)";
        df.timestamp = ts_str;
        report.findings.push_back(std::move(df));
    }

    if (!state.jnic_explicit_markers.empty()) {
        state.strong_sig_hits.push_back("JNIC Native Protector (" + state.jnic_explicit_markers[0] + ")");
        Finding jf;
        jf.module = "ModAnalyzer";
        jf.signature_id = "mod_jnic_protector";
        jf.name = "JNIC Native Protector Detected (" + jar_name + ")";
        jf.severity = Severity::Detected;
        jf.confidence = 95;
        jf.evidence = jar_utf8 + " matched JNIC native-compilation marker: " + state.jnic_explicit_markers[0] +
            " (native methods: " + std::to_string(state.total_native_methods) + ", SHA-256: " + sha256.substr(0, 16) + "...)";
        jf.timestamp = ts_str;
        report.findings.push_back(std::move(jf));
    } else if (!state.embedded_jni_pe_blobs.empty() &&
               (state.total_native_methods >= 3 || state.classes_with_native_methods >= 2 ||
                (state.total_native_methods >= 1 && state.has_system_load_call))) {
        std::string jreason = "JNIC / Native-Compiled Mod (" + state.embedded_jni_pe_blobs[0] +
            " + " + std::to_string(state.total_native_methods) + " native methods)";
        state.strong_sig_hits.push_back(jreason);
        Finding jf;
        jf.module = "ModAnalyzer";
        jf.signature_id = "mod_jnic_structural";
        jf.name = "JNIC / Custom Native-Compiled Mod Detected (" + jar_name + ")";
        jf.severity = Severity::Detected;
        jf.confidence = 94;
        jf.evidence = jar_utf8 + " embeds JNI Windows PE binary (" + state.embedded_jni_pe_blobs[0] +
            ") paired with " + std::to_string(state.total_native_methods) + " ACC_NATIVE methods across " +
            std::to_string(state.classes_with_native_methods) + " class(es) (SHA-256: " + sha256.substr(0, 16) + "...)";
        jf.timestamp = ts_str;
        report.findings.push_back(std::move(jf));
    }

    // Evaluate signature hits inside JAR (AND rules must match within the same string)
    for (size_t idx = 0; idx < sig_engine.entries.size(); ++idx) {
        const auto& se = sig_engine.entries[idx];
        bool matched = false;
        std::string sample;
        if (!se.and_tags.empty()) {
            if (hits.HasAndRule(static_cast<uint32_t>(idx))) {
                matched = true;
                sample = hits.GetAndSample(static_cast<uint32_t>(idx));
            }
        } else if (!se.primary_tags.empty()) {
            for (uint32_t t : se.primary_tags) {
                if (hits.HasTag(t)) {
                    matched = true;
                    sample = hits.GetSample(t);
                    break;
                }
            }
        }
        if (!matched) continue;
        if (signatures_only && se.def.weak) continue;

        if (se.def.weak) {
            state.weak_sig_hits.push_back(se.def.name + " (\"" + sample + "\")");
            Finding wf;
            wf.module = "ModAnalyzer";
            wf.signature_id = se.def.id;
            wf.name = se.def.name + " (" + jar_name + ")";
            wf.weak = true;
            wf.severity = Severity::Info;
            wf.confidence = se.def.confidence;
            wf.evidence = jar_utf8 + " matched weak string \"" + sample + "\"";
            wf.timestamp = ts_str;
            report.findings.push_back(std::move(wf));
        } else {
            state.strong_sig_hits.push_back(se.def.name);
            Finding sf;
            sf.module = "ModAnalyzer";
            sf.signature_id = se.def.id;
            sf.name = "Cheat Detected: " + se.def.name + " (" + jar_name + ")";
            sf.severity = (se.def.confidence >= 85) ? Severity::Detected : Severity::Suspicious;
            sf.confidence = se.def.confidence;
            sf.evidence = jar_utf8 + " matched signature \"" + sample + "\" (SHA-256: " + sha256.substr(0, 16) + "...)";
            sf.timestamp = ts_str;
            report.findings.push_back(std::move(sf));
        }
    }

    if (signatures_only) return;

    // Compute obfuscation score (0..100)
    int obf_score = 0;
    bool single_letter_obf = !state.is_official_fabric_or_opt &&
                             ((state.class_count >= 5 && state.single_letter_classes * 2 >= state.class_count) ||
                              (state.single_letter_classes >= 6));
    bool random_name = IsRandomJarStem(jar_name_low);
    bool high_entropy = (state.high_entropy_payload_classes >= 2);
    bool unicode_obf = (state.unicode_obf_classes >= 2);

    if (single_letter_obf) obf_score += 45;
    if (random_name) obf_score += 25;
    if (high_entropy) obf_score += 30;
    if (unicode_obf) obf_score += 35;
    if (!state.embedded_native_bins.empty()) obf_score += 30;
    if (!state.embedded_jni_pe_blobs.empty() || !state.jnic_explicit_markers.empty()) obf_score += 40;
    inv.obfuscation_score = (std::min)(100, obf_score);

    // Tampering check: modified/replaced in active mods folder after MC started
    if (mod_after_launch) {
        Finding tf;
        tf.module = "ModAnalyzer";
        tf.signature_id = "mod_replaced_after_launch";
        tf.name = "Mod JAR Modified/Replaced After Game Launch (" + jar_name + ")";
        tf.severity = Severity::Suspicious;
        tf.confidence = 78;
        tf.evidence = jar_utf8 + " last modified at " + ts_str + " (after MC started at " + FormatLocalIso(mc_launch_sec) + ")";
        tf.timestamp = ts_str;
        tf.timestamp_unix = mod_time_sec;
        report.findings.push_back(std::move(tf));
    }

    if (!state.strong_sig_hits.empty()) {
        inv.status = "Cheat";
        inv.flag_reasons.reserve(state.strong_sig_hits.size() + state.weak_sig_hits.size());
        for (const auto& s : state.strong_sig_hits) inv.flag_reasons.push_back("Signature match: " + s);
        for (const auto& w : state.weak_sig_hits) inv.flag_reasons.push_back("Weak booster: " + w);
        std::string joined;
        for (size_t i = 0; i < inv.flag_reasons.size(); ++i) {
            if (i > 0) joined += " | ";
            joined += inv.flag_reasons[i];
        }
        inv.details = joined;
        report.scanned_mods.push_back(inv);
        return;
    }

    int behavioral_signals = 0;
    std::vector<std::string> behavioral_reasons;

    if (!state.sensitive_mixin_targets.empty()) {
        ++behavioral_signals;
        if (state.sensitive_mixin_targets[0].find("mixin:") == 0) {
            behavioral_reasons.push_back("Combat/input/packet mixin (" + state.sensitive_mixin_targets[0] + ")");
        } else {
            behavioral_reasons.push_back(state.sensitive_mixin_targets[0]);
        }
    }
    if (!state.timer_attack_or_packet_hits.empty()) {
        ++behavioral_signals;
        behavioral_reasons.push_back(state.timer_attack_or_packet_hits[0]);
    }
    if (!state.embedded_native_bins.empty()) {
        ++behavioral_signals;
        behavioral_reasons.push_back("Embedded native binary: " + state.embedded_native_bins[0]);
    }
    if (!state.robot_automation_hits.empty()) {
        ++behavioral_signals;
        behavioral_reasons.push_back(state.robot_automation_hits[0]);
    }
    if (!state.dynamic_loader_hits.empty()) {
        ++behavioral_signals;
        behavioral_reasons.push_back("Encrypted runtime classloader (Cipher + defineClass) in " + state.dynamic_loader_hits[0]);
    }
    if (single_letter_obf || random_name || high_entropy || unicode_obf) {
        ++behavioral_signals;
        std::string obf = "Obfuscation:";
        if (single_letter_obf) obf += " single-letter-classes(" + std::to_string(state.single_letter_classes) + ")";
        if (unicode_obf) obf += " unicode-names";
        if (random_name) obf += " random-jar-name";
        if (high_entropy) obf += " encrypted-strings";
        behavioral_reasons.push_back(obf);
    }
    if (mod_after_launch) {
        ++behavioral_signals;
        behavioral_reasons.push_back("Modified after MC launch");
    }

    // Internal ZIP modification check: duplicate class/json entries or surgical newer entry dates
    if (state.duplicate_zip_entry) {
        inv.internal_tamper_detected = true;
        ++behavioral_signals;
        behavioral_reasons.push_back("Duplicate ZIP entry (" + state.duplicate_entry_name + ")");
        Finding zf;
        zf.module = "ModAnalyzer";
        zf.signature_id = "mod_zip_duplicate_entry";
        zf.name = "Duplicate Internal JAR Entry (" + jar_name + ")";
        zf.severity = Severity::Suspicious;
        zf.confidence = 76;
        zf.evidence = jar_utf8 + " contains duplicate entry \"" + state.duplicate_entry_name + "\" (possible ZIP shadow tampering)";
        zf.timestamp = ts_str;
        report.findings.push_back(std::move(zf));
    }

    std::vector<std::pair<int, std::string>> dated_entries;
    for (const auto& ze : entries) {
        std::string fl = ToLowerAscii(ze.filename);
        bool rel = (fl.size() > 6 && fl.compare(fl.size() - 6, 6, ".class") == 0) ||
                   (fl.size() > 5 && fl.compare(fl.size() - 5, 5, ".json") == 0);
        if (!rel) continue;
        int days = DosDateToDays(ze.mod_date);
        if (days > 0) {
            dated_entries.emplace_back(days, ze.filename);
        }
    }
    if (dated_entries.size() >= 10) {
        std::vector<int> just_days;
        just_days.reserve(dated_entries.size());
        for (const auto& dp : dated_entries) just_days.push_back(dp.first);
        std::sort(just_days.begin(), just_days.end());
        int median_day = just_days[just_days.size() / 2];

        std::vector<std::string> outliers;
        for (const auto& dp : dated_entries) {
            if (dp.first >= median_day + 3) {
                outliers.push_back(dp.second);
            }
        }
        if (!outliers.empty() && outliers.size() <= 8 && outliers.size() * 100 <= dated_entries.size() * 15) {
            inv.internal_tamper_detected = true;
            ++behavioral_signals;
            std::string reason = "Modified internal JAR entries (" + std::to_string(outliers.size()) +
                " newer files: " + outliers[0] + ")";
            behavioral_reasons.push_back(reason);
            Finding tf;
            tf.module = "ModAnalyzer";
            tf.signature_id = "mod_internal_timestamp_tamper";
            tf.name = "Mod JAR Internally Modified (" + jar_name + ")";
            tf.severity = Severity::Suspicious;
            tf.confidence = 76;
            tf.evidence = jar_utf8 + " has " + std::to_string(outliers.size()) +
                " entry(s) stamped 3+ days after median JAR build date (example: " + outliers[0] + ")";
            tf.timestamp = ts_str;
            report.findings.push_back(std::move(tf));
        }
    }

    std::string mod_id_low = ToLowerAscii(state.mod_id);
    if (state.has_metadata && IsPopularOptModId(mod_id_low)) {
        bool clean_hash_match = false;
        for (const auto& cm : meta.clean_mods) {
            if (ToLowerAscii(cm.mod_id) == mod_id_low && !cm.sha256.empty() && cm.sha256 == sha256) {
                clean_hash_match = true;
            }
        }
        // Only treat as spoofed optimization mod when non-official obfuscation, timers, embedded natives, or dynamic loaders exist
        if (!clean_hash_match && (single_letter_obf || !state.timer_attack_or_packet_hits.empty() ||
            !state.embedded_native_bins.empty() || !state.robot_automation_hits.empty() || !state.dynamic_loader_hits.empty())) {
            state.spoofed_known_opt_mod = true;
            ++behavioral_signals;
            behavioral_reasons.push_back("Claims optimization mod '" + state.mod_id + "' with suspicious behavior");
        }
    }

    auto join_reasons = [&](const std::vector<std::string>& br) -> std::string {
        std::string joined;
        for (size_t i = 0; i < br.size(); ++i) {
            if (i > 0) joined += " | ";
            joined += br[i];
        }
        return joined;
    };

    auto primary_behavior_label = [&]() -> std::string {
        if (behavioral_reasons.empty()) return "Suspicious Mod Behavior";
        const std::string& first = behavioral_reasons[0];
        if (first.find("Reach / Hitbox") != std::string::npos) return "Reach / Hitbox Modification";
        if (first.find("Velocity / Knockback") != std::string::npos) return "Velocity / Knockback Modification";
        if (first.find("Auto-Attack / TriggerBot") != std::string::npos) return "Auto-Attack / TriggerBot Behavior";
        if (first.find("AimAssist / Rotation") != std::string::npos) return "AimAssist / Rotation Manipulation";
        if (first.find("Macro / Auto-Totem") != std::string::npos) return "Macro / Auto-Totem / Crystal Automation";
        if (first.find("Encrypted runtime classloader") != std::string::npos) return "Encrypted Runtime Classloader";
        if (first.find("Embedded native binary") != std::string::npos) return "Embedded Native Binary";
        if (first.find("Modified internal JAR entries") != std::string::npos ||
            first.find("Duplicate ZIP entry") != std::string::npos ||
            first.find("Modified after MC launch") != std::string::npos) {
            return "Tampered Mod JAR";
        }
        if (first.find("Obfuscation:") != std::string::npos || inv.obfuscation_score > 0) return "Obfuscated Mod";
        return "Combat / Input Mixin";
    };

    if (behavioral_signals >= 2 || (behavioral_signals >= 1 && !state.weak_sig_hits.empty())) {
        Finding bf;
        bf.module = "ModAnalyzer";
        bf.signature_id = state.spoofed_known_opt_mod ? "mod_spoofed_opt" : "mod_behavioral_combined";
        bf.name = state.spoofed_known_opt_mod
            ? ("Spoofed Optimization Mod: " + state.mod_id + " (" + jar_name + ")")
            : (primary_behavior_label() + ": " + jar_name);
        bool promote_detected = (behavioral_signals >= 2);
        bf.severity = promote_detected ? Severity::Detected : Severity::Suspicious;
        bf.confidence = promote_detected ? 88 : 68;
        std::vector<std::string> all_r = behavioral_reasons;
        for (const auto& w : state.weak_sig_hits) all_r.push_back("Weak booster: " + w);
        std::string ev = jar_utf8 + " | Signals: " + join_reasons(all_r);
        bf.evidence = ev;
        bf.timestamp = ts_str;
        report.findings.push_back(std::move(bf));

        inv.status = promote_detected ? "Suspicious / Cheat" : "Obfuscated";
        inv.flag_reasons = std::move(all_r);
        inv.details = join_reasons(inv.flag_reasons);
    } else if (behavioral_signals == 1) {
        if (!mod_after_launch && !inv.internal_tamper_detected) {
            Finding sf;
            sf.module = "ModAnalyzer";
            sf.signature_id = "mod_behavioral_single";
            sf.name = primary_behavior_label() + ": " + jar_name;
            sf.severity = Severity::Suspicious;
            sf.confidence = 58;
            sf.evidence = jar_utf8 + " | " + behavioral_reasons[0];
            sf.timestamp = ts_str;
            report.findings.push_back(std::move(sf));
        }
        inv.status = (mod_after_launch || inv.internal_tamper_detected) ? "Tampered" : (inv.obfuscation_score > 0 ? "Obfuscated" : "Suspicious");
        inv.flag_reasons = behavioral_reasons;
        inv.details = join_reasons(inv.flag_reasons);
    } else {
        inv.status = "Clean";
        inv.details = std::to_string(state.class_count) + " classes scanned, no cheat/obfuscation signals";
    }

    report.scanned_mods.push_back(inv);
}

} // namespace

void ScanJarDirectory(const std::wstring& dir_path, const ScanContext& ctx, ScanReport& report) {
    std::error_code ec;
    fs::path root(dir_path);
    if (!fs::exists(root, ec) || !fs::is_directory(root, ec)) return;

    CompiledJarSigs sig_engine = BuildJarSignatureEngine();
    DecryptedMetadata meta = LoadMetadataAllowlists();

    for (fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec), end;
         it != end; it.increment(ec)) {
        if (ec) continue;
        if (!it->is_regular_file(ec)) continue;
        std::string ext = ToLowerAscii(WideToUtf8(it->path().extension().wstring()));
        if (ext == ".jar") {
            AnalyzeSingleJar(it->path(), sig_engine, meta, ctx, 0, report, false);
        }
    }
}

bool AnalyzeExternalMappedJar(const std::wstring& jar_path, const ScanContext& ctx, uint64_t mc_launch_sec, ScanReport& report) {
    std::error_code ec;
    fs::path p(jar_path);
    if (!fs::exists(p, ec) || !fs::is_regular_file(p, ec)) return false;

    std::vector<ZipEntry> entries;
    std::vector<uint8_t> raw_bytes;
    bool has_agent_manifest = false;
    if (ParseZipFromFile(jar_path, entries, &raw_bytes)) {
        for (const auto& ze : entries) {
            if (ToLowerAscii(ze.filename) == "meta-inf/manifest.mf" && !ze.data.empty()) {
                std::string mf_low = ToLowerAscii(std::string(reinterpret_cast<const char*>(ze.data.data()), ze.data.size()));
                if (mf_low.find("agent-class:") != std::string::npos ||
                    mf_low.find("can-retransform-classes: true") != std::string::npos ||
                    mf_low.find("can-redefine-classes: true") != std::string::npos) {
                    has_agent_manifest = true;
                }
                break;
            }
        }
    }

    size_t mods_before = report.scanned_mods.size();
    size_t findings_before = report.findings.size();

    CompiledJarSigs sig_engine = BuildJarSignatureEngine();
    DecryptedMetadata meta = LoadMetadataAllowlists();
    AnalyzeSingleJar(p, sig_engine, meta, ctx, mc_launch_sec, report, false);

    for (size_t i = mods_before; i < report.scanned_mods.size(); ++i) {
        report.scanned_mods[i].details += " [Mapped Into MC]";
    }

    if (has_agent_manifest) {
        std::string jar_name = WideToUtf8(p.filename().wstring());
        Finding af;
        af.module = "Injection";
        af.signature_id = "inj_external_agent_jar";
        af.name = "External Java Agent Injected Into Minecraft: " + jar_name;
        af.severity = Severity::Detected;
        af.confidence = 92;
        af.evidence = WideToUtf8(jar_path) + " defines JVMTI Agent-Class / Can-Retransform-Classes and is mapped into running Minecraft.";
        af.timestamp = FormatLocalIso(ctx.scan_start_utc_sec);
        report.findings.push_back(std::move(af));
    }

    bool flagged = false;
    for (size_t i = findings_before; i < report.findings.size(); ++i) {
        if (report.findings[i].severity >= Severity::Suspicious && !report.findings[i].weak) {
            flagged = true;
            break;
        }
    }
    return flagged || has_agent_manifest;
}

void RunJarModule(const ScanContext& ctx, ScanReport& report, const ProgressCallback& progress) {
    if (!ctx.headless_scan_dir.empty()) {
        if (progress) progress(10, "4/6: Scanning headless mod directory...");
        ScanJarDirectory(Utf8ToWide(ctx.headless_scan_dir), ctx, report);
        if (progress) progress(100, "4/6: Mod analysis complete.");
        return;
    }

    if (ctx.mc_instances.empty()) {
        report.notes.push_back("ModAnalyzer: Skipped because no open Minecraft instance was selected.");
        if (progress) progress(100, "4/6: Mod analysis skipped.");
        return;
    }

    struct QueuedJar {
        fs::path path;
        uint64_t mc_start_utc_sec = 0;
        bool is_version_jar = false;
    };
    std::vector<QueuedJar> queued;
    std::set<std::wstring> scanned_files;

    for (const auto& mc : ctx.mc_instances) {
        if (!mc.mods_dir.empty()) {
            std::error_code ec;
            fs::path mdir(Utf8ToWide(mc.mods_dir));
            if (fs::exists(mdir, ec) && fs::is_directory(mdir, ec)) {
                size_t root_jars = 0;
                std::vector<fs::path> subdirs;
                for (const auto& entry : fs::directory_iterator(mdir, fs::directory_options::skip_permission_denied, ec)) {
                    if (entry.is_directory(ec)) {
                        subdirs.push_back(entry.path());
                        continue;
                    }
                    if (!entry.is_regular_file(ec)) continue;
                    std::string ext = ToLowerAscii(WideToUtf8(entry.path().extension().wstring()));
                    if (ext != ".jar") continue;
                    std::wstring key = Utf8ToWide(ToLowerAscii(WideToUtf8(entry.path().wstring())));
                    if (scanned_files.insert(key).second) {
                        queued.push_back({ entry.path(), mc.mc_start_utc_sec, false });
                        ++root_jars;
                    }
                }
                if (root_jars == 0 && !subdirs.empty()) {
                    std::string ver_low = ToLowerAscii(mc.mc_version);
                    std::vector<fs::path> matching_subdirs;
                    if (!ver_low.empty()) {
                        for (const auto& sd : subdirs) {
                            std::string sd_low = ToLowerAscii(WideToUtf8(sd.filename().wstring()));
                            if (sd_low.find(ver_low) != std::string::npos) {
                                matching_subdirs.push_back(sd);
                            }
                        }
                    }
                    const auto& chosen_subdirs = matching_subdirs.empty() ? subdirs : matching_subdirs;
                    for (const auto& sd : chosen_subdirs) {
                        for (const auto& entry : fs::directory_iterator(sd, fs::directory_options::skip_permission_denied, ec)) {
                            if (!entry.is_regular_file(ec)) continue;
                            std::string ext = ToLowerAscii(WideToUtf8(entry.path().extension().wstring()));
                            if (ext != ".jar") continue;
                            std::wstring key = Utf8ToWide(ToLowerAscii(WideToUtf8(entry.path().wstring())));
                            if (scanned_files.insert(key).second) {
                                queued.push_back({ entry.path(), mc.mc_start_utc_sec, false });
                            }
                        }
                    }
                }
            } else {
                report.notes.push_back("ModAnalyzer: mods folder listed in the game directory does not exist: " +
                    RedactPath(mc.mods_dir, ctx.username_lower));
            }
        } else {
            report.notes.push_back("ModAnalyzer: no 'mods' folder found for " + mc.account_name +
                " (gameDir: " + (mc.game_dir.empty() ? std::string("unknown") : RedactPath(mc.game_dir, ctx.username_lower)) + ").");
        }

        if (!mc.versions_dir.empty() && !mc.mc_version.empty()) {
            std::error_code ec;
            fs::path vjar = fs::path(Utf8ToWide(mc.versions_dir)) / Utf8ToWide(mc.mc_version) / (Utf8ToWide(mc.mc_version) + L".jar");
            if (fs::exists(vjar, ec) && fs::is_regular_file(vjar, ec)) {
                std::wstring key = Utf8ToWide(ToLowerAscii(WideToUtf8(vjar.wstring())));
                if (scanned_files.insert(key).second) {
                    queued.push_back({ vjar, mc.mc_start_utc_sec, true });
                }
            }
        }
    }

    if (queued.empty()) {
        report.notes.push_back("ModAnalyzer: 0 .jar files found for the selected instance; mod scanning produced no entries.");
    }

    CompiledJarSigs sig_engine = BuildJarSignatureEngine();
    DecryptedMetadata meta = LoadMetadataAllowlists();

    for (size_t i = 0; i < queued.size(); ++i) {
        if (progress && !queued.empty()) {
            int pct = static_cast<int>((i * 100ULL) / queued.size());
            std::string jname = WideToUtf8(queued[i].path.filename().wstring());
            progress(pct, "4/6: Analyzing mod (" + std::to_string(i + 1) + "/" + std::to_string(queued.size()) + "): " + jname);
        }
        AnalyzeSingleJar(queued[i].path, sig_engine, meta, ctx, queued[i].mc_start_utc_sec, report, queued[i].is_version_jar);
    }
    if (progress) progress(100, "4/6: Mod analysis complete.");
}

} // namespace star
