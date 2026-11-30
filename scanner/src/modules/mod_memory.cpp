#include "star/modules.hpp"
#include "star/aho_corasick.hpp"
#include "star/correlator.hpp"
#include "star/crypto_sigs.hpp"
#include "star/win_utils.hpp"
#include <windows.h>
#include <tlhelp32.h>
#include <algorithm>
#include <cctype>
#include <cstring>
#include <regex>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace star {

namespace {

struct TargetProcess {
    DWORD pid = 0;
    std::string label;
    std::string mc_version;
    bool is_dcom = false;
};

bool IsBenignLibraryJarStem(const std::string& stem) {
    static const char* kBenignPrefixes[] = {
        "fabric", "lwjgl", "netty", "guava", "gson", "log4j", "slf4j",
        "oshi", "jna", "fastutil", "brigadier", "datafixer", "authlib",
        "commons", "jackson", "kotlin", "mixin", "sodium", "lithium",
        "iris", "immediatelyfast", "dawn", "feather", "lunar", "badlion",
        "modrinth", "asm", "jopt", "icu4j", "netty", "apache", "text2speech",
        "minecraft", "mojang", "patchy", "blocklist", "javacheck"
    };
    for (const char* p : kBenignPrefixes) {
        if (stem.find(p) != std::string::npos) return true;
    }
    return false;
}

bool IsRandomJarName(const std::string& token_lower) {
    // [a-z0-9]{8,12}\.jar with >= 1 letter, >= 1 digit, and >= 3 letter<->digit transitions
    if (token_lower.size() < 12 || token_lower.size() > 16) return false;
    if (token_lower.compare(token_lower.size() - 4, 4, ".jar") != 0) return false;
    std::string stem = token_lower.substr(0, token_lower.size() - 4);
    if (stem.size() < 8 || stem.size() > 12) return false;
    if (IsBenignLibraryJarStem(stem)) return false;

    bool has_digit = false;
    bool has_alpha = false;
    bool has_non_hex = false;
    int transitions = 0;
    bool prev_digit = false;
    for (size_t i = 0; i < stem.size(); ++i) {
        char c = stem[i];
        bool is_d = (c >= '0' && c <= '9');
        bool is_a = (c >= 'a' && c <= 'z');
        if (!is_d && !is_a) return false;
        if (is_d) has_digit = true;
        if (is_a) {
            has_alpha = true;
            if (c > 'f') has_non_hex = true;
        }
        if (i > 0 && is_d != prev_digit) ++transitions;
        prev_digit = is_d;
    }
    return has_digit && has_alpha && has_non_hex && transitions >= 3;
}

struct CompiledRegex {
    size_t sig_idx = 0;
    std::regex rx;
    bool is_krypton_key_fmt = false;
};

bool ContainsAsciiICase(const char* hay, size_t hay_len, const char* needle_low, size_t needle_len) {
    if (needle_len == 0) return true;
    if (hay_len < needle_len) return false;
    for (size_t i = 0; i <= hay_len - needle_len; ++i) {
        size_t j = 0;
        for (; j < needle_len; ++j) {
            char c = hay[i + j];
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
            if (c != needle_low[j]) break;
        }
        if (j == needle_len) return true;
    }
    return false;
}

void ScanRandomJarsAndRegexInBuffer(
    const uint8_t* buf,
    size_t len,
    bool check_random_jars,
    bool check_cheat_file_refs,
    const std::vector<CompiledRegex>& compiled_regexes,
    const std::vector<std::string>& cheat_kws,
    const std::string& dd_dom,
    std::set<std::string>& out_random_jars,
    std::set<std::string>& out_cheat_refs,
    std::unordered_map<size_t, std::string>& out_regex_hits,
    std::set<std::string>& seen_cheat_ref_basenames) {
    if (!buf || len < 12) return;

    const bool want_jar = check_random_jars || check_cheat_file_refs;
    auto process_token = [&](const char* tok, size_t tlen) {
        if (tlen < 12) return;

        if (!compiled_regexes.empty() && tlen <= 160) {
            for (const auto& cr : compiled_regexes) {
                if (out_regex_hits.count(cr.sig_idx)) continue;
                if (cr.is_krypton_key_fmt) {
                    if (tlen != 29 || tok[4] != '-' || tok[9] != '-' || tok[14] != '-' ||
                        tok[19] != '-' || tok[24] != '-') {
                        continue;
                    }
                }
                std::string s(tok, tlen);
                std::smatch m;
                if (std::regex_search(s, m, cr.rx)) {
                    out_regex_hits[cr.sig_idx] = m.str(0);
                }
            }
        }

        if (!want_jar || (out_random_jars.size() >= 20 && out_cheat_refs.size() >= 5)) {
            return;
        }

        const bool has_jar = ContainsAsciiICase(tok, tlen, ".jar", 4);
        const bool has_exe = check_cheat_file_refs && ContainsAsciiICase(tok, tlen, ".exe", 4);
        const bool has_dd  = check_cheat_file_refs && !dd_dom.empty() &&
            ContainsAsciiICase(tok, tlen, dd_dom.data(), dd_dom.size());
        if (!has_jar && !has_exe && !has_dd) return;

        std::string raw(tok, tlen);
        std::string low = ToLowerAscii(raw);

        if (check_random_jars && has_jar && out_random_jars.size() < 20) {
            size_t pos = low.find(".jar");
            while (pos != std::string::npos) {
                size_t start = pos;
                while (start > 0 && std::isalnum(static_cast<unsigned char>(low[start - 1]))) {
                    --start;
                }
                std::string candidate = low.substr(start, pos + 4 - start);
                if (IsRandomJarName(candidate) && out_random_jars.size() < 20) {
                    out_random_jars.insert(candidate);
                }
                pos = low.find(".jar", pos + 4);
            }
        }
        if (check_cheat_file_refs && out_cheat_refs.size() < 5 && tlen <= 320 && (has_dd || has_jar || has_exe)) {
            if (low.find("grep ") != std::string::npos ||
                low.find("subprocess") != std::string::npos ||
                low.find("starscanner") != std::string::npos ||
                low.find("star_corpus_") != std::string::npos) {
                return;
            }
            for (const auto& kw : cheat_kws) {
                if (low.find(kw) != std::string::npos) {
                    auto sl = low.find_last_of("\\/");
                    std::string base_key = (sl == std::string::npos) ? low : low.substr(sl + 1);
                    if (seen_cheat_ref_basenames.insert(base_key).second) {
                        std::string sample = (raw.size() > 160) ? raw.substr(raw.size() - 160) : raw;
                        out_cheat_refs.insert(sample);
                    }
                    break;
                }
            }
        }
    };

    // ASCII printable tokens
    std::string cur;
    cur.reserve(128);
    for (size_t i = 0; i < len; ++i) {
        uint8_t b = buf[i];
        if (b >= 0x20 && b <= 0x7E) {
            cur.push_back(static_cast<char>(b));
        } else {
            if (cur.size() >= 12) process_token(cur.data(), cur.size());
            cur.clear();
        }
    }
    if (cur.size() >= 12) process_token(cur.data(), cur.size());

    // UTF-16LE (2-byte aligned) tokens for regex, random jars, and cheat refs
    if (!compiled_regexes.empty() || want_jar) {
        cur.clear();
        for (size_t i = 0; i + 1 < len; i += 2) {
            uint8_t lo = buf[i];
            uint8_t hi = buf[i + 1];
            if (hi == 0 && lo >= 0x20 && lo <= 0x7E) {
                cur.push_back(static_cast<char>(lo));
            } else {
                if (cur.size() >= 12) process_token(cur.data(), cur.size());
                cur.clear();
            }
        }
        if (cur.size() >= 12) process_token(cur.data(), cur.size());
    }
}

std::vector<TargetProcess> CollectMemoryTargets(const ScanContext& ctx, const DecryptedMetadata&) {
    std::vector<TargetProcess> targets;
    std::set<DWORD> seen;

    for (const auto& mc : ctx.mc_instances) {
        if (mc.mc_pid == ctx.self_pid || seen.count(mc.mc_pid)) continue;
        seen.insert(mc.mc_pid);
        targets.push_back({ mc.mc_pid, "Minecraft (" + mc.account_name + " / " + mc.launcher + ")", mc.mc_version, false });
    }
    return targets;
}

} // namespace

void RunMemoryModule(const ScanContext& ctx, ScanReport& report, const ProgressCallback& progress) {
    DecryptedMetadata meta = LoadMetadataAllowlists();
    auto targets = CollectMemoryTargets(ctx, meta);
    if (targets.empty()) {
        if (progress) progress(100, "2/6: No active memory targets to scan.");
        return;
    }
    if (progress) progress(1, "2/6: Compiling memory Aho-Corasick patterns...");

    struct CompiledSig {
        SignatureDef def;
        std::vector<uint32_t> primary_tags;
        std::vector<uint32_t> and_tags;
        bool has_regex = false;
    };
    std::vector<CompiledSig> sigs;
    std::vector<CompiledRegex> compiled_regexes;
    std::vector<AndRule> and_rules;
    AhoCorasick ac;
    uint32_t next_tag = 1;

    ForEachSignatureChunk("memory", [&](const std::vector<SignatureDef>& chunk) {
        for (const auto& s : chunk) {
            CompiledSig cs;
            cs.def = s;
            size_t sig_idx = sigs.size();
            for (const auto& p : s.patterns) {
                uint32_t t = next_tag++;
                ac.AddPattern(p, t);
                cs.primary_tags.push_back(t);
            }
            for (const auto& ap : s.and_patterns) {
                uint32_t t = next_tag++;
                ac.AddPattern(ap, t);
                cs.and_tags.push_back(t);
            }
            if (!cs.primary_tags.empty() && !cs.and_tags.empty()) {
                for (uint32_t pt : cs.primary_tags) {
                    for (uint32_t at : cs.and_tags) {
                        and_rules.push_back({ static_cast<uint32_t>(sig_idx), pt, at });
                    }
                }
            }
            for (const auto& rp : s.regex_patterns) {
                try {
                    CompiledRegex cr;
                    cr.sig_idx = sig_idx;
                    cr.rx = std::regex(rp);
                    cr.is_krypton_key_fmt = (rp == "^([A-Z0-9]{4}-){5}[A-Z0-9]{4}$");
                    compiled_regexes.push_back(std::move(cr));
                    cs.has_regex = true;
                } catch (...) {}
            }
            sigs.push_back(std::move(cs));
        }
    });

    // Register Doomsday net/java/<a..f> cluster tags (reserved range 0x80000001..0x8000000C)
    auto decode_hex_tag = [](const char* hex) -> std::string {
        std::string s;
        for (size_t i = 0; hex[i] && hex[i + 1]; i += 2) {
            auto nibble = [](char c) -> uint8_t {
                if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
                return static_cast<uint8_t>(c - 'a' + 10);
            };
            s.push_back(static_cast<char>((nibble(hex[i]) << 4) | nibble(hex[i + 1])));
        }
        return s;
    };
    const char* kCheatRefHex[] = {
        "646f6f6d73646179",
        "7775727374",
        "6d6574656f72",
        "766170657634",
        "766170656c697465",
        "626c656163686861636b",
        "7468756e6465726861636b",
        "6172676f6e636c69656e74",
        "736b6c69676761",
        "7072657374696765"
    };
    std::vector<std::string> cheat_kws;
    cheat_kws.reserve(std::size(kCheatRefHex));
    for (const char* hex : kCheatRefHex) {
        cheat_kws.push_back(decode_hex_tag(hex));
    }
    const std::string dd_dom = decode_hex_tag("646f6f6d73646179636c69656e74");

    const std::string p_desc_pfx = decode_hex_tag("6c6e65742f6a6176612f"); // prefix
    const std::string p_cls_pfx  = decode_hex_tag("6e65742f6a6176612f");   // prefix
    constexpr uint32_t kNetJavaDescBase = 0x80000001u;
    constexpr uint32_t kNetJavaClsBase  = 0x80000007u;
    for (int i = 0; i < 6; ++i) {
        char letter = static_cast<char>('a' + i);
        ac.AddPattern(p_desc_pfx + letter + ";", kNetJavaDescBase + static_cast<uint32_t>(i));
        ac.AddPattern(p_cls_pfx + letter + ".class", kNetJavaClsBase + static_cast<uint32_t>(i));
    }
    ac.Build();

    constexpr SIZE_T kChunkSize = 2 * 1024 * 1024;
    constexpr SIZE_T kOverlap = 512;
    constexpr SIZE_T kMaxScanMc = 6144ULL * 1024ULL * 1024ULL;
    constexpr SIZE_T kMaxScanService = 192ULL * 1024ULL * 1024ULL;
    constexpr SIZE_T kPageSize = 4096;

    std::vector<uint8_t> buf(kChunkSize + kOverlap);
    const std::string now_str = FormatLocalIso(ctx.scan_start_utc_sec);

    auto is_page_all_zero = [](const uint8_t* p, size_t n) -> bool {
        size_t i = 0;
        for (; i + sizeof(uint64_t) <= n; i += sizeof(uint64_t)) {
            if (*reinterpret_cast<const uint64_t*>(p + i) != 0) return false;
        }
        for (; i < n; ++i) {
            if (p[i] != 0) return false;
        }
        return true;
    };

    struct PreparedTarget {
        TargetProcess tgt;
        UniqueHandle proc;
        std::vector<MEMORY_BASIC_INFORMATION> pass1_regions;
        std::vector<MEMORY_BASIC_INFORMATION> pass2_regions;
        SIZE_T proc_budget = 0;
        SIZE_T planned_bytes = 0;
    };
    std::vector<PreparedTarget> prepared;
    prepared.reserve(targets.size());
    uint64_t total_planned_bytes = 0;

    for (const auto& tgt : targets) {
        UniqueHandle proc(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, tgt.pid));
        if (!proc.valid()) {
            Finding f;
            f.module = "Memory";
            f.signature_id = "mem_access_denied";
            f.name = "Process Memory Access Denied";
            f.severity = Severity::Info;
            f.confidence = 10;
            f.evidence = tgt.label + " PID " + std::to_string(tgt.pid) + " denied PROCESS_VM_READ.";
            f.timestamp = now_str;
            report.findings.push_back(std::move(f));
            continue;
        }

        PreparedTarget pt;
        pt.tgt = tgt;
        pt.proc = std::move(proc);
        pt.proc_budget = tgt.is_dcom ? kMaxScanService : kMaxScanMc;

        MEMORY_BASIC_INFORMATION mbi{};
        uintptr_t addr = 0;
        uint64_t raw_bytes = 0;
        while (VirtualQueryEx(pt.proc.get(), reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == sizeof(mbi)) {
            uintptr_t region_end = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
            if (region_end <= addr) break;
            addr = region_end;

            if (mbi.State != MEM_COMMIT) continue;
            if ((mbi.Protect & PAGE_GUARD) || (mbi.Protect & PAGE_NOACCESS)) continue;
            if (mbi.Type != MEM_IMAGE && mbi.Type != MEM_MAPPED && mbi.Type != MEM_PRIVATE) continue;

            if (mbi.Type != MEM_PRIVATE || mbi.RegionSize <= 16ULL * 1024ULL * 1024ULL) {
                pt.pass1_regions.push_back(mbi);
                raw_bytes += mbi.RegionSize;
            } else {
                pt.pass2_regions.push_back(mbi);
                if (!tgt.is_dcom) raw_bytes += mbi.RegionSize;
            }
        }
        pt.planned_bytes = static_cast<SIZE_T>((std::min<uint64_t>)(raw_bytes, pt.proc_budget));
        total_planned_bytes += pt.planned_bytes;
        prepared.push_back(std::move(pt));
    }

    uint64_t total_scanned_bytes = 0;
    int last_local_pct = -1;

    for (auto& pt : prepared) {
        const auto& tgt = pt.tgt;
        MatchCollector hits;
        hits.SetAndRules(and_rules);
        std::set<std::string> random_jars;
        std::set<std::string> cheat_refs;
        std::set<std::string> seen_cheat_ref_basenames;
        std::unordered_map<size_t, std::string> regex_hits;

        const std::vector<CompiledRegex> empty_regexes;
        const auto& active_regexes = tgt.is_dcom ? empty_regexes : compiled_regexes;
        SIZE_T scanned_bytes = 0;
        const SIZE_T target_planned_mb = (std::max<SIZE_T>)(1, pt.planned_bytes / (1024 * 1024));

        auto emit_mem_progress = [&]() {
            if (!progress) return;
            int pct = static_cast<int>(((std::min)(total_scanned_bytes, total_planned_bytes) * 100ULL) /
                (std::max<uint64_t>)(1, total_planned_bytes));
            if (pct > last_local_pct) {
                last_local_pct = pct;
                SIZE_T cur_mb = (std::min)(scanned_bytes / (1024 * 1024), target_planned_mb);
                progress(pct, "2/6: Scanning active Minecraft memory (" + std::to_string(cur_mb) + " / " +
                    std::to_string(target_planned_mb) + " MB)...");
            }
        };
        emit_mem_progress();

        auto scan_region_list = [&](const std::vector<MEMORY_BASIC_INFORMATION>& list) {
            for (const auto& reg : list) {
                if (scanned_bytes >= pt.proc_budget) break;
                SIZE_T offset = 0;
                int consecutive_fail_pages = 0;
                std::vector<uint8_t> tail;
                while (offset < reg.RegionSize && scanned_bytes < pt.proc_budget) {
                    SIZE_T to_read = (std::min)(kChunkSize, reg.RegionSize - offset);
                    SIZE_T prefix = tail.size();
                    if (prefix > 0) std::memcpy(buf.data(), tail.data(), prefix);

                    SIZE_T got = 0;
                    LPCVOID remote_ptr = reinterpret_cast<LPCVOID>(reinterpret_cast<uintptr_t>(reg.BaseAddress) + offset);
                    BOOL ok = ReadProcessMemory(pt.proc.get(), remote_ptr, buf.data() + prefix, to_read, &got);
                    if (got == 0) {
                        tail.clear();
                        ++consecutive_fail_pages;
                        if (consecutive_fail_pages >= 16) break;
                        offset += kPageSize;
                        continue;
                    }
                    consecutive_fail_pages = 0;
                    SIZE_T total = prefix + got;
                    scanned_bytes += got;
                    total_scanned_bytes += got;

                    // Scan contiguous non-zero 4 KB page spans (prevents skipping sparse Doomsday strings)
                    SIZE_T span_start = prefix;
                    bool in_span = false;
                    for (SIZE_T p = 0; p < got; p += kPageSize) {
                        SIZE_T plen = (std::min)(kPageSize, got - p);
                        bool z = is_page_all_zero(buf.data() + prefix + p, plen);
                        if (!z && !in_span) {
                            span_start = (p == 0) ? 0 : (prefix + p - (std::min)(prefix + p, kOverlap));
                            in_span = true;
                        } else if (z && in_span) {
                            SIZE_T span_end = prefix + p;
                            if (span_end > span_start) {
                                const uint8_t* sp = buf.data() + span_start;
                                SIZE_T slen = span_end - span_start;
                                ExtractStringsAndScan(sp, slen, ac, hits, 4);
                                ScanRandomJarsAndRegexInBuffer(
                                    sp, slen, tgt.is_dcom, true, active_regexes, cheat_kws, dd_dom,
                                    random_jars, cheat_refs, regex_hits, seen_cheat_ref_basenames);
                            }
                            in_span = false;
                        }
                    }
                    if (in_span) {
                        const uint8_t* sp = buf.data() + span_start;
                        SIZE_T slen = total - span_start;
                        ExtractStringsAndScan(sp, slen, ac, hits, 4);
                        ScanRandomJarsAndRegexInBuffer(
                            sp, slen, tgt.is_dcom, true, active_regexes, cheat_kws, dd_dom,
                            random_jars, cheat_refs, regex_hits, seen_cheat_ref_basenames);
                    }

                    emit_mem_progress();
                    offset += got;
                    if (!ok && got < to_read) {
                        SIZE_T next_page = ((offset + kPageSize) / kPageSize) * kPageSize;
                        offset = (next_page > offset) ? next_page : (offset + kPageSize);
                        tail.clear();
                    } else if (got > kOverlap) {
                        tail.assign(buf.data() + total - kOverlap, buf.data() + total);
                    } else {
                        tail.clear();
                    }
                }
            }
        };

        scan_region_list(pt.pass1_regions);
        if (!tgt.is_dcom) {
            scan_region_list(pt.pass2_regions);
        }

        // Evaluate Aho-Corasick + AND + Regex hits
        for (size_t idx = 0; idx < sigs.size(); ++idx) {
            const auto& cs = sigs[idx];
            if (!IsMcVersionInRange(tgt.mc_version, cs.def.min_mc, cs.def.max_mc)) continue;
            // On DCOM/service hosts, only report high-confidence (>=85) non-weak hits to avoid noise
            if (tgt.is_dcom && (cs.def.weak || cs.def.confidence < 85)) continue;

            bool matched = false;
            std::string matched_sample;
            std::string and_sample;

            if (cs.has_regex && regex_hits.count(idx)) {
                matched = true;
                matched_sample = regex_hits[idx];
            } else if (!cs.and_tags.empty()) {
                if (hits.HasAndRule(static_cast<uint32_t>(idx))) {
                    matched = true;
                    matched_sample = hits.GetAndSample(static_cast<uint32_t>(idx));
                }
            } else if (!cs.primary_tags.empty()) {
                for (uint32_t t : cs.primary_tags) {
                    if (hits.HasTag(t)) {
                        matched = true;
                        matched_sample = hits.GetSample(t);
                        break;
                    }
                }
            }
            if (!matched) continue;

            Finding f;
            f.module = "Memory";
            f.signature_id = cs.def.id;
            f.name = "Memory Match: " + cs.def.name;
            f.weak = cs.def.weak;
            f.confidence = cs.def.confidence;
            f.severity = cs.def.weak ? Severity::Info
                : (cs.def.confidence >= 85 ? Severity::Detected : Severity::Suspicious);
            f.evidence = tgt.label + " (PID " + std::to_string(tgt.pid) + ") matched \"" + matched_sample + "\"";
            if (!and_sample.empty()) f.evidence += " AND \"" + and_sample + "\"";
            f.timestamp = now_str;
            report.findings.push_back(std::move(f));
        }

        // Check Doomsday net/java/<a..f> cluster on Minecraft JVM
        if (!tgt.is_dcom) {
            int distinct_letters = 0;
            std::string sample_cluster;
            for (int i = 0; i < 6; ++i) {
                uint32_t t1 = kNetJavaDescBase + static_cast<uint32_t>(i);
                uint32_t t2 = kNetJavaClsBase + static_cast<uint32_t>(i);
                if (hits.HasTag(t1) || hits.HasTag(t2)) {
                    ++distinct_letters;
                    if (sample_cluster.empty()) {
                        sample_cluster = hits.HasTag(t1) ? hits.GetSample(t1) : hits.GetSample(t2);
                    }
                }
            }
            if (distinct_letters >= 2) {
                Finding f;
                f.module = "Memory";
                f.signature_id = "mem_doomsday_net_java_classes";
                f.name = "Memory Match: Doomsday Client Injected Classes (net/java/*)";
                f.severity = Severity::Detected;
                f.confidence = 92;
                f.evidence = tgt.label + " (PID " + std::to_string(tgt.pid) + ") matched " +
                    std::to_string(distinct_letters) + " net/java/<a-f> class descriptors (sample: \"" + sample_cluster + "\")";
                f.timestamp = now_str;
                report.findings.push_back(std::move(f));
            }
        }

        for (const auto& cr : cheat_refs) {
            Finding f;
            f.module = "Memory";
            f.signature_id = "mem_service_cheat_ref";
            f.name = "Memory Match: Cheat Client Binary / Domain Reference";
            f.severity = Severity::Detected;
            f.confidence = 90;
            f.evidence = tgt.label + " (PID " + std::to_string(tgt.pid) + ") memory contains: " + cr;
            f.timestamp = now_str;
            report.findings.push_back(std::move(f));
        }

        for (const auto& rj : random_jars) {
            Finding f;
            f.module = "Memory";
            f.signature_id = "mem_random_jar_string";
            f.name = "Random-Named JAR in Service/DCOM Memory (" + rj + ")";
            f.severity = Severity::Suspicious;
            f.confidence = 78;
            f.evidence = tgt.label + " (PID " + std::to_string(tgt.pid) + ") memory contains random jar reference: " + rj;
            f.timestamp = now_str;
            report.findings.push_back(std::move(f));
        }
    }
    if (progress) progress(100, "2/6: Memory scan complete.");
}

} // namespace star
