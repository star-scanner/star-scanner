#include "star/aho_corasick.hpp"
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

using namespace star;

namespace {
int Check(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "FAIL [AhoCorasick]: " << msg << "\n";
        return 1;
    }
    return 0;
}
} // namespace

int RunAhoCorasickTests() {
    int fails = 0;
    AhoCorasick ac;
    ac.AddPattern("hitbox", 1);
    ac.AddPattern("expand", 2);
    ac.AddPattern("newlauncher", 3);
    ac.AddPattern("versions", 4);
    ac.AddPattern("KillAura.class", 5);
    ac.Build();

    std::vector<AndRule> rules = {
        { 100, 1, 2 }, // hitbox >>> expand
        { 101, 3, 4 }  // newlauncher >>> versions
    };

    // 1. Same-string AND match passes
    {
        const char* sample = "xx HiTbOx_config == ExPaNd_value yy";
        MatchCollector hits;
        hits.SetAndRules(rules);
        ExtractStringsAndScan(reinterpret_cast<const uint8_t*>(sample), std::strlen(sample), ac, hits, 4);
        fails += Check(hits.HasAndRule(100), "Same-string ASCII AND filter hitbox >>> expand must match");
        fails += Check(!hits.HasTag(5), "Non-present pattern should not match");
    }

    // 2. Unrelated separate strings (separated by NUL) MUST NOT trigger AND rule
    {
        const uint8_t split[] = {
            'H','i','t','b','o','x','G','e','o','m','e','t','r','y', 0,
            'e','x','p','a','n','d','_','l','a','y','o','u','t', 0
        };
        MatchCollector hits;
        hits.SetAndRules(rules);
        ExtractStringsAndScan(split, sizeof(split), ac, hits, 4);
        fails += Check(!hits.HasAndRule(100), "Separate strings must NOT trigger hitbox >>> expand AND rule");
    }

    // 3. UTF-16LE string extraction AND filter test
    {
        std::wstring ws = L"path\\NewLauncher\\data\\Versions\\1.21";
        MatchCollector hits;
        hits.SetAndRules(rules);
        ExtractStringsAndScan(reinterpret_cast<const uint8_t*>(ws.data()), ws.size() * sizeof(wchar_t), ac, hits, 4);
        fails += Check(hits.HasAndRule(101), "UTF-16LE extraction AND filter newlauncher >>> versions");
    }

    // 4. Minimum length >= 4 enforcement
    {
        AhoCorasick ac_short;
        ac_short.AddPattern("abc", 10);
        ac_short.Build();
        const uint8_t raw[] = { 0, 'a', 'b', 'c', 0 };
        MatchCollector hits;
        ExtractStringsAndScan(raw, sizeof(raw), ac_short, hits, 4);
        fails += Check(!hits.HasTag(10), "Strings shorter than 4 chars should be ignored");
    }

    // 5. Doomsday l.pngUT + net/java/<a..d> ASCII & UTF-16LE matching
    {
        AhoCorasick ac_dd;
        ac_dd.AddPattern("l.pngUT", 20);
        ac_dd.AddPattern("lnet/java/a;", 21);
        ac_dd.AddPattern("lnet/java/d;", 22);
        ac_dd.Build();
        const char* ascii_buf = "xyz\0l.pngUT\0Lnet/java/a;\0Lnet/java/d;\0";
        MatchCollector hits;
        ExtractStringsAndScan(reinterpret_cast<const uint8_t*>(ascii_buf), 39, ac_dd, hits, 4);
        fails += Check(hits.HasTag(20) && hits.HasTag(21) && hits.HasTag(22), "Doomsday ASCII l.pngUT and net/java descriptors must match");
    }

    // 6. Long >300-char changelog containing hitbox & expand far apart MUST NOT match AND rule
    {
        std::string long_notes = "Changelog: Added hitbox config screen. ";
        long_notes.append(280, 'x');
        long_notes += " Added expand toggle for HUD overlay.";
        MatchCollector hits;
        hits.SetAndRules(rules);
        ExtractStringsAndScan(reinterpret_cast<const uint8_t*>(long_notes.data()), long_notes.size(), ac, hits, 4);
        fails += Check(!hits.HasAndRule(100), "Long >256-char changelog string must NOT match hitbox >>> expand AND rule");
    }

    if (fails == 0) std::cout << "PASS: test_aho_corasick\n";
    return fails;
}
