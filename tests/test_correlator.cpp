#include "star/correlator.hpp"
#include "star/win_utils.hpp"
#include <iostream>

using namespace star;

namespace {
int Check(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "FAIL [Correlator]: " << msg << "\n";
        return 1;
    }
    return 0;
}
} // namespace

int RunCorrelatorTests() {
    int fails = 0;

    ScanContext ctx;
    ctx.scan_start_utc_sec = 1700100000ULL;
    ctx.boot_utc_sec = 1700090000ULL;
    ctx.active_cutoff_utc_sec = ctx.scan_start_utc_sec - 86400ULL; // 1700013600
    ctx.username_lower = "alice";

    // 1. Weak string alone never produces Detected
    {
        ScanReport r;
        Finding f;
        f.module = "Memory";
        f.signature_id = "weak_imgui_ini_log";
        f.name = "imgui.ini";
        f.severity = Severity::Detected; // test clamping
        f.weak = true;
        f.confidence = 90;
        f.evidence = "C:\\Users\\Alice\\AppData\\imgui.ini";
        r.findings.push_back(f);
        CorrelateAndFinalize(ctx, r);
        fails += Check(r.verdict == Verdict::Clean, "Weak string alone must yield Clean verdict");
        fails += Check(r.findings[0].severity == Severity::Info, "Weak finding must clamp to Info");
        fails += Check(r.findings[0].evidence.find("<redacted>") != std::string::npos, "Username must be redacted");
    }

    // 2. Timestamp downgrading: older than 24h & pre-boot -> downgraded to Info + stale
    {
        ScanReport r;
        Finding f;
        f.module = "Forensics";
        f.signature_id = "for_prefetch";
        f.name = "Old cheat exe";
        f.severity = Severity::Suspicious;
        f.confidence = 75;
        f.timestamp_unix = ctx.active_cutoff_utc_sec - 3600ULL;
        f.evidence = "old.pf";
        r.findings.push_back(f);
        CorrelateAndFinalize(ctx, r);
        fails += Check(r.findings[0].stale, "Old finding must be marked stale");
        fails += Check(r.findings[0].severity == Severity::Info, "Old finding must downgrade to Info");
        fails += Check(r.verdict == Verdict::Clean, "Stale findings alone must yield Clean verdict");
    }

    // 3. 2+ independent non-weak Suspicious findings -> Detected
    {
        ScanReport r;
        Finding f1{ "Memory", "sig1", "Hit 1", Severity::Suspicious, FindingCategory::General, 65, "ev1", "", false, false, 0 };
        Finding f2{ "ModAnalyzer", "sig2", "Hit 2", Severity::Suspicious, FindingCategory::General, 70, "ev2", "", false, false, 0 };
        r.findings.push_back(f1);
        r.findings.push_back(f2);
        CorrelateAndFinalize(ctx, r);
        fails += Check(r.verdict == Verdict::Detected, "2+ independent >=55% findings must yield Detected");
    }

    // 4. TamperingEvidence alone never auto-verdicts Detected
    {
        ScanReport r;
        Finding t{ "BypassDetection", "tamper_usn", "USN Deleted", Severity::Suspicious, FindingCategory::TamperingEvidence, 90, "3079", "", false, false, 0 };
        r.findings.push_back(t);
        CorrelateAndFinalize(ctx, r);
        fails += Check(r.verdict == Verdict::Clean, "TamperingEvidence alone must never auto-verdict Detected/Suspicious");
    }

    // 5. Malformed or overflowing version strings must never throw
    {
        fails += Check(IsMcVersionInRange("1.99999999999999999999", "1.20.0", "1.21.11") == false,
            "Overflow version segment must safely clamp to 0 without throwing");
        fails += Check(IsMcVersionInRange("1.21.11", "1.20.0", "1.21.11") == true,
            "Valid version inside range must return true");
    }

    if (fails == 0) std::cout << "PASS: test_correlator\n";
    return fails;
}
