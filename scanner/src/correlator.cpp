#include "star/correlator.hpp"
#include "star/win_utils.hpp"
#include <algorithm>
#include <charconv>
#include <set>
#include <sstream>
#include <utility>

namespace star {

namespace {
int ParseSafeVersionInt(const std::string& digits) {
    int val = 0;
    auto res = std::from_chars(digits.data(), digits.data() + digits.size(), val);
    return (res.ec == std::errc{}) ? val : 0;
}

std::vector<int> ParseVersionParts(const std::string& v) {
    std::vector<int> parts;
    std::string cur;
    for (char c : v) {
        if (c >= '0' && c <= '9') {
            cur.push_back(c);
        } else if (c == '.' && !cur.empty()) {
            parts.push_back(ParseSafeVersionInt(cur));
            cur.clear();
        } else if (!cur.empty()) {
            break;
        }
    }
    if (!cur.empty()) parts.push_back(ParseSafeVersionInt(cur));
    while (parts.size() < 3) parts.push_back(0);
    return parts;
}

int CompareVersions(const std::string& a, const std::string& b) {
    auto pa = ParseVersionParts(a);
    auto pb = ParseVersionParts(b);
    for (size_t i = 0; i < 3; ++i) {
        if (pa[i] < pb[i]) return -1;
        if (pa[i] > pb[i]) return 1;
    }
    return 0;
}
} // namespace

bool IsMcVersionInRange(const std::string& actual, const std::string& min_v, const std::string& max_v) {
    if (actual.empty()) return true;
    if (!min_v.empty() && CompareVersions(actual, min_v) < 0) return false;
    if (!max_v.empty() && CompareVersions(actual, max_v) > 0) return false;
    return true;
}

MixinTargetRisk ClassifyMixinTarget(const std::string& target) {
    std::string t = ToLowerAscii(target);

    // Pure HUD queries and event-bus dispatch hooks are not cheat modifications.
    if (t.find("hasexperiencebar") != std::string::npos ||
        t.find("hasstatusbars") != std::string::npos ||
        t.find("getcurrentgamemode") != std::string::npos ||
        t.find("attackentityevent") != std::string::npos ||
        t.find("vanillahitboxkey") != std::string::npos) {
        return MixinTargetRisk::Benign;
    }

    // Check explicit rendering / UI / visual / cosmetic mixins FIRST so e.g. HitBoxRenderMixin stays Benign
    static const char* kBenignNeedles[] = {
        "render", "shader", "font", "textrenderer", "bufferbuilder", "vertex",
        "tessellator", "lightmap", "worldrenderer", "gamerenderer", "entityrenderer",
        "chunk", "model", "texture", "atlas", "framebuffer", "sound",
        "resource", "titlescreen", "ingamemenuscreen", "hud", "particle", "matrixstack",
        "sprite", "bakedmodel", "sodium", "iris", "tooltip", "camera"
    };
    bool has_explicit_combat_override =
        t.find("attackentity") != std::string::npos ||
        t.find("gettargetmargain") != std::string::npos ||
        t.find("sendpacket") != std::string::npos;

    if (!has_explicit_combat_override) {
        for (const char* n : kBenignNeedles) {
            if (t.find(n) != std::string::npos) {
                return MixinTargetRisk::Benign;
            }
        }
    }

    // High-signal combat, packet, hitbox, velocity, and input hook targets
    static const char* kSensitiveNeedles[] = {
        "clientplayerinteractionmanager", "attackentity", "playercontroller",
        "setvelocity", "lerpmotion", "knockback",
        "getboundingbox", "hitbox", "gettargetingmargin", "gettargetmargain",
        "sendpacket", "playerinteractentityc2spacket",
        "clickmouse", "startattack", "doattack",
        "mouse.onmousebutton", "mouse/onmousebutton",
        "keyboard.onkey", "keyboard/onkey"
    };
    for (const char* n : kSensitiveNeedles) {
        if (t.find(n) != std::string::npos) {
            if ((t.find("screen") != std::string::npos || t.find("tooltip") != std::string::npos) &&
                t.find("attack") == std::string::npos && t.find("packet") == std::string::npos) {
                continue;
            }
            return MixinTargetRisk::SuspiciousCombatOrInput;
        }
    }

    return MixinTargetRisk::Neutral;
}

void CorrelateAndFinalize(const ScanContext& ctx, ScanReport& report) {
    int strong_detected_count = 0;
    int suspicious_or_mid_count = 0;
    std::set<std::string> independent_signals;

    for (auto& f : report.findings) {
        // 1. Redact username in all evidence
        f.evidence = RedactPath(f.evidence, ctx.username_lower);

        // 2. Timestamp downgrading: stale entries (older than 24h AND pre-boot) drop to Info
        if (f.timestamp_unix > 0 && ctx.active_cutoff_utc_sec > 0 && f.timestamp_unix < ctx.active_cutoff_utc_sec) {
            f.stale = true;
            if (f.severity != Severity::Info) {
                f.severity = Severity::Info;
                f.confidence = (std::min)(f.confidence, 25);
                f.evidence += " [Stale: older than 24h / pre-boot window]";
            }
        }

        // 3. Weak strings never produce Detected alone; clamp solo weak findings to Info
        if (f.weak) {
            if (f.severity == Severity::Detected) {
                f.severity = Severity::Info;
            }
            if (f.confidence > 40) {
                f.confidence = 40;
            }
        }

        // 4. Tampering evidence is evidence-only, never promotes overall Verdict to Detected
        if (f.category == FindingCategory::TamperingEvidence) {
            continue;
        }

        if (f.stale) {
            continue;
        }

        // Count corroboration signals among non-stale, non-tampering General/DeletedRenamed findings
        if (!f.weak) {
            if (f.severity == Severity::Detected && f.confidence >= 85) {
                ++strong_detected_count;
            }
            if (f.severity >= Severity::Suspicious && f.confidence >= 55) {
                independent_signals.insert(f.module);
            }
            if (f.severity == Severity::Suspicious) {
                ++suspicious_or_mid_count;
            }
        }
    }

    // Also redact Deleted/Renamed entries
    for (auto& dr : report.deleted_renamed) {
        dr.path = RedactPath(dr.path, ctx.username_lower);
    }

    if (strong_detected_count >= 1 || independent_signals.size() >= 2) {
        report.verdict = Verdict::Detected;
    } else if (suspicious_or_mid_count >= 1 || !independent_signals.empty()) {
        report.verdict = Verdict::Suspicious;
    } else {
        report.verdict = Verdict::Clean;
    }
}

} // namespace star
