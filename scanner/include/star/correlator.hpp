#pragma once

#include "star/types.hpp"
#include <string>
#include <vector>

namespace star {

// Applies timestamp downgrading, weak-string gating, and computes final Verdict.
// Rules:
// - Timestamped findings older than ctx.active_cutoff_utc_sec (past 24h OR since boot)
//   are downgraded to Severity::Info with stale=true.
// - Weak findings alone never exceed Info/Suspicious and never contribute solo Detected.
// - TamperingEvidence findings are evidence-only and never promote Verdict to Detected.
// - Verdict::Detected requires either:
//     (a) >= 1 non-weak, non-stale General finding with Severity::Detected and confidence >= 85, OR
//     (b) >= 2 independent non-weak, non-stale General findings with confidence >= 55.
void CorrelateAndFinalize(const ScanContext& ctx, ScanReport& report);

// Helper used by Mod Analyzer to classify a mixin target class/method path.
enum class MixinTargetRisk {
    Benign,
    Neutral,
    SuspiciousCombatOrInput
};

MixinTargetRisk ClassifyMixinTarget(const std::string& target);

// Helper used by Memory/Jar scanner to compare MC version strings (e.g. "1.20.4" within [min, max]).
bool IsMcVersionInRange(const std::string& actual, const std::string& min_v, const std::string& max_v);

} // namespace star
