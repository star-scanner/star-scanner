#include "star/aho_corasick.hpp"
#include <algorithm>
#include <cctype>
#include <queue>

namespace star {

namespace {
inline uint8_t LowerByte(uint8_t b) {
    return (b >= 'A' && b <= 'Z') ? static_cast<uint8_t>(b + ('a' - 'A')) : b;
}

inline bool IsPrintableAscii(uint8_t b) {
    return b >= 0x20 && b <= 0x7E;
}
} // namespace

void AhoCorasick::AddPattern(const std::string& pattern, uint32_t tag) {
    if (pattern.empty()) return;
    int cur = 0;
    for (unsigned char ch : pattern) {
        uint8_t lb = LowerByte(ch);
        if (nodes_[cur].next[lb] == -1) {
            nodes_[cur].next[lb] = static_cast<int>(nodes_.size());
            nodes_.emplace_back();
        }
        cur = nodes_[cur].next[lb];
    }
    nodes_[cur].outputs.push_back(tag);
    pattern_lengths_.push_back(pattern.size());
    built_ = false;
}

void AhoCorasick::Build() {
    std::queue<int> q;
    for (int c = 0; c < 256; ++c) {
        int nxt = nodes_[0].next[c];
        if (nxt != -1) {
            nodes_[nxt].fail = 0;
            q.push(nxt);
        } else {
            nodes_[0].next[c] = 0;
        }
    }

    while (!q.empty()) {
        int u = q.front();
        q.pop();
        for (int c = 0; c < 256; ++c) {
            int v = nodes_[u].next[c];
            if (v != -1) {
                int f = nodes_[u].fail;
                nodes_[v].fail = nodes_[f].next[c];
                const auto& fail_out = nodes_[nodes_[v].fail].outputs;
                if (!fail_out.empty()) {
                    nodes_[v].outputs.insert(nodes_[v].outputs.end(), fail_out.begin(), fail_out.end());
                }
                q.push(v);
            } else {
                nodes_[u].next[c] = nodes_[nodes_[u].fail].next[c];
            }
        }
    }
    built_ = true;
}

template <typename Callback>
void AhoCorasick::ScanAscii(const uint8_t* data, size_t len, Callback&& on_match) const {
    if (!built_ || !data || len == 0) return;
    int state = 0;
    for (size_t i = 0; i < len; ++i) {
        state = nodes_[state].next[LowerByte(data[i])];
        if (!nodes_[state].outputs.empty()) {
            for (uint32_t tag : nodes_[state].outputs) {
                on_match(tag, i);
            }
        }
    }
}

void MatchCollector::SetAndRules(const std::vector<AndRule>& rules) {
    and_rules_ = rules;
}

void MatchCollector::Record(uint32_t tag, const std::string& sample) {
    if (hits_.find(tag) == hits_.end()) {
        hits_.emplace(tag, sample);
    }
}

void MatchCollector::RecordAndMatch(uint32_t rule_id, const std::string& sample) {
    if (and_hits_.find(rule_id) == and_hits_.end()) {
        and_hits_.emplace(rule_id, sample);
    }
}

bool MatchCollector::HasTag(uint32_t tag) const {
    return hits_.find(tag) != hits_.end();
}

std::string MatchCollector::GetSample(uint32_t tag) const {
    auto it = hits_.find(tag);
    return (it != hits_.end()) ? it->second : std::string{};
}

bool MatchCollector::HasAndRule(uint32_t rule_id) const {
    return and_hits_.find(rule_id) != and_hits_.end();
}

std::string MatchCollector::GetAndSample(uint32_t rule_id) const {
    auto it = and_hits_.find(rule_id);
    return (it != and_hits_.end()) ? it->second : std::string{};
}

void ScanStringDirect(const std::string& text, const AhoCorasick& ac, MatchCollector& out_hits) {
    if (text.empty()) return;
    std::vector<uint32_t> local_tags;
    ac.ScanAscii(reinterpret_cast<const uint8_t*>(text.data()), text.size(), [&](uint32_t tag, size_t end_idx) {
        if (!out_hits.HasTag(tag)) {
            size_t start = (end_idx > 48) ? (end_idx - 48) : 0;
            size_t cnt = (std::min)(text.size() - start, size_t{96});
            out_hits.Record(tag, text.substr(start, cnt));
        }
        if (!out_hits.GetAndRules().empty()) {
            local_tags.push_back(tag);
        }
    });
    if (!local_tags.empty() && text.size() <= 256) {
        for (const auto& rule : out_hits.GetAndRules()) {
            if (out_hits.HasAndRule(rule.rule_id)) continue;
            bool has_a = std::find(local_tags.begin(), local_tags.end(), rule.tag_a) != local_tags.end();
            bool has_b = std::find(local_tags.begin(), local_tags.end(), rule.tag_b) != local_tags.end();
            if (has_a && has_b) {
                std::string snippet = text.size() > 120 ? text.substr(0, 120) : text;
                out_hits.RecordAndMatch(rule.rule_id, snippet);
            }
        }
    }
}

void ExtractStringsAndScan(
    const uint8_t* buf,
    size_t len,
    const AhoCorasick& ac,
    MatchCollector& out_hits,
    size_t min_len) {
    if (!buf || len < min_len) return;

    // 1) Printable ASCII runs of length >= min_len
    std::string run;
    run.reserve(256);
    for (size_t i = 0; i < len; ++i) {
        uint8_t b = buf[i];
        if (IsPrintableAscii(b)) {
            run.push_back(static_cast<char>(b));
        } else {
            if (run.size() >= min_len) {
                ScanStringDirect(run, ac, out_hits);
            }
            run.clear();
        }
    }
    if (run.size() >= min_len) {
        ScanStringDirect(run, ac, out_hits);
    }

    // 2) Printable UTF-16LE runs (even and odd alignments) of length >= min_len
    for (size_t parity = 0; parity < 2; ++parity) {
        run.clear();
        for (size_t i = parity; i + 1 < len; i += 2) {
            uint8_t lo = buf[i];
            uint8_t hi = buf[i + 1];
            if (hi == 0 && IsPrintableAscii(lo)) {
                run.push_back(static_cast<char>(lo));
            } else {
                if (run.size() >= min_len) {
                    ScanStringDirect(run, ac, out_hits);
                }
                run.clear();
            }
        }
        if (run.size() >= min_len) {
            ScanStringDirect(run, ac, out_hits);
        }
    }
}

} // namespace star
