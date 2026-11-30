#pragma once

#include "star/crypto_sigs.hpp"
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace star {

struct AcPatternEntry {
    uint32_t sig_index = 0;
    bool is_and_term = false;
    std::string pattern_lower;
};

class AhoCorasick {
public:
    void AddPattern(const std::string& pattern, uint32_t tag);
    void Build();

    // Scans raw ASCII/UTF-8 bytes (case-insensitive). Invokes callback(tag, match_offset).
    template <typename Callback>
    void ScanAscii(const uint8_t* data, size_t len, Callback&& on_match) const;

    bool Empty() const { return nodes_.size() <= 1 && !built_; }
    size_t PatternCount() const { return pattern_lengths_.size(); }

private:
    struct Node {
        int next[256];
        int fail = 0;
        std::vector<uint32_t> outputs;
        Node() {
            for (int& v : next) v = -1;
        }
    };

    std::vector<Node> nodes_{1};
    std::vector<size_t> pattern_lengths_;
    bool built_ = false;
};

struct MatchHit {
    std::string sample;
};

struct AndRule {
    uint32_t rule_id = 0;
    uint32_t tag_a = 0;
    uint32_t tag_b = 0;
};

class MatchCollector {
public:
    void SetAndRules(const std::vector<AndRule>& rules);
    void Record(uint32_t tag, const std::string& sample);
    void RecordAndMatch(uint32_t rule_id, const std::string& sample);
    bool HasTag(uint32_t tag) const;
    std::string GetSample(uint32_t tag) const;
    bool HasAndRule(uint32_t rule_id) const;
    std::string GetAndSample(uint32_t rule_id) const;
    const std::vector<AndRule>& GetAndRules() const { return and_rules_; }

private:
    std::unordered_map<uint32_t, std::string> hits_;
    std::vector<AndRule> and_rules_;
    std::unordered_map<uint32_t, std::string> and_hits_;
};

// Extracts printable ASCII and UTF-16LE strings of length >= 4 in a single pass
// and scans each extracted string against the compiled Aho-Corasick automaton.
void ExtractStringsAndScan(
    const uint8_t* buf,
    size_t len,
    const AhoCorasick& ac,
    MatchCollector& out_hits,
    size_t min_len = 4);

// Convenience helper for scanning a text string directly (case-insensitive).
void ScanStringDirect(
    const std::string& text,
    const AhoCorasick& ac,
    MatchCollector& out_hits);

} // namespace star
