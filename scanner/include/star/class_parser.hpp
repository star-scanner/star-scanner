#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace star {

struct ParsedClassInfo {
    bool valid = false;
    std::string class_name;
    std::string super_name;
    std::vector<std::string> interfaces;
    std::vector<std::string> utf8_constants;
    double string_entropy = 0.0;
    bool single_letter_tree = false;
    uint32_t total_methods = 0;
    uint32_t native_methods = 0;
    bool has_jnic_clinit = false;
};

// Parses a Java .class file buffer (magic 0xCAFEBABE), extracts constant pool UTF-8 strings,
// class hierarchy, and computes Shannon entropy + single-letter package/class tree heuristic.
ParsedClassInfo ParseJavaClass(const uint8_t* data, size_t len);

// Computes Shannon entropy (bits per byte, 0..8) over a collection of strings.
double ComputeStringsEntropy(const std::vector<std::string>& strings);

} // namespace star
