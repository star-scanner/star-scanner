#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace star {

struct ZipEntry {
    std::string filename;
    uint16_t compression_method = 0;
    uint16_t mod_time = 0;
    uint16_t mod_date = 0;
    uint32_t compressed_size = 0;
    uint32_t uncompressed_size = 0;
    uint32_t crc32 = 0;
    std::vector<uint8_t> data; // decompressed bytes (populated on extract)
};

// Parses a ZIP/JAR from a memory buffer. Reads central directory and extracts entries
// up to max_total_bytes (anti-zip-bomb guard).
bool ParseZipFromMemory(
    const uint8_t* zip_bytes,
    size_t zip_len,
    std::vector<ZipEntry>& out_entries,
    size_t max_total_bytes = 96ULL * 1024ULL * 1024ULL);

// Reads a ZIP/JAR file from disk into memory and parses it.
bool ParseZipFromFile(
    const std::wstring& path,
    std::vector<ZipEntry>& out_entries,
    std::vector<uint8_t>* out_raw_bytes = nullptr,
    size_t max_file_bytes = 64ULL * 1024ULL * 1024ULL);

// Pure C++20 RFC 1951 Inflate (raw deflate stream, used by ZIP method 8).
bool InflateRaw(
    const uint8_t* src,
    size_t src_len,
    size_t expected_out_len,
    std::vector<uint8_t>& out);

} // namespace star
