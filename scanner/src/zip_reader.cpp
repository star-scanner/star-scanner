#include "star/zip_reader.hpp"
#include "star/win_utils.hpp"
#include <windows.h>
#include <algorithm>
#include <cstring>

namespace star {

namespace {

inline uint16_t Rd16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

inline uint32_t Rd32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

// RFC 1951 bit reader + Huffman tables
struct BitReader {
    const uint8_t* data;
    size_t len;
    size_t byte_pos = 0;
    uint32_t bit_buf = 0;
    int bit_cnt = 0;

    bool Ensure(int n) {
        while (bit_cnt < n) {
            if (byte_pos >= len) return false;
            bit_buf |= static_cast<uint32_t>(data[byte_pos++]) << bit_cnt;
            bit_cnt += 8;
        }
        return true;
    }

    bool ReadBits(int n, uint32_t& out) {
        if (!Ensure(n)) return false;
        out = bit_buf & ((1u << n) - 1u);
        bit_buf >>= n;
        bit_cnt -= n;
        return true;
    }

    void AlignByte() {
        int drop = bit_cnt & 7;
        bit_buf >>= drop;
        bit_cnt -= drop;
    }
};

struct HuffTable {
    static constexpr int kMaxBits = 15;
    int counts[kMaxBits + 1]{};
    int symbols[320]{};

    bool Build(const int* lengths, int num_syms) {
        std::memset(counts, 0, sizeof(counts));
        for (int i = 0; i < num_syms; ++i) {
            if (lengths[i] < 0 || lengths[i] > kMaxBits) return false;
            counts[lengths[i]]++;
        }
        if (counts[0] == num_syms) return true;
        int left = 1;
        for (int len = 1; len <= kMaxBits; ++len) {
            left <<= 1;
            left -= counts[len];
            if (left < 0) return false;
        }
        int offsets[kMaxBits + 1]{};
        for (int len = 1; len < kMaxBits; ++len) {
            offsets[len + 1] = offsets[len] + counts[len];
        }
        for (int sym = 0; sym < num_syms; ++sym) {
            if (lengths[sym] != 0) {
                symbols[offsets[lengths[sym]]++] = sym;
            }
        }
        return true;
    }

    bool Decode(BitReader& br, int& out_sym) const {
        int code = 0;
        int first = 0;
        int index = 0;
        for (int len = 1; len <= kMaxBits; ++len) {
            uint32_t b = 0;
            if (!br.ReadBits(1, b)) return false;
            code |= static_cast<int>(b);
            int count = counts[len];
            if (code - count < first) {
                out_sym = symbols[index + (code - first)];
                return true;
            }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        return false;
    }
};

bool DecodeBlock(BitReader& br, const HuffTable& litlen, const HuffTable& dist, std::vector<uint8_t>& out, size_t max_out) {
    static constexpr int kLenBase[29] = {
        3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,
        35,43,51,59,67,83,99,115,131,163,195,227,258
    };
    static constexpr int kLenExtra[29] = {
        0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,
        3,3,3,3,4,4,4,4,5,5,5,5,0
    };
    static constexpr int kDistBase[30] = {
        1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,
        257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577
    };
    static constexpr int kDistExtra[30] = {
        0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,
        7,7,8,8,9,9,10,10,11,11,12,12,13,13
    };

    for (;;) {
        int sym = 0;
        if (!litlen.Decode(br, sym)) return false;
        if (sym < 256) {
            if (out.size() >= max_out) return false;
            out.push_back(static_cast<uint8_t>(sym));
        } else if (sym == 256) {
            return true;
        } else {
            int lidx = sym - 257;
            if (lidx < 0 || lidx >= 29) return false;
            uint32_t extra = 0;
            if (kLenExtra[lidx] > 0 && !br.ReadBits(kLenExtra[lidx], extra)) return false;
            size_t length = static_cast<size_t>(kLenBase[lidx]) + extra;

            int dsym = 0;
            if (!dist.Decode(br, dsym)) return false;
            if (dsym < 0 || dsym >= 30) return false;
            uint32_t dextra = 0;
            if (kDistExtra[dsym] > 0 && !br.ReadBits(kDistExtra[dsym], dextra)) return false;
            size_t distance = static_cast<size_t>(kDistBase[dsym]) + dextra;
            if (distance == 0 || distance > out.size()) return false;
            if (out.size() + length > max_out) return false;

            for (size_t i = 0; i < length; ++i) {
                uint8_t b = out[out.size() - distance];
                out.push_back(b);
            }
        }
    }
}

} // namespace

bool InflateRaw(const uint8_t* src, size_t src_len, size_t expected_out_len, std::vector<uint8_t>& out) {
    out.clear();
    if (!src) return false;
    size_t max_out = (std::max)(expected_out_len, size_t{64}) + 65536;
    if (expected_out_len > 0) out.reserve(expected_out_len);

    BitReader br{ src, src_len };
    uint32_t bfinal = 0;
    do {
        uint32_t btype = 0;
        if (!br.ReadBits(1, bfinal) || !br.ReadBits(2, btype)) return false;

        if (btype == 0) {
            br.AlignByte();
            if (br.byte_pos + 4 > br.len) return false;
            uint16_t len = Rd16(br.data + br.byte_pos);
            uint16_t nlen = Rd16(br.data + br.byte_pos + 2);
            br.byte_pos += 4;
            if (static_cast<uint16_t>(~len) != nlen) return false;
            if (br.byte_pos + len > br.len || out.size() + len > max_out) return false;
            out.insert(out.end(), br.data + br.byte_pos, br.data + br.byte_pos + len);
            br.byte_pos += len;
        } else if (btype == 1) {
            int lit_lens[288]{};
            for (int i = 0; i <= 143; ++i) lit_lens[i] = 8;
            for (int i = 144; i <= 255; ++i) lit_lens[i] = 9;
            for (int i = 256; i <= 279; ++i) lit_lens[i] = 7;
            for (int i = 280; i <= 287; ++i) lit_lens[i] = 8;
            int dist_lens[32]{};
            for (int i = 0; i < 32; ++i) dist_lens[i] = 5;
            HuffTable lt, dt;
            if (!lt.Build(lit_lens, 288) || !dt.Build(dist_lens, 32)) return false;
            if (!DecodeBlock(br, lt, dt, out, max_out)) return false;
        } else if (btype == 2) {
            static constexpr int kOrder[19] = { 16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15 };
            uint32_t hlit = 0, hdist = 0, hclen = 0;
            if (!br.ReadBits(5, hlit) || !br.ReadBits(5, hdist) || !br.ReadBits(4, hclen)) return false;
            int nlit = static_cast<int>(hlit) + 257;
            int ndist = static_cast<int>(hdist) + 1;
            int nclen = static_cast<int>(hclen) + 4;
            if (nlit > 286 || ndist > 30) return false;

            int clens[19]{};
            for (int i = 0; i < nclen; ++i) {
                uint32_t v = 0;
                if (!br.ReadBits(3, v)) return false;
                clens[kOrder[i]] = static_cast<int>(v);
            }
            HuffTable ct;
            if (!ct.Build(clens, 19)) return false;

            int all_lens[320]{};
            int total = nlit + ndist;
            int idx = 0;
            while (idx < total) {
                int sym = 0;
                if (!ct.Decode(br, sym)) return false;
                if (sym < 16) {
                    all_lens[idx++] = sym;
                } else {
                    int rep = 0;
                    int val = 0;
                    uint32_t ex = 0;
                    if (sym == 16) {
                        if (idx == 0 || !br.ReadBits(2, ex)) return false;
                        val = all_lens[idx - 1];
                        rep = 3 + static_cast<int>(ex);
                    } else if (sym == 17) {
                        if (!br.ReadBits(3, ex)) return false;
                        val = 0;
                        rep = 3 + static_cast<int>(ex);
                    } else {
                        if (!br.ReadBits(7, ex)) return false;
                        val = 0;
                        rep = 11 + static_cast<int>(ex);
                    }
                    if (idx + rep > total) return false;
                    for (int r = 0; r < rep; ++r) all_lens[idx++] = val;
                }
            }
            HuffTable lt, dt;
            if (!lt.Build(all_lens, nlit) || !dt.Build(all_lens + nlit, ndist)) return false;
            if (!DecodeBlock(br, lt, dt, out, max_out)) return false;
        } else {
            return false;
        }
    } while (bfinal == 0);

    return true;
}

bool ParseZipFromMemory(
    const uint8_t* zip_bytes,
    size_t zip_len,
    std::vector<ZipEntry>& out_entries,
    size_t max_total_bytes) {
    out_entries.clear();
    if (!zip_bytes || zip_len < 22) return false;

    // Locate End of Central Directory (PK\x05\x06) searching backwards up to 64KB + 22
    size_t search_start = (zip_len > 65557) ? (zip_len - 65557) : 0;
    size_t eocd_pos = SIZE_MAX;
    for (size_t i = zip_len - 22; ; --i) {
        if (zip_bytes[i] == 0x50 && zip_bytes[i + 1] == 0x4B &&
            zip_bytes[i + 2] == 0x05 && zip_bytes[i + 3] == 0x06) {
            uint16_t comment_len = Rd16(zip_bytes + i + 20);
            if (i + 22 + comment_len == zip_len) {
                eocd_pos = i;
                break;
            }
        }
        if (i == search_start) break;
    }
    if (eocd_pos == SIZE_MAX) return false;

    uint16_t total_entries = Rd16(zip_bytes + eocd_pos + 10);
    uint32_t cd_size = Rd32(zip_bytes + eocd_pos + 12);
    uint32_t cd_offset = Rd32(zip_bytes + eocd_pos + 16);
    if (static_cast<size_t>(cd_offset) + cd_size > zip_len) return false;

    size_t total_extracted = 0;
    size_t pos = cd_offset;
    for (uint16_t e = 0; e < total_entries; ++e) {
        if (pos + 46 > zip_len) break;
        if (Rd32(zip_bytes + pos) != 0x02014B50u) break;

        uint16_t method = Rd16(zip_bytes + pos + 10);
        uint16_t mod_time = Rd16(zip_bytes + pos + 12);
        uint16_t mod_date = Rd16(zip_bytes + pos + 14);
        uint32_t crc = Rd32(zip_bytes + pos + 16);
        uint32_t comp_sz = Rd32(zip_bytes + pos + 20);
        uint32_t uncomp_sz = Rd32(zip_bytes + pos + 24);
        uint16_t name_len = Rd16(zip_bytes + pos + 28);
        uint16_t extra_len = Rd16(zip_bytes + pos + 30);
        uint16_t comment_len = Rd16(zip_bytes + pos + 32);
        uint32_t local_off = Rd32(zip_bytes + pos + 42);

        if (pos + 46 + name_len + extra_len + comment_len > zip_len) break;
        std::string fname(reinterpret_cast<const char*>(zip_bytes + pos + 46), name_len);
        pos += 46 + name_len + extra_len + comment_len;

        if (!fname.empty() && fname.back() == '/') continue; // skip directory entries

        ZipEntry ze;
        ze.filename = std::move(fname);
        ze.compression_method = method;
        ze.mod_time = mod_time;
        ze.mod_date = mod_date;
        ze.compressed_size = comp_sz;
        ze.uncompressed_size = uncomp_sz;
        ze.crc32 = crc;

        if (static_cast<size_t>(local_off) + 30 <= zip_len &&
            Rd32(zip_bytes + local_off) == 0x04034B50u &&
            total_extracted + uncomp_sz <= max_total_bytes) {
            uint16_t l_name = Rd16(zip_bytes + local_off + 26);
            uint16_t l_extra = Rd16(zip_bytes + local_off + 28);
            size_t data_off = static_cast<size_t>(local_off) + 30 + l_name + l_extra;
            if (data_off + comp_sz <= zip_len) {
                if (method == 0) {
                    ze.data.assign(zip_bytes + data_off, zip_bytes + data_off + comp_sz);
                    total_extracted += ze.data.size();
                } else if (method == 8) {
                    if (InflateRaw(zip_bytes + data_off, comp_sz, uncomp_sz, ze.data)) {
                        total_extracted += ze.data.size();
                    }
                }
            }
        }
        out_entries.push_back(std::move(ze));
    }
    return !out_entries.empty();
}

bool ParseZipFromFile(
    const std::wstring& path,
    std::vector<ZipEntry>& out_entries,
    std::vector<uint8_t>* out_raw_bytes,
    size_t max_file_bytes) {
    UniqueHandle f(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!f.valid()) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(f.get(), &sz) || sz.QuadPart <= 22 || static_cast<size_t>(sz.QuadPart) > max_file_bytes) {
        return false;
    }
    std::vector<uint8_t> raw(static_cast<size_t>(sz.QuadPart));
    size_t off = 0;
    while (off < raw.size()) {
        DWORD to_read = static_cast<DWORD>((std::min)(raw.size() - off, size_t{4 * 1024 * 1024}));
        DWORD got = 0;
        if (!ReadFile(f.get(), raw.data() + off, to_read, &got, nullptr) || got == 0) return false;
        off += got;
    }
    bool ok = ParseZipFromMemory(raw.data(), raw.size(), out_entries);
    if (out_raw_bytes) *out_raw_bytes = std::move(raw);
    return ok;
}

} // namespace star
