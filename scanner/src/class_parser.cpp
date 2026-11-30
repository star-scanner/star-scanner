#include "star/class_parser.hpp"
#include <cmath>
#include <cstring>

namespace star {

namespace {
inline uint16_t Be16(const uint8_t* p) {
    return static_cast<uint16_t>((p[0] << 8) | p[1]);
}
inline uint32_t Be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

bool IsSingleLetterClassTree(const std::string& internal_name) {
    if (internal_name.empty()) return false;
    // e.g. "a/b/c" or "a/b" or "a/a$b"
    size_t pos = 0;
    int seg_count = 0;
    int single_segs = 0;
    while (pos < internal_name.size()) {
        size_t slash = internal_name.find('/', pos);
        std::string seg = (slash == std::string::npos)
            ? internal_name.substr(pos)
            : internal_name.substr(pos, slash - pos);
        size_t dollar = seg.find('$');
        std::string base = (dollar == std::string::npos) ? seg : seg.substr(0, dollar);
        if (!base.empty()) {
            ++seg_count;
            if (base.size() <= 2) ++single_segs;
        }
        if (slash == std::string::npos) break;
        pos = slash + 1;
    }
    return (seg_count >= 2 && single_segs == seg_count) || (seg_count == 1 && single_segs == 1);
}
} // namespace

double ComputeStringsEntropy(const std::vector<std::string>& strings) {
    size_t counts[256]{};
    size_t total = 0;
    for (const auto& s : strings) {
        for (unsigned char c : s) {
            counts[c]++;
            ++total;
        }
    }
    if (total == 0) return 0.0;
    double ent = 0.0;
    double dtotal = static_cast<double>(total);
    for (size_t c : counts) {
        if (c == 0) continue;
        double p = static_cast<double>(c) / dtotal;
        ent -= p * std::log2(p);
    }
    return ent;
}

ParsedClassInfo ParseJavaClass(const uint8_t* data, size_t len) {
    ParsedClassInfo info;
    if (!data || len < 16) return info;
    if (Be32(data) != 0xCAFEBABEu) return info;

    uint16_t cp_count = Be16(data + 8);
    if (cp_count == 0) return info;

    std::vector<std::string> cp_utf8(cp_count);
    std::vector<uint16_t> cp_class_name_idx(cp_count, 0);

    size_t off = 10;
    for (uint16_t idx = 1; idx < cp_count; ++idx) {
        if (off >= len) return info;
        uint8_t tag = data[off++];
        switch (tag) {
            case 1: { // Utf8
                if (off + 2 > len) return info;
                uint16_t slen = Be16(data + off);
                off += 2;
                if (off + slen > len) return info;
                cp_utf8[idx].assign(reinterpret_cast<const char*>(data + off), slen);
                if (slen >= 3) info.utf8_constants.push_back(cp_utf8[idx]);
                off += slen;
                break;
            }
            case 3: // Integer
            case 4: // Float
                if (off + 4 > len) return info;
                off += 4;
                break;
            case 5: // Long
            case 6: // Double
                if (off + 8 > len) return info;
                off += 8;
                ++idx; // takes 2 constant pool slots
                break;
            case 7: // Class
                if (off + 2 > len) return info;
                cp_class_name_idx[idx] = Be16(data + off);
                off += 2;
                break;
            case 8:  // String
            case 16: // MethodType
            case 19: // Module
            case 20: // Package
                if (off + 2 > len) return info;
                off += 2;
                break;
            case 9:  // Fieldref
            case 10: // Methodref
            case 11: // InterfaceMethodref
            case 12: // NameAndType
            case 17: // Dynamic
            case 18: // InvokeDynamic
                if (off + 4 > len) return info;
                off += 4;
                break;
            case 15: // MethodHandle
                if (off + 3 > len) return info;
                off += 3;
                break;
            default:
                return info;
        }
    }

    if (off + 8 > len) return info;
    // access_flags(2), this_class(2), super_class(2), interfaces_count(2)
    uint16_t this_cls = Be16(data + off + 2);
    uint16_t super_cls = Be16(data + off + 4);
    uint16_t iface_cnt = Be16(data + off + 6);
    off += 8;

    auto resolve_class = [&](uint16_t cidx) -> std::string {
        if (cidx == 0 || cidx >= cp_count) return {};
        uint16_t uidx = cp_class_name_idx[cidx];
        if (uidx == 0 || uidx >= cp_count) return {};
        return cp_utf8[uidx];
    };

    info.class_name = resolve_class(this_cls);
    info.super_name = resolve_class(super_cls);
    for (uint16_t i = 0; i < iface_cnt && off + 2 <= len; ++i) {
        uint16_t ic = Be16(data + off);
        off += 2;
        std::string iname = resolve_class(ic);
        if (!iname.empty()) info.interfaces.push_back(std::move(iname));
    }

    auto skip_attributes = [&](uint16_t attr_cnt) -> bool {
        for (uint16_t a = 0; a < attr_cnt; ++a) {
            if (off + 6 > len) return false;
            uint32_t alen = Be32(data + off + 2);
            off += 6;
            if (alen > len - off) return false;
            off += alen;
        }
        return true;
    };
    auto decode_hex = [](const char* hex) -> std::string {
        std::string s;
        for (size_t i = 0; hex[i] && hex[i + 1]; i += 2) {
            auto nib = [](char c) -> uint8_t {
                return (c >= '0' && c <= '9') ? static_cast<uint8_t>(c - '0') : static_cast<uint8_t>(c - 'a' + 10);
            };
            s.push_back(static_cast<char>((nib(hex[i]) << 4) | nib(hex[i + 1])));
        }
        return s;
    };
    const std::string tok_jnic_clinit = decode_hex("246a6e6963636c696e6974");
    const std::string tok_jnic_pfx    = decode_hex("6a6e69635f");

    if (off + 2 <= len) {
        uint16_t field_cnt = Be16(data + off);
        off += 2;
        bool ok = true;
        for (uint16_t f = 0; f < field_cnt; ++f) {
            if (off + 8 > len) { ok = false; break; }
            uint16_t ac = Be16(data + off + 6);
            off += 8;
            if (!skip_attributes(ac)) { ok = false; break; }
        }
        if (ok && off + 2 <= len) {
            uint16_t method_cnt = Be16(data + off);
            off += 2;
            for (uint16_t m = 0; m < method_cnt; ++m) {
                if (off + 8 > len) break;
                uint16_t mflags = Be16(data + off);
                uint16_t mname_idx = Be16(data + off + 2);
                uint16_t ac = Be16(data + off + 6);
                off += 8;
                ++info.total_methods;
                if ((mflags & 0x0100u) != 0) {
                    ++info.native_methods;
                }
                if (mname_idx > 0 && mname_idx < cp_count) {
                    std::string mn = cp_utf8[mname_idx];
                    for (char& ch : mn) {
                        if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
                    }
                    if (mn.find(tok_jnic_clinit) != std::string::npos ||
                        mn.find(tok_jnic_pfx) != std::string::npos) {
                        info.has_jnic_clinit = true;
                    }
                }
                if (!skip_attributes(ac)) break;
            }
        }
    }

    info.string_entropy = ComputeStringsEntropy(info.utf8_constants);
    info.single_letter_tree = IsSingleLetterClassTree(info.class_name);
    info.valid = true;
    return info;
}

} // namespace star
