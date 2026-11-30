#include "star/crypto_sigs.hpp"
#include "generated/signatures_blob.hpp"
#include <windows.h>
#include <cstring>
#include <vector>

namespace star {
namespace {

inline uint32_t Rotl32(uint32_t v, int c) {
    return (v << c) | (v >> (32 - c));
}

inline void QuarterRound(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) {
    a += b; d = Rotl32(d ^ a, 16);
    c += d; b = Rotl32(b ^ c, 12);
    a += b; d = Rotl32(d ^ a, 8);
    c += d; b = Rotl32(b ^ c, 7);
}

inline uint32_t LoadLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline void StoreLe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

void ChaCha20Block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64]) {
    uint32_t state[16] = {
        0x61707865u, 0x3320646Eu, 0x79622D32u, 0x6B206574u,
        LoadLe32(key + 0),  LoadLe32(key + 4),  LoadLe32(key + 8),  LoadLe32(key + 12),
        LoadLe32(key + 16), LoadLe32(key + 20), LoadLe32(key + 24), LoadLe32(key + 28),
        counter,
        LoadLe32(nonce + 0), LoadLe32(nonce + 4), LoadLe32(nonce + 8)
    };
    uint32_t working[16];
    std::memcpy(working, state, sizeof(state));
    for (int i = 0; i < 10; ++i) {
        QuarterRound(working[0], working[4], working[8], working[12]);
        QuarterRound(working[1], working[5], working[9], working[13]);
        QuarterRound(working[2], working[6], working[10], working[14]);
        QuarterRound(working[3], working[7], working[11], working[15]);
        QuarterRound(working[0], working[5], working[10], working[15]);
        QuarterRound(working[1], working[6], working[11], working[12]);
        QuarterRound(working[2], working[7], working[8], working[13]);
        QuarterRound(working[3], working[4], working[9], working[14]);
    }
    for (int i = 0; i < 16; ++i) {
        StoreLe32(out + i * 4, working[i] + state[i]);
    }
}

void ChaCha20Decrypt(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* cipher, size_t len, std::vector<uint8_t>& out) {
    out.resize(len);
    uint32_t counter = 1;
    size_t offset = 0;
    uint8_t ks[64]{};
    while (offset < len) {
        ChaCha20Block(key, counter++, nonce, ks);
        size_t chunk = (len - offset < 64) ? (len - offset) : 64;
        for (size_t i = 0; i < chunk; ++i) {
            out[offset + i] = cipher[offset + i] ^ ks[i];
        }
        offset += chunk;
    }
    SecureZeroMemory(ks, sizeof(ks));
}

void ReconstructKey(uint8_t key[32]) {
    for (int i = 0; i < 32; ++i) {
        key[i] = generated::kKeyMaskA[i] ^ generated::kKeyMaskB[i];
    }
}

struct Cursor {
    const uint8_t* ptr;
    size_t rem;
    bool ReadU8(uint8_t& v) {
        if (rem < 1) return false;
        v = *ptr++; --rem;
        return true;
    }
    bool ReadU16(uint16_t& v) {
        if (rem < 2) return false;
        v = static_cast<uint16_t>(ptr[0]) | (static_cast<uint16_t>(ptr[1]) << 8);
        ptr += 2; rem -= 2;
        return true;
    }
    bool ReadString(std::string& s) {
        uint16_t n = 0;
        if (!ReadU16(n) || rem < n) return false;
        s.assign(reinterpret_cast<const char*>(ptr), n);
        ptr += n; rem -= n;
        return true;
    }
    bool ReadStringList(std::vector<std::string>& out) {
        uint16_t count = 0;
        if (!ReadU16(count)) return false;
        out.clear();
        out.reserve(count);
        for (uint16_t i = 0; i < count; ++i) {
            std::string item;
            if (!ReadString(item)) return false;
            out.push_back(std::move(item));
        }
        return true;
    }
};

} // namespace

void ForEachSignatureChunk(
    const std::string& module_filter,
    const std::function<void(const std::vector<SignatureDef>&)>& callback) {
    uint8_t key[32]{};
    ReconstructKey(key);

    std::vector<uint8_t> plain;
    for (uint32_t c = 0; c < generated::kSigChunkCount; ++c) {
        const auto& ref = generated::kSigChunks[c];
        ChaCha20Decrypt(key, ref.nonce, ref.data, ref.size, plain);

        Cursor cur{ plain.data(), plain.size() };
        uint16_t count = 0;
        std::vector<SignatureDef> batch;
        if (cur.ReadU16(count)) {
            batch.reserve(count);
            for (uint16_t i = 0; i < count; ++i) {
                SignatureDef s;
                uint8_t weak_b = 0, conf_b = 0;
                if (!cur.ReadString(s.id) ||
                    !cur.ReadString(s.name) ||
                    !cur.ReadString(s.module) ||
                    !cur.ReadU8(weak_b) ||
                    !cur.ReadU8(conf_b) ||
                    !cur.ReadString(s.min_mc) ||
                    !cur.ReadString(s.max_mc) ||
                    !cur.ReadStringList(s.patterns) ||
                    !cur.ReadStringList(s.and_patterns) ||
                    !cur.ReadStringList(s.regex_patterns)) {
                    break;
                }
                s.weak = (weak_b != 0);
                s.confidence = static_cast<int>(conf_b);
                if (module_filter.empty() || s.module == module_filter) {
                    batch.push_back(std::move(s));
                }
            }
        }

        if (!plain.empty()) {
            SecureZeroMemory(plain.data(), plain.size());
        }
        plain.clear();

        if (!batch.empty()) {
            callback(batch);
        }
    }

    SecureZeroMemory(key, sizeof(key));
}

DecryptedMetadata LoadMetadataAllowlists() {
    DecryptedMetadata meta;
    uint8_t key[32]{};
    ReconstructKey(key);

    std::vector<uint8_t> plain;
    ChaCha20Decrypt(key, generated::kMetaNonce, generated::kMetaCipher, sizeof(generated::kMetaCipher), plain);
    SecureZeroMemory(key, sizeof(key));

    Cursor cur{ plain.data(), plain.size() };
    uint16_t clean_count = 0;
    if (cur.ReadU16(clean_count)) {
        meta.clean_mods.reserve(clean_count);
        for (uint16_t i = 0; i < clean_count; ++i) {
            CleanModEntry e;
            if (!cur.ReadString(e.name) || !cur.ReadString(e.mod_id) || !cur.ReadString(e.sha256)) break;
            meta.clean_mods.push_back(std::move(e));
        }
    }

    uint16_t cheat_count = 0;
    if (cur.ReadU16(cheat_count)) {
        meta.cheat_hashes.reserve(cheat_count);
        for (uint16_t i = 0; i < cheat_count; ++i) {
            CheatHashEntry e;
            if (!cur.ReadString(e.name) || !cur.ReadString(e.sha256)) break;
            meta.cheat_hashes.push_back(std::move(e));
        }
    }

    cur.ReadStringList(meta.allowlist_signers);
    cur.ReadStringList(meta.allowlist_processes_skip);
    cur.ReadStringList(meta.allowlist_dll_paths);

    if (!plain.empty()) {
        SecureZeroMemory(plain.data(), plain.size());
    }
    return meta;
}

} // namespace star
