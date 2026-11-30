#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace star {

struct SignatureDef {
    std::string id;
    std::string name;
    std::string module;
    bool weak = false;
    int confidence = 0;
    std::string min_mc;
    std::string max_mc;
    std::vector<std::string> patterns;
    std::vector<std::string> and_patterns;
    std::vector<std::string> regex_patterns;
};

struct CleanModEntry {
    std::string name;
    std::string mod_id;
    std::string sha256;
};

struct CheatHashEntry {
    std::string name;
    std::string sha256;
};

struct DecryptedMetadata {
    std::vector<CleanModEntry> clean_mods;
    std::vector<CheatHashEntry> cheat_hashes;
    std::vector<std::string> allowlist_signers;
    std::vector<std::string> allowlist_processes_skip;
    std::vector<std::string> allowlist_dll_paths;
};

// Decrypts signature chunks one at a time, invokes callback with signatures matching
// module_filter (or all if empty), and SecureZeroMemory-wipes decrypted buffers immediately.
void ForEachSignatureChunk(
    const std::string& module_filter,
    const std::function<void(const std::vector<SignatureDef>&)>& callback);

// Decrypts metadata/allowlists, passes to callback or returns copy, wiping intermediate raw buffer.
DecryptedMetadata LoadMetadataAllowlists();

} // namespace star
