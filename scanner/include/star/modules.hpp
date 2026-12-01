#pragma once

#include "star/types.hpp"
#include <functional>
#include <string>
#include <vector>

namespace star {

using ProgressCallback = std::function<void(int percent, const std::string& stage_text)>;

// Runs all 6 modules in order, populates report, and applies correlator rules.
void RunFullScan(ScanContext& ctx, ScanReport& report, const ProgressCallback& progress = nullptr);

// Discovers running Minecraft Java instances (account, launcher, version, startup time, mods dir).
std::vector<EnvironmentInfo> DiscoverMinecraftInstances(const ScanContext& ctx, std::vector<std::string>* out_notes = nullptr,
                                                         int* out_ignored_java = nullptr);

// True when a lowercased java command line is a Minecraft *client* launch.
// Dedicated servers (Paper/Spigot/Vanilla/Forge/Mohist), background tools and
// JVM daemons that only mention "minecraft" in properties must return false.
bool IsMinecraftClientCommandLine(const std::string& cmd_lower);

// Module entrypoints (also callable individually for tests / headless runs).
void RunEnvironmentModule(ScanContext& ctx, ScanReport& report);
void RunMemoryModule(const ScanContext& ctx, ScanReport& report, const ProgressCallback& progress = nullptr);
void RunInjectionModule(const ScanContext& ctx, ScanReport& report, const ProgressCallback& progress = nullptr);
void RunJarModule(const ScanContext& ctx, ScanReport& report, const ProgressCallback& progress = nullptr);
void RunForensicsModule(const ScanContext& ctx, ScanReport& report, const ProgressCallback& progress = nullptr);
void RunTamperingModule(const ScanContext& ctx, ScanReport& report, const ProgressCallback& progress = nullptr);

// Evaluates a single directory of .jar mods (used by unit tests & clean-corpus runner).
void ScanJarDirectory(const std::wstring& dir_path, const ScanContext& ctx, ScanReport& report);

// Deep-analyzes a single external mapped or loaded JAR (returns true if cheat/agent/suspicious signals found).
bool AnalyzeExternalMappedJar(const std::wstring& jar_path, const ScanContext& ctx, uint64_t mc_launch_sec, ScanReport& report);

// Builds dry-run inspection summary without touching process memory or modifying anything.
std::string BuildDryRunSummary(const ScanContext& ctx);

} // namespace star
