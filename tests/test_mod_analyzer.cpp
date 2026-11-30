#include "star/correlator.hpp"
#include "star/modules.hpp"
#include "star/win_utils.hpp"
#include <windows.h>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <tuple>
#include <vector>

using namespace star;
namespace fs = std::filesystem;

namespace {

int Check(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "FAIL [ModAnalyzer]: " << msg << "\n";
        return 1;
    }
    return 0;
}

void Push16(std::vector<uint8_t>& v, uint16_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFF));
}
void Push32(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 16) & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 24) & 0xFF));
}

// Builds a minimal uncompressed (Method 0) ZIP archive in memory with optional per-entry DOS mod_date
std::vector<uint8_t> BuildStoreZipDated(const std::vector<std::tuple<std::string, std::vector<uint8_t>, uint16_t>>& files) {
    std::vector<uint8_t> out;
    std::vector<uint32_t> offsets;
    for (const auto& [name, data, mod_date] : files) {
        offsets.push_back(static_cast<uint32_t>(out.size()));
        Push32(out, 0x04034B50u); // signature
        Push16(out, 20);          // version needed
        Push16(out, 0);           // flags
        Push16(out, 0);           // method = Store
        Push16(out, 0);           // mod_time
        Push16(out, mod_date);    // mod_date
        Push32(out, 0);           // crc32
        Push32(out, static_cast<uint32_t>(data.size()));
        Push32(out, static_cast<uint32_t>(data.size()));
        Push16(out, static_cast<uint16_t>(name.size()));
        Push16(out, 0);
        out.insert(out.end(), name.begin(), name.end());
        out.insert(out.end(), data.begin(), data.end());
    }
    uint32_t cd_off = static_cast<uint32_t>(out.size());
    for (size_t i = 0; i < files.size(); ++i) {
        const auto& [name, data, mod_date] = files[i];
        Push32(out, 0x02014B50u); // signature
        Push16(out, 20);          // version made by
        Push16(out, 20);          // version needed
        Push16(out, 0);           // flags
        Push16(out, 0);           // method = Store
        Push16(out, 0);           // mod_time
        Push16(out, mod_date);    // mod_date
        Push32(out, 0);           // crc32
        Push32(out, static_cast<uint32_t>(data.size()));
        Push32(out, static_cast<uint32_t>(data.size()));
        Push16(out, static_cast<uint16_t>(name.size()));
        Push16(out, 0);           // extra len
        Push16(out, 0);           // comment len
        Push16(out, 0);           // disk start
        Push16(out, 0);           // int attr
        Push32(out, 0);           // ext attr
        Push32(out, offsets[i]);
        out.insert(out.end(), name.begin(), name.end());
    }
    uint32_t cd_sz = static_cast<uint32_t>(out.size()) - cd_off;
    Push32(out, 0x06054B50u);
    Push16(out, 0);
    Push16(out, 0);
    Push16(out, static_cast<uint16_t>(files.size()));
    Push16(out, static_cast<uint16_t>(files.size()));
    Push32(out, cd_sz);
    Push32(out, cd_off);
    Push16(out, 0);
    return out;
}

std::vector<uint8_t> BuildStoreZip(const std::vector<std::pair<std::string, std::vector<uint8_t>>>& files) {
    std::vector<std::tuple<std::string, std::vector<uint8_t>, uint16_t>> dated;
    dated.reserve(files.size());
    for (const auto& [n, d] : files) dated.emplace_back(n, d, uint16_t{0});
    return BuildStoreZipDated(dated);
}

// Builds a minimal valid Java .class file with given internal class name and UTF-8 strings
std::vector<uint8_t> BuildClassBytes(const std::string& internal_name, const std::vector<std::string>& extra_utf8) {
    std::vector<uint8_t> c;
    auto push_be16 = [&](uint16_t v) { c.push_back(v >> 8); c.push_back(v & 0xFF); };
    auto push_be32 = [&](uint32_t v) {
        c.push_back((v >> 24) & 0xFF); c.push_back((v >> 16) & 0xFF);
        c.push_back((v >> 8) & 0xFF); c.push_back(v & 0xFF);
    };
    push_be32(0xCAFEBABEu);
    push_be16(0); push_be16(65); // Java 21
    uint16_t cp_cnt = static_cast<uint16_t>(5 + extra_utf8.size());
    push_be16(cp_cnt);

    auto write_utf8 = [&](const std::string& s) {
        c.push_back(1);
        push_be16(static_cast<uint16_t>(s.size()));
        c.insert(c.end(), s.begin(), s.end());
    };
    // #1: this utf8, #2: Class(#1), #3: super utf8, #4: Class(#3)
    write_utf8(internal_name);
    c.push_back(7); push_be16(1);
    write_utf8("java/lang/Object");
    c.push_back(7); push_be16(3);
    for (const auto& s : extra_utf8) write_utf8(s);

    push_be16(0x0021); // access_flags
    push_be16(2);      // this_class
    push_be16(4);      // super_class
    push_be16(0);      // interfaces_count
    push_be16(0); push_be16(0); push_be16(0); // fields, methods, attrs
    return c;
}

std::vector<uint8_t> StrBytes(const std::string& s) {
    return std::vector<uint8_t>(s.begin(), s.end());
}

std::vector<uint8_t> BuildClassWithNativeMethods(
    const std::string& internal_name,
    const std::vector<std::string>& extra_utf8,
    const std::vector<std::string>& native_method_names) {
    std::vector<uint8_t> c;
    auto push_be16 = [&](uint16_t v) { c.push_back(v >> 8); c.push_back(v & 0xFF); };
    auto push_be32 = [&](uint32_t v) {
        c.push_back((v >> 24) & 0xFF); c.push_back((v >> 16) & 0xFF);
        c.push_back((v >> 8) & 0xFF); c.push_back(v & 0xFF);
    };
    push_be32(0xCAFEBABEu);
    push_be16(0); push_be16(65);
    // #1: this utf8, #2: Class(#1), #3: super utf8, #4: Class(#3), #5: "()V"
    uint16_t cp_cnt = static_cast<uint16_t>(6 + extra_utf8.size() + native_method_names.size());
    push_be16(cp_cnt);

    auto write_utf8 = [&](const std::string& s) {
        c.push_back(1);
        push_be16(static_cast<uint16_t>(s.size()));
        c.insert(c.end(), s.begin(), s.end());
    };
    write_utf8(internal_name);
    c.push_back(7); push_be16(1);
    write_utf8("java/lang/Object");
    c.push_back(7); push_be16(3);
    write_utf8("()V");
    for (const auto& s : extra_utf8) write_utf8(s);
    uint16_t first_m_idx = static_cast<uint16_t>(6 + extra_utf8.size());
    for (const auto& mn : native_method_names) write_utf8(mn);

    push_be16(0x0021); // access_flags
    push_be16(2);      // this_class
    push_be16(4);      // super_class
    push_be16(0);      // interfaces_count
    push_be16(0);      // fields_count
    push_be16(static_cast<uint16_t>(native_method_names.size())); // methods_count
    for (size_t i = 0; i < native_method_names.size(); ++i) {
        push_be16(0x0109); // ACC_PUBLIC | ACC_STATIC | ACC_NATIVE
        push_be16(static_cast<uint16_t>(first_m_idx + i));
        push_be16(5);      // "()V"
        push_be16(0);      // attributes_count
    }
    push_be16(0); // class attributes_count
    return c;
}

std::vector<uint8_t> BuildFakeJniPe(const std::vector<std::string>& strings) {
    std::vector<uint8_t> pe(512, 0);
    pe[0] = 'M'; pe[1] = 'Z';
    uint32_t lfanew = 0x80;
    std::memcpy(pe.data() + 0x3C, &lfanew, sizeof(lfanew));
    pe[lfanew] = 'P'; pe[lfanew + 1] = 'E';
    for (const auto& s : strings) {
        pe.insert(pe.end(), s.begin(), s.end());
        pe.push_back(0);
    }
    if (pe.size() < 512) pe.resize(512, 0);
    return pe;
}

void WriteBytes(const fs::path& p, const std::vector<uint8_t>& b) {
    fs::create_directories(p.parent_path());
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs.write(reinterpret_cast<const char*>(b.data()), static_cast<std::streamsize>(b.size()));
}

} // namespace

int RunModAnalyzerTests() {
    int fails = 0;

    // 1. Mixin target classification tests
    fails += Check(ClassifyMixinTarget("net/minecraft/client/render/BufferBuilder") == MixinTargetRisk::Benign, "Render mixin must be Benign");
    fails += Check(ClassifyMixinTarget("net/minecraft/client/font/TextRenderer") == MixinTargetRisk::Benign, "Font mixin must be Benign");
    fails += Check(ClassifyMixinTarget("me/sootysplash/box/mixin/HitBoxRenderMixin") == MixinTargetRisk::Benign, "HitBoxRenderMixin must be Benign");
    fails += Check(ClassifyMixinTarget("net/minecraft/client/network/ClientPlayerInteractionManager/attackEntity") == MixinTargetRisk::SuspiciousCombatOrInput, "Attack mixin must be Suspicious");
    fails += Check(ClassifyMixinTarget("net/minecraft/client/Mouse.onMouseButton") == MixinTargetRisk::SuspiciousCombatOrInput, "Mouse input mixin must be Suspicious");

    fs::path tmp = fs::temp_directory_path() / L"star_scanner_unit_fixtures";
    std::error_code ec;
    fs::remove_all(tmp, ec);
    fs::create_directories(tmp, ec);

    // 2. ImmediatelyFast-like clean mod with rendering-only mixins + nested Reflect.jar using Unsafe -> 0 Detected, 0 Suspicious
    {
        fs::path dir = tmp / L"clean_if";
        auto reflect_cls = BuildClassBytes("net/lenni0451/reflect/Accessor", { "sun/misc/Unsafe", "theUnsafe" });
        auto reflect_jar = BuildStoreZip({ { "net/lenni0451/reflect/Accessor.class", reflect_cls } });
        auto main_cls = BuildClassBytes("net/raphimc/immediatelyfast/feature/Batching", { "net/minecraft/client/render/WorldRenderer" });
        auto fmj = StrBytes(R"({"schemaVersion":1,"id":"immediatelyfast","name":"ImmediatelyFast","authors":["RK_01"],"contact":{"homepage":"https://modrinth.com/mod/immediatelyfast"},"mixins":["immediatelyfast.mixins.json"]})");
        auto mx = StrBytes(R"({"package":"net.raphimc.immediatelyfast.injection.mixins","client":["core.MixinBufferBuilder","core.MixinTextRenderer"]})");
        auto jar = BuildStoreZip({
            { "fabric.mod.json", fmj },
            { "immediatelyfast.mixins.json", mx },
            { "net/raphimc/immediatelyfast/feature/Batching.class", main_cls },
            { "META-INF/jars/Reflect-1.3.4.jar", reflect_jar }
        });
        WriteBytes(dir / L"ImmediatelyFast-Synthetic.jar", jar);

        ScanContext ctx;
        ctx.scan_start_utc_sec = GetCurrentUnixSeconds();
        ctx.active_cutoff_utc_sec = ctx.scan_start_utc_sec - 86400ULL;
        ScanReport r;
        ScanJarDirectory(dir.wstring(), ctx, r);
        CorrelateAndFinalize(ctx, r);
        fails += Check(r.verdict == Verdict::Clean, "ImmediatelyFast-style render mod + nested Reflect Unsafe must be Clean");
    }

    // 3. Single sensitive mixin alone -> Suspicious (NOT Detected)
    {
        fs::path dir = tmp / L"single_signal";
        auto fmj = StrBytes(R"({"schemaVersion":1,"id":"custommod","name":"CustomMod","authors":["Dev"],"contact":{"homepage":"https://example.org"},"mixins":["custom.mixins.json"]})");
        auto mx = StrBytes(R"({"package":"com.example.custommod.mixin","client":["MixinClientPlayerInteractionManager"]})");
        auto cls = BuildClassBytes("com/example/custommod/CustomMod", { "hello_world" });
        auto jar = BuildStoreZip({
            { "fabric.mod.json", fmj },
            { "custom.mixins.json", mx },
            { "com/example/customhud/CustomHud.class", cls }
        });
        WriteBytes(dir / L"customhud.jar", jar);

        ScanContext ctx;
        ctx.scan_start_utc_sec = GetCurrentUnixSeconds();
        ctx.active_cutoff_utc_sec = ctx.scan_start_utc_sec - 86400ULL;
        ScanReport r;
        ScanJarDirectory(dir.wstring(), ctx, r);
        CorrelateAndFinalize(ctx, r);
        fails += Check(r.verdict == Verdict::Suspicious, "Single sensitive mixin alone must be Suspicious, not Detected");
    }

    // 4. Combined signals: combat mixin + single-letter obfuscated classes -> Detected
    {
        fs::path dir = tmp / L"combined_cheat";
        auto fmj = StrBytes(R"({"schemaVersion":1,"id":"fpsboost","name":"FPSBoost","mixins":["a.mixins.json"]})");
        auto mx = StrBytes(R"({"package":"a.b","client":["MixinClientPlayerInteractionManager"]})");
        auto jar = BuildStoreZip({
            { "fabric.mod.json", fmj },
            { "a.mixins.json", mx },
            { "a/b/c.class", BuildClassBytes("a/b/c", { "attackEntity" }) },
            { "a/b/d.class", BuildClassBytes("a/b/d", { "sendPacket" }) },
            { "a/b/e.class", BuildClassBytes("a/b/e", { "getBoundingBox" }) },
            { "a/b/f.class", BuildClassBytes("a/b/f", { "timer" }) },
            { "a/b/g.class", BuildClassBytes("a/b/g", { "clickMouse" }) },
            { "a/b/h.class", BuildClassBytes("a/b/h", { "lerpMotion" }) }
        });
        WriteBytes(dir / L"x9k2m8p1q.jar", jar);

        ScanContext ctx;
        ctx.scan_start_utc_sec = GetCurrentUnixSeconds();
        ctx.active_cutoff_utc_sec = ctx.scan_start_utc_sec - 86400ULL;
        ScanReport r;
        ScanJarDirectory(dir.wstring(), ctx, r);
        CorrelateAndFinalize(ctx, r);
        fails += Check(r.verdict == Verdict::Detected, "Combined combat mixin + obfuscated single-letter classes must be Detected");
    }

    // 5. Official Fabric mod (fabric-rendering-indigo-v1) & .fabric/processedMods cache -> Clean
    {
        fs::path dir = tmp / L"official_fabric";
        auto fmj = StrBytes("{\"schemaVersion\":1,\"id\":\"fabric-rendering-indigo-v1\",\"name\":\"Fabric Rendering (Indigo)\",\"authors\":[\"FabricMC\"],\"mixins\":[\"fabric-rendering-indigo.mixins.json\"]}");
        auto mx = StrBytes(R"({"package":"net.fabricmc.fabric.mixin.client.indigo.renderer","client":["MixinBlockRenderManager","MixinWorldRenderer"]})");
        auto cls = BuildClassBytes("net/fabricmc/fabric/impl/client/indigo/Indigo", {
            "(Lnet/minecraft/class_1920;Lnet/minecraft/class_2680;Lnet/minecraft/class_2338;)V"
        });
        auto jar = BuildStoreZip({
            { "fabric.mod.json", fmj },
            { "fabric-rendering-indigo.mixins.json", mx },
            { "net/fabricmc/fabric/impl/client/indigo/Indigo.class", cls }
        });
        WriteBytes(dir / L"fabric-rendering-indigo-v1.jar", jar);
        // Also place a file inside .fabric/processedMods which must be skipped
        WriteBytes(dir / L".fabric" / L"processedMods" / L"random99abc.jar", jar);

        ScanContext ctx;
        ctx.scan_start_utc_sec = GetCurrentUnixSeconds();
        ctx.active_cutoff_utc_sec = ctx.scan_start_utc_sec - 86400ULL;
        ScanReport r;
        ScanJarDirectory(dir.wstring(), ctx, r);
        CorrelateAndFinalize(ctx, r);
        fails += Check(r.verdict == Verdict::Clean, "Official Fabric Rendering Indigo mod must be Clean");
    }

    // 6. Disguised Cracked Grim mod -> Detected with "Grim" in finding name
    {
        fs::path dir = tmp / L"grim_test";
        auto jar = BuildStoreZip({
            { "ops/ec/kekma/Main.class", BuildClassBytes("ops/ec/kekma/Main", { "abc/def/event/impl" }) }
        });
        WriteBytes(dir / L"legit_fps.jar", jar);

        ScanContext ctx;
        ctx.scan_start_utc_sec = GetCurrentUnixSeconds();
        ctx.active_cutoff_utc_sec = ctx.scan_start_utc_sec - 86400ULL;
        ScanReport r;
        ScanJarDirectory(dir.wstring(), ctx, r);
        CorrelateAndFinalize(ctx, r);
        bool saw_grim = false;
        for (const auto& f : r.findings) {
            if (f.severity == Severity::Detected && f.name.find("Grim") != std::string::npos) saw_grim = true;
        }
        fails += Check(r.verdict == Verdict::Detected && saw_grim, "Cracked Grim must report Detected with 'Grim' in name");
    }

    // 7. Live false-positive regressions: fabric-api, entityculling, c2me, voicechat -> Clean
    {
        fs::path dir = tmp / L"live_fp_regressions";

        // fabric-api with MultiPlayerGameModeMixin
        WriteBytes(dir / L"fabric-api-0.141.6.jar", BuildStoreZip({
            { "fabric.mod.json", StrBytes("{\"schemaVersion\":1,\"id\":\"fabric-api\",\"name\":\"Fabric API\",\"mixins\":[\"fabric-events.mixins.json\"]}") },
            { "fabric-events.mixins.json", StrBytes("{\"package\":\"net.fabricmc.fabric.mixin.event.interaction.client\",\"client\":[\"MultiPlayerGameModeMixin\"]}") },
            { "net/fabricmc/fabric/impl/event/Interaction.class", BuildClassBytes("net/fabricmc/fabric/impl/event/Interaction", { "ok" }) }
        }));

        // entityculling with Sentry ModulesLoader and separate hitboxLimit / expand
        WriteBytes(dir / L"entityculling-1.11.3.jar", BuildStoreZip({
            { "fabric.mod.json", StrBytes("{\"schemaVersion\":1,\"id\":\"entityculling\",\"name\":\"EntityCulling\"}") },
            { "dev/tr7zw/lib/sentry/internal/modules/ModulesLoader.class", BuildClassBytes("dev/tr7zw/lib/sentry/internal/modules/ModulesLoader", { "hitboxLimit", "expand" }) }
        }));

        // c2me & voicechat with legitimate embedded native math/audio DLLs
        WriteBytes(dir / L"c2me-0.3.6.jar", BuildStoreZip({
            { "fabric.mod.json", StrBytes("{\"schemaVersion\":1,\"id\":\"c2me\",\"name\":\"C2ME\"}") },
            { "windows-x86_64-c2me-opts-natives-math.dll", StrBytes("MZ") }
        }));
        WriteBytes(dir / L"voicechat-2.6.22.jar", BuildStoreZip({
            { "fabric.mod.json", StrBytes("{\"schemaVersion\":1,\"id\":\"voicechat\",\"name\":\"Simple Voice Chat\"}") },
            { "natives/windows-aarch64/liblame4j.dll", StrBytes("MZ") }
        }));

        // dawn-client.jar with tracy_native.dll profiling agent
        WriteBytes(dir / L"dawn-client.jar", BuildStoreZip({
            { "fabric.mod.json", StrBytes("{\"schemaVersion\":1,\"id\":\"dawn\",\"name\":\"Dawn Client\"}") },
            { "META-INF/dawn-profiling-agent/natives/windows-x86_64/tracy_native.dll", StrBytes("MZ") }
        }));

        ScanContext ctx;
        ctx.scan_start_utc_sec = GetCurrentUnixSeconds();
        ctx.active_cutoff_utc_sec = ctx.scan_start_utc_sec - 86400ULL;
        ScanReport r;
        ScanJarDirectory(dir.wstring(), ctx, r);
        CorrelateAndFinalize(ctx, r);
        fails += Check(r.verdict == Verdict::Clean, "fabric-api, entityculling, c2me, voicechat, and dawn-client must all be Clean");
    }

    // 8. Modern 1.21.x ghost mod using Intermediary attackEntity (method_2918) + java/awt/Robot -> Detected
    {
        fs::path dir = tmp / L"modern_ghost_121";
        WriteBytes(dir / L"optifine_helper.jar", BuildStoreZip({
            { "fabric.mod.json", StrBytes("{\"schemaVersion\":1,\"id\":\"optifinehelper\",\"name\":\"OptiHelper\",\"mixins\":[\"opti.mixins.json\"]}") },
            { "opti.mixins.json", StrBytes("{\"package\":\"com.example.opti.mixin\",\"client\":[\"MixinPlayer\"]}") },
            { "com/example/opti/mixin/MixinPlayer.class", BuildClassBytes("com/example/opti/mixin/MixinPlayer", { "net/minecraft/class_746/method_2918" }) },
            { "com/example/opti/Clicker.class", BuildClassBytes("com/example/opti/Clicker", { "java/awt/Robot", "mousePress" }) }
        }));

        ScanContext ctx;
        ctx.scan_start_utc_sec = GetCurrentUnixSeconds();
        ctx.active_cutoff_utc_sec = ctx.scan_start_utc_sec - 86400ULL;
        ScanReport r;
        ScanJarDirectory(dir.wstring(), ctx, r);
        CorrelateAndFinalize(ctx, r);
        fails += Check(r.verdict == Verdict::Detected, "Modern 1.21.x mod with method_2918 mixin + java/awt/Robot must be Detected");
    }

    // 9. Synthetic Doomsday mapped agent JAR -> Detected via l.pngUT + Agent-Class + net/java/*
    {
        fs::path dir = tmp / L"doomsday_mapped";
        fs::path dd_jar = dir / L"b89gpb7d3go.jar";
        WriteBytes(dd_jar, BuildStoreZip({
            { "META-INF/MANIFEST.MF", StrBytes("Manifest-Version: 1.0\r\nAgent-Class: net.java.a\r\nCan-Retransform-Classes: true\r\n") },
            { "l.pngUT", StrBytes("PNG") },
            { "net/java/a.class", BuildClassBytes("net/java/a", { "doomsdayclient.com" }) },
            { "net/java/d.class", BuildClassBytes("net/java/d", { "AttackEntity" }) }
        }));

        // Also test clean fabric-installer-1.0.1.jar alongside to ensure benign installers stay Clean
        fs::path clean_inst = dir / L"fabric-installer-1.0.1.jar";
        WriteBytes(clean_inst, BuildStoreZip({
            { "META-INF/MANIFEST.MF", StrBytes("Manifest-Version: 1.0\r\nMain-Class: net.fabricmc.installer.Main\r\n") },
            { "net/fabricmc/installer/Main.class", BuildClassBytes("net/fabricmc/installer/Main", { "Fabric Installer" }) }
        }));

        ScanContext ctx;
        ctx.scan_start_utc_sec = GetCurrentUnixSeconds();
        ctx.active_cutoff_utc_sec = ctx.scan_start_utc_sec - 86400ULL;

        ScanReport r_clean;
        bool clean_flagged = AnalyzeExternalMappedJar(clean_inst.wstring(), ctx, 0, r_clean);
        CorrelateAndFinalize(ctx, r_clean);
        fails += Check(!clean_flagged && r_clean.verdict == Verdict::Clean, "Clean fabric-installer JAR must remain Clean");

        ScanReport r_dd;
        bool dd_flagged = AnalyzeExternalMappedJar(dd_jar.wstring(), ctx, 0, r_dd);
        CorrelateAndFinalize(ctx, r_dd);
        fails += Check(dd_flagged && r_dd.verdict == Verdict::Detected, "Synthetic Doomsday mapped agent JAR must be Detected");
    }

    // 10. Grim 5.0 & Disguised Lithium/FPSReducer cheats -> Detected; weak solo tokens -> Clean
    {
        fs::path dir = tmp / L"grim5_and_disguised";
        WriteBytes(dir / L"grim5.jar", BuildStoreZip({
            { "ops/ec/base/aopthngt/Main.class", BuildClassBytes("ops/ec/base/aopthngt/Main", { "McLPXEl", "F5h0HM3", "PPPPQPTPUUUUUUUUUUUUUUUU" }) }
        }));
        WriteBytes(dir / L"lithium_fake.jar", BuildStoreZip({
            { "me/jellysquid/mods/lithium/mixin/KeyBindingAccessor.class", BuildClassBytes("me/jellysquid/mods/lithium/mixin/KeyBindingAccessor", { "ok" }) }
        }));
        WriteBytes(dir / L"fps_fake.jar", BuildStoreZip({
            { "bre2el/fpsreducer/feature/module/Module.class", BuildClassBytes("bre2el/fpsreducer/feature/module/Module", { "ok" }) }
        }));
        WriteBytes(dir / L"benign_weak.jar", BuildStoreZip({
            { "com/example/hud/CooldownHud.class", BuildClassBytes("com/example/hud/CooldownHud", { "hit_cooldown", "gav5", "ixjE" }) }
        }));

        ScanContext ctx;
        ctx.scan_start_utc_sec = GetCurrentUnixSeconds();
        ctx.active_cutoff_utc_sec = ctx.scan_start_utc_sec - 86400ULL;
        ScanReport r_grim;
        AnalyzeExternalMappedJar((dir / L"grim5.jar").wstring(), ctx, 0, r_grim);
        CorrelateAndFinalize(ctx, r_grim);
        fails += Check(r_grim.verdict == Verdict::Detected, "Grim 5.0 JAR must be Detected");

        ScanReport r_lit;
        AnalyzeExternalMappedJar((dir / L"lithium_fake.jar").wstring(), ctx, 0, r_lit);
        CorrelateAndFinalize(ctx, r_lit);
        fails += Check(r_lit.verdict == Verdict::Detected, "Disguised Lithium KeyBindingAccessor must be Detected");

        ScanReport r_fps;
        AnalyzeExternalMappedJar((dir / L"fps_fake.jar").wstring(), ctx, 0, r_fps);
        CorrelateAndFinalize(ctx, r_fps);
        fails += Check(r_fps.verdict == Verdict::Detected, "Disguised FPSReducer feature/module must be Detected");

        ScanReport r_weak;
        AnalyzeExternalMappedJar((dir / L"benign_weak.jar").wstring(), ctx, 0, r_weak);
        CorrelateAndFinalize(ctx, r_weak);
        fails += Check(r_weak.verdict == Verdict::Clean, "Weak tokens gav5 / ixjE / hit_cooldown alone must stay Clean");
    }

    // 11. Internally tampered JAR (12 older .class entries + 1 newly injected .class) -> Suspicious tamper
    {
        fs::path dir = tmp / L"tampered_jar";
        // DOS date helper: ((year - 1980) << 9) | (month << 5) | day
        const uint16_t d_old = static_cast<uint16_t>(((2024 - 1980) << 9) | (5 << 5) | 1);
        const uint16_t d_new = static_cast<uint16_t>(((2026 - 1980) << 9) | (11 << 5) | 29);
        std::vector<std::tuple<std::string, std::vector<uint8_t>, uint16_t>> entries;
        for (int i = 0; i < 12; ++i) {
            std::string cn = "com/example/clean/C" + std::to_string(i);
            entries.emplace_back(cn + ".class", BuildClassBytes(cn, { "clean" }), d_old);
        }
        entries.emplace_back("com/example/clean/Injected.class", BuildClassBytes("com/example/clean/Injected", { "clean" }), d_new);
        WriteBytes(dir / L"legit_tampered.jar", BuildStoreZipDated(entries));

        ScanContext ctx;
        ctx.scan_start_utc_sec = GetCurrentUnixSeconds();
        ctx.active_cutoff_utc_sec = ctx.scan_start_utc_sec - 86400ULL;
        ScanReport r;
        ScanJarDirectory(dir.wstring(), ctx, r);
        CorrelateAndFinalize(ctx, r);
        bool saw_tamper = false;
        for (const auto& f : r.findings) {
            if (f.signature_id == "mod_internal_timestamp_tamper") saw_tamper = true;
        }
        fails += Check(r.verdict == Verdict::Suspicious && saw_tamper, "JAR with surgical newer internal entry must flag mod_internal_timestamp_tamper");
    }

    // 12. Live FP regressions: entityculling (method_15363), krypton-0.2.10, dawn-client, dynamiccrosshair, Speed.class -> Clean
    {
        fs::path dir = tmp / L"live_fp_clean_mods";
        WriteBytes(dir / L"entityculling-fabric-1.11.3-mc1.21.11.jar", BuildStoreZip({
            { "fabric.mod.json", StrBytes("{\"schemaVersion\":1,\"id\":\"entityculling\",\"name\":\"EntityCulling\"}") },
            { "dev/tr7zw/entityculling/mixin/ClientWorldMixin.class", BuildClassBytes("dev/tr7zw/entityculling/mixin/ClientWorldMixin", { "method_15363" }) }
        }));
        WriteBytes(dir / L"krypton-0.2.10.jar", BuildStoreZip({
            { "fabric.mod.json", StrBytes("{\"schemaVersion\":1,\"id\":\"krypton\",\"name\":\"Krypton\"}") },
            { "me/steinborn/krypton/mixin/NetworkHandler.class", BuildClassBytes("me/steinborn/krypton/mixin/NetworkHandler", { "compression" }) }
        }));
        WriteBytes(dir / L"dawn-client.jar", BuildStoreZip({
            { "fabric.mod.json", StrBytes("{\"schemaVersion\":1,\"id\":\"dawn\",\"name\":\"Dawn Client\"}") },
            { "net/digitalingot/feather/mixin/client/ij.class", BuildClassBytes("net/digitalingot/feather/mixin/client/ij", { "method_1536" }) }
        }));
        WriteBytes(dir / L"dynamiccrosshair-9.11+1.21.11-fabric.jar", BuildStoreZip({
            { "fabric.mod.json", StrBytes("{\"schemaVersion\":1,\"id\":\"dynamiccrosshair\",\"name\":\"Dynamic Crosshair\"}") },
            { "mod/crend/libbamboo/mixin/MinecraftClientMixin.class", BuildClassBytes("mod/crend/libbamboo/mixin/MinecraftClientMixin", { "method_1536()Z" }) }
        }));
        WriteBytes(dir / L"checkerframework-units.jar", BuildStoreZip({
            { "fabric.mod.json", StrBytes("{\"schemaVersion\":1,\"id\":\"checker\",\"name\":\"Checker\"}") },
            { "org/checkerframework/checker/units/qual/Speed.class", BuildClassBytes("org/checkerframework/checker/units/qual/Speed", { "ok" }) }
        }));

        ScanContext ctx;
        ctx.scan_start_utc_sec = GetCurrentUnixSeconds();
        ctx.active_cutoff_utc_sec = ctx.scan_start_utc_sec - 86400ULL;
        ScanReport r;
        ScanJarDirectory(dir.wstring(), ctx, r);
        CorrelateAndFinalize(ctx, r);
        fails += Check(r.verdict == Verdict::Clean, "entityculling (method_15363), krypton, dawn, dynamiccrosshair, and checker Speed must all be Clean");
    }

    // 13. Default JNIC Native Protector JAR -> Detected
    {
        fs::path dir = tmp / L"jnic_default";
        WriteBytes(dir / L"optmod-1.0.jar", BuildStoreZip({
            { "fabric.mod.json", StrBytes("{\"schemaVersion\":1,\"id\":\"optmod\",\"name\":\"OptMod\"}") },
            { "dev/jnic/JNICLoader.class", BuildClassWithNativeMethods("dev/jnic/JNICLoader", { "jnic.dev" }, { "$jnicClinit" }) },
            { "dev/jnic/lib/win64.dll", BuildFakeJniPe({ "JNI_OnLoad", "RegisterNatives" }) }
        }));

        ScanContext ctx;
        ctx.scan_start_utc_sec = GetCurrentUnixSeconds();
        ctx.active_cutoff_utc_sec = ctx.scan_start_utc_sec - 86400ULL;
        ScanReport r;
        ScanJarDirectory(dir.wstring(), ctx, r);
        CorrelateAndFinalize(ctx, r);
        fails += Check(r.verdict == Verdict::Detected, "Default JNIC protected JAR must be Detected");
    }

    // 14. Custom-Package / Renamed JNIC JAR (zero 'jnic' strings anywhere) -> Detected
    {
        fs::path dir = tmp / L"jnic_renamed";
        WriteBytes(dir / L"customopt-2.1.jar", BuildStoreZip({
            { "fabric.mod.json", StrBytes("{\"schemaVersion\":1,\"id\":\"customopt\",\"name\":\"CustomOpt\"}") },
            { "assets/opt/data.dat", BuildFakeJniPe({ "JNI_OnLoad", "RegisterNatives" }) },
            { "com/opt/Engine.class", BuildClassWithNativeMethods("com/opt/Engine", { "init" }, { "n1", "n2", "n3", "n4" }) }
        }));

        ScanContext ctx;
        ctx.scan_start_utc_sec = GetCurrentUnixSeconds();
        ctx.active_cutoff_utc_sec = ctx.scan_start_utc_sec - 86400ULL;
        ScanReport r;
        ScanJarDirectory(dir.wstring(), ctx, r);
        CorrelateAndFinalize(ctx, r);
        bool saw_structural = false;
        for (const auto& f : r.findings) {
            if (f.signature_id == "mod_jnic_structural") saw_structural = true;
        }
        fails += Check(r.verdict == Verdict::Detected && saw_structural,
            "Custom/renamed JNIC JAR with disguised PE + ACC_NATIVE methods must be Detected");
    }

    // 15. Known real cheat clients (Grim 5.0, Wurst, Meteor, Asteria, Lattia, Prestige) -> Detected
    {
        std::vector<std::pair<std::string, std::string>> cases = {
            { "grim5.jar", "ops/ec/base/aopthngt/Main" },
            { "wurst.jar", "net/wurstclient/util/RotationUtils" },
            { "meteor.jar", "meteordevelopment/orbit/EventBus" },
            { "asteria.jar", "net/caffeinemc/phosphor/gui/Asteria" },
            { "lattia.jar", "com/lattia/mod/CoolUtility" },
            { "prestige.jar", "dev/zprestige/prestige/Client" }
        };
        for (const auto& [fn, cls_name] : cases) {
            fs::path dir = tmp / Utf8ToWide("cheat_" + fn);
            WriteBytes(dir / Utf8ToWide(fn), BuildStoreZip({
                { "fabric.mod.json", StrBytes("{\"schemaVersion\":1,\"id\":\"fpsboost\",\"name\":\"FPS Boost\"}") },
                { cls_name + ".class", BuildClassBytes(cls_name, { cls_name }) }
            }));
            ScanContext ctx;
            ctx.scan_start_utc_sec = GetCurrentUnixSeconds();
            ctx.active_cutoff_utc_sec = ctx.scan_start_utc_sec - 86400ULL;
            ScanReport r;
            ScanJarDirectory(dir.wstring(), ctx, r);
            CorrelateAndFinalize(ctx, r);
            fails += Check(r.verdict == Verdict::Detected, ("Known cheat pattern must Detect: " + fn).c_str());
        }
    }

    // 16. Legit mods + clean native libs (lwjgl/tracy, sodiumextra, mousetweaks, argon2-jvm, module/impl) -> Clean
    {
        fs::path dir = tmp / L"clean_fp_hardening";
        WriteBytes(dir / L"mousetweaks-clean.jar", BuildStoreZip({
            { "fabric.mod.json", StrBytes("{\"schemaVersion\":1,\"id\":\"mousetweaks\",\"name\":\"MouseTweaks\"}") },
            { "me/yalter/mousetweaks/mixins/KeyboardMixin.class", BuildClassBytes("me/yalter/mousetweaks/mixins/KeyboardMixin", { "ok" }) }
        }));
        WriteBytes(dir / L"sodiumextra-clean.jar", BuildStoreZip({
            { "fabric.mod.json", StrBytes("{\"schemaVersion\":1,\"id\":\"sodiumextra\",\"name\":\"Sodium Extra\"}") },
            { "me/flashyreese/sodiumextra/sodiumextra.class", BuildClassBytes("me/flashyreese/sodiumextra/sodiumextra", { "settings" }) }
        }));
        WriteBytes(dir / L"clean-natives-mod.jar", BuildStoreZip({
            { "fabric.mod.json", StrBytes("{\"schemaVersion\":1,\"id\":\"cleanlib\",\"name\":\"CleanLib\"}") },
            { "natives/lwjgl-natives.dll", BuildFakeJniPe({ "JNI_OnLoad", "RegisterNatives" }) },
            { "de/mkammerer/argon2/Argon2.class", BuildClassWithNativeMethods("de/mkammerer/argon2/Argon2", { "hash" }, { "hashNative" }) },
            { "com/example/app/module/impl/Helper.class", BuildClassBytes("com/example/app/module/impl/Helper", { "ok" }) }
        }));

        ScanContext ctx;
        ctx.scan_start_utc_sec = GetCurrentUnixSeconds();
        ctx.active_cutoff_utc_sec = ctx.scan_start_utc_sec - 86400ULL;
        ScanReport r;
        ScanJarDirectory(dir.wstring(), ctx, r);
        CorrelateAndFinalize(ctx, r);
        fails += Check(r.verdict == Verdict::Clean, "Legit native/mousetweaks/sodiumextra/argon2/module_impl mods must stay Clean");
    }

    // 17. Legit Dawn Client (dawn.gg / Feather) -> Clean; Tampered Dawn Client -> Detected / Suspicious
    {
        fs::path dir_clean = tmp / L"dawn_legit";
        std::vector<std::pair<std::string, std::vector<uint8_t>>> dawn_files = {
            { "fabric.mod.json", StrBytes("{\"schemaVersion\":1,\"id\":\"dawn\",\"name\":\"Dawn Client\"}") },
            { "natives/tracy_native.dll", BuildFakeJniPe({ "JNI_OnLoad", "RegisterNatives" }) },
            { "net/digitalingot/feather/mixin/client/ij.class", BuildClassBytes("net/digitalingot/feather/mixin/client/ij", { "method_1536" }) }
        };
        for (int i = 0; i < 12; ++i) {
            std::string cn = "net/digitalingot/feather/a/" + std::string(1, static_cast<char>('a' + i));
            dawn_files.emplace_back(cn + ".class", BuildClassBytes(cn, { "dawn.gg" }));
        }
        WriteBytes(dir_clean / L"dawn-client.jar", BuildStoreZip(dawn_files));

        ScanContext ctx;
        ctx.scan_start_utc_sec = GetCurrentUnixSeconds();
        ctx.active_cutoff_utc_sec = ctx.scan_start_utc_sec - 86400ULL;
        ScanReport rc;
        ScanJarDirectory(dir_clean.wstring(), ctx, rc);
        CorrelateAndFinalize(ctx, rc);
        fails += Check(rc.verdict == Verdict::Clean, "Legit obfuscated Dawn Client JAR must stay Clean");

        // Backdoored Dawn JAR containing embedded foreign cheat class -> Detected
        fs::path dir_cheat = tmp / L"dawn_backdoored";
        auto cheat_files = dawn_files;
        cheat_files.emplace_back("ops/ec/base/aopthngt/Payload.class", BuildClassBytes("ops/ec/base/aopthngt/Payload", { "ops/ec/base/aopthngt/" }));
        WriteBytes(dir_cheat / L"dawn-client.jar", BuildStoreZip(cheat_files));
        ScanReport rcheat;
        ScanJarDirectory(dir_cheat.wstring(), ctx, rcheat);
        CorrelateAndFinalize(ctx, rcheat);
        fails += Check(rcheat.verdict == Verdict::Detected, "Dawn Client tampered with embedded cheat payload must be Detected");

        // Surgically tampered Dawn JAR (newer entry timestamp inside ZIP) -> Suspicious
        fs::path dir_tamper = tmp / L"dawn_tampered";
        uint16_t d_old = ((2025 - 1980) << 9) | (6 << 5) | 1;
        uint16_t d_new = ((2026 - 1980) << 9) | (6 << 5) | 20;
        std::vector<std::tuple<std::string, std::vector<uint8_t>, uint16_t>> dated_dawn;
        for (const auto& [fn, bytes] : dawn_files) {
            dated_dawn.emplace_back(fn, bytes, d_old);
        }
        dated_dawn.emplace_back("com/extra/InjectedHelper.class", BuildClassBytes("com/extra/InjectedHelper", { "ok" }), d_new);
        WriteBytes(dir_tamper / L"dawn-client.jar", BuildStoreZipDated(dated_dawn));
        ScanReport rtamper;
        ScanJarDirectory(dir_tamper.wstring(), ctx, rtamper);
        CorrelateAndFinalize(ctx, rtamper);
        bool saw_dawn_tamper = false;
        for (const auto& f : rtamper.findings) {
            if (f.signature_id == "mod_internal_timestamp_tamper") saw_dawn_tamper = true;
        }
        fails += Check(rtamper.verdict == Verdict::Suspicious && saw_dawn_tamper,
            "Surgically tampered Dawn Client JAR must flag mod_internal_timestamp_tamper");
    }

    // 18. Extended client signature suite + negative test on clean Sk1er KeystrokesMod
    {
        std::vector<std::pair<std::string, std::string>> ext_cheats = {
            { "liquidbounce.jar", "net/ccbluex/liquidbounce/LiquidBounce" },
            { "rusherhack.jar", "org/rusherhack/client/RusherHackMod" },
            { "rise.jar", "com/alan/clients/Rise" },
            { "raven.jar", "keystrokesmod/client/module/modules/combat/Reach" },
            { "taunahi.jar", "com/taunahi/Main" },
            { "phobos.jar", "me/earth/phobos/Phobos" }
        };
        for (const auto& [fn, cls_name] : ext_cheats) {
            fs::path dir = tmp / Utf8ToWide("ext_" + fn);
            WriteBytes(dir / Utf8ToWide(fn), BuildStoreZip({
                { "fabric.mod.json", StrBytes("{\"schemaVersion\":1,\"id\":\"client_test\",\"name\":\"Client Test\"}") },
                { cls_name + ".class", BuildClassBytes(cls_name, { cls_name }) }
            }));
            ScanContext ctx;
            ctx.scan_start_utc_sec = GetCurrentUnixSeconds();
            ctx.active_cutoff_utc_sec = ctx.scan_start_utc_sec - 86400ULL;
            ScanReport r;
            ScanJarDirectory(dir.wstring(), ctx, r);
            CorrelateAndFinalize(ctx, r);
            fails += Check(r.verdict == Verdict::Detected, ("Extended client must Detect: " + fn).c_str());
        }

        // Clean Sk1er KeystrokesMod must NOT flag as Raven
        fs::path clean_ks = tmp / L"clean_keystrokes";
        WriteBytes(clean_ks / L"KeystrokesMod.jar", BuildStoreZip({
            { "fabric.mod.json", StrBytes("{\"schemaVersion\":1,\"id\":\"keystrokesmod\",\"name\":\"KeystrokesMod\"}") },
            { "keystrokesmod/client/gui/KeystrokesGui.class", BuildClassBytes("keystrokesmod/client/gui/KeystrokesGui", { "cps" }) }
        }));
        ScanContext ctx;
        ctx.scan_start_utc_sec = GetCurrentUnixSeconds();
        ctx.active_cutoff_utc_sec = ctx.scan_start_utc_sec - 86400ULL;
        ScanReport rk;
        ScanJarDirectory(clean_ks.wstring(), ctx, rk);
        CorrelateAndFinalize(ctx, rk);
        fails += Check(rk.verdict == Verdict::Clean, "Clean Sk1er KeystrokesMod must stay Clean");
    }

    // 19. Generic Clicker (JNativeHook) JAR detection
    {
        fs::path jnh_dir = tmp / L"jnh_clicker";
        WriteBytes(jnh_dir / L"AutoClick.jar", BuildStoreZip({
            { "fabric.mod.json", StrBytes("{\"schemaVersion\":1,\"id\":\"autoclick\",\"name\":\"AutoClick\"}") },
            { "com/github/kwhat/jnativehook/GlobalScreen.class", BuildClassBytes("com/github/kwhat/jnativehook/GlobalScreen", { "org/jnativehook/GlobalScreen" }) }
        }));
        ScanContext ctx;
        ctx.scan_start_utc_sec = GetCurrentUnixSeconds();
        ctx.active_cutoff_utc_sec = ctx.scan_start_utc_sec - 86400ULL;
        ScanReport rj;
        ScanJarDirectory(jnh_dir.wstring(), ctx, rj);
        CorrelateAndFinalize(ctx, rj);
        bool saw_jnh = false;
        for (const auto& f : rj.findings) {
            if (f.signature_id == "generic_clicker_jnativehook") saw_jnh = true;
        }
        fails += Check(rj.verdict == Verdict::Detected && saw_jnh, "JNativeHook clicker JAR must flag generic_clicker_jnativehook");
    }

    fs::remove_all(tmp, ec);
    if (fails == 0) std::cout << "PASS: test_mod_analyzer\n";
    return fails;
}
