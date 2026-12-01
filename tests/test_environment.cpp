#include "star/modules.hpp"
#include <iostream>
#include <string>

using namespace star;

namespace {

int Check(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "FAIL [Environment]: " << msg << "\n";
        return 1;
    }
    return 0;
}

} // namespace

int RunEnvironmentTests() {
    int fails = 0;

    // --- Genuine Minecraft clients ---
    fails += Check(IsMinecraftClientCommandLine(
        "javaw.exe -cp libraries\\client.jar net.minecraft.client.main.Main --username Steve "
        "--version 1.21.1 --gameDir C:\\Users\\x\\AppData\\Roaming\\.minecraft --assetIndex 17"),
        "vanilla client with --gameDir/--username must be detected");

    fails += Check(IsMinecraftClientCommandLine(
        "javaw.exe -Djava.library.path=C:\\Users\\x\\AppData\\Roaming\\PrismLauncher\\natives "
        "-cp ... net.fabricmc.loader.impl.launch.knot.KnotClient --username Alex --version fabric-loader-1.21.1 "
        "--gameDir C:\\Users\\x\\AppData\\Roaming\\PrismLauncher\\instances\\1.21.1\\.minecraft"),
        "Prism + Fabric client must be detected");

    fails += Check(IsMinecraftClientCommandLine(
        "javaw.exe -Djava.library.path=C:\\Users\\x\\AppData\\Roaming\\PrismLauncher\\instances\\1.21.1\\natives "
        "-cp C:\\Program Files\\PrismLauncher\\jars\\NewLaunch.jar;... org.prismlauncher.EntryPoint"),
        "Prism Launcher stdin EntryPoint without --gameDir must be detected");

    fails += Check(IsMinecraftClientCommandLine(
        "javaw.exe -Djava.library.path=C:\\MultiMC\\instances\\1.20.4\\natives "
        "-cp C:\\MultiMC\\jars\\NewLaunch.jar org.multimc.EntryPoint"),
        "MultiMC stdin EntryPoint without --gameDir must be detected");

    fails += Check(IsMinecraftClientCommandLine(
        "javaw.exe -cp ... cpw.mods.bootstraplauncher.BootstrapLauncher --launchTarget forgeclient "
        "--username Steve --gameDir C:\\mc --assetIndex legacy"),
        "Forge client bootstrap must be detected");

    // --- Dedicated servers / tools that mention minecraft ---
    fails += Check(!IsMinecraftClientCommandLine(
        "java.exe -Dminecraft.api.auth.host=https://invalid.invalid -Dminecraft.api.session.host=https://invalid.invalid "
        "-jar paper.jar"),
        "Paper server with -Dminecraft.api properties must not be a client");

    fails += Check(!IsMinecraftClientCommandLine(
        "java.exe -Dminecraft.api.env=prod -jar server.jar nogui"),
        "vanilla server with nogui must not be a client");

    fails += Check(!IsMinecraftClientCommandLine(
        "java.exe -cp ... net.fabricmc.loader.impl.launch.server.FabricServerLauncher"),
        "Fabric server launcher must not be a client");

    fails += Check(!IsMinecraftClientCommandLine(
        "java.exe -cp ... --launchTarget forgeserver"),
        "Forge server launch target must not be a client");

    fails += Check(!IsMinecraftClientCommandLine(
        "java.exe -jar C:\\Users\\x\\minecraft-server\\paper-1.21.jar --nogui"),
        "server jar in a minecraft-named folder must not be a client");

    fails += Check(!IsMinecraftClientCommandLine(
        "java.exe -Xmx4G org.gradle.launcher.daemon.bootstrap.GradleDaemon 8.10"),
        "unrelated JVM daemon must not be a client");

    if (fails == 0) std::cout << "PASS: test_environment\n";
    return fails;
}
