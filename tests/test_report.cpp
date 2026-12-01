#include "star/html_report.hpp"
#include <iostream>
#include <string>

using namespace star;

namespace {

int Check(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "FAIL [Report]: " << msg << "\n";
        return 1;
    }
    return 0;
}

} // namespace

int RunReportTests() {
    int fails = 0;

    ScanReport r;
    r.context.username_lower = "steve";
    r.notes.push_back("ModAnalyzer: no 'mods' folder found for Steve (gameDir: C:\\Users\\Steve\\mc).");
    r.notes.push_back("Environment: ignored 21 Java process(es) that are dedicated servers.");

    std::string html = GenerateHtmlReport(r);
    fails += Check(html.find("tab-diag") != std::string::npos, "diagnostics tab must be rendered");
    fails += Check(html.find("ModAnalyzer: no &#39;mods&#39; folder") != std::string::npos ||
                 html.find("ModAnalyzer: no 'mods' folder") != std::string::npos,
                 "mods-folder diagnostic note must be visible in the report");
    fails += Check(html.find("ignored 21 Java process") != std::string::npos,
                 "ignored-java diagnostic note must be visible in the report");
    fails += Check(html.find("Users\\<redacted>") != std::string::npos ||
                 html.find("Users\\&lt;redacted&gt;") != std::string::npos,
                 "username must be redacted in diagnostic notes");

    if (fails == 0) std::cout << "PASS: test_report\n";
    return fails;
}
