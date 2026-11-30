#pragma once

#include "star/types.hpp"
#include <string>

namespace star {

// Generates a self-contained, offline dark-space HTML report (zero external URLs).
std::string GenerateHtmlReport(const ScanReport& report);

// Writes the HTML report to the user's Desktop and returns its path.
std::wstring SaveHtmlReportToDesktop(const ScanReport& report, std::string& out_error);

// Serializes report to JSON (used by headless --scan-dir --json-out for corpus testing).
std::string SerializeReportJson(const ScanReport& report);

} // namespace star
