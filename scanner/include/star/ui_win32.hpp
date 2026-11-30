#pragma once

#include "star/types.hpp"
#include <windows.h>

namespace star {

// Runs the interactive Win32 space-themed Consent -> Animated Scan -> Results Summary UI.
// Returns 0 on clean exit.
int RunWin32Ui(HINSTANCE hInstance, ScanContext& initial_ctx, bool already_elevated_consented);

} // namespace star
