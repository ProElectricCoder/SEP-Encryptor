// platform.h - the one seam between the portable CLI logic and the console.
// Implemented by platform_win.cpp (shipped) — a Linux implementation only
// exists in the dev sandbox for testing and is not part of the Windows build.
#pragma once
#include <string>

namespace sep::platform {

// Prints `label` then reads one line from the console with input echo
// disabled (falls back to visible input if there is no attached console,
// e.g. input is piped).
std::string promptPassword(const std::string& label);

// True if stdin is an interactive console (not a pipe/redirected file).
bool stdinIsInteractiveConsole();

// Absolute path (UTF-8) of the currently running executable, used to build
// the shell-integration registry command lines.
std::string exeSelfPath();

} // namespace sep::platform
