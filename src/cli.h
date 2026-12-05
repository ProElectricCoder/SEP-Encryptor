// cli.h
// Portable CLI core: takes UTF-8 argv (already converted from wide argv by
// main.cpp on Windows), returns a process exit code. No direct console
// manipulation lives here except through the small PasswordPrompt interface,
// so this file (and its command logic) can be built and tested on any
// platform - only main.cpp/winutil.cpp are Windows-only.
#pragma once
#include <string>
#include <vector>

namespace sep::cli {

// Runs the CLI. `argv` excludes argv[0] (the program name).
// Returns the process exit code.
int run(const std::vector<std::string>& argv);

void printUsage();

} // namespace sep::cli
