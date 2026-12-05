// gui_core.h - toolkit-independent "run this batch" logic for the Linux (GTK)
// and macOS (Cocoa) front-ends. The Windows GUI predates this and has its own copy.
#pragma once
#include "strategy.h"
#include <functional>
#include <string>
#include <vector>

namespace sep::guicore {

struct JobResult {
    int ok = 0;
    int failed = 0;
    std::string lastError;
};

// Encrypts or decrypts each file. Output goes to `outDir`, or next to the source when empty.
// `progress(done, total)` is called after every file (from the calling thread).
JobResult runJob(const std::vector<std::string>& files, bool decrypt, Strategy s, const Credentials& c,
                 const std::string& outDir, const std::function<void(int, int)>& progress);

// Expands a folder into its files; a plain file is returned as-is.
std::vector<std::string> expandPath(const std::string& path);

std::string humanSize(uint64_t bytes);

} // namespace sep::guicore
