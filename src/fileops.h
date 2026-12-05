// fileops.h - whole-file read/write + recursive directory listing.
// All paths in this API are UTF-8 std::string, regardless of platform.
// On Windows this is transparently converted to/from UTF-16 so non-ASCII
// paths work correctly; on Linux/macOS it is used as-is (matches the
// standard UTF-8 filesystem convention there).
#pragma once
#include "sep_crypto.h"
#include <string>
#include <vector>

namespace sep::fs {

Bytes readWholeFile(const std::string& utf8Path);
void writeWholeFile(const std::string& utf8Path, const Bytes& data); // creates parent dirs

bool pathExists(const std::string& utf8Path);
bool isDirectory(const std::string& utf8Path);
bool isRegularFile(const std::string& utf8Path);
uint64_t fileSize(const std::string& utf8Path);

// Joins with '/' (accepted by Windows file APIs too), collapsing a trailing
// slash on `dir` if present.
std::string joinPath(const std::string& dir, const std::string& child);

// Just the final path component, e.g. "a/b/c.txt" -> "c.txt".
std::string fileNameOnly(const std::string& utf8Path);
// Everything except the final path component, e.g. "a/b/c.txt" -> "a/b". Empty if none.
std::string dirNameOnly(const std::string& utf8Path);

struct FileEntry {
    std::string relativePath; // '/'-separated, relative to the root that was walked
};

// Recursively lists every regular file under `utf8DirPath` (not the directory
// entries themselves), returning paths relative to utf8DirPath.
std::vector<FileEntry> listFilesRecursive(const std::string& utf8DirPath);

// If `desiredPath` doesn't exist, returns it unchanged. Otherwise appends
// " (1)", " (2)", ... before the extension until a free path is found.
// Used to avoid ever silently overwriting a file that already exists.
std::string uniqueOutputPath(const std::string& desiredPath);

} // namespace sep::fs
