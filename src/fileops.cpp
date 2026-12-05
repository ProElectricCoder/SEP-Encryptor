#include "fileops.h"
#include <filesystem>
#include <fstream>
#include <system_error>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

namespace fs_std = std::filesystem;

namespace sep::fs {

#ifdef _WIN32
static std::wstring utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int wlen = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<size_t>(wlen), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), wlen);
    return w;
}
static std::string wideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), len, nullptr, nullptr);
    return s;
}
static fs_std::path toNativePath(const std::string& utf8) { return fs_std::path(utf8ToWide(utf8)); }
static std::string fromNativePath(const fs_std::path& p) { return wideToUtf8(p.wstring()); }
#else
static fs_std::path toNativePath(const std::string& utf8) { return fs_std::path(utf8); }
static std::string fromNativePath(const fs_std::path& p) { return p.string(); }
#endif

Bytes readWholeFile(const std::string& utf8Path) {
    fs_std::path p = toNativePath(utf8Path);
    std::ifstream f(p, std::ios::binary);
    if (!f) throw SepError("Cannot open file for reading: " + utf8Path);
    f.seekg(0, std::ios::end);
    auto size = f.tellg();
    if (size < 0) throw SepError("Cannot determine size of: " + utf8Path);
    f.seekg(0, std::ios::beg);
    Bytes out(static_cast<size_t>(size));
    if (!out.empty() && !f.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(out.size())))
        throw SepError("Failed reading file: " + utf8Path);
    return out;
}

void writeWholeFile(const std::string& utf8Path, const Bytes& data) {
    fs_std::path p = toNativePath(utf8Path);
    std::error_code ec;
    if (p.has_parent_path()) {
        fs_std::create_directories(p.parent_path(), ec); // ignore "already exists"
    }
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    if (!f) throw SepError("Cannot open file for writing: " + utf8Path);
    if (!data.empty()) f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    if (!f) throw SepError("Failed writing file: " + utf8Path);
}

bool pathExists(const std::string& utf8Path) {
    std::error_code ec;
    return fs_std::exists(toNativePath(utf8Path), ec);
}
bool isDirectory(const std::string& utf8Path) {
    std::error_code ec;
    return fs_std::is_directory(toNativePath(utf8Path), ec);
}
bool isRegularFile(const std::string& utf8Path) {
    std::error_code ec;
    return fs_std::is_regular_file(toNativePath(utf8Path), ec);
}
uint64_t fileSize(const std::string& utf8Path) {
    std::error_code ec;
    auto sz = fs_std::file_size(toNativePath(utf8Path), ec);
    return ec ? 0 : static_cast<uint64_t>(sz);
}

std::string joinPath(const std::string& dir, const std::string& child) {
    if (dir.empty()) return child;
    std::string d = dir;
    while (!d.empty() && (d.back() == '/' || d.back() == '\\')) d.pop_back();
    return d + "/" + child;
}

std::string fileNameOnly(const std::string& utf8Path) {
    return fromNativePath(toNativePath(utf8Path).filename());
}
std::string dirNameOnly(const std::string& utf8Path) {
    fs_std::path p = toNativePath(utf8Path);
    fs_std::path parent = p.parent_path();
    return fromNativePath(parent);
}

std::vector<FileEntry> listFilesRecursive(const std::string& utf8DirPath) {
    std::vector<FileEntry> out;
    fs_std::path root = toNativePath(utf8DirPath);
    std::error_code ec;
    fs_std::recursive_directory_iterator it(root, fs_std::directory_options::skip_permission_denied, ec);
    fs_std::recursive_directory_iterator end;
    for (; it != end && !ec; it.increment(ec)) {
        std::error_code fec;
        if (it->is_regular_file(fec) && !fec) {
            fs_std::path rel = fs_std::relative(it->path(), root, ec);
            if (ec) continue;
            // Normalize to '/' separators for a stable, cross-platform relative path string.
            std::string relStr = fromNativePath(rel);
            for (auto& ch : relStr) if (ch == '\\') ch = '/';
            out.push_back({ relStr });
        }
    }
    return out;
}

std::string uniqueOutputPath(const std::string& desiredPath) {
    if (!pathExists(desiredPath)) return desiredPath;
    std::string dir = dirNameOnly(desiredPath);
    std::string name = fileNameOnly(desiredPath);
    auto dot = name.find_last_of('.');
    std::string stem = (dot == std::string::npos) ? name : name.substr(0, dot);
    std::string ext = (dot == std::string::npos) ? "" : name.substr(dot);
    for (int n = 1;; n++) {
        std::string candidate = joinPath(dir, stem + " (" + std::to_string(n) + ")" + ext);
        if (!pathExists(candidate)) return candidate;
    }
}

} // namespace sep::fs
