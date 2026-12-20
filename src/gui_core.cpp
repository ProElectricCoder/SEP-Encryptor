#include "gui_core.h"
#include "fileops.h"
#include <cstdio>

namespace sep::guicore {

std::vector<std::string> expandPath(const std::string& path) {
    std::vector<std::string> out;
    if (fs::isDirectory(path)) {
        for (auto& e : fs::listFilesRecursive(path)) out.push_back(fs::joinPath(path, e.relativePath));
    } else if (fs::isRegularFile(path)) {
        out.push_back(path);
    }
    return out;
}

std::string humanSize(uint64_t b) {
    char buf[32];
    if (b < 1024) std::snprintf(buf, sizeof buf, "%llu B", static_cast<unsigned long long>(b));
    else if (b < 1024ull * 1024) std::snprintf(buf, sizeof buf, "%.1f KB", b / 1024.0);
    else if (b < 1024ull * 1024 * 1024) std::snprintf(buf, sizeof buf, "%.1f MB", b / (1024.0 * 1024));
    else std::snprintf(buf, sizeof buf, "%.2f GB", b / (1024.0 * 1024 * 1024));
    return buf;
}

JobResult runJob(const std::vector<std::string>& files, bool decrypt, Strategy s, const Credentials& c,
                 const std::string& outDir, const std::function<void(int, int)>& progress) {
    JobResult r;
    try {
        validateCredentials(s, c);
    } catch (const std::exception& e) {
        r.failed = static_cast<int>(files.size());
        r.lastError = e.what();
        return r;
    }
    int total = static_cast<int>(files.size()), done = 0;
    for (const auto& src : files) {
        try {
            std::string fname = fs::fileNameOnly(src);
            std::string dir = outDir.empty() ? fs::dirNameOnly(src) : outDir;
            if (dir.empty()) dir = ".";
            Bytes data = fs::readWholeFile(src);
            std::string out;
            if (decrypt) {
                DecryptResult res = decryptWithStrategy(s, data, c);
                out = fs::uniqueOutputPath(fs::joinPath(dir, decryptedFileName(res.version == 2 ? Strategy::Sep2 : s, fname, res.ext)));
                fs::writeWholeFile(out, res.data);
            } else {
                auto p = parseFileName(fname);
                Bytes enc = encryptWithStrategy(s, data, p.ext, c);
                out = fs::uniqueOutputPath(fs::joinPath(dir, encryptedFileName(s, p.base, p.ext)));
                fs::writeWholeFile(out, enc);
            }
            r.ok++;
        } catch (const std::exception& e) {
            r.failed++;
            r.lastError = fs::fileNameOnly(src) + ": " + e.what();
        }
        if (progress) progress(++done, total);
    }
    return r;
}

} // namespace sep::guicore
