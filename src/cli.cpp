#include "cli.h"
#include "sep_crypto.h"
#include "strategy.h"
#include "fileops.h"
#include "platform.h"
#include "selftest.h"
#include "shell_integration.h"

#include <algorithm>
#include <iostream>
#include <sstream>

namespace sep::cli {

using sep::Bytes;
using sep::Strategy;
namespace fs = sep::fs;

namespace {

// ---------------------------------------------------------------------------
struct Options {
    std::vector<std::string> paths;
    std::string password;
    std::string password2;
    std::string keyFile;
    std::string strategyId;
    std::string outDir;
    std::string suite;
    bool yes = false;
    bool replace = false;
    bool help = false;
};

Options parseOptions(const std::vector<std::string>& args, size_t startIdx) {
    Options o;
    for (size_t i = startIdx; i < args.size(); i++) {
        const std::string& a = args[i];
        auto next = [&]() -> std::string {
            if (i + 1 >= args.size()) throw SepError("Missing value after " + a);
            return args[++i];
        };
        if (a == "-p" || a == "--password") o.password = next();
        else if (a == "-p2" || a == "--password2") o.password2 = next();
        else if (a == "-k" || a == "--key") o.keyFile = next();
        else if (a == "-s" || a == "--strategy") o.strategyId = next();
        else if (a == "-o" || a == "--out") o.outDir = next();
        else if (a == "--suite") o.suite = next();
        else if (a == "-y" || a == "--yes") o.yes = true;
        else if (a == "--replace" || a == "--in-place") o.replace = true;
        else if (a == "-h" || a == "--help") o.help = true;
        else if (a.size() > 1 && a[0] == '-') throw SepError("Unknown option: " + a);
        else o.paths.push_back(a);
    }
    return o;
}

Strategy resolveStrategy(const Options& o, bool isDecrypt) {
    const bool hasKeyFlag = !o.keyFile.empty();
    const bool hasPwd = !o.password.empty();
    const bool hasPwd2 = !o.password2.empty();

    if (!o.strategyId.empty()) {
        auto s = strategyFromId(o.strategyId, hasPwd2);
        if (!s) throw SepError("Unknown --strategy '" + o.strategyId +
                                "'. Use one of: sep2, both, both_pwd, sep_key, sep_pwd, aes_pwd");
        return *s;
    }
    // Decrypting: SEP2 files are detected by their header, so the legacy guess below is only
    // used for old files. Encrypting: SEP2 is the default (the legacy modes need -s).
    if (!isDecrypt) return Strategy::Sep2;
    if (hasKeyFlag && hasPwd) return Strategy::Both;
    if (hasKeyFlag) return Strategy::SepKey;
    if (hasPwd2) return Strategy::BothPwdDiff;
    return Strategy::BothPwdSame; // default: same as the web app's default selection
}

Credentials gatherCredentials(Strategy s, const Options& o, bool isEncrypt) {
    Credentials c;
    c.password = o.password;
    c.password2 = o.password2;

    if (!o.suite.empty()) {
        if (s != Strategy::Sep2) throw SepError("--suite only applies to the sep2 strategy.");
        if (!sep2SuiteFromId(o.suite, c.sep2Suite))
            throw SepError("Unknown --suite '" + o.suite + "'. Use one of: chacha, hmac, aes");
    }

    if (s == Strategy::Sep2) {
        if (!o.keyFile.empty()) c.keyBytes = decodeKeyFile(fs::readWholeFile(o.keyFile));
        if (c.password.empty() && c.keyBytes.empty()) {
            if (!platform::stdinIsInteractiveConsole())
                throw SepError("Password or key file required. Pass --password / --key, or run interactively.");
            if (isEncrypt) {
                std::string p1 = platform::promptPassword("Password: ");
                std::string p2 = platform::promptPassword("Confirm password: ");
                if (p1 != p2) throw SepError("Passwords do not match.");
                c.password = p1;
            } else {
                c.password = platform::promptPassword("Password: ");
            }
        }
        return c;
    }

    if (strategyNeedsKey(s)) {
        if (o.keyFile.empty())
            throw SepError("This strategy needs a key file. Pass --key <file.sep> (see `sep genkey`).");
        Bytes fileBytes = fs::readWholeFile(o.keyFile);
        c.keyBytes = decodeKeyFile(fileBytes);
    }

    if (strategyNeedsPassword(s) && c.password.empty()) {
        if (!platform::stdinIsInteractiveConsole())
            throw SepError("Password required. Pass --password, or run interactively.");
        if (isEncrypt) {
            std::string p1 = platform::promptPassword("Password: ");
            std::string p2 = platform::promptPassword("Confirm password: ");
            if (p1 != p2) throw SepError("Passwords do not match.");
            c.password = p1;
        } else {
            c.password = platform::promptPassword("Password: ");
        }
    }

    if (strategyNeedsPassword2(s) && c.password2.empty()) {
        if (!platform::stdinIsInteractiveConsole())
            throw SepError("--password2 required. Pass it explicitly, or run interactively.");
        if (isEncrypt) {
            std::string p1 = platform::promptPassword("AES layer password: ");
            std::string p2 = platform::promptPassword("Confirm AES layer password: ");
            if (p1 != p2) throw SepError("Passwords do not match.");
            c.password2 = p1;
        } else {
            c.password2 = platform::promptPassword("AES layer password: ");
        }
    }
    return c;
}

struct Stats { int ok = 0; int failed = 0; };

// Encrypts or decrypts one file on disk, writing into `targetDir` (flat -
// caller is responsible for making targetDir already reflect any
// subdirectory structure that should be preserved).
void processOneFile(const std::string& srcFile, const std::string& targetDir, bool isDecrypt,
                     Strategy s, const Credentials& c, Stats& stats) {
    const std::string fname = fs::fileNameOnly(srcFile);
    try {
        Bytes data = fs::readWholeFile(srcFile);
        std::string outFull;
        if (isDecrypt) {
            DecryptResult res = decryptWithStrategy(s, data, c);
            std::string outName = decryptedFileName(isSep2(data) ? Strategy::Sep2 : s, fname, res.ext);
            outFull = fs::uniqueOutputPath(fs::joinPath(targetDir, outName));
            fs::writeWholeFile(outFull, res.data);
        } else {
            auto parsed = parseFileName(fname);
            Bytes enc = encryptWithStrategy(s, data, parsed.ext, c);
            std::string outName = encryptedFileName(s, parsed.base, parsed.ext);
            outFull = fs::uniqueOutputPath(fs::joinPath(targetDir, outName));
            fs::writeWholeFile(outFull, enc);
        }
        std::cout << "  " << (isDecrypt ? "decrypted -> " : "encrypted -> ") << outFull << "\n";
        stats.ok++;
    } catch (const std::exception& e) {
        std::cerr << "  FAILED: " << srcFile << ": " << e.what() << "\n";
        stats.failed++;
    }
}

void processDirectory(const std::string& srcDir, const std::string& targetRoot, bool isDecrypt,
                       Strategy s, const Credentials& c, Stats& stats) {
    auto entries = fs::listFilesRecursive(srcDir);
    if (isDecrypt) {
        entries.erase(std::remove_if(entries.begin(), entries.end(), [](const fs::FileEntry& e) {
            std::string lower = e.relativePath;
            std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char ch) { return std::tolower(ch); });
            return lower.size() < 4 || lower.substr(lower.size() - 4) != ".enc";
        }), entries.end());
    }
    std::cout << (isDecrypt ? "Decrypting " : "Encrypting ") << entries.size() << " file(s) from "
              << srcDir << " -> " << targetRoot << "\n";
    for (auto& e : entries) {
        std::string srcFile = fs::joinPath(srcDir, e.relativePath);
        std::string relDir = fs::dirNameOnly(e.relativePath); // '' if top-level
        std::string targetDir = relDir.empty() ? targetRoot : fs::joinPath(targetRoot, relDir);
        processOneFile(srcFile, targetDir, isDecrypt, s, c, stats);
    }
}

bool confirm(const std::string& msg, bool assumeYes) {
    if (assumeYes) return true;
    if (!platform::stdinIsInteractiveConsole()) return true;
    std::cout << msg << " [y/N] " << std::flush;
    std::string line;
    std::getline(std::cin, line);
    return !line.empty() && (line[0] == 'y' || line[0] == 'Y');
}

// `strictDirsOnly`: true for encryptdir/decryptdir (every path must be a
// directory); false for encrypt/decrypt (files processed flat, directories
// auto-routed to the recursive/structure-preserving path).
int runFileCommand(const Options& o, bool isDecrypt, bool strictDirsOnly) {
    if (o.paths.empty()) {
        std::cerr << "No files or folders given.\n";
        return 2;
    }
    for (auto& p : o.paths) {
        if (!fs::pathExists(p)) { std::cerr << "Not found: " << p << "\n"; return 2; }
        if (strictDirsOnly && !fs::isDirectory(p)) {
            std::cerr << p << " is not a folder (use `sep " << (isDecrypt ? "decrypt" : "encrypt")
                      << "` for individual files).\n";
            return 2;
        }
    }

    Strategy s = resolveStrategy(o, isDecrypt);
    Credentials c = gatherCredentials(s, o, /*isEncrypt=*/!isDecrypt);

    size_t dirCount = 0, fileCount = 0;
    for (auto& p : o.paths) (fs::isDirectory(p) ? dirCount : fileCount)++;
    if (dirCount + fileCount > 1 || dirCount > 0) {
        std::ostringstream msg;
        msg << "About to " << (isDecrypt ? "decrypt " : "encrypt ") << o.paths.size() << " item(s) using strategy '"
            << strategyId(s) << "'. Continue?";
        if (!confirm(msg.str(), o.yes)) { std::cout << "Cancelled.\n"; return 0; }
    }

    Stats stats;
    for (auto& p : o.paths) {
        if (fs::isDirectory(p)) {
            std::string base = fs::fileNameOnly(p);
            std::string targetRoot;
            if (o.replace) targetRoot = p;
            else if (!o.outDir.empty())
                targetRoot = (o.paths.size() > 1) ? fs::joinPath(o.outDir, base) : o.outDir;
            else
                targetRoot = p + (isDecrypt ? "_decrypted" : "_encrypted");
            processDirectory(p, targetRoot, isDecrypt, s, c, stats);
        } else {
            std::string targetDir = o.replace ? fs::dirNameOnly(p)
                                    : (!o.outDir.empty() ? o.outDir : fs::dirNameOnly(p));
            if (targetDir.empty()) targetDir = "."; // file given with no directory prefix
            processOneFile(p, targetDir, isDecrypt, s, c, stats);
        }
    }

    std::cout << "\nDone: " << stats.ok << " succeeded";
    if (stats.failed) std::cout << ", " << stats.failed << " failed";
    std::cout << ".\n";
    return stats.failed > 0 ? 1 : 0;
}

int runGenKey(const Options& o) {
    std::string outPath = o.outDir.empty() ? (o.paths.empty() ? "key.sep" : o.paths[0]) : o.outDir;
    if (!o.paths.empty()) outPath = o.paths[0];
    Bytes key = randomBytes(REQUIRED_KEY_LENGTH);
    Bytes fileBytes = encodeKeyFile(key);
    if (fs::pathExists(outPath) && !confirm(outPath + " already exists. Overwrite?", o.yes)) {
        std::cout << "Cancelled.\n";
        return 0;
    }
    fs::writeWholeFile(outPath, fileBytes);
    std::cout << "Wrote new 1024-byte key to " << outPath << "\n"
              << "Keep this safe - anyone with this file (and, depending on strategy, your "
                 "password) can decrypt files encrypted with it. It cannot be recovered if lost.\n";
    return 0;
}

int runSelfTestImpl() {
    SelfTestReport report = sep::runSelfTest();
    int failCount = 0;
    for (auto& c : report.cases) {
        std::cout << (c.passed ? "[PASS] " : "[FAIL] ") << c.name;
        if (!c.detail.empty()) std::cout << "  (" << c.detail << ")";
        std::cout << "\n";
        if (!c.passed) failCount++;
    }
    std::cout << "\n" << (report.allPassed() ? "All checks passed. " : "SOME CHECKS FAILED. ")
              << "This build's crypto core "
              << (report.allPassed() ? "is" : "is NOT") << " byte-compatible with the SEP Encryptor web app.\n";
    return report.allPassed() ? 0 : 1;
}

} // namespace

void printUsage() {
    std::cout <<
        "SEP Encryptor (native) - usage:\n"
        "\n"
        "  sep encrypt <file...>      Encrypt one or more files (folders auto-recurse)\n"
        "  sep decrypt <file...>      Decrypt one or more .enc files\n"
        "  sep encryptdir <folder...> Encrypt a folder tree, preserving structure\n"
        "  sep decryptdir <folder...> Decrypt a folder tree, preserving structure\n"
        "  sep genkey [file.sep]      Generate a new 1024-byte key file (default key.sep)\n"
        "  sep selftest                Verify this build against embedded known-answer vectors\n"
        "  sep install-shell            Add SEP to PATH, the right-click menu, and .sep/.enc file types\n"
        "  sep uninstall-shell          Undo all of the above\n"
        "  sep                            (no args) launch the GUI (which also runs the setup above\n"
        "                                  automatically the first time it starts)\n"
        "\n"
        "Options:\n"
        "  -p,  --password <pwd>     Password (prompted interactively if omitted)\n"
        "  -p2, --password2 <pwd>    Second/AES-layer password (double layer, different mode)\n"
        "  -k,  --key <file.sep>     Key file (SEP-only-key or double-layer-with-key strategies)\n"
        "  -s,  --strategy <id>      sep2 | both | both_pwd | sep_key | sep_pwd | aes_pwd\n"
        "                             (default when encrypting: sep2, the strong format;\n"
        "                              the others are the legacy SEP1 modes. Decrypt detects SEP2 itself.)\n"
        "       --suite <id>         sep2 cipher: chacha (default) | hmac | aes\n"
        "  -o,  --out <dir>          Output folder (default: alongside the source)\n"
        "       --replace            Write output into the source folder/alongside the source file\n"
        "  -y,  --yes                Don't ask for confirmation before batch operations\n"
        "\n"
        "Examples:\n"
        "  sep encrypt file.txt\n"
        "  sep encryptdir MyFolder -o C:\\Backups\\MyFolder.enc\n"
        "  sep decrypt file.enc -p mypassword\n"
        "  sep encrypt a.txt b.txt -k key.sep            (SEP2, key file only)\n"
        "  sep encrypt a.txt -p pwd -k key.sep --suite aes   (SEP2, password + key file, AES-256-GCM)\n"
        "  sep encrypt a.txt -s sep_key -k key.sep       (legacy SEP1 mode)\n";
}

int run(const std::vector<std::string>& argv) {
    if (argv.empty()) { printUsage(); return 0; }
    const std::string& cmd = argv[0];

    if (cmd == "-h" || cmd == "--help" || cmd == "help") { printUsage(); return 0; }
    if (cmd == "--version" || cmd == "-v") { std::cout << "SEP Encryptor (native) v" << CRYPTO_VERSION << "\n"; return 0; }

    try {
        if (cmd == "encrypt") return runFileCommand(parseOptions(argv, 1), false, false);
        if (cmd == "decrypt") return runFileCommand(parseOptions(argv, 1), true, false);
        if (cmd == "encryptdir") return runFileCommand(parseOptions(argv, 1), false, true);
        if (cmd == "decryptdir") return runFileCommand(parseOptions(argv, 1), true, true);
        if (cmd == "genkey") return runGenKey(parseOptions(argv, 1));
        if (cmd == "selftest") return runSelfTestImpl();
        if (cmd == "install-shell") {
            auto res = shell::runFullSetup(platform::exeSelfPath());
            std::cout << res.message << "\n";
            return res.ok ? 0 : 1;
        }
        if (cmd == "uninstall-shell") {
            auto res1 = shell::uninstallContextMenu();
            auto res2 = shell::removeExeDirFromUserPath(platform::exeSelfPath());
            auto res3 = shell::unregisterFileAssociations();
            std::cout << res1.message << "\n" << res2.message << "\n" << res3.message << "\n";
            return (res1.ok && res2.ok && res3.ok) ? 0 : 1;
        }
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }

    std::cerr << "Unknown command: " << cmd << "\n\n";
    printUsage();
    return 2;
}

} // namespace sep::cli
