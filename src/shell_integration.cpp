// shell_integration.cpp - Windows only.
//
// Registers under HKEY_CURRENT_USER\Software\Classes, which Explorer merges
// into the effective HKEY_CLASSES_ROOT view for the current user. This needs
// no Administrator elevation. PATH and HKCU\Environment work the same way -
// no elevation, per-user only.
//
// Every verb sets MultiSelectModel=Player so the verb isn't hidden/limited
// when multiple items are selected. Whether Explorer then invokes the
// command once with several arguments or once per selected item varies by
// Windows build, so sep.exe's --shell-encrypt/--shell-decrypt handling
// (see gui.cpp) collapses multiple near-simultaneous invocations into a
// single GUI window via a named mutex + WM_COPYDATA.
#include "shell_integration.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlobj.h>
#include <cwctype>

namespace sep::shell {

namespace {

constexpr DWORD kSetupVersion = 2; // 2: install a copy into %LOCALAPPDATA%\Programs\SEP (sep.exe + sep.com)

std::wstring utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}
std::string wideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}
std::wstring dirOnlyW(const std::wstring& p) {
    auto pos = p.find_last_of(L"\\/");
    return pos == std::wstring::npos ? L"" : p.substr(0, pos);
}
bool iequalsW(const std::wstring& a, const std::wstring& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++)
        if (std::towlower(a[i]) != std::towlower(b[i])) return false;
    return true;
}
std::wstring trimTrailingSlash(std::wstring s) {
    while (!s.empty() && (s.back() == L'\\' || s.back() == L'/')) s.pop_back();
    return s;
}

std::wstring installDir() {
    wchar_t buf[MAX_PATH * 2];
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", buf, static_cast<DWORD>(sizeof(buf) / sizeof(buf[0])));
    if (n == 0 || n >= sizeof(buf) / sizeof(buf[0])) return L"";
    return std::wstring(buf, n) + L"\\Programs\\SEP";
}

bool fileExistsW(const std::wstring& p) { return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES; }

bool setStringValue(const std::wstring& subkey, const wchar_t* valueName, const std::wstring& value) {
    HKEY hKey;
    LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, subkey.c_str(), 0, nullptr, 0,
                              KEY_WRITE, nullptr, &hKey, nullptr);
    if (r != ERROR_SUCCESS) return false;
    r = RegSetValueExW(hKey, valueName, 0, REG_SZ,
                        reinterpret_cast<const BYTE*>(value.c_str()),
                        static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(hKey);
    return r == ERROR_SUCCESS;
}

// Reads a string value under HKCU; used to check ownership before deleting
// anything during uninstall.
bool getStringValue(const std::wstring& subkey, const wchar_t* valueName, std::wstring& out) {
    HKEY hKey;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, subkey.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS) return false;
    wchar_t buf[512] = {0};
    DWORD size = sizeof(buf) - sizeof(wchar_t);
    DWORD type = 0;
    LONG r = RegQueryValueExW(hKey, valueName, nullptr, &type, reinterpret_cast<BYTE*>(buf), &size);
    RegCloseKey(hKey);
    if (r != ERROR_SUCCESS) return false;
    out.assign(buf);
    return true;
}

struct VerbSpec {
    std::wstring baseKey;     // relative to HKEY_CURRENT_USER
    std::wstring displayName;
    std::wstring commandLine;
};

bool writeVerb(const VerbSpec& v, const std::wstring& iconSpec) {
    bool ok = true;
    ok = setStringValue(v.baseKey, nullptr, v.displayName) && ok;
    ok = setStringValue(v.baseKey, L"Icon", iconSpec) && ok;
    ok = setStringValue(v.baseKey, L"MultiSelectModel", L"Player") && ok;
    ok = setStringValue(v.baseKey + L"\\command", nullptr, v.commandLine) && ok;
    return ok;
}

// Keep this list in one place so install/uninstall/isInstalled can't drift apart.
std::vector<std::wstring> verbKeys() {
    return {
        L"Software\\Classes\\*\\shell\\SEPEncryptWith",
        L"Software\\Classes\\Directory\\shell\\SEPEncryptWith",
        L"Software\\Classes\\SystemFileAssociations\\.enc\\shell\\SEPDecryptWith",
        L"Software\\Classes\\Directory\\shell\\SEPDecryptWith",
    };
}

void broadcastEnvironmentChange() {
    DWORD_PTR result = 0;
    SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, reinterpret_cast<LPARAM>(L"Environment"),
                         SMTO_ABORTIFHUNG, 5000, &result);
}

// HKEY_CLASSES_ROOT is the merged view (HKCU\Software\Classes overlaid on
// HKLM\Software\Classes), so this one lookup tells us the *effective*
// association regardless of which hive actually defines it.
bool extensionClaimed(const std::wstring& ext) {
    HKEY hKey;
    if (RegOpenKeyExW(HKEY_CLASSES_ROOT, ext.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS) return false;
    DWORD size = 0;
    LONG r = RegQueryValueExW(hKey, nullptr, nullptr, nullptr, nullptr, &size);
    RegCloseKey(hKey);
    return r == ERROR_SUCCESS && size > sizeof(wchar_t); // more than just a lone null terminator
}

// True if the extension's effective default value is one of OUR ProgIDs
// (so re-running setup after we registered it ourselves doesn't treat our
// own registration as "claimed by someone else").
bool extensionOwnedByUs(const std::wstring& ext, const std::wstring& progId) {
    std::wstring current;
    return getStringValue(L"Software\\Classes\\" + ext, nullptr, current) && iequalsW(current, progId);
}

// Current HKCU Path value verbatim, and its original registry type (REG_SZ
// vs REG_EXPAND_SZ) so writing it back doesn't silently change how any
// %VARS% in it get expanded.
std::wstring readUserPath(DWORD* typeOut) {
    *typeOut = REG_EXPAND_SZ;
    HKEY hKey;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Environment", 0, KEY_READ, &hKey) != ERROR_SUCCESS) return L"";
    DWORD size = 0, type = 0;
    if (RegQueryValueExW(hKey, L"Path", nullptr, &type, nullptr, &size) != ERROR_SUCCESS || size == 0) {
        RegCloseKey(hKey);
        return L"";
    }
    std::wstring value(size / sizeof(wchar_t), L'\0');
    RegQueryValueExW(hKey, L"Path", nullptr, &type, reinterpret_cast<BYTE*>(value.data()), &size);
    RegCloseKey(hKey);
    while (!value.empty() && value.back() == L'\0') value.pop_back();
    *typeOut = type;
    return value;
}

bool pathContainsDir(const std::wstring& pathValue, const std::wstring& dir) {
    std::wstring dirNorm = trimTrailingSlash(dir);
    size_t start = 0;
    while (start <= pathValue.size()) {
        size_t semi = pathValue.find(L';', start);
        std::wstring seg = pathValue.substr(start, semi == std::wstring::npos ? std::wstring::npos : semi - start);
        if (iequalsW(trimTrailingSlash(seg), dirNorm)) return true;
        if (semi == std::wstring::npos) break;
        start = semi + 1;
    }
    return false;
}

bool writeUserPath(const std::wstring& value, DWORD type) {
    HKEY hKey;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Environment", 0, nullptr, 0, KEY_WRITE, nullptr, &hKey, nullptr) != ERROR_SUCCESS)
        return false;
    LONG r = RegSetValueExW(hKey, L"Path", 0, type, reinterpret_cast<const BYTE*>(value.c_str()),
                             static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(hKey);
    return r == ERROR_SUCCESS;
}

} // namespace

// ===========================================================================
// Explorer right-click verbs
// ===========================================================================
InstallResult installContextMenu(const std::string& exePathUtf8) {
    std::wstring exePath = utf8ToWide(exePathUtf8);
    std::wstring quotedExe = L"\"" + exePath + L"\"";
    std::wstring iconSpec = exePath + L",0"; // "path,index" - must NOT be quoted

    std::vector<VerbSpec> verbs = {
        { L"Software\\Classes\\*\\shell\\SEPEncryptWith", L"Encrypt with SEP",
          quotedExe + L" --shell-encrypt \"%1\"" },
        { L"Software\\Classes\\Directory\\shell\\SEPEncryptWith", L"Encrypt with SEP",
          quotedExe + L" --shell-encrypt \"%1\"" },
        { L"Software\\Classes\\SystemFileAssociations\\.enc\\shell\\SEPDecryptWith", L"Decrypt with SEP",
          quotedExe + L" --shell-decrypt \"%1\"" },
        { L"Software\\Classes\\Directory\\shell\\SEPDecryptWith", L"Decrypt with SEP",
          quotedExe + L" --shell-decrypt \"%1\"" },
    };

    bool allOk = true;
    for (auto& v : verbs) allOk = writeVerb(v, iconSpec) && allOk;

    // Raise Explorer's multi-select verb cap so the verb isn't silently
    // hidden once more than ~15 items are selected. Best effort.
    {
        HKEY hKey;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer",
                             0, nullptr, 0, KEY_WRITE, nullptr, &hKey, nullptr) == ERROR_SUCCESS) {
            DWORD val = 100;
            RegSetValueExW(hKey, L"MultipleInvokePromptMinimum", 0, REG_DWORD,
                            reinterpret_cast<const BYTE*>(&val), sizeof(val));
            RegCloseKey(hKey);
        }
    }

    InstallResult res;
    res.ok = allOk;
    res.message = allOk
        ? "Added 'Encrypt with SEP' (files & folders) and 'Decrypt with SEP' (.enc files & folders) "
          "to the Explorer right-click menu. On Windows 11 they may appear under 'Show more options'."
        : "Some right-click menu registry entries could not be written.";
    return res;
}

InstallResult uninstallContextMenu() {
    bool any = false;
    for (auto& k : verbKeys()) {
        if (RegDeleteTreeW(HKEY_CURRENT_USER, k.c_str()) == ERROR_SUCCESS) any = true;
    }
    InstallResult res;
    res.ok = true;
    res.message = any ? "Removed SEP entries from the Explorer right-click menu."
                       : "No SEP right-click entries were found (already removed).";
    return res;
}

bool isContextMenuInstalled() {
    HKEY hKey;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\*\\shell\\SEPEncryptWith", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        RegCloseKey(hKey);
        return true;
    }
    return false;
}

// ===========================================================================
// PATH
// ===========================================================================
bool isExeDirOnUserPath(const std::string& exePathUtf8) {
    std::wstring exeDir = dirOnlyW(utf8ToWide(exePathUtf8));
    if (exeDir.empty()) return false;
    DWORD type;
    return pathContainsDir(readUserPath(&type), exeDir);
}

InstallResult addExeDirToUserPath(const std::string& exePathUtf8) {
    std::wstring exeDir = dirOnlyW(utf8ToWide(exePathUtf8));
    InstallResult res;
    if (exeDir.empty()) {
        res.message = "Could not determine sep.exe's folder to add to PATH.";
        return res;
    }

    DWORD type = REG_EXPAND_SZ;
    std::wstring currentPath = readUserPath(&type);
    if (pathContainsDir(currentPath, exeDir)) {
        res.ok = true;
        res.message = "Already on your PATH.";
        return res;
    }

    std::wstring newPath = currentPath;
    if (!newPath.empty() && newPath.back() != L';') newPath += L';';
    newPath += exeDir;

    if (!writeUserPath(newPath, type)) {
        res.message = "Failed to update PATH.";
        return res;
    }
    broadcastEnvironmentChange();
    res.ok = true;
    res.message = "Added " + wideToUtf8(exeDir) + " to PATH (new terminal windows will see it).";
    return res;
}

InstallResult removeExeDirFromUserPath(const std::string& exePathUtf8) {
    std::wstring exeDir = trimTrailingSlash(dirOnlyW(utf8ToWide(exePathUtf8)));
    std::wstring instDir = installDir();
    DWORD type = REG_EXPAND_SZ;
    std::wstring currentPath = readUserPath(&type);

    std::wstring rebuilt;
    size_t start = 0;
    bool removedAny = false;
    while (start <= currentPath.size()) {
        size_t semi = currentPath.find(L';', start);
        std::wstring seg = currentPath.substr(start, semi == std::wstring::npos ? std::wstring::npos : semi - start);
        if (!seg.empty()) {
            if (iequalsW(trimTrailingSlash(seg), exeDir) || (!instDir.empty() && iequalsW(trimTrailingSlash(seg), instDir))) {
                removedAny = true;
            } else {
                if (!rebuilt.empty()) rebuilt += L';';
                rebuilt += seg;
            }
        }
        if (semi == std::wstring::npos) break;
        start = semi + 1;
    }

    InstallResult res;
    if (!removedAny) {
        res.ok = true;
        res.message = "sep wasn't on PATH.";
        return res;
    }
    res.ok = writeUserPath(rebuilt, type);
    if (res.ok) broadcastEnvironmentChange();
    res.message = res.ok ? "Removed from PATH." : "Failed to update PATH.";
    return res;
}

// ===========================================================================
// .sep / .enc file type descriptions - only claimed if unclaimed
// ===========================================================================
InstallResult registerFileAssociations(const std::string& exePathUtf8) {
    std::wstring exePath = utf8ToWide(exePathUtf8);
    std::wstring quotedExe = L"\"" + exePath + L"\"";
    std::wstring iconSpec = exePath + L",0";

    // "Claimed" means some OTHER application owns it. If it's already ours
    // (a previous run, or the exe moved), we refresh our registration so the
    // command/icon paths stay correct.
    bool sepOurs = extensionOwnedByUs(L".sep", L"SEPEncryptor.KeyFile");
    bool encOurs = extensionOwnedByUs(L".enc", L"SEPEncryptor.EncFile");
    bool sepClaimed = !sepOurs && extensionClaimed(L".sep");
    bool encClaimed = !encOurs && extensionClaimed(L".enc");
    bool sepOk = true, encOk = true;

    if (!sepClaimed) {
        sepOk = setStringValue(L"Software\\Classes\\.sep", nullptr, L"SEPEncryptor.KeyFile") && sepOk;
        sepOk = setStringValue(L"Software\\Classes\\SEPEncryptor.KeyFile", nullptr, L"SEP Encryptor Key File") && sepOk;
        sepOk = setStringValue(L"Software\\Classes\\SEPEncryptor.KeyFile\\DefaultIcon", nullptr, iconSpec) && sepOk;
        sepOk = setStringValue(L"Software\\Classes\\SEPEncryptor.KeyFile\\shell\\open\\command", nullptr,
                                quotedExe + L" --shell-loadkey \"%1\"") && sepOk;
    }
    if (!encClaimed) {
        encOk = setStringValue(L"Software\\Classes\\.enc", nullptr, L"SEPEncryptor.EncFile") && encOk;
        encOk = setStringValue(L"Software\\Classes\\SEPEncryptor.EncFile", nullptr, L"SEP Encrypted File") && encOk;
        encOk = setStringValue(L"Software\\Classes\\SEPEncryptor.EncFile\\DefaultIcon", nullptr, iconSpec) && encOk;
        encOk = setStringValue(L"Software\\Classes\\SEPEncryptor.EncFile\\shell\\open\\command", nullptr,
                                quotedExe + L" --shell-decrypt \"%1\"") && encOk;
    }

    SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, nullptr, nullptr);

    InstallResult res;
    res.ok = sepOk && encOk;
    res.message =
        (sepClaimed ? std::string(".sep already belongs to another app on this PC, so it was left alone. ")
                    : std::string("Registered .sep as \"SEP Encryptor Key File\". ")) +
        (encClaimed ? std::string(".enc already belongs to another app, so it was left alone "
                                   "(the right-click Decrypt entry still works).")
                    : std::string("Registered .enc as \"SEP Encrypted File\"."));
    return res;
}

InstallResult unregisterFileAssociations() {
    auto removeIfOurs = [](const std::wstring& ext, const std::wstring& progId) {
        if (extensionOwnedByUs(ext, progId)) {
            RegDeleteTreeW(HKEY_CURRENT_USER, (L"Software\\Classes\\" + ext).c_str());
        }
        RegDeleteTreeW(HKEY_CURRENT_USER, (L"Software\\Classes\\" + progId).c_str());
    };
    removeIfOurs(L".sep", L"SEPEncryptor.KeyFile");
    removeIfOurs(L".enc", L"SEPEncryptor.EncFile");
    SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, nullptr, nullptr);

    InstallResult res;
    res.ok = true;
    res.message = "Removed SEP's .sep/.enc file type registrations (only where this account owned them).";
    return res;
}

// ===========================================================================
// Automatic first-run setup
// ===========================================================================
bool needsAutoSetup() {
    HKEY hKey;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\ProElectricCoder\\SEPEncryptor", 0, KEY_READ, &hKey) != ERROR_SUCCESS)
        return true;
    DWORD value = 0, size = sizeof(value), type = 0;
    LONG r = RegQueryValueExW(hKey, L"SetupVersion", nullptr, &type, reinterpret_cast<BYTE*>(&value), &size);
    RegCloseKey(hKey);
    if (r != ERROR_SUCCESS || type != REG_DWORD) return true;
    return value < kSetupVersion;
}

void markAutoSetupDone() {
    HKEY hKey;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\ProElectricCoder\\SEPEncryptor", 0, nullptr, 0,
                         KEY_WRITE, nullptr, &hKey, nullptr) == ERROR_SUCCESS) {
        DWORD value = kSetupVersion;
        RegSetValueExW(hKey, L"SetupVersion", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&value), sizeof(value));
        RegCloseKey(hKey);
    }
}

InstallResult runFullSetup(const std::string& exePathUtf8) {
    // Install a stable copy as <LocalAppData>\Programs\SEP\sep.exe (+ sep.com if it sits
    // next to the running exe) so the command is always called `sep`, whatever this file
    // was downloaded as, and PATH/menu entries don't point into a Downloads folder.
    std::wstring src = utf8ToWide(exePathUtf8);
    std::wstring srcDir = trimTrailingSlash(dirOnlyW(src));
    // Run from sep.com (the terminal build)? The GUI exe we need to install is its sibling.
    if (src.size() > 4 && iequalsW(src.substr(src.size() - 4), L".com")) src = srcDir + L"\\sep.exe";
    std::wstring dst = installDir();
    std::string note;
    std::string effective = exePathUtf8;
    if (!dst.empty() && fileExistsW(src)) {
        if (!iequalsW(srcDir, dst)) {
            SHCreateDirectoryExW(nullptr, dst.c_str(), nullptr);
            bool copied = CopyFileW(src.c_str(), (dst + L"\\sep.exe").c_str(), FALSE) != 0;
            std::wstring srcCom = srcDir + L"\\sep.com";
            if (fileExistsW(srcCom)) CopyFileW(srcCom.c_str(), (dst + L"\\sep.com").c_str(), FALSE);
            if (copied || fileExistsW(dst + L"\\sep.exe")) {
                effective = wideToUtf8(dst + L"\\sep.exe");
                note = copied ? "Installed to " + wideToUtf8(dst) + ". " : "Using existing install in " + wideToUtf8(dst) + ". ";
                // Drop the stale PATH entry an older version added for the download folder.
                removeExeDirFromUserPath(exePathUtf8);
            }
        } else {
            effective = wideToUtf8(dst + L"\\sep.exe");
        }
    }
    InstallResult pathRes = addExeDirToUserPath(effective);
    InstallResult menuRes = installContextMenu(effective);
    InstallResult assocRes = registerFileAssociations(effective);
    markAutoSetupDone();

    InstallResult res;
    res.ok = pathRes.ok && menuRes.ok && assocRes.ok;
    res.message = res.ok
        ? note + "SEP is set up: added to PATH, right-click menu, and .sep/.enc file types. " + assocRes.message
        : note + "Setup finished with problems: " + pathRes.message + " " + menuRes.message + " " + assocRes.message;
    return res;
}

} // namespace sep::shell

#endif // _WIN32
