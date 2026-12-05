// shell_integration.h
// Everything that makes SEP feel "installed" without an installer or admin
// rights, all written under HKEY_CURRENT_USER:
//   - "Encrypt with SEP" / "Decrypt with SEP" Explorer right-click verbs
//   - sep.exe's folder added to the user's PATH
//   - .sep / .enc given a proper type description + icon (only if neither
//     extension is already claimed by something else on this machine)
// `runFullSetup` bundles all three and is what the GUI calls automatically
// the first time it runs a given version of this setup logic; each piece is
// also exposed individually for the CLI's install-shell/uninstall-shell and
// the GUI's manual toggle button.
#pragma once
#include <string>
#include <vector>

namespace sep::shell {

struct InstallResult {
    bool ok = false;
    std::string message;
};

// `exePath` should be the absolute path to this running executable
// (GetModuleFileNameW on Windows). Every function here is idempotent - safe
// to call repeatedly, and safe to call even if a previous partial run
// already did some of the work.
InstallResult installContextMenu(const std::string& exePath);
InstallResult uninstallContextMenu();
bool isContextMenuInstalled();

// Appends the directory containing `exePath` to HKCU's PATH if it isn't
// already on it (case-insensitively), then broadcasts WM_SETTINGCHANGE so
// already-running processes (Explorer, open terminals that re-check) pick
// it up without a logoff.
InstallResult addExeDirToUserPath(const std::string& exePath);
InstallResult removeExeDirFromUserPath(const std::string& exePath);
bool isExeDirOnUserPath(const std::string& exePath);

// Registers a Type description + icon for .sep/.enc, but only for whichever
// of the two isn't already claimed by some other application on this
// machine - this never overrides an existing association. Also gives .sep
// an "Open" action that loads the key into the GUI, and gives .enc an
// "Open" action that opens the GUI ready to decrypt it.
InstallResult registerFileAssociations(const std::string& exePath);
InstallResult unregisterFileAssociations();

// True once `runFullSetup` has completed for the current setup version, so
// the GUI knows whether to run it again (e.g. after this app updates and
// the version is bumped for a new registration).
bool needsAutoSetup();
void markAutoSetupDone();
InstallResult runFullSetup(const std::string& exePath); // PATH + context menu + file associations

} // namespace sep::shell
