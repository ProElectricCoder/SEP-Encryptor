// shell_integration_posix.cpp - Explorer/registry integration only exists on
// Windows. On Linux/macOS these report "not supported" so the CLI still links.
#include "shell_integration.h"
namespace sep::shell {
static InstallResult na() { return { false, "Shell integration (PATH, right-click menu, file types) is only available on Windows. On this OS, put the sep binary somewhere on your PATH yourself." }; }
InstallResult installContextMenu(const std::string&) { return na(); }
InstallResult uninstallContextMenu() { return na(); }
bool isContextMenuInstalled() { return false; }
InstallResult addExeDirToUserPath(const std::string&) { return na(); }
InstallResult removeExeDirFromUserPath(const std::string&) { return na(); }
bool isExeDirOnUserPath(const std::string&) { return false; }
InstallResult registerFileAssociations(const std::string&) { return na(); }
InstallResult unregisterFileAssociations() { return na(); }
bool needsAutoSetup() { return false; }
void markAutoSetupDone() {}
InstallResult runFullSetup(const std::string&) { return na(); }
}
