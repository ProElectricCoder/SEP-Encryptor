// main.cpp - Windows only. wWinMain so double-click launches with no console
// flash; CLI invocations attach/allocate a console on demand.
#ifdef _WIN32
#include "cli.h"
#include "gui.h"
#include "platform.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>

#include <cstdio>
#include <iostream>
#include <string>
#include <vector>

namespace {

std::string wideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}

// Attaches to the launching console (cmd.exe/PowerShell) if there is one,
// otherwise pops open a fresh console window, then rebinds the standard C
// streams to it. Needed because this is a GUI-subsystem executable (so
// double-clicking it never flashes a console), but `sep encrypt ...` still
// needs somewhere to print to when run from a terminal.
void attachConsoleForCli() {
    if (!AttachConsole(ATTACH_PARENT_PROCESS)) {
        AllocConsole();
    }
    freopen("CONOUT$", "w", stdout);
    freopen("CONOUT$", "w", stderr);
    freopen("CONIN$", "r", stdin);
    std::ios::sync_with_stdio(true);
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int nCmdShow) {
    int argcW = 0;
    LPWSTR* argvW = CommandLineToArgvW(GetCommandLineW(), &argcW);
    std::vector<std::string> args;
    for (int i = 1; i < argcW; i++) args.push_back(wideToUtf8(argvW[i]));
    if (argvW) LocalFree(argvW);

    // Explorer context-menu invocations: always route to the (single-instance)
    // GUI so the person can review what was selected and enter credentials -
    // there is no good way to prompt for a password from a menu click alone.
    if (!args.empty() && (args[0] == "--shell-encrypt" || args[0] == "--shell-decrypt" || args[0] == "--shell-loadkey")) {
        sep::gui::ShellIntent intent = sep::gui::ShellIntent::AddForEncrypt;
        if (args[0] == "--shell-decrypt") intent = sep::gui::ShellIntent::AddForDecrypt;
        if (args[0] == "--shell-loadkey") intent = sep::gui::ShellIntent::LoadKey;
        std::vector<std::string> paths(args.begin() + 1, args.end());
        return sep::gui::run(hInstance, nCmdShow, paths, intent);
    }

    if (args.empty()) {
        return sep::gui::run(hInstance, nCmdShow, {}, sep::gui::ShellIntent::AddForEncrypt);
    }

    attachConsoleForCli();
    int code = sep::cli::run(args);
    std::cout.flush();
    return code;
}
#endif // _WIN32
