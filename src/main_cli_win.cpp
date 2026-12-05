// main_cli_win.cpp - console-subsystem entry point, built as sep.com.
// CLI only; with no arguments it hands off to the GUI (sep.exe next to it).
#ifdef _WIN32
#include "cli.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>

#include <iostream>
#include <string>
#include <vector>

static std::string wideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}

int wmain(int argc, wchar_t** argv) {
    SetConsoleOutputCP(CP_UTF8);

    if (argc <= 1) {
        wchar_t self[MAX_PATH * 2];
        DWORD n = GetModuleFileNameW(nullptr, self, static_cast<DWORD>(sizeof(self) / sizeof(self[0])));
        std::wstring gui(self, n);
        size_t dot = gui.find_last_of(L'.');
        if (dot != std::wstring::npos) {
            gui = gui.substr(0, dot) + L".exe";
            if (GetFileAttributesW(gui.c_str()) != INVALID_FILE_ATTRIBUTES) {
                ShellExecuteW(nullptr, L"open", gui.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                return 0;
            }
        }
    }

    std::vector<std::string> args;
    for (int i = 1; i < argc; i++) args.push_back(wideToUtf8(argv[i]));
    int code = sep::cli::run(args);
    std::cout.flush();
    return code;
}
#endif
