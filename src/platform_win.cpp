// platform_win.cpp - Windows-only. Uses ReadConsoleW directly (not
// std::cin/getline) so that non-ASCII characters the person types are read
// exactly, then converted to UTF-8 ourselves - relying on the C runtime's
// narrow stdio here would silently mangle anything outside the current
// console code page.
#include "platform.h"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <io.h>
#include <iostream>

namespace sep::platform {

bool stdinIsInteractiveConsole() {
    return _isatty(_fileno(stdin)) != 0;
}

static std::string wideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), len, nullptr, nullptr);
    return s;
}

std::string promptPassword(const std::string& label) {
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut != INVALID_HANDLE_VALUE && hOut != nullptr) {
        DWORD written = 0;
        WriteConsoleA(hOut, label.data(), static_cast<DWORD>(label.size()), &written, nullptr);
    } else {
        std::cout << label << std::flush;
    }

    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    DWORD savedMode = 0;
    bool haveConsole = hIn != INVALID_HANDLE_VALUE && hIn != nullptr && GetConsoleMode(hIn, &savedMode) != 0;

    if (!haveConsole) {
        // Input is redirected/piped - just read a UTF-8 line, best effort.
        std::string line;
        std::getline(std::cin, line);
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
        return line;
    }

    SetConsoleMode(hIn, (savedMode & ~ENABLE_ECHO_INPUT) | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
    wchar_t buf[4096];
    DWORD read = 0;
    std::wstring wline;
    if (ReadConsoleW(hIn, buf, 4096, &read, nullptr)) {
        wline.assign(buf, read);
    }
    SetConsoleMode(hIn, savedMode);
    std::cout << std::endl;

    while (!wline.empty() && (wline.back() == L'\r' || wline.back() == L'\n')) wline.pop_back();
    return wideToUtf8(wline);
}

std::string exeSelfPath() {
    std::wstring buf(MAX_PATH, L'\0');
    for (;;) {
        DWORD len = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (len == 0) return {};
        if (len < buf.size() - 1) { buf.resize(len); break; }
        buf.resize(buf.size() * 2); // path was longer than the buffer - grow and retry
    }
    return wideToUtf8(buf);
}

} // namespace sep::platform
