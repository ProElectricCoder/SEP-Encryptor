// platform_posix.cpp - Linux/macOS implementation of platform.h (CLI build only).
#include "platform.h"
#include <iostream>
#include <string>
#include <termios.h>
#include <unistd.h>
#include <climits>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

namespace sep::platform {

bool stdinIsInteractiveConsole() { return isatty(STDIN_FILENO) != 0; }

std::string promptPassword(const std::string& label) {
    std::cerr << label << std::flush;
    std::string line;
    if (!isatty(STDIN_FILENO)) { std::getline(std::cin, line); return line; }
    termios oldt{};
    tcgetattr(STDIN_FILENO, &oldt);
    termios noecho = oldt;
    noecho.c_lflag &= ~static_cast<tcflag_t>(ECHO);
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &noecho);
    std::getline(std::cin, line);
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &oldt);
    std::cerr << "\n";
    return line;
}

std::string exeSelfPath() {
#ifdef __APPLE__
    char buf[PATH_MAX]; uint32_t n = sizeof(buf);
    if (_NSGetExecutablePath(buf, &n) == 0) return buf;
    return "sep";
#else
    char buf[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n > 0) { buf[n] = 0; return buf; }
    return "sep";
#endif
}

} // namespace sep::platform
