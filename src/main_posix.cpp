// main_posix.cpp - Linux/macOS entry point: CLI only (the GUI is Win32).
#include "cli.h"
#include <string>
#include <vector>
int main(int argc, char** argv) {
    std::vector<std::string> args;
    for (int i = 1; i < argc; i++) args.push_back(argv[i]);
    return sep::cli::run(args);
}
