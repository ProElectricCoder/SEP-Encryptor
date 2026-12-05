// gui.h - Windows only.
#pragma once
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <string>
#include <vector>

namespace sep::gui {

enum class ShellIntent {
    AddForEncrypt, // "Encrypt with SEP" verb, or a bare launch
    AddForDecrypt, // "Decrypt with SEP" verb / double-clicking a .enc file
    LoadKey,       // double-clicking a .sep key file
};

// `initialPaths` are files/folders (or, for LoadKey, a single .sep file) to
// act on from a shell invocation or drag-and-drop args.
int run(HINSTANCE hInstance, int nCmdShow, const std::vector<std::string>& initialPaths, ShellIntent intent);

} // namespace sep::gui
#endif
