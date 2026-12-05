cmake_minimum_required(VERSION 3.20)
project(SEPEncryptor LANGUAGES CXX)

if(NOT WIN32)
    message(FATAL_ERROR
        "SEP Encryptor (native) targets Windows only - it's a Win32 GUI/CLI app "
        "(Explorer shell integration, native file dialogs, the Windows registry). "
        "For other platforms, use the SEP Encryptor web app instead.")
endif()

# vcpkg's *-static triplets use the static CRT; match it so the exe is self-contained.
if(MSVC AND VCPKG_TARGET_TRIPLET MATCHES "static")
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_WINDOWS_EXPORT_ALL_SYMBOLS OFF)

enable_language(RC)

find_package(OpenSSL REQUIRED)
find_package(ZLIB REQUIRED)

set(CORE_SOURCES
    src/sep_crypto.cpp   # SEP1/XOR/gzip/PBKDF2/AES-GCM - byte-compatible port of sep-crypto.js
    src/strategy.cpp     # the 5 strategy dropdown options, shared by CLI and GUI
    src/fileops.cpp      # UTF-8-safe file I/O + recursive directory walking
    src/selftest.cpp     # runtime check against embedded known-answer vectors
)

set(APP_SOURCES
    src/main.cpp              # wWinMain: routes to CLI (console-attached) or GUI
    src/gui.cpp                # Win32 GUI
    src/cli.cpp                 # CLI commands (encrypt/decrypt/encryptdir/decryptdir/genkey/selftest/...)
    src/platform_win.cpp    # masked password console input, exe-self-path
    src/shell_integration.cpp # Explorer right-click menu (HKCU, no admin)
)

add_executable(sep WIN32
    ${CORE_SOURCES}
    ${APP_SOURCES}
    resources/app.rc
)

target_include_directories(sep PRIVATE src)
target_compile_definitions(sep PRIVATE _WIN32_WINNT=0x0A00 NTDDI_VERSION=0x0A000000 UNICODE _UNICODE)

target_link_libraries(sep PRIVATE
    OpenSSL::Crypto
    ZLIB::ZLIB
    ws2_32 crypt32 comctl32 ole32 oleaut32 uuid shell32 gdi32 comdlg32 user32 advapi32 msimg32 uxtheme
)

if(MSVC)
    target_compile_options(sep PRIVATE /utf-8 /W4)
else()
    # -municode selects the wWinMain/wmain wide-character CRT entry point.
    # The three -static* flags fold the mingw runtime into sep.exe so nothing
    # besides standard Windows DLLs is needed to run it.
    target_compile_options(sep PRIVATE -municode -Wall -Wextra)
    target_link_options(sep PRIVATE -municode -mwindows -static-libgcc -static-libstdc++ -static)
endif()

# `sep selftest` right after building is the fastest way to confirm this
# build is byte-compatible with the live web app (see src/selftest_vectors.h).
add_custom_target(run_selftest
    COMMAND sep selftest
    DEPENDS sep
    WORKING_DIRECTORY $<TARGET_FILE_DIR:sep>
    COMMENT "Running sep selftest (only meaningful when run ON Windows)"
)
