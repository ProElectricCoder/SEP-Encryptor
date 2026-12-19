cmake_minimum_required(VERSION 3.20)
project(SEPEncryptor LANGUAGES CXX)


# vcpkg's *-static triplets use the static CRT; match it so the exe is self-contained.
if(MSVC AND VCPKG_TARGET_TRIPLET MATCHES "static")
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_WINDOWS_EXPORT_ALL_SYMBOLS OFF)

if(WIN32)
    enable_language(RC)
endif()

find_package(OpenSSL REQUIRED)
find_package(ZLIB REQUIRED)

set(CORE_SOURCES
    src/sep_crypto.cpp   # SEP1/XOR/gzip/PBKDF2/AES-GCM - byte-compatible port of sep-crypto.js
    src/sep2.cpp         # SEP2: strong format (ChaCha20-Poly1305 / HMAC-CTR / AES-256-GCM, PBKDF2, chunked AEAD)
    src/strategy.cpp     # the strategy dropdown options, shared by CLI and GUI
    src/fileops.cpp      # UTF-8-safe file I/O + recursive directory walking
    src/selftest.cpp     # runtime check against embedded known-answer vectors
)

if(WIN32)
    set(APP_SOURCES
        src/main.cpp              # wWinMain: routes to CLI (console-attached) or GUI
        src/gui.cpp               # Win32 GUI
        src/cli.cpp               # CLI commands
        src/platform_win.cpp      # masked password console input, exe-self-path
        src/shell_integration.cpp # Explorer right-click menu, PATH, file types (HKCU, no admin)
    )
    add_executable(sep WIN32 ${CORE_SOURCES} ${APP_SOURCES} resources/app.rc)

    # sep.com: a console-subsystem build of the CLI only. In cmd/PowerShell, `sep ...`
    # resolves .com before .exe, so terminals wait for it and show its output properly
    # (a GUI-subsystem exe returns to the prompt immediately). Double-clicking sep.exe
    # still opens the GUI without a console flash.
    add_executable(sep_cli ${CORE_SOURCES}
        src/main_cli_win.cpp src/cli.cpp src/platform_win.cpp src/shell_integration.cpp
        resources/app.rc)
    set_target_properties(sep_cli PROPERTIES OUTPUT_NAME sep SUFFIX ".com" PDB_NAME sep_cli)
else()
    # Linux / macOS: command-line build only (the GUI and shell integration are Win32).
    set(APP_SOURCES
        src/main_posix.cpp
        src/cli.cpp
        src/platform_posix.cpp
        src/shell_integration_posix.cpp
    )
    add_executable(sep ${CORE_SOURCES} ${APP_SOURCES})

    # Optional native GUI: GTK3 on Linux (separate `sep-gui` executable, so the CLI stays
    # small and fully static). Cocoa on macOS is added below. Turn off with -DSEP_BUILD_GUI=OFF.
    option(SEP_BUILD_GUI "Build the native GUI (GTK3 on Linux, Cocoa on macOS)" ON)
    if(SEP_BUILD_GUI AND APPLE)
        enable_language(OBJCXX)
        add_executable(sep-gui ${CORE_SOURCES} src/gui_core.cpp src/gui_cocoa.mm)
        target_include_directories(sep-gui PRIVATE src)
        target_compile_options(sep-gui PRIVATE -fobjc-arc)
        target_link_libraries(sep-gui PRIVATE OpenSSL::Crypto ZLIB::ZLIB Threads::Threads "-framework Cocoa")
    endif()
    if(SEP_BUILD_GUI AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
        find_package(PkgConfig QUIET)
        if(PKG_CONFIG_FOUND)
            pkg_check_modules(GTK3 QUIET IMPORTED_TARGET gtk+-3.0)
        endif()
        if(GTK3_FOUND)
            add_executable(sep-gui ${CORE_SOURCES} src/gui_core.cpp src/gui_gtk.cpp)
            target_include_directories(sep-gui PRIVATE src)
            target_link_libraries(sep-gui PRIVATE OpenSSL::Crypto ZLIB::ZLIB Threads::Threads ${CMAKE_DL_LIBS} PkgConfig::GTK3)
            target_compile_options(sep-gui PRIVATE -Wall -Wextra)
        else()
            message(STATUS "GTK3 not found - skipping sep-gui (CLI only)")
        endif()
    endif()
endif()

target_include_directories(sep PRIVATE src)
if(WIN32)
    target_include_directories(sep_cli PRIVATE src)
    foreach(tgt sep sep_cli)
        target_compile_definitions(${tgt} PRIVATE _WIN32_WINNT=0x0A00 NTDDI_VERSION=0x0A000000 UNICODE _UNICODE)
        target_link_libraries(${tgt} PRIVATE
            OpenSSL::Crypto ZLIB::ZLIB
            ws2_32 crypt32 comctl32 ole32 oleaut32 uuid shell32 gdi32 comdlg32 user32 advapi32 msimg32 uxtheme dwmapi
        )
    endforeach()
else()
    find_package(Threads REQUIRED)
    target_link_libraries(sep PRIVATE OpenSSL::Crypto ZLIB::ZLIB Threads::Threads ${CMAKE_DL_LIBS})
    target_compile_options(sep PRIVATE -Wall -Wextra)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_link_options(sep PRIVATE -static-libstdc++ -static-libgcc)
    endif()
endif()

if(MSVC)
    foreach(tgt sep sep_cli)
        target_compile_options(${tgt} PRIVATE /utf-8 /W4)
        # app.rc already embeds resources/app.manifest; stop the linker adding a second one (CVT1100).
        target_link_options(${tgt} PRIVATE /MANIFEST:NO)
    endforeach()
elseif(WIN32)
    # -municode selects the wWinMain/wmain wide-character CRT entry point.
    # The three -static* flags fold the mingw runtime into sep.exe so nothing
    # besides standard Windows DLLs is needed to run it.
    foreach(tgt sep sep_cli)
        target_compile_options(${tgt} PRIVATE -municode -Wall -Wextra)
        target_link_options(${tgt} PRIVATE -municode -static-libgcc -static-libstdc++ -static)
    endforeach()
    target_link_options(sep PRIVATE -mwindows)
endif()

# `sep selftest` right after building is the fastest way to confirm this
# build is byte-compatible with the live web app (see src/selftest_vectors.h).
add_custom_target(run_selftest
    COMMAND sep selftest
    DEPENDS sep
    WORKING_DIRECTORY $<TARGET_FILE_DIR:sep>
    COMMENT "Running sep selftest "
)
