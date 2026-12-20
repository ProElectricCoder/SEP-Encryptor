<p align="center">
  <img src="resources/app_source.svg" width="120" alt="SEP Encryptor logo">
</p>

<h1 align="center">SEP Encryptor</h1>

<p align="center">
  Native Windows CLI + GUI for <a href="https://proelectriccoder.github.io/Projects/SEP/">SEP Encryptor</a>.<br>
  Byte-compatible with the web app: encrypt here, decrypt there, and vice versa.
</p>

<p align="center">
  <a href="https://github.com/ProElectricCoder/SEP-Encryptor/actions/workflows/build.yml"><img src="https://github.com/ProElectricCoder/SEP-Encryptor/actions/workflows/build.yml/badge.svg" alt="Build status"></a>
</p>

```
sep encrypt file.txt
sep encryptdir MyFolder
```

It implements the same scheme as the web app's `sep-crypto.js` (SEP1 container, XOR stream cipher, optional AES-256-GCM second layer), plus **SEP2**, the strong format (see below). C++17, Win32, no installer, no admin rights.

## SEP2: the strong format

SEP1's XOR layer used the password itself, repeated, as the key, so any known plaintext reveals it. **SEP2 is now the default when encrypting.** It keeps SEP's idea of a keyed stream cipher but uses real primitives:

- three selectable suites sharing one container: **ChaCha20-Poly1305** (default), **HMAC-SHA256 CTR + HMAC** (an XOR stream cipher with a real PRF keystream), and **AES-256-GCM**;
- PBKDF2-HMAC-SHA256 (600000 iterations) with a fresh random salt and nonce for every file;
- password, key file, or both;
- everything authenticated, header included, in chunks: tampering, truncation and reordering are rejected before any output.

```
sep encrypt file.txt                              SEP2, ChaCha20-Poly1305, password prompt
sep encrypt file.txt -k key.sep                   SEP2, key file only
sep encrypt file.txt -p pwd -k key.sep --suite aes    SEP2, password + key file, AES-256-GCM
sep decrypt file.enc                              SEP2 files are detected automatically
sep encrypt file.txt -s both_pwd                  legacy SEP1 mode, only if you need web-app compatibility
```

The format is specified in [docs/SEP2.md](docs/SEP2.md). The JS reference is `reference/sep2-crypto.js`; `node reference/sep2-test.mjs` runs its tests (RFC 8439 vector, comparison against OpenSSL, tamper tests), and `node reference/verify_cpp_sep2.mjs` cross-checks the built CLI against it in both directions. SEP1 files still decrypt. The Windows, Linux and macOS apps offer SEP2 in their strategy dropdown ("SEP2 Strong: ChaCha20-Poly1305 / HMAC-SHA256 CTR / AES-256-GCM", the default) and open SEP2 files whatever is selected.

## Download

Every push is compiled by GitHub Actions on all supported platforms. Publishing a release is one command:

```
git tag v5
git push origin v5
```

The workflow then builds every target below, runs `sep selftest` on each, and attaches the results (plus `SHA256SUMS.txt`) to a new release on the [Releases page](https://github.com/ProElectricCoder/SEP-Encryptor/releases). Every push to `main` also refreshes a rolling **nightly** pre-release with all the files, so there is always a download without tagging anything. Build artifacts are also on the [Actions tab](https://github.com/ProElectricCoder/SEP-Encryptor/actions/workflows/build.yml).

| Platform | File | Contents |
|---|---|---|
| Windows x64 | `sep-windows-x64.zip` | `sep.exe` (GUI) and `sep.com` (terminal CLI), right-click menu, PATH and file-type setup |
| Linux x64 / arm64 | `sep-linux-x64.tar.gz`, `sep-linux-arm64.tar.gz` | `sep` (static CLI), `sep-gui` (GTK 3 GUI), desktop entry, `install.sh` |
| macOS Apple Silicon / Intel | `sep-macos-arm64.tar.gz`, `sep-macos-x64.tar.gz` | `SEP Encryptor.app` (native AppKit GUI) and `sep` (CLI) |

Each platform has its own GUI code, so nothing is bundled that the platform does not need: the Windows GUI is plain Win32 (`src/gui.cpp`), Linux uses the system GTK 3 (`src/gui_gtk.cpp`), and macOS uses the system AppKit (`src/gui_cocoa.mm`). They share the encryption core and the batch logic in `src/gui_core.cpp`. No Qt, no bundled toolkit, no runtime download. The Linux GUI needs GTK 3 installed (it is on practically every desktop distro; `librsvg` supplies the logo).

The Explorer right-click menu, PATH setup and file-type registration are Windows-only.

**Linux:** extract, then `./install.sh` puts `sep` and `sep-gui` in `~/.local/bin` and adds an app-menu entry. **macOS:** drag `SEP Encryptor.app` to Applications. It is ad-hoc signed, not notarized, so the first launch needs right-click, Open (or `xattr -dr com.apple.quarantine "SEP Encryptor.app"`).

**Signing:** the Windows files are signed as "ProElectricCoder" with a self-signed certificate. That puts the publisher name in the file's properties and the prompts, but Windows does not trust a self-signed certificate, so SmartScreen can still warn on a new download (More info, then Run anyway). Use `SHA256SUMS.txt` to check a download. For one stable signing identity across releases, run `scripts/make-signing-cert.ps1` once and add its two values as the `SIGN_PFX_BASE64` and `SIGN_PFX_PASSWORD` repository secrets; without them each build signs with a fresh one-off certificate.

On Windows, extract the zip anywhere and double-click `sep.exe`. The first launch copies both files to `%LOCALAPPDATA%\Programs\SEP` (so the command is always `sep`, whatever the download was called) and sets up PATH, the right-click menu and file types for your account (see [Automatic setup](#automatic-setup-path-right-click-menu-file-types)).

## What the CI does

[`.github/workflows/build.yml`](.github/workflows/build.yml) runs a matrix of five jobs:

1. Builds with CMake and vcpkg (OpenSSL and zlib linked statically; Windows uses MSVC with the static CRT via the `ci-release` preset).
2. Runs `sep selftest` on that build, which decrypts ciphertexts produced by the real `sep-crypto.js` and round-trips fresh data. A failure fails the job.
3. Packages the binary and uploads it as an artifact.
4. On `v*` tags, a final job collects every artifact, writes checksums and publishes the release.

## Building locally

Linux/macOS, with OpenSSL and zlib dev packages installed (and GTK 3 dev packages on Linux for `sep-gui`; pass `-DSEP_BUILD_GUI=OFF` for the CLI only):

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
./build/sep selftest
./build/sep-gui          # Linux/macOS GUI
```

Windows (GUI + CLI):

Requires a C++17 compiler (Visual Studio 2022 recommended) and CMake 3.20+. OpenSSL and zlib come from vcpkg, declared in `vcpkg.json`.

One-time vcpkg setup:

```powershell
git clone https://github.com/microsoft/vcpkg C:\vcpkg
C:\vcpkg\bootstrap-vcpkg.bat
setx VCPKG_ROOT C:\vcpkg
```

Open a new terminal afterwards so the variable is picked up, then from a Developer PowerShell:

```powershell
cmake --preset ci-release          # single static sep.exe (same as CI)
cmake --build --preset ci-release
build\ci-release\sep.exe selftest
```

Presets: `x64-release` and `x64-debug` use the dynamic `x64-windows` triplet (the exe needs the DLLs sitting next to it), `ci-release` is fully static.

**Self-check on your own build:** `sep selftest`.

## CLI

```
sep encrypt <file...>          Encrypt one or more files (a folder here auto-recurses)
sep decrypt <file...>          Decrypt one or more .enc files
sep encryptdir <folder...>     Encrypt a folder tree, preserving structure
sep decryptdir <folder...>     Decrypt a folder tree, preserving structure
sep genkey [file.sep]          Generate a new 1024-byte key file (default key.sep)
sep selftest                    Verify this build against embedded known-answer vectors
sep install-shell                Add sep to PATH, the right-click menu, and .sep/.enc file types
sep uninstall-shell              Undo all of the above
sep                                 (no args) launch the GUI
```

Options: `-p/--password`, `-p2/--password2` (double-layer, different-per-layer
mode), `-k/--key <file.sep>`, `-s/--strategy <both|both_pwd|sep_key|sep_pwd|aes_pwd>`
(default `both_pwd`, matching the web app's default), `-o/--out <dir>`,
`--replace` (write into the source folder instead of alongside/sibling),
`-y/--yes` (skip the batch confirmation prompt).

If a password is needed and wasn't passed with `-p`, you're prompted for it
interactively with input hidden (confirmed twice on encrypt, once on
decrypt) - the same way `ssh-keygen` or `openssl` do it, so passwords never
end up in your shell history.

```
sep encrypt report.docx
sep encrypt a.txt b.txt --strategy sep_key --key key.sep
sep encryptdir MyProject -o D:\Backups\MyProject.enc
sep decrypt report.enc -p "correct horse battery staple"
```

## GUI

Running `sep.exe` with no arguments opens a window: add files or a whole
folder (drag-and-drop works too), pick a strategy, enter credentials, pick
an output folder (leave it blank to write next to the source), Encrypt or
Decrypt. Double-click a name in the list to rename it before encrypting -
that's the name (and, for every strategy except AES-only, the extension)
that gets baked into the output file.

### Automatic setup (PATH, right-click menu, file types)

The first time the GUI starts, `sep.exe` sets itself up for your Windows
account only. Everything is written under `HKEY_CURRENT_USER`, so there is
no admin prompt and no installer:

- **PATH**: `%LOCALAPPDATA%\Programs\SEP` (where the first launch installs `sep.exe` and `sep.com`) is added to your user PATH, so
  `sep encrypt file.txt` works from any new terminal. Terminals that were
  already open need to be reopened.
- **Right-click menu**: "Encrypt with SEP" for files and folders, and
  "Decrypt with SEP" for `.enc` files and folders. Selecting several items
  opens one window listing all of them, not one window per item (a named
  mutex plus `WM_COPYDATA` collapses however many times Explorer launches
  the command, since that varies by Windows build).
- **File types**: `.sep` shows as "SEP Encryptor Key File" and `.enc` as
  "SEP Encrypted File", both with the app icon. Double-clicking a `.sep`
  loads it as the key; double-clicking an `.enc` opens it ready to decrypt.
  If another app already owns `.sep` or `.enc` on your PC, that extension is
  left alone rather than overridden (the right-click Decrypt entry still
  works either way).

The bottom-right button in the GUI ("Remove SEP integration" / "Add SEP
integration") toggles all of this, and `sep install-shell` /
`sep uninstall-shell` do the same from a terminal. Got a newer `sep.exe`? Run `sep install-shell` from the folder you extracted it to
to replace the installed copy.

Windows 11 note: the trimmed default right-click menu may put third-party
entries under "Show more options". That is a Windows behavior this app can't
change.

## Compatibility & how it was verified

`src/sep_crypto.cpp` mirrors every exported function in `sep-crypto.js`
1:1 - `packSEP1`/`unpackSEP1`, `createKeyFromPassword`'s stretch-and-repeat
(including that a key-file password never actually consumes the salt bytes,
since the base64'd 1024-byte key is already longer than the 1024-byte
derived key - that's how the web app behaves too, so it's preserved here
rather than "fixed"), `encryptSEP`/`decryptSEP`, `encryptAES`/`decryptAES`
(WebCrypto's convention of appending the 16-byte GCM tag to the ciphertext
is replicated with OpenSSL's separate-tag API), and `encryptFile`/
`decryptFile`'s double-gzip nesting for the two-layer strategies.

This was validated, not just written to look right: a small Node script
runs the actual `sep-crypto.js` to produce real ciphertexts (unicode
passwords included), which the C++ decrypts and compares byte-for-byte;
separately, the C++ encrypts fresh data which that same Node script then
decrypts. All five strategies pass in both directions. The vectors from
that process are embedded in `src/selftest_vectors.h` so `sep selftest`
re-checks the same thing on your own build.

## Project layout

```
CMakeLists.txt / CMakePresets.json / vcpkg.json   build configuration
.github/workflows/build.yml   CI: build, selftest, artifact, release
reference/ + vectors/        the real sep-crypto.js and the scripts that generated the known-answer vectors
resources/                       icon (app.ico built from app_source.svg, the web app's favicon), manifest (ComCtl32 v6, Per-Monitor-V2 DPI, asInvoker), version info
src/
  sep_crypto.h/.cpp                the port of sep-crypto.js - SEP1, XOR, gzip, PBKDF2, AES-256-GCM
  sep2.h/.cpp                      SEP2 strong format (ChaCha20-Poly1305 / HMAC-CTR / AES-256-GCM)
  strategy.h/.cpp                    the 5 strategy-dropdown options, shared by CLI and GUI
  fileops.h/.cpp                     UTF-8-safe file I/O + recursive directory listing
  selftest.h/.cpp + selftest_vectors.h   embedded known-answer tests (see above)
  cli.h/.cpp                          argument parsing + commands
  gui.h/.cpp                           the Win32 window (hardcoded cubicGradient background, owner-drawn dark UI)
  platform.h + platform_win.cpp    masked password console input, exe-self-path
  shell_integration.h/.cpp        PATH, right-click menu, .sep/.enc file types (HKCU, no admin)
  main.cpp                              wWinMain: routes to CLI (console-attached) or GUI
```

## Known limitations

- Whole files are read into memory (matches the web app, which uses
  `file.arrayBuffer()`) - fine for typical documents/media, not ideal for
  huge files.
- The GUI is a fixed-size window; it doesn't reflow on resize.
