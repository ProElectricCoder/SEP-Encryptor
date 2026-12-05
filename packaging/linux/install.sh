#!/bin/sh
# Installs sep (CLI) and sep-gui for the current user. No root needed.
set -e
here="$(cd "$(dirname "$0")" && pwd)"
install -Dm755 "$here/sep" "$HOME/.local/bin/sep"
[ -f "$here/sep-gui" ] && install -Dm755 "$here/sep-gui" "$HOME/.local/bin/sep-gui"
install -Dm644 "$here/sep-encryptor.svg" "$HOME/.local/share/icons/hicolor/scalable/apps/sep-encryptor.svg"
install -Dm644 "$here/sep-encryptor.desktop" "$HOME/.local/share/applications/sep-encryptor.desktop"
command -v update-desktop-database >/dev/null && update-desktop-database "$HOME/.local/share/applications" 2>/dev/null || true
echo "Installed to ~/.local/bin (make sure it is on your PATH). Launch 'SEP Encryptor' from your app menu, or run: sep-gui"
