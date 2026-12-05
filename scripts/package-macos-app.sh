#!/bin/sh
# Builds "SEP Encryptor.app" from an already-built build dir. Usage: package-macos-app.sh <build-dir> <out-dir> [version]
set -e
BUILD="$1"; OUT="$2"; VER="${3:-5}"
APP="$OUT/SEP Encryptor.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BUILD/sep-gui" "$APP/Contents/MacOS/SEP Encryptor"
cp "$BUILD/sep" "$APP/Contents/MacOS/sep"
cp resources/app.icns "$APP/Contents/Resources/AppIcon.icns"
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>SEP Encryptor</string>
  <key>CFBundleDisplayName</key><string>SEP Encryptor</string>
  <key>CFBundleIdentifier</key><string>io.github.proelectriccoder.sep</string>
  <key>CFBundleExecutable</key><string>SEP Encryptor</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VER</string>
  <key>CFBundleVersion</key><string>$VER</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>CFBundleDocumentTypes</key><array><dict>
    <key>CFBundleTypeName</key><string>Any file</string>
    <key>CFBundleTypeRole</key><string>Viewer</string>
    <key>LSItemContentTypes</key><array><string>public.data</string><string>public.folder</string></array>
  </dict></array>
</dict></plist>
PLIST
# ad-hoc sign so Apple Silicon will run it
codesign --force --deep --sign - "$APP" || true
