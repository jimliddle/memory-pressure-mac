#!/bin/bash
# Double-click this file in Finder to build Memory Pressure and install it
# into ~/Applications. Needs Apple's Command Line Tools (swiftc).
set -euo pipefail
cd "$(dirname "$0")"
exec > >(tee build.log) 2>&1

echo "==> Building Memory Pressure"

if ! xcrun --find swiftc >/dev/null 2>&1; then
    echo "The Swift compiler isn't installed."
    echo "A dialog will open to install Apple's Command Line Tools."
    echo "When it finishes, double-click this file again."
    xcode-select --install || true
    exit 1
fi

APP="build/Memory Pressure.app"
rm -rf build
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp Info.plist "$APP/Contents/Info.plist"

xcrun swiftc -O \
    -target arm64-apple-macos13.0 \
    -o "$APP/Contents/MacOS/MemoryPressure" \
    Sources/main.swift

codesign --force --sign - "$APP"

DEST="$HOME/Applications"
mkdir -p "$DEST"
pkill -x MemoryPressure 2>/dev/null || true
rm -rf "$DEST/Memory Pressure.app"
cp -R "$APP" "$DEST/"

echo "==> Installed to $DEST/Memory Pressure.app"
open "$DEST/Memory Pressure.app"
echo "==> Running. Look for the gauge in your menu bar."
