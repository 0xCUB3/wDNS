#!/usr/bin/env bash
# Builds the Debug Mac app and installs it in /Applications (system
# extensions only run from there), replacing what's installed, then opens it.
# Bump CURRENT_PROJECT_VERSION in project.yml first: sysextd replaces a
# running extension only when the version changes.
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
cd "$HERE"
xcodegen generate >/dev/null
xcodebuild -project wDNS.xcodeproj -scheme wDNS -configuration Debug -destination platform=macOS \
    -derivedDataPath build/dev build | grep -E "error:|BUILD"
APP="$HERE/build/dev/Build/Products/Debug/wDNS.app"
test -d "$APP"
osascript -e 'quit app "wDNS"' 2>/dev/null || true
sleep 1
rm -rf /Applications/wDNS.app
cp -R "$APP" /Applications/wDNS.app
open /Applications/wDNS.app
echo "installed $(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' /Applications/wDNS.app/Contents/Info.plist)"
