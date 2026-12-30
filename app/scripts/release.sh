#!/usr/bin/env bash
# Builds a notarized, stapled Developer ID wDNS.app and DMG into app/build/release.
#
# Archive and export, not `xcodebuild build`: only they sign with a secure
# timestamp and without the get-task-allow debugging entitlement, which
# notarization refuses.
#
# Notarization uses an App Store Connect API key:
#   WDNS_ASC_KEY (path to AuthKey_<id>.p8), WDNS_ASC_KEY_ID, WDNS_ASC_ISSUER
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$HERE/build/release"
: "${WDNS_ASC_KEY:?path to the App Store Connect API key (.p8)}"
: "${WDNS_ASC_KEY_ID:?API key ID}"
: "${WDNS_ASC_ISSUER:?API key issuer ID}"

rm -rf "$OUT"
mkdir -p "$OUT"
cd "$HERE"
xcodegen generate >/dev/null

xcodebuild -project wDNS.xcodeproj -scheme wDNS -configuration Release \
    -archivePath "$OUT/wDNS.xcarchive" archive | grep -E "error:|ARCHIVE" || true
test -d "$OUT/wDNS.xcarchive"

cat > "$OUT/ExportOptions.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>method</key><string>developer-id</string>
    <key>teamID</key><string>DNP7DGUB7B</string>
    <key>signingStyle</key><string>manual</string>
    <key>provisioningProfiles</key>
    <dict>
        <key>skula.wDNS</key><string>wDNS Developer ID</string>
        <key>skula.wDNS.network</key><string>wDNS Network Developer ID</string>
        <key>skula.wDNS.urlfilter</key><string>wDNS URL Filter Developer ID</string>
    </dict>
</dict>
</plist>
PLIST
xcodebuild -exportArchive -archivePath "$OUT/wDNS.xcarchive" \
    -exportOptionsPlist "$OUT/ExportOptions.plist" -exportPath "$OUT" | grep -E "error:|EXPORT" || true
APP="$OUT/wDNS.app"
codesign --verify --deep --strict "$APP"

ditto -c -k --keepParent "$APP" "$OUT/wDNS.zip"
xcrun notarytool submit "$OUT/wDNS.zip" --key "$WDNS_ASC_KEY" --key-id "$WDNS_ASC_KEY_ID" \
    --issuer "$WDNS_ASC_ISSUER" --wait | tee "$OUT/notarize.log"
grep -q "status: Accepted" "$OUT/notarize.log"
xcrun stapler staple "$APP"
spctl -a -vv -t exec "$APP"

# A DMG for alpha testers: the stapled app and a link to /Applications,
# signed, notarized and stapled itself so Gatekeeper accepts it offline.
VERSION="$(defaults read "$APP/Contents/Info" CFBundleShortVersionString)-$(defaults read "$APP/Contents/Info" CFBundleVersion)"
DMG="$OUT/wDNS-$VERSION.dmg"
STAGE="$OUT/dmg"
mkdir -p "$STAGE"
ditto "$APP" "$STAGE/wDNS.app"
ln -s /Applications "$STAGE/Applications"
hdiutil create -volname wDNS -srcfolder "$STAGE" -format UDZO -ov "$DMG" >/dev/null
# The Developer ID certificate the provisioning profiles name (two share the name).
codesign --sign 8F150A5A78B7E2133F9239123B90B22DED71B358 --timestamp "$DMG"
xcrun notarytool submit "$DMG" --key "$WDNS_ASC_KEY" --key-id "$WDNS_ASC_KEY_ID" \
    --issuer "$WDNS_ASC_ISSUER" --wait | tee "$OUT/notarize-dmg.log"
grep -q "status: Accepted" "$OUT/notarize-dmg.log"
xcrun stapler staple "$DMG"
spctl -a -vv -t open --context context:primary-signature "$DMG"
# Point the Homebrew cask at this build.
CASK="$HERE/../packaging/homebrew/Casks/wdns.rb"
SHA=$(shasum -a 256 "$DMG" | cut -d' ' -f1)
sed -i '' -e "s/^  version \".*\"/  version \"${VERSION/-/,}\"/" -e "s/^  sha256 \".*\"/  sha256 \"$SHA\"/" "$CASK"
echo "$APP"
echo "$DMG"
echo "cask: version ${VERSION/-/,}, sha256 $SHA (publish the DMG as release v$VERSION)"
