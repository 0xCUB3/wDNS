#!/usr/bin/env bash
# Archives the AppStore configuration and uploads it to App Store Connect for
# TestFlight:  testflight.sh ios|mac
#
# Signs manually with the Apple Distribution certificate and the App Store
# profiles ("wDNS iOS App Store", "wDNS URL Filter iOS App Store", "wDNS
# Share iOS App Store", "wDNS Widgets iOS App Store" and "wDNS Mode Monitor
# iOS App Store" for iOS, "wDNS App
# Store", "wDNS Network App Store" and "wDNS Widgets App Store" for the Mac); the team
# API key isn't allowed to use cloud signing. Uploads with the same API key
# as release.sh: WDNS_ASC_KEY, WDNS_ASC_KEY_ID, WDNS_ASC_ISSUER.
# Bump CURRENT_PROJECT_VERSION in project.yml first: a build number can be
# uploaded once per platform.
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
PLATFORM="${1:?usage: testflight.sh ios|mac}"
: "${WDNS_ASC_KEY:?path to the App Store Connect API key (.p8)}"
: "${WDNS_ASC_KEY_ID:?API key ID}"
: "${WDNS_ASC_ISSUER:?API key issuer ID}"
INSTALLER_CERT=""
case "$PLATFORM" in
    ios) SCHEME=wDNS-iOS DEST=generic/platform=iOS
         PROFILES="<key>skula.wDNS</key><string>wDNS iOS App Store</string>
  <key>skula.wDNS.urlfilter</key><string>wDNS URL Filter iOS App Store</string>
  <key>skula.wDNS.share</key><string>wDNS Share iOS App Store</string>
  <key>skula.wDNS.widgets</key><string>wDNS Widgets iOS App Store</string>
  <key>skula.wDNS.modemonitor</key><string>wDNS Mode Monitor iOS App Store</string>
  <key>skula.wDNS.localdns</key><string>wDNS Local DNS iOS App Store</string>" ;;
    mac) SCHEME=wDNS DEST=generic/platform=macOS
         INSTALLER_CERT="<key>installerSigningCertificate</key><string>3rd Party Mac Developer Installer</string>"
         PROFILES="<key>skula.wDNS</key><string>wDNS App Store</string>
  <key>skula.wDNS.network</key><string>wDNS Network App Store</string>
  <key>skula.wDNS.widgets</key><string>wDNS Widgets App Store</string>
  <key>skula.wDNS.urlfilter</key><string>wDNS URL Filter App Store</string>" ;;
    *) echo "usage: testflight.sh ios|mac"; exit 2 ;;
esac
OUT="$HERE/build/testflight-$PLATFORM"
rm -rf "$OUT"
mkdir -p "$OUT"
cd "$HERE"
xcodegen generate >/dev/null

# Alpha TestFlight builds keep wDNS Everywhere enabled by default; pass
# WDNS_EVERYWHERE=NO when cutting a 1.0 App Store release candidate.
WDNS_EVERYWHERE="${WDNS_EVERYWHERE:-YES}"

# The archive is signed for development first; the API key lets Xcode make
# any missing development profile (Xcode itself has no account signed in).
xcodebuild -project wDNS.xcodeproj -scheme "$SCHEME" -configuration AppStore -destination "$DEST" \
    -archivePath "$OUT/wDNS.xcarchive" -allowProvisioningUpdates -authenticationKeyPath "$WDNS_ASC_KEY" \
    -authenticationKeyID "$WDNS_ASC_KEY_ID" -authenticationKeyIssuerID "$WDNS_ASC_ISSUER" \
    WDNS_EVERYWHERE="$WDNS_EVERYWHERE" archive > "$OUT/archive.log" 2>&1 || {
    grep -E "error:|ARCHIVE" "$OUT/archive.log" || tail -n 30 "$OUT/archive.log"
    exit 1
}
grep -E "ARCHIVE" "$OUT/archive.log" || true
test -d "$OUT/wDNS.xcarchive"

cat > "$OUT/ExportOptions.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>method</key><string>app-store-connect</string>
<key>destination</key><string>upload</string>
<key>teamID</key><string>DNP7DGUB7B</string>
<key>signingStyle</key><string>manual</string>
<key>signingCertificate</key><string>Apple Distribution</string>
$INSTALLER_CERT
<key>provisioningProfiles</key><dict>
  $PROFILES
</dict>
<key>manageAppVersionAndBuildNumber</key><false/>
</dict></plist>
PLIST

xcodebuild -exportArchive -archivePath "$OUT/wDNS.xcarchive" -exportOptionsPlist "$OUT/ExportOptions.plist" \
    -exportPath "$OUT/export" -authenticationKeyPath "$WDNS_ASC_KEY" \
    -authenticationKeyID "$WDNS_ASC_KEY_ID" -authenticationKeyIssuerID "$WDNS_ASC_ISSUER" > "$OUT/export.log" 2>&1 || true
grep -E "error|EXPORT|Upload" "$OUT/export.log" || true
grep -q "EXPORT SUCCEEDED" "$OUT/export.log" || { echo "upload failed; see $OUT/export.log"; exit 1; }
echo "uploaded $(/usr/libexec/PlistBuddy -c 'Print :ApplicationProperties:CFBundleShortVersionString' "$OUT/wDNS.xcarchive/Info.plist") ($(/usr/libexec/PlistBuddy -c 'Print :ApplicationProperties:CFBundleVersion' "$OUT/wDNS.xcarchive/Info.plist")) for $PLATFORM; it shows in TestFlight after processing"
