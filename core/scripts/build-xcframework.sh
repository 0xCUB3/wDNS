#!/usr/bin/env bash
# Builds build/WDNS.xcframework: libwdns.a (the wdns-ffi crate) for macOS
# (universal), iOS device and iOS simulator (universal), with ffi/include as
# headers (module WDNSCore). Follows wblock-engine's build-xcframework.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/build"
WORK="$OUT/slices"
HEADERS="$ROOT/ffi/include"
export MACOSX_DEPLOYMENT_TARGET=14.0
export IPHONEOS_DEPLOYMENT_TARGET=26.0

MAC_ARM=aarch64-apple-darwin
MAC_X86=x86_64-apple-darwin
IOS=aarch64-apple-ios
SIM_ARM=aarch64-apple-ios-sim
SIM_X86=x86_64-apple-ios

# Run cargo through rustup: a Homebrew cargo or rustc on PATH has no std for
# the targets added through rustup.
TOOLCHAIN="${WDNS_TOOLCHAIN:-1.98}"
# Reuse an earlier build when nothing that goes into the library changed.
STAMP="$OUT/WDNS.xcframework.inputs"
inputs="$(cd "$ROOT" && { echo "$TOOLCHAIN"; find Cargo.toml Cargo.lock src ffi scripts/build-xcframework.sh -type f -print0 | sort -z | xargs -0 shasum; } | shasum | cut -d' ' -f1)"
if [[ -d "$OUT/WDNS.xcframework" && "$(cat "$STAMP" 2>/dev/null)" == "$inputs" ]]; then
    echo "WDNS.xcframework is current"
    exit 0
fi
export PATH="$HOME/.cargo/bin:$PATH"
command -v rustup >/dev/null || { echo "rustup is needed: https://rustup.rs" >&2; exit 1; }
rustup toolchain install "$TOOLCHAIN" --profile minimal >/dev/null
rustup target add --toolchain "$TOOLCHAIN" "$MAC_ARM" "$MAC_X86" "$IOS" "$SIM_ARM" "$SIM_X86" >/dev/null
for target in "$MAC_ARM" "$MAC_X86" "$IOS" "$SIM_ARM" "$SIM_X86"; do
    rustup run "$TOOLCHAIN" cargo build --release --manifest-path "$ROOT/Cargo.toml" -p wdns-ffi --lib --target "$target"
done
lib_path() { echo "$ROOT/target/$1/release/libwdns.a"; }

rm -rf "$WORK" "$OUT/WDNS.xcframework"
mkdir -p "$WORK/macos" "$WORK/ios" "$WORK/ios-simulator"
lipo -create "$(lib_path "$MAC_ARM")" "$(lib_path "$MAC_X86")" -output "$WORK/macos/libwdns.a"
cp "$(lib_path "$IOS")" "$WORK/ios/libwdns.a"
lipo -create "$(lib_path "$SIM_ARM")" "$(lib_path "$SIM_X86")" -output "$WORK/ios-simulator/libwdns.a"
strip -S "$WORK"/macos/libwdns.a "$WORK"/ios/libwdns.a "$WORK"/ios-simulator/libwdns.a

xcodebuild -create-xcframework \
    -library "$WORK/macos/libwdns.a" -headers "$HEADERS" \
    -library "$WORK/ios/libwdns.a" -headers "$HEADERS" \
    -library "$WORK/ios-simulator/libwdns.a" -headers "$HEADERS" \
    -output "$OUT/WDNS.xcframework"

# Keep the headers' timestamps: create-xcframework copies them as new files,
# and Xcode's cached module for WDNSCore then counts an unchanged header as
# modified and fails ("has been modified since the module file ... was built").
for header in "$HEADERS"/*; do
    find "$OUT/WDNS.xcframework" -name "$(basename "$header")" -exec touch -r "$header" {} +
done

du -h "$WORK"/*/libwdns.a
echo "$inputs" > "$STAMP"
