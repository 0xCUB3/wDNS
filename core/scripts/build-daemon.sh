#!/usr/bin/env bash
# Builds wdnsd for Linux (x86_64 and arm64, static) and Windows (x86_64)
# into build/daemon/, with cargo-zigbuild (brew install cargo-zigbuild zig).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/build/daemon"
TOOLCHAIN="${WDNS_TOOLCHAIN:-1.98}"
export PATH="$HOME/.cargo/bin:$PATH"
mkdir -p "$OUT"
version="$(grep -m1 '^version' "$ROOT/daemon/Cargo.toml" | cut -d'"' -f2)"
for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl x86_64-pc-windows-gnu; do
    rustup target add --toolchain "$TOOLCHAIN" "$target" >/dev/null
    rustup run "$TOOLCHAIN" cargo zigbuild --release --manifest-path "$ROOT/Cargo.toml" -p wdns-daemon --target "$target"
    case "$target" in
        *windows*) (cd "$ROOT/target/$target/release" && zip -q -j "$OUT/wdnsd-$version-windows-x86_64.zip" wdnsd.exe) ;;
        x86_64-*) tar -czf "$OUT/wdnsd-$version-linux-x86_64.tar.gz" -C "$ROOT/target/$target/release" wdnsd ;;
        aarch64-*) tar -czf "$OUT/wdnsd-$version-linux-arm64.tar.gz" -C "$ROOT/target/$target/release" wdnsd ;;
    esac
done
ls -la "$OUT"
