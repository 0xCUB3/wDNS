#!/usr/bin/env bash
# Compiles app/Shared/WDNS.swift, SystemResolvers.swift and Settings.swift with scripts/smoke-core.swift against the
# macOS slice of WDNS.xcframework and runs it. Needs no signing.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CORE="$HERE/../../core"
"$CORE/scripts/build-xcframework.sh" >/dev/null
SLICE="$CORE/build/WDNS.xcframework/macos-arm64_x86_64"
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT
# Top-level code compiles only from a file named main.swift.
cp "$HERE/smoke-core.swift" "$OUT/main.swift"
swiftc -O -o "$OUT/smoke" -I "$SLICE/Headers" -L "$SLICE" -lwdns \
    "$HERE/../Shared/WDNS.swift" "$HERE/../Shared/SystemResolvers.swift" "$HERE/../Shared/Settings.swift" "$HERE/../Shared/GroupIdentifier.swift" "$OUT/main.swift"
"$OUT/smoke" "$CORE/tests/fixtures/tls/curl-clienthello.bin"
