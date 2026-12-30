#!/usr/bin/env bash
# Fetches Apple's PIR tools and the OHTTP gateway at pinned commits into
# server/.deps, applies wDNS's patches and builds PIRProcessDatabase,
# PIRService, the gateway, the canary and the OHTTP probe.
#   patches/pirservice.patch  issuer keys on disk (--issuer-keys), reloaded
#     on SIGHUP; upstream makes a new key at every start, which invalidates
#     every token devices hold; memory given back after each reload
#     (malloc_trim), which glibc otherwise kept; and evaluation keys on disk
#     (--evaluation-keys), dropped after 14 idle days
#     (--evaluation-key-lifetime), or a day after use from iOS 27.3, which
#     upstream kept in memory forever; and one new key shared by a batch.
#   deploy/ohttp-gateway.patch  no response compression (AEAD ciphertext does
#     not compress) and SEED_SECRET_KEY redacted in the startup log.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DEPS="$HERE/../.deps"
HE_COMMIT=ab3f8cdef8e70b478567ae0d8451948824689876
PIR_COMMIT=bbb215355b87be40e081756d072f29cd8f9f000b
GATEWAY_COMMIT=01a9b0742834c5db1e05cfd809e69ce28dd3451d
mkdir -p "$DEPS"

fetch() { # repo dir commit
    [ -d "$DEPS/$2/.git" ] || git clone -q "https://github.com/$1.git" "$DEPS/$2"
    git -C "$DEPS/$2" fetch -q --depth 1 origin "$3" 2>/dev/null || true
    git -C "$DEPS/$2" checkout -q "$3"
}
fetch apple/swift-homomorphic-encryption swift-homomorphic-encryption "$HE_COMMIT"
fetch apple/pir-service-example pir-service-example "$PIR_COMMIT"
fetch gruberb/ohttp-gateway ohttp-gateway "$GATEWAY_COMMIT"

git -C "$DEPS/pir-service-example" checkout -q -- .
git -C "$DEPS/pir-service-example" clean -fdq -e .build
git -C "$DEPS/pir-service-example" apply "$HERE/patches/pirservice.patch"

git -C "$DEPS/ohttp-gateway" checkout -q -- .
git -C "$DEPS/ohttp-gateway" clean -fdq -e target
git -C "$DEPS/ohttp-gateway" apply "$HERE/../deploy/ohttp-gateway.patch"

(cd "$DEPS/swift-homomorphic-encryption" && swift build -c release --product PIRProcessDatabase)
(cd "$DEPS/pir-service-example" && swift build -c release --product PIRService)
(cd "$DEPS/ohttp-gateway" && cargo build --release)
(cd "$HERE/canary" && swift build -c release)
(cd "$HERE/ohttp-probe" && cargo build --release)
