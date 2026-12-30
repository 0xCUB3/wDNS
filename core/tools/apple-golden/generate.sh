#!/usr/bin/env bash
# Regenerates tests/fixtures/apple from Apple's own Bloom filter code.
#
# 1. Downloads Apple's "Filtering traffic by URL" sample (SimpleURLFilter,
#    SwiftBloomFilter, BloomFilterTool) into a temporary folder.
# 2. Copies the sample's shipped bloom_filter.plist and input_urls.txt, which
#    BloomFilterTool produced, as the first golden.
# 3. Compiles SwiftBloomFilter's sources with main.swift and writes plists for
#    the inputs in this folder at fixed seeds.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$HERE/../../tests/fixtures/apple"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
curl -sSfL -o "$WORK/s.zip" https://docs-assets.developer.apple.com/published/ab6517c07cf8/FilteringTrafficByURL.zip
unzip -q "$WORK/s.zip" -d "$WORK/sample"
SRC="$WORK/sample/SwiftBloomFilter/SwiftBloomFilter"
[[ -d "$SRC" ]] || SRC="$(dirname "$(find "$WORK/sample" -name BloomFilter.swift -path '*SwiftBloomFilter/*' | head -1)")"
mkdir -p "$OUT"
cp "$(find "$WORK/sample" -path '*SimpleURLFilterExtension/bloom_filter.plist' | head -1)" "$OUT/sample_bloom_filter.plist"
cp "$(find "$WORK/sample" -path '*BloomFilterTool/input_urls.txt' | head -1)" "$OUT/sample_input_urls.txt"
swiftc -O -o "$WORK/golden" "$SRC/BloomFilter.swift" "$SRC/FNV1aHash.swift" "$SRC/Murmur3Hash.swift" "$HERE/main.swift"
# name input tolerance seed
while read -r name input tolerance seed; do
    "$WORK/golden" "$HERE/$input" "$tolerance" "$seed" "$OUT/$name.plist"
    cp "$HERE/$input" "$OUT/$name.txt"
done <<CASES
domains_2000_p1e-5 domains_2000.txt 0.00001 42
domains_2000_p1e-8 domains_2000.txt 0.00000001 4294967295
idn_p0.001 idn.txt 0.001 624656550
CASES
echo "wrote $(ls "$OUT" | wc -l | tr -d ' ') files to $OUT"
