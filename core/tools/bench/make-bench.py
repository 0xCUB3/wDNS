"""Writes the 2M-domain benchmark inputs into core/.cache/bench.

synthetic.txt: random names so the real union plus these is about 2,000,000.
queries.txt: 1,000,000 lookups, half under blocked names (real and synthetic,
with extra labels), half random names that match nothing.
Usage: python3 -I tools/bench/make-bench.py <cache-dir> <real-union-count>
"""
import os, random, sys

cache, real = sys.argv[1], int(sys.argv[2])
out = os.path.join(cache, "bench")
os.makedirs(out, exist_ok=True)
r = random.Random(2026)
alpha = "abcdefghijklmnopqrstuvwxyz0123456789"
tlds = ["com", "net", "org", "io", "de", "co.uk", "fr", "ru", "app", "xyz", "info", "jp"]

def name(labels):
    return ".".join("".join(r.choice(alpha) for _ in range(r.randint(3, 12))) for _ in range(labels)) + "." + r.choice(tlds)

synthetic = set()
while len(synthetic) < 2_000_000 - real:
    synthetic.add(name(r.randint(1, 3)))
synthetic = sorted(synthetic)
with open(os.path.join(out, "synthetic.txt"), "w") as f:
    f.write("\n".join(synthetic) + "\n")

real_names = []
for line in open(os.path.join(cache, "lists", "hagezi-ultimate.onlydomains.txt")):
    line = line.strip()
    if line and not line.startswith("#"):
        real_names.append(line)
queries = []
for i in range(1_000_000):
    if i % 2 == 0:
        base = r.choice(real_names) if i % 4 == 0 else r.choice(synthetic)
        queries.append(("x%d." % r.randint(0, 99) if r.random() < 0.5 else "") + base)
    else:
        queries.append(name(r.randint(1, 4)))
with open(os.path.join(out, "queries.txt"), "w") as f:
    f.write("\n".join(queries) + "\n")
print(len(synthetic), "synthetic,", len(queries), "queries")
