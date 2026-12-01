"""experiments/heldout/select_heldout.py: choose the held-out validation samples.

Usage: python3 experiments/heldout/select_heldout.py <BenchmarkJava dir> [--per-category 16] [--seed 2026]
Picks samples that were NOT in the original 272 (experiments/per_sample_d469d750.csv), per_category per
category, half vulnerable and half clean, and writes experiments/heldout/heldout_manifest.csv.
The "trial" column marks one vulnerable and one clean sample per category (16 in total) for a quick trial run;
the trial samples are part of the held-out set, not extra data.
Commit the manifest BEFORE running any tool on it.
"""
import argparse, csv, os, random, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", ".."))
from data.prepare_owasp_samples import CATEGORY_MAP

ap = argparse.ArgumentParser()
ap.add_argument("benchmark_dir"); ap.add_argument("--per-category", type=int, default=16); ap.add_argument("--seed", type=int, default=2026)
a = ap.parse_args()
if a.per_category % 2: sys.exit("--per-category must be even so each category is half vulnerable and half clean")
used = {r["sample_id"] for r in csv.DictReader(open(os.path.join(HERE, "..", "per_sample_d469d750.csv")))}
expected = os.path.join(a.benchmark_dir, "expectedresults-1.2.csv")
code = os.path.join(a.benchmark_dir, "src", "main", "java", "org", "owasp", "benchmark", "testcode")
if not os.path.exists(expected) or not os.path.isdir(code): sys.exit("Not a BenchmarkJava folder: " + a.benchmark_dir)
pool = {c: {"Vulnerable": [], "Clean": []} for c in CATEGORY_MAP.values()}
with open(expected, newline="") as f:
    next(f)
    for row in csv.reader(f):
        if len(row) < 4 or row[1].strip() not in CATEGORY_MAP: continue
        name = row[0].strip()
        if name in used or not os.path.exists(os.path.join(code, name + ".java")): continue
        pool[CATEGORY_MAP[row[1].strip()]]["Vulnerable" if row[2].strip().lower() == "true" else "Clean"].append(name)
rnd = random.Random(a.seed); out = []; half = a.per_category // 2
for cat in sorted(pool):
    for gt in ("Vulnerable", "Clean"):
        ids = sorted(pool[cat][gt]); rnd.shuffle(ids)
        if len(ids) < half: sys.exit(f"Not enough unused {gt} samples in {cat}")
        for k, sid in enumerate(ids[:half]):
            out.append({"sample_id": sid, "cwe_category": cat, "ground_truth": gt, "trial": 1 if k == 0 else 0})
rnd.shuffle(out)
dest = os.path.join(HERE, "heldout_manifest.csv")
with open(dest, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=["sample_id", "cwe_category", "ground_truth", "trial"]); w.writeheader(); w.writerows(out)
assert not ({r["sample_id"] for r in out} & used)
print(f"Wrote {len(out)} samples ({sum(r['trial'] for r in out)} marked trial) to {dest}")
