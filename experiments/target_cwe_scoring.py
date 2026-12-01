"""experiments/target_cwe_scoring.py: re-score run d469d750 by TARGET CWE for both tools.

Usage: python3 experiments/target_cwe_scoring.py [per_sample_csv] [out_dir]
Reads the per-sample CSV (which rules fired) and applies the policy in scoring/cwe_mapping.py.
Writes target_cwe_results.json and target_cwe_summary.md.
"""
import csv, json, os, random, sys
from collections import Counter, defaultdict
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scoring import cwe_mapping as M
from scoring.stats import wilson_ci, mcnemar_exact, paired_difference_ci

CSV = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "per_sample_d469d750.csv")
OUT = sys.argv[2] if len(sys.argv) > 2 else os.path.dirname(os.path.abspath(CSV))
rows = list(csv.DictReader(open(CSV)))

def rules(r, tool):
    return [x.strip() for x in r[tool + "_rules"].split(";") if x.strip()]

def cwes_of(rule_names, table):
    out = []
    for n in rule_names:
        out += table.get(n, [])
    return out

def flag_any(r, tool):
    return r[tool + "_flag"] == "Y"

def make_flag_target(policy, snyk_table):
    def f(r, tool):
        table = snyk_table if tool == "snyk" else M.SEMGREP_RULE_CWE
        return M.matches_target(M.TARGET_CWE[r["cwe_category"]], cwes_of(rules(r, tool), table), policy)
    return f

def classify(truth, flagged):
    if truth == "Vulnerable":
        return "TP" if flagged else "FN"
    return "FP" if flagged else "TN"

def metrics(counts):
    tp, fp, tn, fn = (counts.get(k, 0) for k in ("TP", "FP", "TN", "FN"))
    rec = tp / (tp + fn) if tp + fn else None
    prec = tp / (tp + fp) if tp + fp else None
    fpr = fp / (fp + tn) if fp + tn else None
    f1 = 2 * prec * rec / (prec + rec) if prec and rec else None
    rl, rh = wilson_ci(tp, tp + fn); pl, ph = wilson_ci(tp, tp + fp); fl, fh = wilson_ci(fp, fp + tn)
    return dict(TP=tp, FP=fp, TN=tn, FN=fn, recall=rec, recall_ci=[rl, rh], precision=prec, precision_ci=[pl, ph],
                fpr=fpr, fpr_ci=[fl, fh], f1=f1)

def score(flagfn):
    """Returns per_tool_class {tool: {sample_id: class}}"""
    return {t: {r["sample_id"]: classify(r["ground_truth"], flagfn(r, t)) for r in rows} for t in ("snyk", "semgrep")}

def summarize(classes, subset=None):
    res = {}
    for t in ("snyk", "semgrep"):
        c = Counter(v for sid, v in classes[t].items() if subset is None or sid in subset)
        res[t] = metrics(c)
    ok = lambda v: v in ("TP", "TN")
    ids = [sid for sid in classes["snyk"] if subset is None or sid in subset]
    a = sum(ok(classes["snyk"][i]) and ok(classes["semgrep"][i]) for i in ids)
    b = sum(ok(classes["snyk"][i]) and not ok(classes["semgrep"][i]) for i in ids)
    c = sum(ok(classes["semgrep"][i]) and not ok(classes["snyk"][i]) for i in ids)
    d = sum(not ok(classes["snyk"][i]) and not ok(classes["semgrep"][i]) for i in ids)
    D, lo, hi = paired_difference_ci(a, b, c, d)
    res["paired"] = dict(both_correct=a, only_snyk=b, only_semgrep=c, both_wrong=d, n=len(ids),
                         mcnemar_p=mcnemar_exact(b, c), diff_snyk_minus_semgrep=D, diff_ci=[lo, hi])
    return res

def bootstrap_diff(classes, B=5000, seed=42):
    rnd = random.Random(seed); ids = list(classes["snyk"]); ok = lambda v: v in ("TP", "TN")
    ds = []
    for _ in range(B):
        s = [rnd.choice(ids) for _ in ids]
        ds.append(sum(ok(classes["snyk"][i]) for i in s) / len(s) - sum(ok(classes["semgrep"][i]) for i in s) / len(s))
    ds.sort(); return [ds[int(0.025 * B)], ds[int(0.975 * B)]]

policies = {
    "any_finding (original)": score(flag_any),
    "target_strict (PRIMARY)": score(make_flag_target("strict", M.SNYK_RULE_CWE)),
    "target_related (sensitivity)": score(make_flag_target("related", M.SNYK_RULE_CWE)),
}

cats = sorted({r["cwe_category"] for r in rows})
results = {}
for name, cl in policies.items():
    entry = {"overall": summarize(cl), "by_category": {c: summarize(cl, {r["sample_id"] for r in rows if r["cwe_category"] == c}) for c in cats}}
    entry["bootstrap_diff_ci"] = bootstrap_diff(cl)
    results[name] = entry

# Symmetric audit: alerts whose CWE is not the sample's target CWE (counts of samples)
audit = {}
for tool, table in (("snyk", M.SNYK_RULE_CWE), ("semgrep", M.SEMGREP_RULE_CWE)):
    off = Counter(); never = Counter(); tot = Counter(); clean_off = Counter()
    targets = set(M.TARGET_CWE.values()) | {23}
    for r in rows:
        tgt = M.TARGET_CWE[r["cwe_category"]]
        for n in rules(r, tool):
            tot[n] += 1
            if not M.matches_target(tgt, table.get(n, []), "strict"):
                off[n] += 1
                if r["ground_truth"] == "Clean": clean_off[n] += 1
            if not any(c in targets for c in table.get(n, [])): never[n] += 1
    audit[tool] = {"rule_fired_on_n_samples": dict(tot), "off_target_samples": dict(off), "off_target_on_clean": dict(clean_off),
                   "rules_never_in_any_target_category": sorted(never)}
unmapped = {t: sorted({n for r in rows for n in rules(r, t)} - set((M.SNYK_RULE_CWE if t == "snyk" else M.SEMGREP_RULE_CWE))) for t in ("snyk", "semgrep")}
json.dump(unmapped, open(os.path.join(OUT, "unmapped_rules.json"), "w"), indent=1)  # rules with no CWE in the frozen mapping
if any(unmapped.values()): print("WARNING: rules not in the mapping (they count as no CWE):", unmapped)
results["audit"] = audit
json.dump(results, open(os.path.join(OUT, "target_cwe_results.json"), "w"), indent=1)

# markdown summary
fmt = lambda x: "n/a" if x is None else f"{x:.3f}"
L = ["# Target-CWE re-scoring of run d469d750\n", "Policy fixed in scoring/cwe_mapping.py before these results were computed. Same mapping and policy for both tools.\n"]
for name, e in results.items():
    if name == "audit": continue
    o = e["overall"]; p = o["paired"]
    L.append(f"\n## {name}\n")
    L.append("| Tool | TP | FP | TN | FN | Recall (95% CI) | Precision (95% CI) | F1 | FPR (95% CI) |\n|---|---|---|---|---|---|---|---|---|")
    for t, label in (("snyk", "Snyk Code"), ("semgrep", "Semgrep")):
        m = o[t]
        L.append(f"| {label} | {m['TP']} | {m['FP']} | {m['TN']} | {m['FN']} | {fmt(m['recall'])} ({fmt(m['recall_ci'][0])} to {fmt(m['recall_ci'][1])}) | {fmt(m['precision'])} ({fmt(m['precision_ci'][0])} to {fmt(m['precision_ci'][1])}) | {fmt(m['f1'])} | {fmt(m['fpr'])} ({fmt(m['fpr_ci'][0])} to {fmt(m['fpr_ci'][1])}) |")
    L.append(f"\nPaired: only Snyk correct {p['only_snyk']}, only Semgrep correct {p['only_semgrep']}, McNemar exact p = {p['mcnemar_p']:.4g}. Difference in share correct (Snyk minus Semgrep) = {p['diff_snyk_minus_semgrep']:+.3f}, 95% CI (Newcombe) {p['diff_ci'][0]:+.3f} to {p['diff_ci'][1]:+.3f}; bootstrap CI {e['bootstrap_diff_ci'][0]:+.3f} to {e['bootstrap_diff_ci'][1]:+.3f}.\n")
    L.append("| Category | Snyk recall | Snyk FPR | Semgrep recall | Semgrep FPR | Only Snyk right | Only Semgrep right | McNemar p |\n|---|---|---|---|---|---|---|---|")
    for c in cats:
        x = e["by_category"][c]
        L.append(f"| {c} | {fmt(x['snyk']['recall'])} | {fmt(x['snyk']['fpr'])} | {fmt(x['semgrep']['recall'])} | {fmt(x['semgrep']['fpr'])} | {x['paired']['only_snyk']} | {x['paired']['only_semgrep']} | {x['paired']['mcnemar_p']:.3g} |")
L.append("\n## Audit: alerts outside the sample's target CWE (same definition for both tools)\n")
for t, a in audit.items():
    L.append(f"**{t}**: rules never in any benchmark target category: {a['rules_never_in_any_target_category'] or 'none'}")
    L.append("| Rule | Samples where it fired | Off-target | Off-target on clean samples |\n|---|---|---|---|")
    for n, v in sorted(a["rule_fired_on_n_samples"].items(), key=lambda kv: -kv[1]):
        L.append(f"| {n} | {v} | {a['off_target_samples'].get(n, 0)} | {a['off_target_on_clean'].get(n, 0)} |")
    L.append("")
open(os.path.join(OUT, "target_cwe_summary.md"), "w").write("\n".join(L))
print("\n".join(L[:40]))
