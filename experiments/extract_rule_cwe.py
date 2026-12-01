"""experiments/extract_rule_cwe.py: list every Snyk Code rule that fired in a run, with the CWE(s) Snyk itself reports.

Usage: python3 experiments/extract_rule_cwe.py <run_id> [db_path]
Reads the stored raw Snyk SARIF output (results.raw_output for tool = 'ai_reviewer') and prints
rule id, rule name, CWE tags and how many samples it fired on. Use this to confirm or correct SNYK_RULE_CWE
in scoring/cwe_mapping.py. It writes snyk_rule_cwe_<run_id>.csv next to this script.
"""
import csv, json, os, sqlite3, sys
from collections import defaultdict

run_id = sys.argv[1]
db = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(__file__), "..", "securereview.db")
conn = sqlite3.connect(db)
rows = conn.execute("SELECT sample_id, raw_output FROM results WHERE run_id = ? AND tool = 'ai_reviewer' AND flagged = 'Y'", (run_id,)).fetchall()
info = defaultdict(lambda: {"name": "", "cwe": set(), "samples": set(), "levels": set()})
bad = 0
for sid, raw in rows:
    try:
        run = json.loads(raw)["runs"][0]
    except Exception:
        bad += 1
        continue
    meta = {}
    for rule in run.get("tool", {}).get("driver", {}).get("rules", []):
        p = rule.get("properties", {}) or {}
        meta[rule.get("id")] = (rule.get("name", "") or (rule.get("shortDescription") or {}).get("text", ""), p.get("cwe", []))
    for res in run.get("results", []):
        rid = res.get("ruleId")
        name, cwe = meta.get(rid, ("", []))
        i = info[rid]; i["name"] = name; i["cwe"].update([cwe] if isinstance(cwe, str) else cwe)
        i["samples"].add(sid); i["levels"].add(res.get("level", ""))
out = os.path.join(os.path.dirname(__file__), f"snyk_rule_cwe_{run_id}.csv")
with open(out, "w", newline="") as f:
    w = csv.writer(f); w.writerow(["rule_id", "rule_name", "cwe", "samples_fired", "levels"])
    for rid, i in sorted(info.items(), key=lambda kv: -len(kv[1]["samples"])):
        w.writerow([rid, i["name"], ";".join(sorted(i["cwe"])), len(i["samples"]), ";".join(sorted(i["levels"]))])
        print(f"{rid:40s} {i['name'][:40]:40s} {';'.join(sorted(i['cwe'])):20s} {len(i['samples'])}")
print(f"\nunparseable rows: {bad}; wrote {out}")
