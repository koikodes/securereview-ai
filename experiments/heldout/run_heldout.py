"""experiments/heldout/run_heldout.py: run Snyk Code and Semgrep once on the held-out samples.

Usage (real tools):
  SECUREREVIEW_REAL=1 SEMGREP_CONFIG=<semgrep-rules>/java python3 experiments/heldout/run_heldout.py <BenchmarkJava dir> [--trial]
Records, per sample and per tool: flag, rules fired, seconds taken, and whether a retry was needed.
A first attempt that times out is retried ONCE with a longer limit and the retry is recorded (retried=1).
The run can be stopped and restarted: samples already in per_sample_heldout.csv are skipped.
Output: experiments/heldout/per_sample_heldout.csv (same columns as per_sample_d469d750.csv plus timing,
retry and Snyk CWE columns) and run_record_heldout.json.
"""
import argparse, csv, json, os, platform, subprocess, sys, time
from datetime import datetime, timezone
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", ".."))
from adapters import ai_reviewer_adapter as A, static_baseline_adapter as S

ap = argparse.ArgumentParser(); ap.add_argument("benchmark_dir"); ap.add_argument("--trial", action="store_true")
a = ap.parse_args()
if A.USE_MOCK or S.USE_MOCK: sys.exit("Set SECUREREVIEW_REAL=1 to run the real tools (mock results would be meaningless here).")
code = os.path.join(a.benchmark_dir, "src", "main", "java", "org", "owasp", "benchmark", "testcode")
manifest = list(csv.DictReader(open(os.path.join(HERE, "heldout_manifest.csv"))))
if a.trial: manifest = [r for r in manifest if r["trial"] == "1"]
OUT = os.path.join(HERE, "per_sample_heldout.csv")
COLS = ["sample_id", "cwe_category", "ground_truth", "snyk_flag", "snyk_class", "snyk_rules", "semgrep_flag", "semgrep_class", "semgrep_rules",
        "snyk_seconds", "snyk_retried", "semgrep_seconds", "semgrep_retried", "snyk_cwes", "snyk_error", "semgrep_error"]
done = {r["sample_id"] for r in csv.DictReader(open(OUT))} if os.path.exists(OUT) else set()

def classify(truth, flag):
    if flag == "Error": return "Error"
    if truth == "Vulnerable": return "TP" if flag == "Y" else "FN"
    return "FP" if flag == "Y" else "TN"

def attempt(fn, path, module, attr):
    t = time.time(); flag, raw = fn(path); first = round(time.time() - t, 1); retried = 0
    if flag == "Error" and raw == "Timed out":
        retried = 1; old = getattr(module, attr); setattr(module, attr, old * 2)
        t = time.time(); flag, raw = fn(path); first += round(time.time() - t, 1); setattr(module, attr, old)
    return flag, raw, first, retried

def rules_and_cwes(raw, tool):
    try:
        o = json.loads(raw)
        if tool == "semgrep":
            return ";".join(sorted({x["check_id"].split(".")[-1] for x in o.get("results", [])})), ""
        run = o["runs"][0]; meta = {r.get("id"): (r.get("properties") or {}).get("cwe", []) for r in run["tool"]["driver"].get("rules", [])}
        ids = sorted({x.get("ruleId", "") for x in run["results"]})
        cw = sorted({c for i in ids for c in ([meta.get(i)] if isinstance(meta.get(i), str) else (meta.get(i) or []))})
        return ";".join(ids), ";".join(cw)
    except Exception:
        return "", ""

new = not os.path.exists(OUT)
started = datetime.now(timezone.utc).isoformat()
with open(OUT, "a", newline="") as f:
    w = csv.DictWriter(f, fieldnames=COLS)
    if new: w.writeheader()
    todo = [r for r in manifest if r["sample_id"] not in done]
    for n, r in enumerate(todo, 1):
        path = os.path.join(code, r["sample_id"] + ".java")
        sf, sraw, ss, sr = attempt(A.run_ai_reviewer_real, path, A, "SNYK_TIMEOUT")
        gf, graw, gs, gr = attempt(S.run_static_baseline_real, path, S, "SEMGREP_TIMEOUT")
        srules, scwes = rules_and_cwes(sraw, "snyk") if sf != "Error" else ("", "")
        grules, _ = rules_and_cwes(graw, "semgrep") if gf != "Error" else ("", "")
        w.writerow({"sample_id": r["sample_id"], "cwe_category": r["cwe_category"], "ground_truth": r["ground_truth"],
                    "snyk_flag": sf, "snyk_class": classify(r["ground_truth"], sf), "snyk_rules": srules,
                    "semgrep_flag": gf, "semgrep_class": classify(r["ground_truth"], gf), "semgrep_rules": grules,
                    "snyk_seconds": ss, "snyk_retried": sr, "semgrep_seconds": gs, "semgrep_retried": gr, "snyk_cwes": scwes,
                    "snyk_error": sraw[:200] if sf == "Error" else "", "semgrep_error": graw[:200] if gf == "Error" else ""})
        f.flush()
        print(f"[{n}/{len(todo)}] {r['sample_id']} snyk={sf} ({ss}s) semgrep={gf} ({gs}s)", flush=True)

def sh(c):
    try: return subprocess.run(c, shell=True, capture_output=True, text=True, timeout=60).stdout.strip()
    except Exception: return ""
rec = {"started_utc": started, "finished_utc": datetime.now(timezone.utc).isoformat(), "snyk": A.TOOL_NAME, "semgrep": S.TOOL_NAME,
       "semgrep_config": S.SEMGREP_CONFIG, "semgrep_rules_commit": sh(f"git -C '{os.path.dirname(S.SEMGREP_CONFIG.rstrip('/'))}' rev-parse --short HEAD"),
       "benchmark_commit": sh(f"git -C '{a.benchmark_dir}' rev-parse --short HEAD"), "snyk_timeout_s": A.SNYK_TIMEOUT, "semgrep_timeout_s": S.SEMGREP_TIMEOUT,
       "retry_rule": "one retry with the timeout doubled, retry recorded per sample", "samples_this_invocation": len(manifest), "trial": a.trial,
       "python": platform.python_version(), "os": platform.platform(), "machine": platform.machine()}
json.dump(rec, open(os.path.join(HERE, "run_record_heldout.json"), "w"), indent=2)
print("Done. Wrote", OUT)
