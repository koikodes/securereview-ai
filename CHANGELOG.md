# Changelog

## 1 December 2026: ICCA revision
- Added target-CWE scoring (`scoring/cwe_mapping.py`, `experiments/target_cwe_scoring.py`) applied to both tools, with a paired Newcombe confidence interval (`scoring/stats.py`) and a bootstrap check.
- Added `experiments/extract_rule_cwe.py`; used it to read the CWE Snyk reports for each rule (corrected InsecureHash from CWE-328 to CWE-916).
- Added held-out validation: `experiments/heldout/` (protocol, 128-sample manifest, runner with per-sample timings and retry records, results).
- Tests: 26 (was 20).
- README rewritten for the revision; tool versions, benchmark commit and Semgrep rules commit unchanged.
