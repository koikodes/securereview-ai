# Held-out validation protocol (written before any held-out run)

Purpose: answer the reviewers' request to validate the scoring on fresh samples, with the same criteria for both tools.

Frozen before running:
- Samples: 128 OWASP BenchmarkJava v1.2 samples not in the original 272 (16 per category, 8 vulnerable and 8 clean), chosen with seed 2026 (`select_heldout.py`). See `heldout_manifest.csv`. 16 of them are marked `trial`.
- Tools and settings: Snyk Code 1.1309.0 and Semgrep 1.136.0 with the same rules commit (a5ad171) as the original run; each tool is run once per sample.
- Retries: a timeout is retried once with the limit doubled, and the retry is recorded per sample.
- Scoring: `scoring/cwe_mapping.py` exactly as committed with this protocol. Primary result = strict target-CWE policy. Also reported: the lenient policy and the original any-finding rule. Nothing in the mapping or policy will be changed after the results are seen.
- Rules that appear in the held-out run but are not in the mapping count as having no CWE, and are listed.
- Statistics: same as the original run (Wilson intervals, exact McNemar, Newcombe paired interval).
- Every result is reported whether or not it agrees with the original run. A tool run that errors is reported as an error, not dropped.
- The trial run (16 samples) is only a check that the scripts work and a source of timings; its samples stay in the analysis, and only a script bug may be fixed after it.
