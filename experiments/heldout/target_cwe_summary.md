# Target-CWE re-scoring of run d469d750

Policy fixed in scoring/cwe_mapping.py before these results were computed. Same mapping and policy for both tools.


## any_finding (original)

| Tool | TP | FP | TN | FN | Recall (95% CI) | Precision (95% CI) | F1 | FPR (95% CI) |
|---|---|---|---|---|---|---|---|---|
| Snyk Code | 56 | 33 | 31 | 8 | 0.875 (0.772 to 0.935) | 0.629 (0.525 to 0.722) | 0.732 | 0.516 (0.396 to 0.634) |
| Semgrep | 59 | 28 | 36 | 5 | 0.922 (0.830 to 0.966) | 0.678 (0.574 to 0.767) | 0.781 | 0.438 (0.323 to 0.559) |

Paired: only Snyk correct 17, only Semgrep correct 25, McNemar exact p = 0.28. Difference in share correct (Snyk minus Semgrep) = -0.062, 95% CI (Newcombe) -0.160 to +0.036; bootstrap CI -0.156 to +0.031.

| Category | Snyk recall | Snyk FPR | Semgrep recall | Semgrep FPR | Only Snyk right | Only Semgrep right | McNemar p |
|---|---|---|---|---|---|---|---|
| Command Injection (CWE-78) | 0.875 | 0.250 | 1.000 | 0.875 | 6 | 2 | 0.289 |
| Cross-Site Scripting / XSS (CWE-79) | 0.875 | 0.250 | 0.875 | 0.375 | 2 | 1 | 1 |
| Path Traversal (CWE-22) | 0.750 | 0.500 | 1.000 | 0.750 | 3 | 3 | 1 |
| SQL Injection (CWE-89) | 0.875 | 0.500 | 1.000 | 0.750 | 3 | 2 | 1 |
| Trust Boundary Violation (CWE-501) | 0.875 | 0.625 | 0.750 | 0.750 | 3 | 1 | 0.625 |
| Weak Cryptography (CWE-327) | 1.000 | 1.000 | 1.000 | 0.000 | 0 | 8 | 0.00781 |
| Weak Hashing (CWE-328) | 0.750 | 0.000 | 0.750 | 0.000 | 0 | 0 | 1 |
| Weak Randomness (CWE-330) | 1.000 | 1.000 | 1.000 | 0.000 | 0 | 8 | 0.00781 |

## target_strict (PRIMARY)

| Tool | TP | FP | TN | FN | Recall (95% CI) | Precision (95% CI) | F1 | FPR (95% CI) |
|---|---|---|---|---|---|---|---|---|
| Snyk Code | 50 | 17 | 47 | 14 | 0.781 (0.666 to 0.865) | 0.746 (0.631 to 0.835) | 0.763 | 0.266 (0.173 to 0.385) |
| Semgrep | 48 | 27 | 37 | 16 | 0.750 (0.632 to 0.840) | 0.640 (0.527 to 0.739) | 0.691 | 0.422 (0.309 to 0.544) |

Paired: only Snyk correct 28, only Semgrep correct 16, McNemar exact p = 0.09614. Difference in share correct (Snyk minus Semgrep) = +0.094, 95% CI (Newcombe) -0.007 to +0.192; bootstrap CI -0.008 to +0.195.

| Category | Snyk recall | Snyk FPR | Semgrep recall | Semgrep FPR | Only Snyk right | Only Semgrep right | McNemar p |
|---|---|---|---|---|---|---|---|
| Command Injection (CWE-78) | 0.875 | 0.250 | 1.000 | 0.875 | 6 | 2 | 0.289 |
| Cross-Site Scripting / XSS (CWE-79) | 0.875 | 0.250 | 0.875 | 0.375 | 2 | 1 | 1 |
| Path Traversal (CWE-22) | 0.750 | 0.500 | 1.000 | 0.750 | 3 | 3 | 1 |
| SQL Injection (CWE-89) | 0.875 | 0.500 | 1.000 | 0.750 | 3 | 2 | 1 |
| Trust Boundary Violation (CWE-501) | 0.875 | 0.625 | 0.375 | 0.625 | 6 | 2 | 0.289 |
| Weak Cryptography (CWE-327) | 1.000 | 0.000 | 0.000 | 0.000 | 8 | 0 | 0.00781 |
| Weak Hashing (CWE-328) | 0.000 | 0.000 | 0.750 | 0.000 | 0 | 6 | 0.0312 |
| Weak Randomness (CWE-330) | 1.000 | 0.000 | 1.000 | 0.000 | 0 | 0 | 1 |

## target_related (sensitivity)

| Tool | TP | FP | TN | FN | Recall (95% CI) | Precision (95% CI) | F1 | FPR (95% CI) |
|---|---|---|---|---|---|---|---|---|
| Snyk Code | 56 | 17 | 47 | 8 | 0.875 (0.772 to 0.935) | 0.767 (0.658 to 0.849) | 0.818 | 0.266 (0.173 to 0.385) |
| Semgrep | 56 | 27 | 37 | 8 | 0.875 (0.772 to 0.935) | 0.675 (0.568 to 0.766) | 0.762 | 0.422 (0.309 to 0.544) |

Paired: only Snyk correct 20, only Semgrep correct 10, McNemar exact p = 0.09874. Difference in share correct (Snyk minus Semgrep) = +0.078, 95% CI (Newcombe) -0.005 to +0.161; bootstrap CI +0.000 to +0.164.

| Category | Snyk recall | Snyk FPR | Semgrep recall | Semgrep FPR | Only Snyk right | Only Semgrep right | McNemar p |
|---|---|---|---|---|---|---|---|
| Command Injection (CWE-78) | 0.875 | 0.250 | 1.000 | 0.875 | 6 | 2 | 0.289 |
| Cross-Site Scripting / XSS (CWE-79) | 0.875 | 0.250 | 0.875 | 0.375 | 2 | 1 | 1 |
| Path Traversal (CWE-22) | 0.750 | 0.500 | 1.000 | 0.750 | 3 | 3 | 1 |
| SQL Injection (CWE-89) | 0.875 | 0.500 | 1.000 | 0.750 | 3 | 2 | 1 |
| Trust Boundary Violation (CWE-501) | 0.875 | 0.625 | 0.375 | 0.625 | 6 | 2 | 0.289 |
| Weak Cryptography (CWE-327) | 1.000 | 0.000 | 1.000 | 0.000 | 0 | 0 | 1 |
| Weak Hashing (CWE-328) | 0.750 | 0.000 | 0.750 | 0.000 | 0 | 0 | 1 |
| Weak Randomness (CWE-330) | 1.000 | 0.000 | 1.000 | 0.000 | 0 | 0 | 1 |

## Audit: alerts outside the sample's target CWE (same definition for both tools)

**snyk**: rules never in any benchmark target category: ['java/InsecureHash', 'java/NoHardcodedCredentials', 'java/ServerInformationExposure']
| Rule | Samples where it fired | Off-target | Off-target on clean samples |
|---|---|---|---|
| java/XSS | 20 | 11 | 5 |
| java/NoHardcodedCredentials | 16 | 16 | 8 |
| java/ServerInformationExposure | 16 | 16 | 8 |
| java/TrustBoundaryViolation | 12 | 0 | 0 |
| java/Sqli | 11 | 0 | 0 |
| java/PT | 10 | 0 | 0 |
| java/InsecureSecret | 8 | 0 | 0 |
| java/InsecureCipher | 8 | 0 | 0 |
| java/InsecureHash | 6 | 6 | 0 |
| java/EnvCommandInjection | 5 | 0 | 0 |
| java/CommandInjection | 4 | 0 | 0 |

**semgrep**: rules never in any benchmark target category: ['des-is-deprecated', 'desede-is-deprecated']
| Rule | Samples where it fired | Off-target | Off-target on clean samples |
|---|---|---|---|
| no-direct-response-writer | 22 | 12 | 6 |
| tainted-cmd-from-http-request | 14 | 0 | 0 |
| httpservlet-path-traversal | 14 | 0 | 0 |
| tainted-sql-from-http-request | 13 | 0 | 0 |
| tainted-session-from-http-request | 8 | 0 | 0 |
| weak-random | 8 | 0 | 0 |
| des-is-deprecated | 8 | 8 | 0 |
| desede-is-deprecated | 8 | 8 | 0 |
| jdbc-sqli | 6 | 0 | 0 |
| use-of-sha1 | 5 | 0 | 0 |
| command-injection-process-builder | 3 | 0 | 0 |
| use-of-md5 | 1 | 0 | 0 |
