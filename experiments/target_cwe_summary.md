# Target-CWE re-scoring of run d469d750

Policy fixed in scoring/cwe_mapping.py before these results were computed. Same mapping and policy for both tools.


## any_finding (original)

| Tool | TP | FP | TN | FN | Recall (95% CI) | Precision (95% CI) | F1 | FPR (95% CI) |
|---|---|---|---|---|---|---|---|---|
| Snyk Code | 128 | 69 | 67 | 8 | 0.941 (0.888 to 0.970) | 0.650 (0.581 to 0.713) | 0.769 | 0.507 (0.424 to 0.590) |
| Semgrep | 123 | 58 | 78 | 13 | 0.904 (0.843 to 0.943) | 0.680 (0.608 to 0.743) | 0.776 | 0.426 (0.346 to 0.510) |

Paired: only Snyk correct 36, only Semgrep correct 42, McNemar exact p = 0.5716. Difference in share correct (Snyk minus Semgrep) = -0.022, 95% CI (Newcombe) -0.085 to +0.042; bootstrap CI -0.085 to +0.044.

| Category | Snyk recall | Snyk FPR | Semgrep recall | Semgrep FPR | Only Snyk right | Only Semgrep right | McNemar p |
|---|---|---|---|---|---|---|---|
| Command Injection (CWE-78) | 1.000 | 0.529 | 1.000 | 0.882 | 8 | 2 | 0.109 |
| Cross-Site Scripting / XSS (CWE-79) | 0.941 | 0.118 | 0.882 | 0.529 | 9 | 1 | 0.0215 |
| Path Traversal (CWE-22) | 1.000 | 0.471 | 0.824 | 0.765 | 9 | 1 | 0.0215 |
| SQL Injection (CWE-89) | 1.000 | 0.353 | 0.941 | 0.706 | 7 | 0 | 0.0156 |
| Trust Boundary Violation (CWE-501) | 1.000 | 0.588 | 1.000 | 0.529 | 3 | 4 | 1 |
| Weak Cryptography (CWE-327) | 1.000 | 1.000 | 1.000 | 0.000 | 0 | 17 | 1.53e-05 |
| Weak Hashing (CWE-328) | 0.588 | 0.000 | 0.588 | 0.000 | 0 | 0 | 1 |
| Weak Randomness (CWE-330) | 1.000 | 1.000 | 1.000 | 0.000 | 0 | 17 | 1.53e-05 |

## target_strict (PRIMARY)

| Tool | TP | FP | TN | FN | Recall (95% CI) | Precision (95% CI) | F1 | FPR (95% CI) |
|---|---|---|---|---|---|---|---|---|
| Snyk Code | 128 | 35 | 101 | 8 | 0.941 (0.888 to 0.970) | 0.785 (0.716 to 0.841) | 0.856 | 0.257 (0.191 to 0.337) |
| Semgrep | 101 | 54 | 82 | 35 | 0.743 (0.663 to 0.809) | 0.652 (0.574 to 0.722) | 0.694 | 0.397 (0.319 to 0.481) |

Paired: only Snyk correct 56, only Semgrep correct 10, McNemar exact p = 6.901e-09. Difference in share correct (Snyk minus Semgrep) = +0.169, 95% CI (Newcombe) +0.114 to +0.224; bootstrap CI +0.114 to +0.224.

| Category | Snyk recall | Snyk FPR | Semgrep recall | Semgrep FPR | Only Snyk right | Only Semgrep right | McNemar p |
|---|---|---|---|---|---|---|---|
| Command Injection (CWE-78) | 1.000 | 0.529 | 1.000 | 0.882 | 8 | 2 | 0.109 |
| Cross-Site Scripting / XSS (CWE-79) | 0.941 | 0.118 | 0.882 | 0.529 | 9 | 1 | 0.0215 |
| Path Traversal (CWE-22) | 1.000 | 0.471 | 0.824 | 0.765 | 9 | 1 | 0.0215 |
| SQL Injection (CWE-89) | 1.000 | 0.353 | 0.941 | 0.706 | 7 | 0 | 0.0156 |
| Trust Boundary Violation (CWE-501) | 1.000 | 0.588 | 0.706 | 0.294 | 6 | 6 | 1 |
| Weak Cryptography (CWE-327) | 1.000 | 0.000 | 0.000 | 0.000 | 17 | 0 | 1.53e-05 |
| Weak Hashing (CWE-328) | 0.588 | 0.000 | 0.588 | 0.000 | 0 | 0 | 1 |
| Weak Randomness (CWE-330) | 1.000 | 0.000 | 1.000 | 0.000 | 0 | 0 | 1 |

## target_related (sensitivity 1)

| Tool | TP | FP | TN | FN | Recall (95% CI) | Precision (95% CI) | F1 | FPR (95% CI) |
|---|---|---|---|---|---|---|---|---|
| Snyk Code | 128 | 35 | 101 | 8 | 0.941 (0.888 to 0.970) | 0.785 (0.716 to 0.841) | 0.856 | 0.257 (0.191 to 0.337) |
| Semgrep | 118 | 54 | 82 | 18 | 0.868 (0.800 to 0.915) | 0.686 (0.613 to 0.751) | 0.766 | 0.397 (0.319 to 0.481) |

Paired: only Snyk correct 39, only Semgrep correct 10, McNemar exact p = 3.846e-05. Difference in share correct (Snyk minus Semgrep) = +0.107, 95% CI (Newcombe) +0.058 to +0.156; bootstrap CI +0.059 to +0.158.

| Category | Snyk recall | Snyk FPR | Semgrep recall | Semgrep FPR | Only Snyk right | Only Semgrep right | McNemar p |
|---|---|---|---|---|---|---|---|
| Command Injection (CWE-78) | 1.000 | 0.529 | 1.000 | 0.882 | 8 | 2 | 0.109 |
| Cross-Site Scripting / XSS (CWE-79) | 0.941 | 0.118 | 0.882 | 0.529 | 9 | 1 | 0.0215 |
| Path Traversal (CWE-22) | 1.000 | 0.471 | 0.824 | 0.765 | 9 | 1 | 0.0215 |
| SQL Injection (CWE-89) | 1.000 | 0.353 | 0.941 | 0.706 | 7 | 0 | 0.0156 |
| Trust Boundary Violation (CWE-501) | 1.000 | 0.588 | 0.706 | 0.294 | 6 | 6 | 1 |
| Weak Cryptography (CWE-327) | 1.000 | 0.000 | 1.000 | 0.000 | 0 | 0 | 1 |
| Weak Hashing (CWE-328) | 0.588 | 0.000 | 0.588 | 0.000 | 0 | 0 | 1 |
| Weak Randomness (CWE-330) | 1.000 | 0.000 | 1.000 | 0.000 | 0 | 0 | 1 |

## target_strict, ambiguous Snyk IDs strict (sensitivity 2)

| Tool | TP | FP | TN | FN | Recall (95% CI) | Precision (95% CI) | F1 | FPR (95% CI) |
|---|---|---|---|---|---|---|---|---|
| Snyk Code | 101 | 35 | 101 | 35 | 0.743 (0.663 to 0.809) | 0.743 (0.663 to 0.809) | 0.743 | 0.257 (0.191 to 0.337) |
| Semgrep | 101 | 54 | 82 | 35 | 0.743 (0.663 to 0.809) | 0.652 (0.574 to 0.722) | 0.694 | 0.397 (0.319 to 0.481) |

Paired: only Snyk correct 56, only Semgrep correct 37, McNemar exact p = 0.06139. Difference in share correct (Snyk minus Semgrep) = +0.070, 95% CI (Newcombe) +0.001 to +0.138; bootstrap CI +0.000 to +0.140.

| Category | Snyk recall | Snyk FPR | Semgrep recall | Semgrep FPR | Only Snyk right | Only Semgrep right | McNemar p |
|---|---|---|---|---|---|---|---|
| Command Injection (CWE-78) | 1.000 | 0.529 | 1.000 | 0.882 | 8 | 2 | 0.109 |
| Cross-Site Scripting / XSS (CWE-79) | 0.941 | 0.118 | 0.882 | 0.529 | 9 | 1 | 0.0215 |
| Path Traversal (CWE-22) | 1.000 | 0.471 | 0.824 | 0.765 | 9 | 1 | 0.0215 |
| SQL Injection (CWE-89) | 1.000 | 0.353 | 0.941 | 0.706 | 7 | 0 | 0.0156 |
| Trust Boundary Violation (CWE-501) | 1.000 | 0.588 | 0.706 | 0.294 | 6 | 6 | 1 |
| Weak Cryptography (CWE-327) | 1.000 | 0.000 | 0.000 | 0.000 | 17 | 0 | 1.53e-05 |
| Weak Hashing (CWE-328) | 0.000 | 0.000 | 0.588 | 0.000 | 0 | 10 | 0.00195 |
| Weak Randomness (CWE-330) | 0.000 | 0.000 | 1.000 | 0.000 | 0 | 17 | 1.53e-05 |

## target_related, ambiguous Snyk IDs strict (sensitivity 3)

| Tool | TP | FP | TN | FN | Recall (95% CI) | Precision (95% CI) | F1 | FPR (95% CI) |
|---|---|---|---|---|---|---|---|---|
| Snyk Code | 101 | 35 | 101 | 35 | 0.743 (0.663 to 0.809) | 0.743 (0.663 to 0.809) | 0.743 | 0.257 (0.191 to 0.337) |
| Semgrep | 118 | 54 | 82 | 18 | 0.868 (0.800 to 0.915) | 0.686 (0.613 to 0.751) | 0.766 | 0.397 (0.319 to 0.481) |

Paired: only Snyk correct 39, only Semgrep correct 37, McNemar exact p = 0.9088. Difference in share correct (Snyk minus Semgrep) = +0.007, 95% CI (Newcombe) -0.055 to +0.070; bootstrap CI -0.055 to +0.070.

| Category | Snyk recall | Snyk FPR | Semgrep recall | Semgrep FPR | Only Snyk right | Only Semgrep right | McNemar p |
|---|---|---|---|---|---|---|---|
| Command Injection (CWE-78) | 1.000 | 0.529 | 1.000 | 0.882 | 8 | 2 | 0.109 |
| Cross-Site Scripting / XSS (CWE-79) | 0.941 | 0.118 | 0.882 | 0.529 | 9 | 1 | 0.0215 |
| Path Traversal (CWE-22) | 1.000 | 0.471 | 0.824 | 0.765 | 9 | 1 | 0.0215 |
| SQL Injection (CWE-89) | 1.000 | 0.353 | 0.941 | 0.706 | 7 | 0 | 0.0156 |
| Trust Boundary Violation (CWE-501) | 1.000 | 0.588 | 0.706 | 0.294 | 6 | 6 | 1 |
| Weak Cryptography (CWE-327) | 1.000 | 0.000 | 1.000 | 0.000 | 0 | 0 | 1 |
| Weak Hashing (CWE-328) | 0.000 | 0.000 | 0.588 | 0.000 | 0 | 10 | 0.00195 |
| Weak Randomness (CWE-330) | 0.000 | 0.000 | 1.000 | 0.000 | 0 | 17 | 1.53e-05 |

## Audit: alerts outside the sample's target CWE (same definition for both tools)

**snyk**: rules never in any benchmark target category: ['java/NoHardcodedCredentials', 'java/ServerInformationExposure', 'java/UserControlledFormatString']
| Rule | Samples where it fired | Off-target | Off-target on clean samples |
|---|---|---|---|
| java/XSS | 43 | 25 | 10 |
| java/ServerInformationExposure | 34 | 34 | 17 |
| java/NoHardcodedCredentials | 34 | 34 | 17 |
| java/TrustBoundaryViolation | 27 | 0 | 0 |
| java/PT | 25 | 0 | 0 |
| java/Sqli | 23 | 0 | 0 |
| java/InsecureCipher | 17 | 0 | 0 |
| java/InsecureSecret | 17 | 0 | 0 |
| java/CommandInjection | 15 | 0 | 0 |
| java/EnvCommandInjection | 11 | 0 | 0 |
| java/InsecureHash | 10 | 0 | 0 |
| java/UserControlledFormatString | 3 | 3 | 1 |

**semgrep**: rules never in any benchmark target category: ['des-is-deprecated', 'desede-is-deprecated']
| Rule | Samples where it fired | Off-target | Off-target on clean samples |
|---|---|---|---|
| no-direct-response-writer | 52 | 28 | 12 |
| tainted-cmd-from-http-request | 31 | 0 | 0 |
| httpservlet-path-traversal | 27 | 0 | 0 |
| tainted-sql-from-http-request | 25 | 0 | 0 |
| des-is-deprecated | 17 | 17 | 0 |
| desede-is-deprecated | 17 | 17 | 0 |
| weak-random | 17 | 0 | 0 |
| tainted-session-from-http-request | 17 | 0 | 0 |
| jdbc-sqli | 9 | 0 | 0 |
| command-injection-process-builder | 8 | 0 | 0 |
| use-of-sha1 | 7 | 0 | 0 |
| use-of-md5 | 3 | 0 | 0 |
