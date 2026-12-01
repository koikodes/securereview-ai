"""scoring/cwe_mapping.py: rule-to-CWE mapping and target-CWE scoring policy.

POLICY (fixed before any target-CWE result was computed, in response to peer review):
  * A sample's TARGET CWE is the CWE of its benchmark category (22, 78, 79, 89, 327, 328, 330, 501).
  * A tool "flags the target" only if at least one rule that fired on the sample maps to the target CWE.
    Alerts for other weaknesses are ignored for that sample. They do not make a TP or an FP.
  * PRIMARY policy ("strict"): exact CWE match, plus parent/child match in the CWE hierarchy.
    CWE-23 (Relative Path Traversal) is a child of CWE-22, so it counts for CWE-22.
    Siblings do NOT count: CWE-326 (Inadequate Encryption Strength) does not count for CWE-327.
  * SENSITIVITY policy ("related"): strict plus closely related CWEs: 326 counts for 327.
  * The same mapping and the same policy are applied to both tools.

Rule-to-CWE sources:
  * Semgrep: the `cwe` metadata in the pinned rules (semgrep-rules commit a5ad171).
  * Snyk Code: the CWE listed on Snyk's public Java rules page for the matching rule name
    (https://docs.snyk.io/scan-fix-and-prevent/scan-with-snyk/snyk-code/snyk-code-security-rules/java-rules).
    That page lists rule names, not IDs like java/PT, so IDs were matched to names. Two IDs are ambiguous
    and are handled by AMBIGUOUS_SNYK below (a documented assumption plus a stricter alternative).
"""

TARGET_CWE = {
    "Path Traversal (CWE-22)": 22,
    "Command Injection (CWE-78)": 78,
    "Cross-Site Scripting / XSS (CWE-79)": 79,
    "SQL Injection (CWE-89)": 89,
    "Weak Cryptography (CWE-327)": 327,
    "Weak Hashing (CWE-328)": 328,
    "Weak Randomness (CWE-330)": 330,
    "Trust Boundary Violation (CWE-501)": 501,
}

# CWE values reported by each rule that fired in run d469d750
SEMGREP_RULE_CWE = {
    "no-direct-response-writer": [79],
    "tainted-cmd-from-http-request": [78],
    "command-injection-process-builder": [78],
    "httpservlet-path-traversal": [22],
    "tainted-sql-from-http-request": [89],
    "jdbc-sqli": [89],
    "des-is-deprecated": [326],
    "desede-is-deprecated": [326],
    "weak-random": [330],
    "tainted-session-from-http-request": [501],
    "use-of-sha1": [328],
    "use-of-md5": [328],
}

SNYK_RULE_CWE = {
    "java/XSS": [79],
    "java/Sqli": [89],
    "java/PT": [23],                       # Snyk lists Path Traversal as CWE-23 (child of CWE-22)
    "java/CommandInjection": [78],
    "java/EnvCommandInjection": [78],      # by name: a command injection variant
    "java/InsecureCipher": [327],          # "Use of a Broken or Risky Cryptographic Algorithm"
    "java/TrustBoundaryViolation": [501],
    "java/UserControlledFormatString": [134],
    "java/ServerInformationExposure": [209],
    "java/NoHardcodedCredentials": [798],
    # Ambiguous: not named on the docs page. Primary assumption by rule name (documented), alternative below.
    "java/InsecureHash": [328],
    "java/InsecureSecret": [330],
}
# Stricter alternative for the two ambiguous Snyk IDs, used as a sensitivity analysis:
AMBIGUOUS_SNYK_ALTERNATIVE = {
    "java/InsecureHash": [916],            # docs list only "Password Hash With Insufficient Computational Effort"
    "java/InsecureSecret": [547],          # docs list "Hardcoded Secret"
}

# Parent/child pairs in the CWE hierarchy that count as a match under the PRIMARY policy
CHILD_OF_TARGET = {22: {23, 36}}
# Extra relations used only by the SENSITIVITY policy
RELATED = {327: {326}}

def matches_target(target, cwes, policy="strict"):
    ok = {target} | CHILD_OF_TARGET.get(target, set())
    if policy == "related":
        ok |= RELATED.get(target, set())
    return any(c in ok for c in cwes)
