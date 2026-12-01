"""scoring/stats.py: Wilson confidence intervals and McNemar's exact test (no SciPy needed)."""
from math import sqrt, comb

def wilson_ci(successes, n, z=1.959964):
    """95% Wilson score interval for a proportion. Returns (low, high) or (None, None) when n == 0."""
    if n == 0:
        return None, None
    p = successes / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, centre - half), min(1.0, centre + half)

def mcnemar_exact(b, c):
    """
    Exact two sided McNemar test. b = samples tool A got right and tool B got wrong,
    c = samples tool B got right and tool A got wrong. Returns the p value (1.0 if b + c == 0).
    """
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    p = 2 * sum(comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, p)

def paired_correctness(results_a, results_b):
    """results_*: dict sample_id -> classification. Scores only samples both tools scored (TP/TN/FP/FN)."""
    b = c = 0
    for sid in set(results_a) & set(results_b):
        ca, cb = results_a[sid], results_b[sid]
        if ca not in ("TP", "TN", "FP", "FN") or cb not in ("TP", "TN", "FP", "FN"):
            continue
        a_ok, b_ok = ca in ("TP", "TN"), cb in ("TP", "TN")
        if a_ok and not b_ok: b += 1
        elif b_ok and not a_ok: c += 1
    return b, c


def paired_difference_ci(a, b, c, d, z=1.959964):
    """
    Newcombe (1998, method 10) 95% interval for the difference in two paired proportions, p1 - p2,
    where p1 = (a + b) / n is tool A's share correct and p2 = (a + c) / n is tool B's.
    a = both correct, b = only A correct, c = only B correct, d = both wrong.
    Returns (difference, low, high).
    """
    n = a + b + c + d
    if n == 0:
        return None, None, None
    p1, p2 = (a + b) / n, (a + c) / n
    l1, u1 = wilson_ci(a + b, n, z)
    l2, u2 = wilson_ci(a + c, n, z)
    den = (a + b) * (c + d) * (a + c) * (b + d)
    phi = (a * d - b * c) / sqrt(den) if den > 0 else 0.0
    D = p1 - p2
    low = D - sqrt(max(0.0, (p1 - l1) ** 2 + (u2 - p2) ** 2 - 2 * phi * (p1 - l1) * (u2 - p2)))
    high = D + sqrt(max(0.0, (u1 - p1) ** 2 + (p2 - l2) ** 2 - 2 * phi * (u1 - p1) * (p2 - l2)))
    return D, low, high
