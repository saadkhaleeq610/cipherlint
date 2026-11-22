"""Project Security Health Score (proposal section 5.5).

    Score = max(0, 100 - (10 x CRITICAL + 7 x HIGH + 4 x MEDIUM + 1 x LOW))

Risk bands: 90-100 Excellent, 75-89 Good, 50-74 Needs Improvement,
25-49 High Risk, 0-24 Critical Risk. Any CRITICAL finding caps the label at
High Risk.
"""

from __future__ import annotations

WEIGHTS = {"CRITICAL": 10, "HIGH": 7, "MEDIUM": 4, "LOW": 1}
BANDS = [(90, "Excellent"), (75, "Good"), (50, "Needs Improvement"), (25, "High Risk"), (0, "Critical Risk")]


def severity_counts(findings) -> dict[str, int]:
    counts = {k: 0 for k in WEIGHTS}
    for f in findings:
        counts[f.severity] += 1
    return counts


def health_score(counts: dict[str, int]) -> int:
    penalty = sum(WEIGHTS[s] * counts.get(s, 0) for s in WEIGHTS)
    return max(0, 100 - penalty)


def risk_band(score: int, counts: dict[str, int]) -> str:
    band = next(name for floor, name in BANDS if score >= floor)
    if counts.get("CRITICAL", 0) > 0 and band in ("Excellent", "Good", "Needs Improvement"):
        band = "High Risk"
    return band


def summarize(findings) -> dict:
    counts = severity_counts(findings)
    score = health_score(counts)
    return {
        "score": score,
        "band": risk_band(score, counts),
        "counts": counts,
        "penalty": sum(WEIGHTS[s] * counts[s] for s in WEIGHTS),
        "formula": "max(0, 100 - (10*CRITICAL + 7*HIGH + 4*MEDIUM + 1*LOW))",
    }
