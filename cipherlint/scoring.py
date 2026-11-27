"""Project Security Health Score (proposal section 5.5).

    Score = max(0, 100 - (10 x CRITICAL + 7 x HIGH + 4 x MEDIUM + 1 x LOW))

Risk bands: 90-100 Excellent, 75-89 Good, 50-74 Needs Improvement,
25-49 High Risk, 0-24 Critical Risk. Any CRITICAL finding caps the label at
High Risk.

A scan where no file could be analysed is labelled "Not analysed" instead of
Excellent (see analysis_status).
"""

from __future__ import annotations

WEIGHTS = {"CRITICAL": 10, "HIGH": 7, "MEDIUM": 4, "LOW": 1}
BANDS = [(90, "Excellent"), (75, "Good"), (50, "Needs Improvement"), (25, "High Risk"), (0, "Critical Risk")]
NOT_ANALYSED = "Not analysed"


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


def analysis_status(files_info: list[dict]) -> str:
    """'Complete' if every file parsed, 'Partial' if some did, 'Not analysed' if none did."""
    clean = sum(1 for f in files_info if not f.get("errors"))
    if clean == 0:
        return NOT_ANALYSED
    return "Complete" if clean == len(files_info) else "Partial"


def summarize(findings, files_info: list[dict] | None = None) -> dict:
    counts = severity_counts(findings)
    score = health_score(counts)
    # files_info=None keeps the old behaviour when only findings are known.
    status = "Complete" if files_info is None else analysis_status(files_info)
    band = NOT_ANALYSED if status == NOT_ANALYSED else risk_band(score, counts)
    return {
        "score": score,
        "band": band,
        "status": status,
        "critical_findings_present": counts["CRITICAL"] > 0,
        "counts": counts,
        "penalty": sum(WEIGHTS[s] * counts[s] for s in WEIGHTS),
        "formula": "max(0, 100 - (10*CRITICAL + 7*HIGH + 4*MEDIUM + 1*LOW))",
    }
