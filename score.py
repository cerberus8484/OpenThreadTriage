"""Triage Attention Score — lokale Prüfbedarf-Orientierung.

Kein Sicherheitsurteil. Kein Ersatz für manuelle Analyse.
Transparente Formel aus Findings, CVEs und Hunt-Ergebnissen.
"""

from __future__ import annotations


def _severity(f: object) -> str:
    if isinstance(f, dict):
        return f.get("severity", "")
    return getattr(f, "severity", "")


def calculate_triage_attention_score(
    summary: dict,
    findings: list,
    hunt_findings: list,
) -> int:
    """Berechnet den Triage Attention Score (0–100).

    Formel:
        critical Triage-Findings  × 25  (max 50)
        warning  Triage-Findings  × 10  (max 30)
        actionable CVEs           ×  8  (max 20)
        Hunt-Findings             ×  8  (max 16)
        ──────────────────────────────────────────
        Gesamt capped bei 100

    Triage- und Hunt-Findings werden getrennt bewertet,
    damit beide Engines unabhängig zum Score beitragen.
    """
    crit = sum(1 for f in findings if _severity(f) == "critical")
    warn = sum(1 for f in findings if _severity(f) == "warning")
    cves = int(summary.get("actionable_cves", 0))

    score = (
        min(crit * 25, 50)
        + min(warn * 10, 30)
        + min(cves * 8, 20)
        + min(len(hunt_findings) * 8, 16)
    )
    return min(score, 100)
