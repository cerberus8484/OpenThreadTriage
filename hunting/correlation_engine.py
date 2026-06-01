"""Correlation Engine C1 — Compound Findings aus orthogonalen Einzel-Signalen.

Die Correlation Engine ist eine eigenstaendige Abstraction-Schicht.
Sie laeuft NACH der Hunt Engine und nimmt Hunt-Findings als Input.
Sie erzeugt keine Artefakte, sondern korreliert vorhandene Findings.

Architektur-Unterschied zu HuntEngine:
  HuntEngine:        CollectedArtifact[] → Finding[]
  CorrelationEngine: Finding[]           → Finding[] (Compound Findings)

Registrierte Correlation-Regeln (C1 v1):
  ProcessTrifectaCorrelation — H9+H10+H11 fuer denselben Prozess

C1 v1 Scope:
  Nur Process-Trifecta: Wenn H9 (riskanter Pfad), H10 (Interpreter-Flags)
  und/oder H11 (LISTEN-Socket) fuer denselben Prozess feuern, ist das ein
  staerkeres kombiniertes Signal als jedes Einzel-Finding.

  2 von 3 Signalen: severity=warning,  confidence=high
  3 von 3 Signalen: severity=critical, confidence=high

  Kein Malware-Claim. Keine automatische Aktion. Nur: Compound-Evidence bündeln.

Integration:
  run_default_hunts_safe() in default_engine.py ruft correlate_findings_safe()
  nach allen Hunt-Runs auf und haengt die Compound Findings an.

Architektur-Fluss:
  HuntEngine.run() → findings[]
      ↓ correlate_findings_safe(findings)
  CorrelationEngine.correlate() → compound_findings[]
      ↓ findings.extend(compound_findings)
  Alle Findings in /findings anzeigen
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from collections import defaultdict

from findings import Evidence, Finding

log = logging.getLogger(__name__)

# Rule-IDs der drei Trifecta-Hunts.
_TRIFECTA_RULE_IDS: frozenset[str] = frozenset({
    "hunt_suspicious_process_path",              # H9
    "hunt_suspicious_interpreter",               # H10
    "hunt_network_listener_suspicious_path",     # H11
})

# Menschenlesbare Namen fuer Evidence.
_TRIFECTA_LABELS: dict[str, str] = {
    "hunt_suspicious_process_path":           "H9: Riskanter Prozess-Pfad",
    "hunt_suspicious_interpreter":            "H10: Verdaechtiger Interpreter",
    "hunt_network_listener_suspicious_path":  "H11: Lauschender Prozess (LISTEN-Socket)",
}


def _extract_prozessname(finding: Finding) -> str | None:
    """Extrahiert den Prozessnamen aus dem 'Prozessname'-Evidence-Feld.

    Gibt None zurueck wenn kein 'Prozessname'-Evidence vorhanden.

    IOSP: reine Transformation, kein Seiteneffekt.
    """
    for ev in finding.evidence:
        if ev.title == "Prozessname":
            return ev.value
    return None


class BaseCorrelation(ABC):
    """Abstrakte Basis fuer alle Correlation-Regeln.

    Jede Regel nimmt eine Finding-Liste und gibt Compound Findings zurueck.
    Identische Schnittstelle wie BaseHunt, aber fuer Findings statt Artefakte.
    """

    @abstractmethod
    def correlate(self, findings: list[Finding]) -> list[Finding]:
        """Korreliert Findings zu Compound Findings.

        Args:
            findings: Alle Hunt-Engine-Findings.

        Returns:
            Liste von Compound Findings (leer wenn kein Muster erkannt).
        """


class ProcessTrifectaCorrelation(BaseCorrelation):
    """C1.1 — Process Trifecta: H9 + H10 + H11 fuer denselben Prozess.

    Wenn mindestens 2 der 3 orthogonalen Prozess-Dimensionen fuer denselben
    Prozessnamen feuern, ist das ein deutlich staerkeres Indiz als jedes
    Einzel-Signal.

    Severity-Eskalation:
      2 von 3 Signale: warning / high
      3 von 3 Signale: critical / high

    Dedup: ein Compound Finding pro Prozessname (case-insensitiv).
    """

    def correlate(self, findings: list[Finding]) -> list[Finding]:
        """Sucht Prozesse mit mindestens 2 Trifecta-Signalen.

        Args:
            findings: Alle Hunt-Engine-Findings.

        Returns:
            Compound Findings fuer Prozesse mit >= 2 Trifecta-Signalen.
        """
        # Relevante Findings nach Prozessname gruppieren
        by_process: dict[str, dict[str, Finding]] = defaultdict(dict)

        for finding in findings:
            if finding.rule_id not in _TRIFECTA_RULE_IDS:
                continue
            proc_name = _extract_prozessname(finding)
            if not proc_name:
                continue
            proc_key = proc_name.lower()
            # Nur ein Finding pro rule_id pro Prozess (aktuellstes gewinnt)
            by_process[proc_key][finding.rule_id] = finding

        compound_findings: list[Finding] = []
        idx = 0

        for proc_key, rule_finding_map in by_process.items():
            if len(rule_finding_map) < 2:
                continue

            idx += 1
            signal_count = len(rule_finding_map)
            fired_rule_ids = sorted(rule_finding_map.keys())

            # Prozessname aus dem ersten gefundenen Evidence-Feld
            sample_finding = next(iter(rule_finding_map.values()))
            display_proc_name = _extract_prozessname(sample_finding) or proc_key

            # Severity-Eskalation
            if signal_count >= 3:
                severity   = "critical"
                confidence = "high"
                signal_desc = "3 von 3 Signalen (Process Trifecta)"
            else:
                severity   = "warning"
                confidence = "high"
                signal_desc = f"{signal_count} von 3 Signalen"

            # Labels fuer die gefeuerten Regeln
            signal_labels = " | ".join(
                _TRIFECTA_LABELS.get(rid, rid) for rid in fired_rule_ids
            )

            compound_findings.append(Finding(
                finding_id     = f"C-PTS-{idx:03d}",
                rule_id        = "correlation_process_trifecta",
                severity       = severity,
                confidence     = confidence,
                category       = "execution",
                title          = f"Process Trifecta: {display_proc_name} ({signal_desc})",
                summary        = (
                    f"Mehrere unabhaengige Signale feuern fuer Prozess '{display_proc_name}': "
                    f"{signal_labels}. "
                    f"Das ist ein staerkeres kombiniertes Indiz als jedes Einzel-Signal — "
                    f"bitte prioritaer pruefen."
                ),
                evidence       = (
                    Evidence(
                        source   = "correlation",
                        check_id = "correlation_process_trifecta",
                        title    = "Prozessname",
                        value    = display_proc_name,
                    ),
                    Evidence(
                        source   = "correlation",
                        check_id = "correlation_process_trifecta",
                        title    = "Korrelierte Signale",
                        value    = signal_labels,
                    ),
                    Evidence(
                        source   = "correlation",
                        check_id = "correlation_process_trifecta",
                        title    = "Signal-Anzahl",
                        value    = f"{signal_count}/3",
                    ),
                ),
                recommendation = (
                    f"Pruefen: Sind alle Signale fuer '{display_proc_name}' bekannt und erwartet? "
                    "Einzelne Findings pruefen (H9 Pfad, H10 Commandline, H11 Listener-Port). "
                    "Process Context Tab: Signatur, Parent-Prozess, Hash. "
                    "Kein automatisches Beenden — nur nach expliziter Analyse und Freigabe."
                ),
            ))

        return compound_findings


class CorrelationEngine:
    """Container fuer alle Correlation-Regeln.

    Entspricht konzeptionell der HuntEngine, aber fuer Findings → Findings.

    Args:
        correlations: Liste von BaseCorrelation-Instanzen.
    """

    def __init__(self, correlations: list[BaseCorrelation]) -> None:
        self._correlations = list(correlations)

    def correlate(self, findings: list[Finding]) -> list[Finding]:
        """Fuehrt alle registrierten Correlation-Regeln aus.

        Args:
            findings: Alle Hunt-Engine-Findings.

        Returns:
            Kombinierte Liste aller Compound Findings.
        """
        compound: list[Finding] = []
        for c in self._correlations:
            compound.extend(c.correlate(findings))
        return compound


def build_default_correlation_engine() -> CorrelationEngine:
    """Erstellt die Standard-Correlation-Engine mit allen produktiven Regeln.

    C1 v1: Process Trifecta (H9 + H10 + H11).

    Returns:
        CorrelationEngine-Instanz.
    """
    return CorrelationEngine(correlations=[
        ProcessTrifectaCorrelation(),
    ])


def correlate_findings_safe(findings: list[Finding]) -> list[Finding]:
    """Fuehrt alle Correlation-Regeln crash-sicher aus.

    Gibt [] zurueck bei Fehler — Hunt-Engine-Findings bleiben unberuehrt.

    Args:
        findings: Alle Hunt-Engine-Findings.

    Returns:
        Compound Finding-Liste oder [] bei Fehler.
    """
    try:
        engine = build_default_correlation_engine()
        return engine.correlate(findings)
    except Exception:  # noqa: BLE001
        log.exception(
            "correlate_findings_safe: Correlation fehlgeschlagen — gibt [] zurueck."
        )
        return []
