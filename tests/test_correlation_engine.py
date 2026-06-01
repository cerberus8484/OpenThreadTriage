"""Tests für C1 — CorrelationEngine v1 + ProcessTrifectaCorrelation.

Die Correlation Engine nimmt bestehende Hunt-Findings als Input und erzeugt
Compound Findings wenn mehrere orthogonale Signale fuer denselben Prozess feuern.

Scope C1 v1:
  ProcessTrifectaCorrelation:
    - H9 (hunt_suspicious_process_path)
    - H10 (hunt_suspicious_interpreter)
    - H11 (hunt_network_listener_suspicious_path)
    Wenn 2+ dieser Signale fuer denselben Prozess feuern → Compound Finding
    2 von 3: severity=warning, confidence=high
    3 von 3: severity=critical, confidence=high

Architektur:
  CorrelationEngine nimmt list[Finding], gibt list[Finding] zurueck.
  Kein BaseHunt — separate Abstraction-Schicht (Phase 2 nach Hunt Engine).
  Dedup per Prozessname (case-insensitiv) — ein Compound Finding pro Prozess.
"""

from __future__ import annotations

import unittest

from findings import Evidence, Finding
from hunting.correlation_engine import (
    CorrelationEngine,
    ProcessTrifectaCorrelation,
    build_default_correlation_engine,
    correlate_findings_safe,
)

# ── Hilfsfunktionen ──────────────────────────────────────────────────────────

def _make_finding(rule_id: str, proc_name: str, severity: str = "warning") -> Finding:
    """Erstellt ein Minimal-Finding wie H9/H10/H11 es produzieren wuerden."""
    return Finding(
        finding_id     = "TEST-001",
        rule_id        = rule_id,
        severity       = severity,
        confidence     = "medium",
        category       = "execution",
        title          = f"Test: {proc_name}",
        summary        = f"Test-Finding fuer {proc_name}",
        evidence       = (
            Evidence(source="test", check_id="test", title="Prozessname", value=proc_name),
        ),
        recommendation = "Test",
    )


def _h9(proc_name: str) -> Finding:
    return _make_finding("hunt_suspicious_process_path", proc_name)


def _h10(proc_name: str) -> Finding:
    return _make_finding("hunt_suspicious_interpreter", proc_name)


def _h11(proc_name: str) -> Finding:
    return _make_finding("hunt_network_listener_suspicious_path", proc_name)


def _other(proc_name: str) -> Finding:
    return _make_finding("hunt_remote_access_tool", proc_name)


# ── Test-Klassen ──────────────────────────────────────────────────────────────


class TestProcessTrifectaCorrelationTriggers(unittest.TestCase):
    """Positive: 2+ Signale fuer denselben Prozess → Compound Finding."""

    def _correlate(self, findings: list[Finding]) -> list[Finding]:
        return ProcessTrifectaCorrelation().correlate(findings)

    def test_h9_h10_same_process_creates_finding(self):
        findings = [_h9("evil.exe"), _h10("evil.exe")]
        result = self._correlate(findings)
        self.assertEqual(len(result), 1)

    def test_h9_h11_same_process_creates_finding(self):
        findings = [_h9("evil.exe"), _h11("evil.exe")]
        result = self._correlate(findings)
        self.assertEqual(len(result), 1)

    def test_h10_h11_same_process_creates_finding(self):
        findings = [_h10("evil.exe"), _h11("evil.exe")]
        result = self._correlate(findings)
        self.assertEqual(len(result), 1)

    def test_all_three_same_process_creates_finding(self):
        findings = [_h9("evil.exe"), _h10("evil.exe"), _h11("evil.exe")]
        result = self._correlate(findings)
        self.assertEqual(len(result), 1)

    def test_case_insensitive_process_name_match(self):
        findings = [_h9("Evil.exe"), _h10("EVIL.EXE")]
        result = self._correlate(findings)
        self.assertEqual(len(result), 1)


class TestProcessTrifectaCorrelationNoTrigger(unittest.TestCase):
    """Negative: ein Signal allein oder andere rule_ids."""

    def _correlate(self, findings: list[Finding]) -> list[Finding]:
        return ProcessTrifectaCorrelation().correlate(findings)

    def test_only_h9_no_compound(self):
        result = self._correlate([_h9("evil.exe")])
        self.assertEqual(len(result), 0)

    def test_only_h10_no_compound(self):
        result = self._correlate([_h10("evil.exe")])
        self.assertEqual(len(result), 0)

    def test_only_h11_no_compound(self):
        result = self._correlate([_h11("evil.exe")])
        self.assertEqual(len(result), 0)

    def test_h9_h10_different_processes_no_compound(self):
        findings = [_h9("evil.exe"), _h10("other.exe")]
        result = self._correlate(findings)
        self.assertEqual(len(result), 0)

    def test_unrelated_rules_no_compound(self):
        findings = [_other("evil.exe"), _other("evil.exe")]
        result = self._correlate(findings)
        self.assertEqual(len(result), 0)

    def test_empty_findings_no_compound(self):
        self.assertEqual(self._correlate([]), [])


class TestProcessTrifectaSeverityEscalation(unittest.TestCase):
    """Severity/Confidence basiert auf Signal-Anzahl."""

    def _correlate(self, findings: list[Finding]) -> list[Finding]:
        return ProcessTrifectaCorrelation().correlate(findings)

    def test_two_signals_warning_high(self):
        result = self._correlate([_h9("evil.exe"), _h10("evil.exe")])
        self.assertEqual(result[0].severity, "warning")
        self.assertEqual(result[0].confidence, "high")

    def test_three_signals_critical_high(self):
        result = self._correlate([_h9("evil.exe"), _h10("evil.exe"), _h11("evil.exe")])
        self.assertEqual(result[0].severity, "critical")
        self.assertEqual(result[0].confidence, "high")


class TestProcessTrifectaDedup(unittest.TestCase):
    """Deduplication per Prozessname."""

    def _correlate(self, findings: list[Finding]) -> list[Finding]:
        return ProcessTrifectaCorrelation().correlate(findings)

    def test_multiple_h9_same_process_one_compound(self):
        """Derselbe Prozess mehrfach in H9 → trotzdem ein Compound Finding."""
        findings = [_h9("evil.exe"), _h9("evil.exe"), _h10("evil.exe")]
        result = self._correlate(findings)
        self.assertEqual(len(result), 1)

    def test_two_different_processes_two_compounds(self):
        findings = [
            _h9("evil.exe"), _h10("evil.exe"),
            _h9("backdoor.exe"), _h10("backdoor.exe"),
        ]
        result = self._correlate(findings)
        self.assertEqual(len(result), 2)


class TestProcessTrifectaFindingQuality(unittest.TestCase):
    """Qualität des Compound Findings."""

    def setUp(self):
        findings = [_h9("evil.exe"), _h10("evil.exe"), _h11("evil.exe")]
        results = ProcessTrifectaCorrelation().correlate(findings)
        self.finding = results[0]

    def test_rule_id(self):
        self.assertEqual(self.finding.rule_id, "correlation_process_trifecta")

    def test_finding_id_format(self):
        self.assertRegex(self.finding.finding_id, r"^C-PTS-\d{3}$")

    def test_no_forbidden_words(self):
        text = " ".join([
            self.finding.title,
            self.finding.summary,
            self.finding.recommendation or "",
        ]).lower()
        for word in ("malware", "infiziert", "kompromittiert", "gehackt", "virus"):
            with self.subTest(word=word):
                self.assertNotIn(word, text)

    def test_evidence_contains_prozessname(self):
        titles = [e.title for e in self.finding.evidence]
        self.assertIn("Prozessname", titles)

    def test_evidence_contains_korrelierte_signale(self):
        titles = [e.title for e in self.finding.evidence]
        self.assertIn("Korrelierte Signale", titles)

    def test_evidence_contains_signal_count(self):
        titles = [e.title for e in self.finding.evidence]
        self.assertIn("Signal-Anzahl", titles)

    def test_proc_name_in_title(self):
        self.assertIn("evil.exe", self.finding.title.lower())


class TestCorrelationEngine(unittest.TestCase):
    """CorrelationEngine als Container fuer Correlation-Regeln."""

    def test_build_default_correlation_engine(self):
        engine = build_default_correlation_engine()
        self.assertIsInstance(engine, CorrelationEngine)

    def test_engine_runs_all_correlations(self):
        engine = build_default_correlation_engine()
        findings = [_h9("evil.exe"), _h10("evil.exe")]
        result = engine.correlate(findings)
        self.assertIsInstance(result, list)
        self.assertEqual(len(result), 1)

    def test_correlate_findings_safe_returns_list(self):
        findings = [_h9("evil.exe"), _h10("evil.exe")]
        result = correlate_findings_safe(findings)
        self.assertIsInstance(result, list)
        self.assertEqual(len(result), 1)

    def test_correlate_findings_safe_empty_input(self):
        result = correlate_findings_safe([])
        self.assertEqual(result, [])

    def test_correlate_findings_safe_crash_returns_empty(self):
        """correlate_findings_safe darf nie abstuerzen."""
        # Ungültige Findings (kein evidence) sollten keine Exception werfen
        bad_finding = Finding(
            finding_id="BAD", rule_id="hunt_suspicious_process_path",
            severity="warning", confidence="medium", category="execution",
            title="Bad", summary="Bad", evidence=(), recommendation=None,
        )
        result = correlate_findings_safe([bad_finding])
        self.assertIsInstance(result, list)


if __name__ == "__main__":
    unittest.main()
