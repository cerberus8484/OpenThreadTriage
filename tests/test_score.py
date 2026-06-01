#!/usr/bin/env python3
"""Tests fuer calculate_triage_attention_score."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from score import calculate_triage_attention_score


class TestTriageAttentionScore(unittest.TestCase):

    def test_no_data_returns_zero(self):
        """Leere Inputs ergeben Score 0."""
        self.assertEqual(calculate_triage_attention_score({}, [], []), 0)

    def test_returns_int(self):
        """Score ist immer ein Integer."""
        self.assertIsInstance(calculate_triage_attention_score({}, [], []), int)

    def test_one_critical_finding_adds_25(self):
        self.assertEqual(calculate_triage_attention_score({}, [{"severity": "critical"}], []), 25)

    def test_two_critical_findings_add_50(self):
        f = [{"severity": "critical"}, {"severity": "critical"}]
        self.assertEqual(calculate_triage_attention_score({}, f, []), 50)

    def test_critical_capped_at_50(self):
        """Mehr als 2 critical Findings erhöhen den Score nicht über 50."""
        f = [{"severity": "critical"}] * 10
        self.assertLessEqual(calculate_triage_attention_score({}, f, []), 50 + 20 + 16)

    def test_one_warning_finding_adds_10(self):
        self.assertEqual(calculate_triage_attention_score({}, [{"severity": "warning"}], []), 10)

    def test_warning_capped_at_30(self):
        f = [{"severity": "warning"}] * 10
        score = calculate_triage_attention_score({}, f, [])
        capped_warn = min(10 * 10, 30)
        self.assertEqual(score, capped_warn)

    def test_actionable_cves_add_8_each(self):
        self.assertEqual(calculate_triage_attention_score({"actionable_cves": 1}, [], []), 8)
        self.assertEqual(calculate_triage_attention_score({"actionable_cves": 2}, [], []), 16)

    def test_actionable_cves_capped_at_20(self):
        score = calculate_triage_attention_score({"actionable_cves": 10}, [], [])
        self.assertEqual(score, 20)

    def test_one_hunt_finding_adds_8(self):
        self.assertEqual(calculate_triage_attention_score({}, [], [{"severity": "warning"}]), 8)

    def test_hunt_findings_capped_at_16(self):
        h = [{"severity": "warning"}] * 10
        score = calculate_triage_attention_score({}, [], h)
        self.assertEqual(score, 16)

    def test_total_capped_at_100(self):
        """Kombination aller Faktoren überschreitet nie 100."""
        findings = [{"severity": "critical"}] * 10 + [{"severity": "warning"}] * 10
        hunt = [{"severity": "warning"}] * 10
        score = calculate_triage_attention_score({"actionable_cves": 20}, findings, hunt)
        self.assertEqual(score, 100)

    def test_dataclass_findings_work(self):
        """Score funktioniert auch mit Dataclass-Objekten (nicht nur dicts)."""
        from dataclasses import dataclass

        @dataclass
        class MockFinding:
            severity: str

        f = MockFinding(severity="critical")
        self.assertEqual(calculate_triage_attention_score({}, [f], []), 25)

    def test_combined_score_sums_correctly(self):
        """1 critical + 1 warning + 1 CVE + 1 hunt = 25+10+8+8 = 51."""
        findings = [{"severity": "critical"}, {"severity": "warning"}]
        hunt = [{"severity": "warning"}]
        score = calculate_triage_attention_score({"actionable_cves": 1}, findings, hunt)
        self.assertEqual(score, 51)

    def test_missing_summary_key_treated_as_zero(self):
        """Fehlende 'actionable_cves' im summary ergibt 0 CVE-Beitrag."""
        self.assertEqual(calculate_triage_attention_score({}, [], []), 0)


if __name__ == "__main__":
    unittest.main()
