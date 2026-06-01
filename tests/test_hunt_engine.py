#!/usr/bin/env python3
"""Tests fuer Hunt Engine Skeleton (H1).

Testet:
- CollectedArtifact: Datenmodell, Immutabilitaet, Pflichtfelder
- BaseCollector: abstract, konkrete Implementierung funktioniert
- BaseHunt: abstract, konkrete Implementierung gibt Finding-Liste zurueck
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from collectors.base_collector import BaseCollector, CollectedArtifact
from findings import Evidence, Finding
from hunting.base_hunt import BaseHunt

# ─────────────────────────────────────────────────────────────
# Test-Implementierungen (minimal, nur fuer Tests)
# ─────────────────────────────────────────────────────────────

class _ConcreteCollector(BaseCollector):
    """Minimale Collector-Implementierung fuer Tests."""

    def collect(self) -> list[CollectedArtifact]:
        return [
            CollectedArtifact(
                source="test",
                artifact_type="test_artifact",
                name="test_process",
                value="test_value",
                raw_ref="test_ref",
                timestamp="2026-05-25T12:00:00",
            )
        ]


class _ConcreteHunt(BaseHunt):
    """Minimale Hunt-Implementierung fuer Tests."""

    def hunt(self, artifacts: list[CollectedArtifact]) -> list[Finding]:
        if not artifacts:
            return []
        ev = Evidence(
            source="test",
            check_id="test_hunt",
            title="Test Evidence",
            value=artifacts[0].value,
        )
        return [
            Finding(
                finding_id="F-TEST-H1-001",
                rule_id="test_hunt_rule",
                severity="info",
                confidence="medium",
                category="test",
                title="Test Finding aus Hunt",
                summary="Hunt fand ein Artefakt.",
                evidence=(ev,),
                recommendation="Manuell pruefen.",
            )
        ]


# ─────────────────────────────────────────────────────────────
# Tests: CollectedArtifact
# ─────────────────────────────────────────────────────────────

class TestCollectedArtifact(unittest.TestCase):
    """CollectedArtifact — Datenmodell fuer gesammelte Systemartefakte."""

    def _make(self, **kwargs) -> CollectedArtifact:
        defaults = {
            "source":        "process",
            "artifact_type": "running_process",
            "name":          "svchost.exe",
            "value":         "C:\\Windows\\System32\\svchost.exe",
            "raw_ref":       None,
            "timestamp":     "2026-05-25T12:00:00",
        }
        defaults.update(kwargs)
        return CollectedArtifact(**defaults)

    def test_artifact_stores_all_fields(self):
        a = self._make(
            source="autostart", artifact_type="persistence_entry",
            name="MeinProgramm", value="C:\\Users\\x\\tool.exe",
            raw_ref="HKCU\\...\\Run", timestamp="2026-05-25T10:00:00",
        )
        self.assertEqual(a.source,        "autostart")
        self.assertEqual(a.artifact_type, "persistence_entry")
        self.assertEqual(a.name,          "MeinProgramm")
        self.assertEqual(a.value,         "C:\\Users\\x\\tool.exe")
        self.assertEqual(a.raw_ref,       "HKCU\\...\\Run")
        self.assertEqual(a.timestamp,     "2026-05-25T10:00:00")

    def test_artifact_raw_ref_can_be_none(self):
        a = self._make(raw_ref=None)
        self.assertIsNone(a.raw_ref)

    def test_artifact_is_immutable(self):
        a = self._make()
        with self.assertRaises((AttributeError, TypeError)):
            a.name = "changed"  # type: ignore[misc]

    def test_artifact_equality(self):
        a1 = self._make()
        a2 = self._make()
        self.assertEqual(a1, a2)

    def test_artifact_inequality_on_different_value(self):
        a1 = self._make(value="proc_a.exe")
        a2 = self._make(value="proc_b.exe")
        self.assertNotEqual(a1, a2)


# ─────────────────────────────────────────────────────────────
# Tests: BaseCollector
# ─────────────────────────────────────────────────────────────

class TestBaseCollector(unittest.TestCase):
    """BaseCollector — abstrakte Basisklasse fuer Artefakt-Collector."""

    def test_base_collector_cannot_be_instantiated(self):
        """BaseCollector ist abstrakt — direkte Instanziierung muss fehlschlagen."""
        with self.assertRaises(TypeError):
            BaseCollector()  # type: ignore[abstract]

    def test_concrete_collector_can_be_instantiated(self):
        collector = _ConcreteCollector()
        self.assertIsNotNone(collector)

    def test_concrete_collector_collect_returns_list(self):
        result = _ConcreteCollector().collect()
        self.assertIsInstance(result, list)

    def test_concrete_collector_returns_collected_artifacts(self):
        result = _ConcreteCollector().collect()
        self.assertTrue(all(isinstance(a, CollectedArtifact) for a in result))

    def test_concrete_collector_returns_nonempty_list(self):
        result = _ConcreteCollector().collect()
        self.assertGreater(len(result), 0)

    def test_artifact_has_required_fields(self):
        result = _ConcreteCollector().collect()
        a = result[0]
        self.assertTrue(a.source)
        self.assertTrue(a.artifact_type)
        self.assertTrue(a.name)
        self.assertTrue(a.timestamp)


# ─────────────────────────────────────────────────────────────
# Tests: BaseHunt
# ─────────────────────────────────────────────────────────────

class TestBaseHunt(unittest.TestCase):
    """BaseHunt — abstrakte Basisklasse fuer Hunt Packs."""

    def test_base_hunt_cannot_be_instantiated(self):
        """BaseHunt ist abstrakt — direkte Instanziierung muss fehlschlagen."""
        with self.assertRaises(TypeError):
            BaseHunt()  # type: ignore[abstract]

    def test_concrete_hunt_can_be_instantiated(self):
        hunt = _ConcreteHunt()
        self.assertIsNotNone(hunt)

    def test_concrete_hunt_returns_list(self):
        artifacts = _ConcreteCollector().collect()
        result = _ConcreteHunt().hunt(artifacts)
        self.assertIsInstance(result, list)

    def test_concrete_hunt_returns_findings(self):
        artifacts = _ConcreteCollector().collect()
        result = _ConcreteHunt().hunt(artifacts)
        self.assertTrue(all(isinstance(f, Finding) for f in result))

    def test_concrete_hunt_with_artifacts_returns_finding(self):
        artifacts = _ConcreteCollector().collect()
        result = _ConcreteHunt().hunt(artifacts)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].rule_id, "test_hunt_rule")

    def test_concrete_hunt_with_empty_artifacts_returns_empty_list(self):
        result = _ConcreteHunt().hunt([])
        self.assertEqual(result, [])

    def test_hunt_finding_contains_evidence(self):
        artifacts = _ConcreteCollector().collect()
        result    = _ConcreteHunt().hunt(artifacts)
        self.assertTrue(result[0].evidence)
        self.assertIsInstance(result[0].evidence[0], Evidence)

    def test_collector_to_hunt_pipeline(self):
        """Vollstaendige Collector → Hunt Pipeline funktioniert."""
        collector = _ConcreteCollector()
        hunt      = _ConcreteHunt()
        artifacts = collector.collect()
        findings  = hunt.hunt(artifacts)
        self.assertIsInstance(findings, list)


if __name__ == "__main__":
    unittest.main()
