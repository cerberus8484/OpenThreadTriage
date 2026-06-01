#!/usr/bin/env python3
"""Tests fuer HuntEngine Orchestrator (H4).

Testet:
- HuntEngine ohne Hunts gibt leere Liste zurueck
- HuntEngine mit einem Hunt liefert dessen Findings
- HuntEngine kombiniert Findings mehrerer Hunts
- run() nutzt alle drei Adapter korrekt
- fehlerhafte Hunt stoppt nicht die Engine
- Findings erfolgreicher Hunts bleiben bei Fehler erhalten
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from collectors.base_collector import CollectedArtifact
from findings import Evidence, Finding
from hunting.base_hunt import BaseHunt
from hunting.engine import HuntEngine

# ─────────────────────────────────────────────────────────────
# Test-Hunts
# ─────────────────────────────────────────────────────────────

def _make_finding(rule_id: str) -> Finding:
    ev = Evidence(source="test", check_id="test", title="t", value="v")
    return Finding(
        finding_id=f"F-{rule_id}-001", rule_id=rule_id,
        severity="info", confidence="low", category="test",
        title="Test", summary="Test", evidence=(ev,),
        recommendation="Test",
    )


class _HuntAlwaysFinds(BaseHunt):
    """Hunt gibt immer ein Finding mit fester rule_id zurueck."""
    def __init__(self, rule_id: str = "test_always"):
        self.rule_id = rule_id

    def hunt(self, artifacts: list[CollectedArtifact]) -> list[Finding]:
        return [_make_finding(self.rule_id)]


class _HuntNeverFinds(BaseHunt):
    """Hunt gibt immer leere Liste zurueck."""
    def hunt(self, artifacts: list[CollectedArtifact]) -> list[Finding]:
        return []


class _HuntAlwaysCrashes(BaseHunt):
    """Hunt wirft immer eine Exception."""
    def hunt(self, artifacts: list[CollectedArtifact]) -> list[Finding]:
        raise RuntimeError("Simulierter Hunt-Fehler")


class _HuntCountsArtifacts(BaseHunt):
    """Speichert die Anzahl der uebergebenen Artifacts fuer Assertions."""
    def __init__(self):
        self.received: int = 0

    def hunt(self, artifacts: list[CollectedArtifact]) -> list[Finding]:
        self.received = len(artifacts)
        return []


# ─────────────────────────────────────────────────────────────
# Fixtures
# ─────────────────────────────────────────────────────────────

def _make_security_result(check_id: str = "antivirus") -> dict:
    return {"id": check_id, "title": "Test", "status": "ok",
            "summary": "ok", "details": [], "recommendation": ""}


def _make_network_result() -> dict:
    return {
        "status": "ESTABLISHED", "process": "chrome.exe", "proc_exe": "",
        "proc_user": "Admin", "pid": 1, "local_ip": "192.168.1.1",
        "local_port": 52000, "local_addr": "192.168.1.1:52000",
        "remote_ip": "1.2.3.4", "remote_port": 443, "protocol": "TCP",
        "flags": [], "risk": "LOW",
    }


def _make_cve_result() -> dict:
    return {
        "package": {"name": "TestPkg", "version": "1.0", "source": "registry"},
        "cves": [{"cve_id": "CVE-2024-0001", "score": 7.0,
                  "severity": "HIGH", "_match_status": "confirmed",
                  "_match_confidence": "high"}],
        "max_score": 7.0, "confirmed_max_score": 7.0,
    }


# ─────────────────────────────────────────────────────────────
# Tests: HuntEngine Grundverhalten
# ─────────────────────────────────────────────────────────────

class TestHuntEngineBasic(unittest.TestCase):

    def test_engine_without_hunts_returns_empty_list(self):
        """Engine ohne Hunts gibt immer leere Liste zurueck."""
        engine = HuntEngine()
        self.assertEqual(engine.run_artifacts([]), [])

    def test_engine_with_none_hunts_returns_empty_list(self):
        engine = HuntEngine(hunts=None)
        self.assertEqual(engine.run_artifacts([]), [])

    def test_engine_with_empty_hunts_list_returns_empty_list(self):
        engine = HuntEngine(hunts=[])
        self.assertEqual(engine.run_artifacts([]), [])

    def test_engine_returns_list(self):
        self.assertIsInstance(HuntEngine().run_artifacts([]), list)

    def test_engine_single_hunt_returns_its_findings(self):
        """Eine Hunt → deren Findings werden zurueckgegeben."""
        engine = HuntEngine(hunts=[_HuntAlwaysFinds("rule_a")])
        result = engine.run_artifacts([])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].rule_id, "rule_a")

    def test_engine_hunt_that_finds_nothing_returns_empty(self):
        engine = HuntEngine(hunts=[_HuntNeverFinds()])
        self.assertEqual(engine.run_artifacts([]), [])

    def test_engine_combines_findings_from_multiple_hunts(self):
        """Mehrere Hunts → alle Findings kombiniert."""
        engine = HuntEngine(hunts=[
            _HuntAlwaysFinds("rule_a"),
            _HuntAlwaysFinds("rule_b"),
        ])
        result = engine.run_artifacts([])
        rule_ids = {f.rule_id for f in result}
        self.assertIn("rule_a", rule_ids)
        self.assertIn("rule_b", rule_ids)
        self.assertEqual(len(result), 2)

    def test_engine_passes_artifacts_to_each_hunt(self):
        """Alle Hunts erhalten die vollstaendige Artifact-Liste."""
        counter = _HuntCountsArtifacts()
        artifacts = [
            CollectedArtifact(
                source="test", artifact_type="t", name="n",
                value="v", raw_ref=None, timestamp="2026-05-25T12:00:00",
            )
        ]
        HuntEngine(hunts=[counter]).run_artifacts(artifacts)
        self.assertEqual(counter.received, 1)


# ─────────────────────────────────────────────────────────────
# Tests: Fehlerbehandlung
# ─────────────────────────────────────────────────────────────

class TestHuntEngineErrorHandling(unittest.TestCase):

    def test_crashing_hunt_does_not_raise_exception(self):
        """Fehlerhafte Hunt darf keine Exception nach aussen werfen."""
        engine = HuntEngine(hunts=[_HuntAlwaysCrashes()])
        try:
            engine.run_artifacts([])
        except Exception as exc:  # noqa: BLE001
            self.fail(f"Engine hat Exception geworfen: {exc}")

    def test_crashing_hunt_does_not_stop_other_hunts(self):
        """Fehlerhafte Hunt stoppt nicht die anderen Hunts."""
        engine = HuntEngine(hunts=[
            _HuntAlwaysCrashes(),
            _HuntAlwaysFinds("rule_ok"),
        ])
        result = engine.run_artifacts([])
        rule_ids = [f.rule_id for f in result]
        self.assertIn("rule_ok", rule_ids)

    def test_findings_of_successful_hunts_preserved_after_crash(self):
        """Findings erfolgreicher Hunts bleiben bei partiellem Fehler erhalten."""
        engine = HuntEngine(hunts=[
            _HuntAlwaysFinds("rule_before"),
            _HuntAlwaysCrashes(),
            _HuntAlwaysFinds("rule_after"),
        ])
        result = engine.run_artifacts([])
        rule_ids = {f.rule_id for f in result}
        self.assertIn("rule_before", rule_ids)
        self.assertIn("rule_after", rule_ids)
        self.assertEqual(len(result), 2)


# ─────────────────────────────────────────────────────────────
# Tests: run() mit Scan-Ergebnissen
# ─────────────────────────────────────────────────────────────

class TestHuntEngineRun(unittest.TestCase):

    def test_run_returns_list(self):
        engine = HuntEngine()
        result = engine.run([], [], [])
        self.assertIsInstance(result, list)

    def test_run_with_empty_inputs_returns_empty(self):
        engine = HuntEngine(hunts=[_HuntNeverFinds()])
        self.assertEqual(engine.run([], [], []), [])

    def test_run_converts_security_results_to_artifacts(self):
        """run() uebergibt Artifacts aus security_results an die Hunts."""
        counter = _HuntCountsArtifacts()
        engine  = HuntEngine(hunts=[counter])
        engine.run([_make_security_result()], [], [])
        self.assertGreater(counter.received, 0,
                           "Security-Ergebnisse muessen als Artifacts ankommen")

    def test_run_converts_network_results_to_artifacts(self):
        counter = _HuntCountsArtifacts()
        engine  = HuntEngine(hunts=[counter])
        engine.run([], [_make_network_result()], [])
        self.assertGreater(counter.received, 0)

    def test_run_converts_cve_results_to_artifacts(self):
        counter = _HuntCountsArtifacts()
        engine  = HuntEngine(hunts=[counter])
        engine.run([], [], [_make_cve_result()])
        self.assertGreater(counter.received, 0)

    def test_run_combines_all_three_sources(self):
        """Artifacts aus allen drei Quellen werden kombiniert weitergegeben."""
        counter = _HuntCountsArtifacts()
        engine  = HuntEngine(hunts=[counter])
        engine.run(
            [_make_security_result()],
            [_make_network_result()],
            [_make_cve_result()],
        )
        self.assertGreater(counter.received, 2,
                           "Artifacts aus security + network + cve muessen alle ankommen")

    def test_run_with_finding_hunt_returns_findings(self):
        engine = HuntEngine(hunts=[_HuntAlwaysFinds("run_test")])
        result = engine.run([_make_security_result()], [], [])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].rule_id, "run_test")


if __name__ == "__main__":
    unittest.main()
