#!/usr/bin/env python3
"""Tests fuer Default Hunt Engine Factory + Safe Runner (H5).

Testet:
- build_default_hunt_engine() gibt HuntEngine zurueck
- Default Engine enthaelt RemoteAccessHunt
- run_default_hunts_safe liefert list[Finding] bei passenden Inputs
- run_default_hunts_safe gibt [] bei Fehler und wirft keine Exception
- Kein Import von triage.py — vollstaendig eigenstaendig
"""

import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from findings import Finding
from hunting.cve_network_hunt import SuspiciousCveNetworkHunt
from hunting.default_engine import build_default_hunt_engine, run_default_hunts_safe
from hunting.engine import HuntEngine
from hunting.eventlog_hunt import EventLogHunt
from hunting.remote_access_hunt import RemoteAccessHunt
from hunting.unsigned_process_hunt import UnsignedProcessNetworkHunt

# Alle Tests mocken EventLog-Collector — kein echter PS-Aufruf in Tests
_PATCH_EVENTLOG = patch("hunting.default_engine._collect_eventlog_artifacts_safe", return_value=[])

# ─────────────────────────────────────────────────────────────
# Fixtures
# ─────────────────────────────────────────────────────────────

def _make_listen_network_result(
    process: str = "tvnserver.exe",
    proc_exe: str = r"C:\TightVNC\tvnserver.exe",
    local_addr: str = "0.0.0.0:5900",
) -> dict:
    """Netzwerkergebnis: Remote-Tool LISTEN auf 0.0.0.0 — loest hunt_remote_access_listening aus."""
    return {
        "status": "LISTEN", "process": process, "proc_exe": proc_exe,
        "proc_user": "Admin", "pid": 1234,
        "local_ip": "0.0.0.0", "local_port": 5900, "local_addr": local_addr,
        "remote_ip": "", "remote_port": 5900,
        "protocol": "TCP", "flags": [], "risk": "HIGH",
    }


# ─────────────────────────────────────────────────────────────
# Tests: build_default_hunt_engine
# ─────────────────────────────────────────────────────────────

class TestBuildDefaultHuntEngine(unittest.TestCase):

    def test_returns_hunt_engine(self):
        engine = build_default_hunt_engine()
        self.assertIsInstance(engine, HuntEngine)

    def test_contains_remote_access_hunt(self):
        engine = build_default_hunt_engine()
        hunt_types = {type(h) for h in engine._hunts}
        self.assertIn(RemoteAccessHunt, hunt_types)

    def test_contains_suspicious_cve_network_hunt(self):
        engine = build_default_hunt_engine()
        hunt_types = {type(h) for h in engine._hunts}
        self.assertIn(SuspiciousCveNetworkHunt, hunt_types)

    def test_contains_unsigned_process_hunt(self):
        engine = build_default_hunt_engine()
        hunt_types = {type(h) for h in engine._hunts}
        self.assertIn(UnsignedProcessNetworkHunt, hunt_types)

    def test_contains_eventlog_hunt(self):
        engine = build_default_hunt_engine()
        hunt_types = {type(h) for h in engine._hunts}
        self.assertIn(EventLogHunt, hunt_types)

    def test_engine_is_functional(self):
        """Engine laeuft durch ohne Fehler — leere Inputs ergeben leere Liste."""
        engine = build_default_hunt_engine()
        result = engine.run([], [], [])
        self.assertIsInstance(result, list)
        self.assertEqual(result, [])

    def test_each_call_returns_new_engine(self):
        """Jeder Aufruf erzeugt eine neue Engine-Instanz — kein shared state."""
        engine_a = build_default_hunt_engine()
        engine_b = build_default_hunt_engine()
        self.assertIsNot(engine_a, engine_b)


# ─────────────────────────────────────────────────────────────
# Tests: run_default_hunts_safe — Grundverhalten
# ─────────────────────────────────────────────────────────────

class TestRunDefaultHuntsSafeBasic(unittest.TestCase):

    @_PATCH_EVENTLOG
    def test_returns_list(self, _):
        result = run_default_hunts_safe([], [], [])
        self.assertIsInstance(result, list)

    @_PATCH_EVENTLOG
    def test_empty_inputs_returns_empty(self, _):
        self.assertEqual(run_default_hunts_safe([], [], []), [])

    @_PATCH_EVENTLOG
    def test_does_not_raise_on_empty_inputs(self, _):
        try:
            run_default_hunts_safe([], [], [])
        except Exception as exc:  # noqa: BLE001
            self.fail(f"run_default_hunts_safe hat Exception geworfen: {exc}")

    @_PATCH_EVENTLOG
    def test_returns_only_finding_objects(self, _):
        result = run_default_hunts_safe([], [_make_listen_network_result()], [])
        self.assertTrue(all(isinstance(f, Finding) for f in result))


# ─────────────────────────────────────────────────────────────
# Tests: run_default_hunts_safe — Findings bei passenden Inputs
# ─────────────────────────────────────────────────────────────

class TestRunDefaultHuntsSafeFindings(unittest.TestCase):

    @_PATCH_EVENTLOG
    def test_listen_remote_tool_creates_finding(self, _):
        """Remote-Tool LISTEN auf 0.0.0.0 loest hunt_remote_access_listening aus."""
        result = run_default_hunts_safe([], [_make_listen_network_result()], [])
        self.assertGreater(len(result), 0)

    @_PATCH_EVENTLOG
    def test_finding_has_expected_rule_id(self, _):
        result = run_default_hunts_safe([], [_make_listen_network_result()], [])
        rule_ids = {f.rule_id for f in result}
        self.assertIn("hunt_remote_access_listening", rule_ids)

    @_PATCH_EVENTLOG
    @patch("hunting.default_engine._enrich_process_context_safe", return_value=[])
    def test_non_matching_input_returns_empty(self, _mock_enrich, _mock_el):
        """ESTABLISHED-Verbindung eines unbekannten Prozesses → kein Hunt-Finding
        (ohne Process Enrichment, nur Standard-Hunts)."""
        network = [{
            "status": "ESTABLISHED", "process": "chrome.exe", "proc_exe": "",
            "proc_user": "Admin", "pid": 1, "local_ip": "192.168.1.1",
            "local_port": 52000, "local_addr": "192.168.1.1:52000",
            "remote_ip": "1.2.3.4", "remote_port": 443,
            "protocol": "TCP", "flags": [], "risk": "LOW",
        }]
        result = run_default_hunts_safe([], network, [])
        self.assertEqual(result, [])


# ─────────────────────────────────────────────────────────────
# Tests: run_default_hunts_safe — Fehlerbehandlung
# ─────────────────────────────────────────────────────────────

class TestRunDefaultHuntsSafeErrorHandling(unittest.TestCase):

    def test_does_not_raise_when_engine_raises(self):
        """run_default_hunts_safe wirft keine Exception wenn die Engine crasht."""
        with patch("hunting.default_engine.build_default_hunt_engine") as mock_build:
            mock_engine = MagicMock()
            mock_engine.run.side_effect = RuntimeError("Simulierter Engine-Crash")
            mock_build.return_value = mock_engine
            try:
                run_default_hunts_safe([], [], [])
            except Exception as exc:  # noqa: BLE001
                self.fail(f"run_default_hunts_safe hat Exception geworfen: {exc}")

    def test_returns_empty_list_when_engine_raises(self):
        """Bei Engine-Exception gibt run_default_hunts_safe [] zurueck."""
        with patch("hunting.default_engine.build_default_hunt_engine") as mock_build:
            mock_engine = MagicMock()
            mock_engine.run.side_effect = RuntimeError("Simulierter Engine-Crash")
            mock_build.return_value = mock_engine
            result = run_default_hunts_safe([], [], [])
            self.assertEqual(result, [])

    def test_returns_list_type_when_engine_raises(self):
        with patch("hunting.default_engine.build_default_hunt_engine") as mock_build:
            mock_engine = MagicMock()
            mock_engine.run.side_effect = ValueError("Unerwarteter Fehler")
            mock_build.return_value = mock_engine
            result = run_default_hunts_safe([], [], [])
            self.assertIsInstance(result, list)


if __name__ == "__main__":
    unittest.main()
