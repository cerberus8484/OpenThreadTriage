#!/usr/bin/env python3
"""Tests fuer Hunt Engine H2 — Artifact Adapters.

Testet:
- security_results_to_artifacts(): Security-Checks → CollectedArtifact
- network_results_to_artifacts(): Netzwerkverbindungen → CollectedArtifact
- cve_results_to_artifacts(): CVE-Scan-Ergebnisse → CollectedArtifact
- Robustheit: leere Eingaben, fehlende Keys, ungueltige Eintraege
"""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from collectors.base_collector import CollectedArtifact
from hunting.artifact_adapters import (
    cve_results_to_artifacts,
    network_results_to_artifacts,
    security_results_to_artifacts,
)

# ─────────────────────────────────────────────────────────────
# Fixtures
# ─────────────────────────────────────────────────────────────

def _make_security_result(
    check_id: str = "windows_update",
    title:    str = "Windows Update Status",
    status:   str = "ok",
    summary:  str = "Windows ist aktuell.",
) -> dict:
    return {
        "id":             check_id,
        "title":          title,
        "status":         status,
        "summary":        summary,
        "details":        ["Detail 1"],
        "recommendation": "Keine Aktion.",
    }


def _make_network_result(
    proc_name:   str = "chrome.exe",
    proc_exe:    str = r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    status:      str = "ESTABLISHED",
    remote_ip:   str = "1.2.3.4",
    remote_port: int = 443,
    local_addr:  str = "192.168.1.1:52841",
    pid:         int = 1234,
) -> dict:
    return {
        "status":      status,
        "process":     proc_name,
        "proc_exe":    proc_exe,
        "proc_user":   "Admin",
        "pid":         pid,
        "local_ip":    "192.168.1.1",
        "local_port":  52841,
        "local_addr":  local_addr,
        "remote_ip":   remote_ip,
        "remote_port": remote_port,
        "protocol":    "TCP",
        "flags":       [],
        "risk":        "MEDIUM",
    }


def _make_cve_result(
    pkg_name:     str   = "Discord",
    pkg_version:  str   = "1.0.9001",
    cve_id:       str   = "CVE-2024-0001",
    score:        float = 8.5,
    match_status: str   = "confirmed",
) -> dict:
    return {
        "package": {"name": pkg_name, "version": pkg_version, "source": "registry"},
        "cves": [
            {
                "cve_id":            cve_id,
                "score":             score,
                "severity":          "HIGH" if score >= 7.0 else "MEDIUM",
                "_match_status":     match_status,
                "_match_confidence": "high",
            }
        ],
        "max_score":           score,
        "confirmed_max_score": score,
    }


# ─────────────────────────────────────────────────────────────
# Hilfsmethode: CollectedArtifact validieren
# ─────────────────────────────────────────────────────────────

def _assert_valid_artifact(tc: unittest.TestCase, a: CollectedArtifact, source: str) -> None:
    """Prueft Pflichtfelder eines CollectedArtifact."""
    tc.assertIsInstance(a, CollectedArtifact)
    tc.assertEqual(a.source, source)
    tc.assertTrue(a.artifact_type, "artifact_type darf nicht leer sein")
    tc.assertTrue(a.name,          "name darf nicht leer sein")
    tc.assertTrue(a.value,         "value darf nicht leer sein")
    tc.assertTrue(a.timestamp,     "timestamp darf nicht leer sein")


# ─────────────────────────────────────────────────────────────
# Tests: security_results_to_artifacts
# ─────────────────────────────────────────────────────────────

class TestSecurityResultsToArtifacts(unittest.TestCase):

    def test_single_check_produces_artifact(self):
        result = security_results_to_artifacts([_make_security_result()])
        self.assertEqual(len(result), 1)

    def test_multiple_checks_produce_multiple_artifacts(self):
        checks = [
            _make_security_result("windows_update"),
            _make_security_result("antivirus"),
            _make_security_result("smb_rdp"),
        ]
        result = security_results_to_artifacts(checks)
        self.assertEqual(len(result), 3)

    def test_artifact_source_is_security_check(self):
        result = security_results_to_artifacts([_make_security_result()])
        self.assertEqual(result[0].source, "security_check")

    def test_artifact_type_reflects_check_id(self):
        result = security_results_to_artifacts([_make_security_result("antivirus")])
        self.assertIn("antivirus", result[0].artifact_type)

    def test_artifact_name_contains_title(self):
        result = security_results_to_artifacts([
            _make_security_result(title="Windows Update Status")
        ])
        self.assertIn("Windows Update", result[0].name)

    def test_artifact_value_contains_status(self):
        result = security_results_to_artifacts([
            _make_security_result(status="critical")
        ])
        self.assertIn("critical", result[0].value.lower())

    def test_artifact_value_contains_summary(self):
        result = security_results_to_artifacts([
            _make_security_result(summary="Defender deaktiviert!")
        ])
        self.assertIn("Defender", result[0].value)

    def test_artifact_raw_ref_contains_check_id(self):
        result = security_results_to_artifacts([_make_security_result("smb_rdp")])
        self.assertIn("smb_rdp", result[0].raw_ref or "")

    def test_artifact_has_timestamp(self):
        result = security_results_to_artifacts([_make_security_result()])
        self.assertTrue(result[0].timestamp)

    def test_empty_input_returns_empty_list(self):
        self.assertEqual(security_results_to_artifacts([]), [])

    def test_all_artifacts_are_valid(self):
        checks = [_make_security_result("antivirus"), _make_security_result("smb_rdp")]
        for a in security_results_to_artifacts(checks):
            _assert_valid_artifact(self, a, "security_check")

    def test_missing_keys_handled_gracefully(self):
        """Fehlende Keys duerfen keinen Crash verursachen."""
        incomplete = [{"id": "incomplete"}]
        try:
            security_results_to_artifacts(incomplete)
        except Exception as exc:  # noqa: BLE001
            self.fail(f"Exception bei fehlenden Keys: {exc}")

    def test_autostart_warning_creates_persistence_entry_artifacts(self):
        """Autostart-Check mit ⚠-Eintraegen erzeugt persistence_entry-Artifacts."""
        autostart = {
            "id":     "autostart", "title": "Autostart-Programme",
            "status": "warning",
            "summary": "1 unbekannte Autostart-Eintraege gefunden (2 gesamt).",
            "details": [
                r"⚠ tvncontrol  |  C:\TightVNC\tvnserver.exe  [Registry HKLM]",
                "✓ OneDrive  [Registry HKCU]",
            ],
            "recommendation": "Pruefen.",
        }
        artifacts = security_results_to_artifacts([autostart])
        persistence = [a for a in artifacts if a.artifact_type == "persistence_entry"]
        self.assertEqual(len(persistence), 1, "Ein persistence_entry pro ⚠-Eintrag erwartet")

    def test_persistence_entry_artifact_contains_tool_name(self):
        """persistence_entry Artifact enthaelt den Namen des Autostart-Eintrags."""
        autostart = {
            "id": "autostart", "status": "warning",
            "summary": "1 unbekannte Eintraege.",
            "details": [r"⚠ AnyDesk  |  C:\AnyDesk\AnyDesk.exe  [Registry HKLM]"],
        }
        artifacts = security_results_to_artifacts([autostart])
        persistence = [a for a in artifacts if a.artifact_type == "persistence_entry"]
        self.assertTrue(any("AnyDesk" in a.name for a in persistence))

    def test_known_autostart_entries_produce_no_persistence_artifacts(self):
        """Bekannte Autostart-Eintraege (✓) erzeugen keine persistence_entry-Artifacts."""
        autostart = {
            "id": "autostart", "status": "ok",
            "summary": "Alle Eintraege bekannt.",
            "details": ["✓ OneDrive  [Registry HKCU]"],
        }
        artifacts = security_results_to_artifacts([autostart])
        persistence = [a for a in artifacts if a.artifact_type == "persistence_entry"]
        self.assertEqual(len(persistence), 0)

    # ── SVC-1: windows_service Artefakte ─────────────────────

    def _windows_services_warning(self, detail_lines: list[str]) -> dict:
        return {
            "id":     "windows_services", "title": "Windows-Dienste",
            "status": "warning",
            "summary": f"{len(detail_lines)} pruefwuerdige(r) Dienst(e) gefunden.",
            "details": detail_lines,
            "recommendation": "Pruefen.",
        }

    @staticmethod
    def _svc_detail(
        name:       str = "EvilSvc",
        path:       str = r"C:\Users\Admin\AppData\Local\evil.exe",
        start_mode: str = "Auto",
        start_name: str = "LocalSystem",
        reason:     str = "Nutzerpfad",
    ) -> str:
        return f"⚠ {name}  |  {path}  [{start_mode}|{start_name}]  ({reason})"

    def test_windows_services_warning_creates_windows_service_artifacts(self):
        """windows_services-Check mit ⚠-Zeilen erzeugt windows_service-Artifacts."""
        check = self._windows_services_warning([self._svc_detail()])
        artifacts = security_results_to_artifacts([check])
        svc_arts = [a for a in artifacts if a.artifact_type == "windows_service"]
        self.assertEqual(len(svc_arts), 1)

    def test_windows_service_artifact_name_is_service_name(self):
        """windows_service Artifact.name enthält den Dienstnamen."""
        check = self._windows_services_warning([self._svc_detail(name="SuspiciousSvc")])
        artifacts = security_results_to_artifacts([check])
        svc_arts = [a for a in artifacts if a.artifact_type == "windows_service"]
        self.assertEqual(svc_arts[0].name, "SuspiciousSvc")

    def test_windows_service_artifact_value_is_pathname(self):
        """windows_service Artifact.value enthält den PathName."""
        path = r"C:\Windows\Temp\dropper.exe"
        check = self._windows_services_warning([self._svc_detail(path=path)])
        artifacts = security_results_to_artifacts([check])
        svc_arts = [a for a in artifacts if a.artifact_type == "windows_service"]
        self.assertIn("dropper.exe", svc_arts[0].value)

    def test_windows_service_raw_ref_contains_start_mode(self):
        """windows_service Artifact.raw_ref (JSON) enthält start_mode."""
        check = self._windows_services_warning([self._svc_detail(start_mode="Manual")])
        artifacts = security_results_to_artifacts([check])
        svc_arts = [a for a in artifacts if a.artifact_type == "windows_service"]
        raw = json.loads(svc_arts[0].raw_ref)
        self.assertEqual(raw["start_mode"], "Manual")

    def test_windows_service_raw_ref_contains_start_name(self):
        """windows_service Artifact.raw_ref (JSON) enthält start_name."""
        check = self._windows_services_warning([self._svc_detail(start_name="NetworkService")])
        artifacts = security_results_to_artifacts([check])
        svc_arts = [a for a in artifacts if a.artifact_type == "windows_service"]
        raw = json.loads(svc_arts[0].raw_ref)
        self.assertEqual(raw["start_name"], "NetworkService")

    def test_windows_service_raw_ref_contains_reason(self):
        """windows_service Artifact.raw_ref (JSON) enthält reason."""
        check = self._windows_services_warning([self._svc_detail(reason="Nutzerpfad")])
        artifacts = security_results_to_artifacts([check])
        svc_arts = [a for a in artifacts if a.artifact_type == "windows_service"]
        raw = json.loads(svc_arts[0].raw_ref)
        self.assertEqual(raw["reason"], "Nutzerpfad")

    def test_windows_services_ok_produces_no_service_artifacts(self):
        """windows_services-Check mit status=ok erzeugt keine windows_service-Artifacts."""
        check = {
            "id": "windows_services", "status": "ok",
            "summary": "Keine pruefwuerdigen Dienste.",
            "details": [],
        }
        artifacts = security_results_to_artifacts([check])
        svc_arts = [a for a in artifacts if a.artifact_type == "windows_service"]
        self.assertEqual(len(svc_arts), 0)

    def test_windows_service_multiple_suspicious_services(self):
        """Mehrere ⚠-Zeilen → mehrere windows_service-Artifacts."""
        check = self._windows_services_warning([
            self._svc_detail("Svc1", r"C:\AppData\a.exe"),
            self._svc_detail("Svc2", r"C:\Windows\Temp\b.exe"),
        ])
        artifacts = security_results_to_artifacts([check])
        svc_arts = [a for a in artifacts if a.artifact_type == "windows_service"]
        self.assertEqual(len(svc_arts), 2)

    def test_windows_service_non_warning_lines_ignored(self):
        """Zeilen ohne ⚠ werden nicht als windows_service-Artifact erzeugt."""
        check = self._windows_services_warning([
            self._svc_detail("SuspSvc"),
            "Irgendeine andere Zeile ohne Warnsymbol",
        ])
        artifacts = security_results_to_artifacts([check])
        svc_arts = [a for a in artifacts if a.artifact_type == "windows_service"]
        self.assertEqual(len(svc_arts), 1)


# ─────────────────────────────────────────────────────────────
# Tests: network_results_to_artifacts
# ─────────────────────────────────────────────────────────────

class TestNetworkResultsToArtifacts(unittest.TestCase):

    def test_single_connection_produces_artifact(self):
        result = network_results_to_artifacts([_make_network_result()])
        self.assertEqual(len(result), 1)

    def test_multiple_connections_produce_multiple_artifacts(self):
        conns = [_make_network_result("chrome.exe"), _make_network_result("Discord.exe")]
        result = network_results_to_artifacts(conns)
        self.assertEqual(len(result), 2)

    def test_artifact_source_is_network(self):
        result = network_results_to_artifacts([_make_network_result()])
        self.assertEqual(result[0].source, "network")

    def test_artifact_type_reflects_connection_status(self):
        established = network_results_to_artifacts([_make_network_result(status="ESTABLISHED")])
        listen      = network_results_to_artifacts([_make_network_result(status="LISTEN")])
        self.assertIn("established", established[0].artifact_type.lower())
        self.assertIn("listen",      listen[0].artifact_type.lower())

    def test_artifact_name_contains_process_name(self):
        result = network_results_to_artifacts([_make_network_result("discord.exe")])
        self.assertIn("discord", result[0].name.lower())

    def test_artifact_value_contains_remote_ip(self):
        result = network_results_to_artifacts([_make_network_result(remote_ip="8.8.8.8")])
        self.assertIn("8.8.8.8", result[0].value)

    def test_artifact_value_contains_remote_port(self):
        result = network_results_to_artifacts([_make_network_result(remote_port=443)])
        self.assertIn("443", result[0].value)

    def test_artifact_raw_ref_contains_exe_or_pid(self):
        result = network_results_to_artifacts([
            _make_network_result(proc_exe=r"C:\Chrome\chrome.exe", pid=9999)
        ])
        raw = result[0].raw_ref or ""
        self.assertTrue(
            "chrome" in raw.lower() or "9999" in raw,
            f"raw_ref soll Exe oder PID enthalten: {raw!r}",
        )

    def test_artifact_has_timestamp(self):
        result = network_results_to_artifacts([_make_network_result()])
        self.assertTrue(result[0].timestamp)

    def test_empty_input_returns_empty_list(self):
        self.assertEqual(network_results_to_artifacts([]), [])

    def test_all_artifacts_are_valid(self):
        conns = [_make_network_result("chrome.exe"), _make_network_result("Discord.exe")]
        for a in network_results_to_artifacts(conns):
            _assert_valid_artifact(self, a, "network")

    def test_missing_keys_handled_gracefully(self):
        """Fehlende Keys duerfen keinen Crash verursachen."""
        incomplete = [{"status": "ESTABLISHED"}]
        try:
            network_results_to_artifacts(incomplete)
        except Exception as exc:  # noqa: BLE001
            self.fail(f"Exception bei fehlenden Keys: {exc}")


# ─────────────────────────────────────────────────────────────
# Tests: cve_results_to_artifacts
# ─────────────────────────────────────────────────────────────

class TestCveResultsToArtifacts(unittest.TestCase):

    def test_single_cve_produces_artifact(self):
        result = cve_results_to_artifacts([_make_cve_result()])
        self.assertGreater(len(result), 0)

    def test_one_artifact_per_cve(self):
        """Ein CVE-Eintrag mit 1 CVE → 1 Artifact."""
        result = cve_results_to_artifacts([_make_cve_result()])
        self.assertEqual(len(result), 1)

    def test_multiple_packages_produce_multiple_artifacts(self):
        cves = [_make_cve_result("Discord"), _make_cve_result("Python")]
        result = cve_results_to_artifacts(cves)
        self.assertEqual(len(result), 2)

    def test_artifact_source_is_cve(self):
        result = cve_results_to_artifacts([_make_cve_result()])
        self.assertEqual(result[0].source, "cve")

    def test_artifact_type_is_vulnerability(self):
        result = cve_results_to_artifacts([_make_cve_result()])
        self.assertEqual(result[0].artifact_type, "vulnerability")

    def test_artifact_name_contains_package_name(self):
        result = cve_results_to_artifacts([_make_cve_result(pkg_name="Discord")])
        self.assertIn("Discord", result[0].name)

    def test_artifact_name_contains_cve_id(self):
        result = cve_results_to_artifacts([_make_cve_result(cve_id="CVE-2024-9999")])
        self.assertIn("CVE-2024-9999", result[0].name)

    def test_artifact_value_contains_match_status(self):
        result = cve_results_to_artifacts([_make_cve_result(match_status="confirmed")])
        self.assertIn("confirmed", result[0].value.lower())

    def test_artifact_value_contains_cvss_score(self):
        result = cve_results_to_artifacts([_make_cve_result(score=9.8)])
        self.assertIn("9.8", result[0].value)

    def test_artifact_raw_ref_contains_cve_id(self):
        result = cve_results_to_artifacts([_make_cve_result(cve_id="CVE-2024-1234")])
        self.assertIn("CVE-2024-1234", result[0].raw_ref or "")

    def test_artifact_has_timestamp(self):
        result = cve_results_to_artifacts([_make_cve_result()])
        self.assertTrue(result[0].timestamp)

    def test_empty_input_returns_empty_list(self):
        self.assertEqual(cve_results_to_artifacts([]), [])

    def test_package_without_cves_produces_no_artifact(self):
        """Paket ohne CVEs soll kein Artifact erzeugen."""
        no_cves = [{"package": {"name": "Clean", "version": "1.0"}, "cves": []}]
        result  = cve_results_to_artifacts(no_cves)
        self.assertEqual(len(result), 0)

    def test_all_artifacts_are_valid(self):
        cves = [_make_cve_result("Discord"), _make_cve_result("Python")]
        for a in cve_results_to_artifacts(cves):
            _assert_valid_artifact(self, a, "cve")

    def test_missing_keys_handled_gracefully(self):
        """Fehlende Keys duerfen keinen Crash verursachen."""
        incomplete = [{"package": {"name": "X"}}]
        try:
            cve_results_to_artifacts(incomplete)
        except Exception as exc:  # noqa: BLE001
            self.fail(f"Exception bei fehlenden Keys: {exc}")


if __name__ == "__main__":
    unittest.main()
