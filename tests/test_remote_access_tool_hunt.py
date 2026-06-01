"""Tests für H8 — RemoteAccessToolHunt.

Erkennt bekannte Remote-Access- / Remote-Administration-Tools in
windows_service, persistence_entry, scheduled_task und process_context-Artefakten.

Scope:
  - Substring-Matching (case-insensitiv) gegen _RAT_TOOLS-Dictionary
  - Cross-artifact: vier Artefakt-Typen werden gemeinsam durchsucht
  - Dedup per Tool-Name — ein Finding pro erkanntem Tool (unabhaengig von Artefakt-Typ)
  - Kein Malware-Claim — nur "Autorisierung pruefen"
  - Abgrenzung zu RemoteAccessHunt (H1): H1 korreliert RDP + Port-Listening;
    H8 erkennt Tool-Prasenz in Artefakten, unabhaengig vom Netzwerkstatus
"""

from __future__ import annotations

import unittest

from collectors.base_collector import CollectedArtifact
from findings import Finding
from hunting.remote_access_tool_hunt import (
    RemoteAccessToolHunt,
    _detect_rat_tool,
)

_TS = "2026-05-28T12:00:00"


# ── Hilfsfunktionen ──────────────────────────────────────────────────────────

def _make_artifact(
    artifact_type: str,
    name: str,
    value: str = "",
    source: str = "security_check",
) -> CollectedArtifact:
    return CollectedArtifact(
        source=source,
        artifact_type=artifact_type,
        name=name,
        value=value,
        raw_ref=None,
        timestamp=_TS,
    )


def _hunt(artifacts: list[CollectedArtifact]) -> list[Finding]:
    return RemoteAccessToolHunt().hunt(artifacts)


# ── Test-Klassen ──────────────────────────────────────────────────────────────


class TestRemoteAccessToolHuntTriggers(unittest.TestCase):
    """Positive: bekanntes RAT-Tool in verschiedenen Artefakt-Typen."""

    def test_anydesk_in_service_name(self):
        art = _make_artifact("windows_service", "AnyDesk", r"C:\Program Files\AnyDesk\AnyDesk.exe")
        self.assertEqual(len(_hunt([art])), 1)

    def test_teamviewer_in_service_path(self):
        art = _make_artifact("windows_service", "TeamViewer", r"C:\Program Files\TeamViewer\TeamViewer_Service.exe")
        self.assertEqual(len(_hunt([art])), 1)

    def test_anydesk_in_persistence_entry(self):
        art = _make_artifact("persistence_entry", "AnyDesk", r"C:\Users\Bob\AppData\Roaming\AnyDesk\AnyDesk.exe")
        self.assertEqual(len(_hunt([art])), 1)

    def test_screenconnect_in_scheduled_task(self):
        art = _make_artifact("scheduled_task", "ScreenConnect Client", r"C:\Program Files (x86)\ScreenConnect Client\ScreenConnect.ClientService.exe")
        self.assertEqual(len(_hunt([art])), 1)

    def test_rustdesk_in_process_context(self):
        art = _make_artifact("process_context", "rustdesk.exe", r"C:\Users\Bob\AppData\Local\Programs\RustDesk\rustdesk.exe", source="process_context")
        self.assertEqual(len(_hunt([art])), 1)

    def test_realvnc_in_service_path(self):
        art = _make_artifact("windows_service", "VNC Server", r"C:\Program Files\RealVNC\VNC Server\vncserver.exe")
        self.assertEqual(len(_hunt([art])), 1)

    def test_case_insensitive_match(self):
        art = _make_artifact("windows_service", "ANYDESK", r"C:\Program Files\AnyDesk\AnyDesk.exe")
        self.assertEqual(len(_hunt([art])), 1)

    def test_tool_name_in_value_path(self):
        """Tool-Name im Pfad (value), nicht im Dienst-Namen."""
        art = _make_artifact("windows_service", "RemoteSvc", r"C:\Program Files\TeamViewer\tv_service.exe")
        self.assertEqual(len(_hunt([art])), 1)


class TestRemoteAccessToolHuntNoTrigger(unittest.TestCase):
    """Negative: unbekanntes Tool oder irrelevanter Artefakt-Typ."""

    def test_unknown_tool_no_finding(self):
        art = _make_artifact("windows_service", "MyCompanyVPN", r"C:\Program Files\MyVPN\vpnclient.exe")
        self.assertEqual(len(_hunt([art])), 0)

    def test_empty_name_and_value_no_finding(self):
        art = _make_artifact("windows_service", "", "")
        self.assertEqual(len(_hunt([art])), 0)

    def test_irrelevant_artifact_type_skipped(self):
        """connection_* oder vulnerability-Artefakte werden ignoriert."""
        art = _make_artifact("connection_external", "anydesk.exe", "192.168.1.1:443")
        self.assertEqual(len(_hunt([art])), 0)

    def test_vulnerability_artifact_skipped(self):
        art = _make_artifact("vulnerability", "AnyDesk 7.0", "CVE-2024-12345")
        self.assertEqual(len(_hunt([art])), 0)

    def test_empty_artifact_list(self):
        self.assertEqual(_hunt([]), [])

    def test_windows_artifact_no_rat_name(self):
        art = _make_artifact("windows_service", "WindowsDefender", r"C:\Windows\System32\MsMpEng.exe")
        self.assertEqual(len(_hunt([art])), 0)


class TestRemoteAccessToolHuntDedup(unittest.TestCase):
    """Deduplication: ein Finding pro Tool, unabhaengig von Artefakt-Typ."""

    def test_same_tool_in_service_and_autorun_one_finding(self):
        """AnyDesk sowohl in Dienst als auch Autostart → ein Finding."""
        arts = [
            _make_artifact("windows_service", "AnyDesk", r"C:\Program Files\AnyDesk\AnyDesk.exe"),
            _make_artifact("persistence_entry", "AnyDesk", r"C:\Program Files\AnyDesk\AnyDesk.exe"),
        ]
        self.assertEqual(len(_hunt(arts)), 1)

    def test_same_tool_case_insensitive_dedup(self):
        arts = [
            _make_artifact("windows_service", "anydesk", r"C:\Program Files\AnyDesk\AnyDesk.exe"),
            _make_artifact("persistence_entry", "ANYDESK", r"C:\Program Files\AnyDesk\AnyDesk.exe"),
        ]
        self.assertEqual(len(_hunt(arts)), 1)

    def test_two_different_tools_two_findings(self):
        arts = [
            _make_artifact("windows_service", "AnyDesk", r"C:\Program Files\AnyDesk\AnyDesk.exe"),
            _make_artifact("windows_service", "TeamViewer", r"C:\Program Files\TeamViewer\tv_service.exe"),
        ]
        self.assertEqual(len(_hunt(arts)), 2)

    def test_three_tools_three_findings(self):
        arts = [
            _make_artifact("windows_service", "AnyDesk", ""),
            _make_artifact("persistence_entry", "TeamViewer", ""),
            _make_artifact("scheduled_task", "RustDesk", ""),
        ]
        self.assertEqual(len(_hunt(arts)), 3)


class TestRemoteAccessToolHuntFindingQuality(unittest.TestCase):
    """Qualität eines einzelnen Findings."""

    def setUp(self):
        art = _make_artifact("windows_service", "AnyDesk", r"C:\Program Files\AnyDesk\AnyDesk.exe")
        findings = _hunt([art])
        self.finding = findings[0]

    def test_rule_id(self):
        self.assertEqual(self.finding.rule_id, "hunt_remote_access_tool")

    def test_severity_is_warning(self):
        self.assertEqual(self.finding.severity, "warning")

    def test_confidence_is_medium(self):
        self.assertEqual(self.finding.confidence, "medium")

    def test_category_is_remote_access(self):
        self.assertEqual(self.finding.category, "remote_access")

    def test_finding_id_format(self):
        self.assertRegex(self.finding.finding_id, r"^H-RAT-\d{3}$")

    def test_no_forbidden_words(self):
        text = " ".join([
            self.finding.title,
            self.finding.summary,
            self.finding.recommendation or "",
        ]).lower()
        for word in ("malware", "infiziert", "kompromittiert", "gehackt", "virus", "trojan"):
            with self.subTest(word=word):
                self.assertNotIn(word, text)

    def test_summary_mentions_autorisierung(self):
        """Summary soll auf Autorisierungsprüfung hinweisen."""
        combined = (self.finding.summary + " " + (self.finding.recommendation or "")).lower()
        self.assertTrue(
            any(kw in combined for kw in ("autorisierung", "autorisier", "prüfen", "pruef", "berechtigt")),
            "Summary/Recommendation soll auf Prüfung hinweisen",
        )

    def test_evidence_contains_tool_name(self):
        titles = [e.title for e in self.finding.evidence]
        self.assertIn("Remote-Access-Tool", titles)

    def test_evidence_contains_fundort(self):
        titles = [e.title for e in self.finding.evidence]
        self.assertIn("Fundort", titles)

    def test_evidence_contains_bezeichnung(self):
        titles = [e.title for e in self.finding.evidence]
        self.assertIn("Bezeichnung", titles)


class TestDetectRatTool(unittest.TestCase):
    """Unit-Tests für _detect_rat_tool()."""

    def test_anydesk_detected(self):
        self.assertIsNotNone(_detect_rat_tool("AnyDesk", ""))

    def test_teamviewer_detected(self):
        self.assertIsNotNone(_detect_rat_tool("", r"C:\Program Files\TeamViewer\tv_service.exe"))

    def test_rustdesk_detected(self):
        self.assertIsNotNone(_detect_rat_tool("rustdesk.exe", ""))

    def test_screenconnect_detected(self):
        self.assertIsNotNone(_detect_rat_tool("ScreenConnect Client", ""))

    def test_realvnc_detected(self):
        self.assertIsNotNone(_detect_rat_tool("VNC Server", r"C:\Program Files\RealVNC\vncserver.exe"))

    def test_unknown_returns_none(self):
        self.assertIsNone(_detect_rat_tool("MyVPN", r"C:\Program Files\VPN\vpn.exe"))

    def test_empty_returns_none(self):
        self.assertIsNone(_detect_rat_tool("", ""))

    def test_case_insensitive(self):
        self.assertIsNotNone(_detect_rat_tool("ANYDESK", ""))
        self.assertIsNotNone(_detect_rat_tool("", r"C:\TEAMVIEWER\tv.exe"))

    def test_returns_display_name(self):
        result = _detect_rat_tool("anydesk", "")
        self.assertEqual(result, "AnyDesk")


class TestRemoteAccessToolHuntIntegration(unittest.TestCase):
    """Engine-Registrierung und End-to-End."""

    def test_default_engine_contains_remote_access_tool_hunt(self):
        from hunting.default_engine import build_default_hunt_engine
        engine = build_default_hunt_engine()
        hunt_types = [type(h).__name__ for h in engine._hunts]
        self.assertIn("RemoteAccessToolHunt", hunt_types)

    def test_cross_artifact_end_to_end(self):
        """AnyDesk in Dienst + TeamViewer in Autostart → 2 Findings."""
        arts = [
            _make_artifact("windows_service", "AnyDesk", r"C:\Program Files\AnyDesk\AnyDesk.exe"),
            _make_artifact("persistence_entry", "TeamViewer", r"C:\Program Files\TeamViewer\TeamViewer.exe"),
            _make_artifact("windows_service", "LegitService", r"C:\Windows\System32\svchost.exe"),
        ]
        findings = _hunt(arts)
        self.assertEqual(len(findings), 2)
        rule_ids = {f.rule_id for f in findings}
        self.assertEqual(rule_ids, {"hunt_remote_access_tool"})

    def test_no_rat_in_clean_artifacts(self):
        arts = [
            _make_artifact("windows_service", "WindowsUpdate", r"C:\Windows\System32\wuauclt.exe"),
            _make_artifact("persistence_entry", "OneDrive", r"C:\Users\Bob\AppData\Local\Microsoft\OneDrive\OneDrive.exe"),
            _make_artifact("scheduled_task", "GoogleUpdateTask", r"C:\Program Files\Google\Update\GoogleUpdate.exe"),
        ]
        self.assertEqual(len(_hunt(arts)), 0)


if __name__ == "__main__":
    unittest.main()
