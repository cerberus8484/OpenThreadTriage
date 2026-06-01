"""Tests für H11 — NetworkListenerHunt.

Erkennt laufende Prozesse, die auf einem Netzwerk-Port lauschen (LISTEN)
und deren Executable aus einem User-writable / riskanten Pfad stammt.

Scope:
  - Nur connection_listen-Artefakte (artifact_type="connection_listen")
  - Pfad-Quelle: raw_ref (proc_exe direkt aus network_results)
  - Trigger: proc_exe in AppData | Temp | Downloads | Desktop | Public
  - Kein Trigger: System32 | SysWOW64 | Program Files | leerer Pfad
  - Dedup per (proc_exe.lower(), local_port) — gleicher Prozess auf gleichem Port = ein Finding
  - Kein Malware-Claim — nur: lauschender Prozess aus riskantem Pfad pruefen
  - Abgrenzung zu H9: H9 erkennt user-path Prozesse generell;
    H11 erkennt speziell Prozesse, die aktiv auf einem Port lauschen
  - Abgrenzung zu RemoteAccessHunt (H1): H1 korreliert RDP + bekannte RAT-Ports;
    H11 erkennt jeden user-path Listener, unabhaengig vom Port oder Tool-Namen
"""

from __future__ import annotations

import unittest

from collectors.base_collector import CollectedArtifact
from findings import Finding
from hunting.network_listener_hunt import (
    NetworkListenerHunt,
    _extract_local_addr,
    _is_suspicious_listener_path,
)

_TS = "2026-05-29T10:00:00"


# ── Hilfsfunktionen ──────────────────────────────────────────────────────────

def _make_listen_artifact(
    proc_name: str = "backdoor.exe",
    proc_exe: str = r"C:\Users\Bob\AppData\Roaming\backdoor.exe",
    local_addr: str = "0.0.0.0:4444",
) -> CollectedArtifact:
    return CollectedArtifact(
        source="network",
        artifact_type="connection_listen",
        name=proc_name,
        value=f"LISTEN {local_addr} -> {local_addr}",
        raw_ref=proc_exe,
        timestamp=_TS,
    )


def _hunt(artifacts: list[CollectedArtifact]) -> list[Finding]:
    return NetworkListenerHunt().hunt(artifacts)


# ── Test-Klassen ──────────────────────────────────────────────────────────────


class TestNetworkListenerHuntTriggers(unittest.TestCase):
    """Positive: user-path Prozess mit LISTEN-Socket."""

    def test_appdata_listener_creates_finding(self):
        art = _make_listen_artifact(proc_exe=r"C:\Users\Bob\AppData\Roaming\backdoor.exe")
        self.assertEqual(len(_hunt([art])), 1)

    def test_temp_listener_creates_finding(self):
        art = _make_listen_artifact(proc_exe=r"C:\Windows\Temp\dropper.exe", local_addr="0.0.0.0:1337")
        self.assertEqual(len(_hunt([art])), 1)

    def test_downloads_listener_creates_finding(self):
        art = _make_listen_artifact(proc_exe=r"C:\Users\Bob\Downloads\tool.exe", local_addr="0.0.0.0:8080")
        self.assertEqual(len(_hunt([art])), 1)

    def test_desktop_listener_creates_finding(self):
        art = _make_listen_artifact(proc_exe=r"C:\Users\Bob\Desktop\server.exe", local_addr="127.0.0.1:9999")
        self.assertEqual(len(_hunt([art])), 1)

    def test_public_listener_creates_finding(self):
        art = _make_listen_artifact(proc_exe=r"C:\Users\Public\listener.exe", local_addr="0.0.0.0:5555")
        self.assertEqual(len(_hunt([art])), 1)


class TestNetworkListenerHuntNoTrigger(unittest.TestCase):
    """Negative: sicherer Pfad oder irrelevanter Artefakt-Typ."""

    def test_system32_listener_no_finding(self):
        art = _make_listen_artifact(
            proc_name="svchost.exe",
            proc_exe=r"C:\Windows\System32\svchost.exe",
            local_addr="0.0.0.0:445",
        )
        self.assertEqual(len(_hunt([art])), 0)

    def test_syswow64_listener_no_finding(self):
        art = _make_listen_artifact(proc_exe=r"C:\Windows\SysWOW64\ntdll.dll", local_addr="0.0.0.0:80")
        self.assertEqual(len(_hunt([art])), 0)

    def test_program_files_listener_no_finding(self):
        art = _make_listen_artifact(
            proc_name="VNC Server",
            proc_exe=r"C:\Program Files\RealVNC\VNC Server\vncserver.exe",
            local_addr="0.0.0.0:5900",
        )
        self.assertEqual(len(_hunt([art])), 0)

    def test_program_files_x86_listener_no_finding(self):
        art = _make_listen_artifact(
            proc_exe=r"C:\Program Files (x86)\Vendor\server.exe",
            local_addr="127.0.0.1:8080",
        )
        self.assertEqual(len(_hunt([art])), 0)

    def test_empty_proc_exe_no_finding(self):
        art = CollectedArtifact(
            source="network",
            artifact_type="connection_listen",
            name="unknown",
            value="LISTEN 0.0.0.0:4444 -> 0.0.0.0:4444",
            raw_ref=None,
            timestamp=_TS,
        )
        self.assertEqual(len(_hunt([art])), 0)

    def test_connection_established_skipped(self):
        """ESTABLISHED-Artefakte werden von H11 ignoriert."""
        art = CollectedArtifact(
            source="network",
            artifact_type="connection_established",
            name="backdoor.exe",
            value=r"ESTABLISHED 0.0.0.0:4444 -> 1.2.3.4:80",
            raw_ref=r"C:\Users\Bob\AppData\Roaming\backdoor.exe",
            timestamp=_TS,
        )
        self.assertEqual(len(_hunt([art])), 0)

    def test_empty_artifact_list(self):
        self.assertEqual(_hunt([]), [])


class TestNetworkListenerHuntDedup(unittest.TestCase):
    """Deduplication per (proc_exe, local_addr)."""

    def test_same_exe_and_port_one_finding(self):
        """Gleicher Prozess lauscht auf gleichem Port — doppeltes Artefakt → ein Finding."""
        art1 = _make_listen_artifact(proc_exe=r"C:\Users\Bob\AppData\backdoor.exe", local_addr="0.0.0.0:4444")
        art2 = _make_listen_artifact(proc_exe=r"C:\Users\Bob\AppData\backdoor.exe", local_addr="0.0.0.0:4444")
        self.assertEqual(len(_hunt([art1, art2])), 1)

    def test_different_ports_two_findings(self):
        """Gleiche Exe, aber unterschiedliche Ports → zwei Findings."""
        art1 = _make_listen_artifact(proc_exe=r"C:\Users\Bob\AppData\backdoor.exe", local_addr="0.0.0.0:4444")
        art2 = _make_listen_artifact(proc_exe=r"C:\Users\Bob\AppData\backdoor.exe", local_addr="0.0.0.0:5555")
        self.assertEqual(len(_hunt([art1, art2])), 2)

    def test_dedup_case_insensitive(self):
        art1 = _make_listen_artifact(proc_exe=r"C:\Users\Bob\AppData\backdoor.exe", local_addr="0.0.0.0:4444")
        art2 = _make_listen_artifact(proc_exe=r"C:\USERS\BOB\APPDATA\BACKDOOR.EXE", local_addr="0.0.0.0:4444")
        self.assertEqual(len(_hunt([art1, art2])), 1)


class TestNetworkListenerHuntFindingQuality(unittest.TestCase):
    """Qualität eines einzelnen Findings."""

    def setUp(self):
        art = _make_listen_artifact(
            proc_name="backdoor.exe",
            proc_exe=r"C:\Users\Bob\AppData\Roaming\backdoor.exe",
            local_addr="0.0.0.0:4444",
        )
        self.finding = _hunt([art])[0]

    def test_rule_id(self):
        self.assertEqual(self.finding.rule_id, "hunt_network_listener_suspicious_path")

    def test_severity_is_warning(self):
        self.assertEqual(self.finding.severity, "warning")

    def test_confidence_is_medium(self):
        self.assertEqual(self.finding.confidence, "medium")

    def test_category_is_command_and_control(self):
        self.assertEqual(self.finding.category, "command_and_control")

    def test_finding_id_format(self):
        self.assertRegex(self.finding.finding_id, r"^H-NLH-\d{3}$")

    def test_no_forbidden_words(self):
        text = " ".join([
            self.finding.title,
            self.finding.summary,
            self.finding.recommendation or "",
        ]).lower()
        for word in ("malware", "infiziert", "kompromittiert", "gehackt", "virus", "trojan"):
            with self.subTest(word=word):
                self.assertNotIn(word, text)

    def test_evidence_contains_prozessname(self):
        titles = [e.title for e in self.finding.evidence]
        self.assertIn("Prozessname", titles)

    def test_evidence_contains_lokaler_port(self):
        titles = [e.title for e in self.finding.evidence]
        self.assertIn("Lokale Adresse", titles)

    def test_evidence_contains_executable_pfad(self):
        titles = [e.title for e in self.finding.evidence]
        self.assertIn("Executable-Pfad", titles)


class TestExtractLocalAddr(unittest.TestCase):
    """Unit-Tests fuer _extract_local_addr()."""

    def test_standard_listen_value(self):
        self.assertEqual(_extract_local_addr("LISTEN 0.0.0.0:4444 -> 0.0.0.0:4444"), "0.0.0.0:4444")

    def test_localhost_listen(self):
        self.assertEqual(_extract_local_addr("LISTEN 127.0.0.1:8080 -> 127.0.0.1:8080"), "127.0.0.1:8080")

    def test_empty_value_returns_empty(self):
        self.assertEqual(_extract_local_addr(""), "")

    def test_only_listen_keyword(self):
        self.assertEqual(_extract_local_addr("LISTEN"), "")


class TestIsSuspiciousListenerPath(unittest.TestCase):
    """Unit-Tests fuer _is_suspicious_listener_path()."""

    def test_appdata_is_suspicious(self):
        self.assertTrue(_is_suspicious_listener_path(r"C:\Users\Bob\AppData\Roaming\evil.exe"))

    def test_temp_is_suspicious(self):
        self.assertTrue(_is_suspicious_listener_path(r"C:\Windows\Temp\dropper.exe"))

    def test_downloads_is_suspicious(self):
        self.assertTrue(_is_suspicious_listener_path(r"C:\Users\Bob\Downloads\tool.exe"))

    def test_system32_is_safe(self):
        self.assertFalse(_is_suspicious_listener_path(r"C:\Windows\System32\svchost.exe"))

    def test_program_files_is_safe(self):
        self.assertFalse(_is_suspicious_listener_path(r"C:\Program Files\RealVNC\vncserver.exe"))

    def test_empty_is_not_suspicious(self):
        self.assertFalse(_is_suspicious_listener_path(""))


class TestNetworkListenerHuntIntegration(unittest.TestCase):
    """Engine-Registrierung und End-to-End."""

    def test_default_engine_contains_network_listener_hunt(self):
        from hunting.default_engine import build_default_hunt_engine
        engine = build_default_hunt_engine()
        hunt_types = [type(h).__name__ for h in engine._hunts]
        self.assertIn("NetworkListenerHunt", hunt_types)

    def test_mixed_clean_and_suspicious(self):
        arts = [
            _make_listen_artifact("svchost.exe", r"C:\Windows\System32\svchost.exe", "0.0.0.0:445"),
            _make_listen_artifact("backdoor.exe", r"C:\Users\Bob\AppData\Roaming\backdoor.exe", "0.0.0.0:4444"),
            _make_listen_artifact("vnc.exe", r"C:\Program Files\RealVNC\vncserver.exe", "0.0.0.0:5900"),
        ]
        findings = _hunt(arts)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "hunt_network_listener_suspicious_path")

    def test_h9_h11_orthogonal(self):
        """Prozess aus AppData: H9 erkennt Pfad, H11 erkennt Listener-Socket."""
        from collectors.base_collector import CollectedArtifact
        from hunting.suspicious_process_path_hunt import SuspiciousProcessPathHunt

        exe_path = r"C:\Users\Bob\AppData\Roaming\backdoor.exe"
        # H9 artifact (process_context)
        h9_art = CollectedArtifact(
            source="process", artifact_type="process_context",
            name="backdoor.exe",
            value=f"pid:1 | signed:False | cmd:backdoor.exe | user:Bob | path:{exe_path}",
            raw_ref=exe_path, timestamp=_TS,
        )
        # H11 artifact (connection_listen)
        h11_art = _make_listen_artifact("backdoor.exe", exe_path, "0.0.0.0:4444")

        h9_findings = SuspiciousProcessPathHunt().hunt([h9_art])
        h11_findings = NetworkListenerHunt().hunt([h11_art])
        self.assertEqual(len(h9_findings), 1, "H9 soll AppData-Pfad erkennen")
        self.assertEqual(len(h11_findings), 1, "H11 soll LISTEN-Socket erkennen")


if __name__ == "__main__":
    unittest.main()
