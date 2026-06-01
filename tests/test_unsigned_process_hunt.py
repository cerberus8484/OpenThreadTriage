#!/usr/bin/env python3
"""Tests fuer UnsignedProcessNetworkHunt.

Testet:
- hunt_unsigned_outbound: Unsignierter Prozess + ESTABLISHED + externe IP
- hunt_suspicious_parent: Netzwerkprozess von verdaechtigem Elternprozess
- hunt_temp_path_process: Prozess aus TEMP/Downloads + ESTABLISHED + externe IP
- Negativ-Faelle: signiert, private IP, Allowlist, kein Connection
- Deduplizierung, Evidence-Qualitaet, keine Malware-Sprache
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from collectors.base_collector import CollectedArtifact
from findings import Finding
from hunting.unsigned_process_hunt import (
    UnsignedProcessNetworkHunt,
    _extract_remote_ip,
    _is_external_ip,
    _parse_process_context,
)

# ─────────────────────────────────────────────────────────────
# Fixtures
# ─────────────────────────────────────────────────────────────

_TS = "2026-05-25T12:00:00"


def _make_process_artifact(
    name: str,
    *,
    pid: int = 1234,
    signed: bool = False,
    signer: str = "",
    parent: str = "explorer.exe",
    cmd: str = "",
    user: str = "Admin",
    path: str = "",
    start: str = "2026-05-25T10:00:00",
    connection: str = "",
    raw_ref: str | None = None,
) -> CollectedArtifact:
    """Erstellt ein process_context-Artefakt mit pipe-getrenntem Value."""
    if not cmd:
        cmd = name
    if not path:
        path = rf"C:\Program Files\{name}"
    value = (
        f"pid:{pid} | signed:{signed} | signer:{signer} | parent:{parent} | "
        f"cmd:{cmd} | user:{user} | path:{path} | start:{start} | "
        f"connection:{connection}"
    )
    return CollectedArtifact(
        source="process",
        artifact_type="process_context",
        name=name,
        value=value,
        raw_ref=raw_ref or path,
        timestamp=_TS,
    )


def _unsigned_external() -> CollectedArtifact:
    """Unsignierter Prozess mit ESTABLISHED-Verbindung zu externer IP."""
    return _make_process_artifact(
        "evil.exe",
        signed=False,
        path=r"C:\Users\Admin\evil.exe",
        connection="ESTABLISHED 192.168.1.20:51522 -> 142.250.185.110:443",
    )


def _unsigned_private_ip() -> CollectedArtifact:
    """Unsignierter Prozess mit ESTABLISHED-Verbindung zu privater IP."""
    return _make_process_artifact(
        "internal.exe",
        signed=False,
        path=r"C:\Tools\internal.exe",
        connection="ESTABLISHED 192.168.1.20:51522 -> 192.168.1.100:8080",
    )


def _signed_external() -> CollectedArtifact:
    """Signierter Prozess mit ESTABLISHED-Verbindung zu externer IP."""
    return _make_process_artifact(
        "chrome.exe",
        signed=True,
        signer="Google LLC",
        path=r"C:\Program Files\Google\Chrome\chrome.exe",
        connection="ESTABLISHED 192.168.1.20:51522 -> 142.250.185.110:443",
    )


def _unsigned_no_connection() -> CollectedArtifact:
    """Unsignierter Prozess ohne Netzwerkverbindung."""
    return _make_process_artifact(
        "localapp.exe",
        signed=False,
        path=r"C:\Tools\localapp.exe",
        connection="",
    )


def _unsigned_listen_only() -> CollectedArtifact:
    """Unsignierter Prozess mit LISTEN (kein ESTABLISHED)."""
    return _make_process_artifact(
        "server.exe",
        signed=False,
        path=r"C:\Tools\server.exe",
        connection="LISTEN 0.0.0.0:8080 -> 0.0.0.0:8080",
    )


def _allowlisted_unsigned() -> CollectedArtifact:
    """Python-Interpreter — unsigniert aber in der Allowlist."""
    return _make_process_artifact(
        "python.exe",
        signed=False,
        path=r"C:\Python311\python.exe",
        connection="ESTABLISHED 192.168.1.20:51522 -> 151.101.1.63:443",
    )


def _suspicious_parent_cmd() -> CollectedArtifact:
    """Prozess gestartet von cmd.exe mit Netzwerkverbindung."""
    return _make_process_artifact(
        "payload.exe",
        parent="cmd.exe",
        signed=True,
        path=r"C:\Users\Admin\payload.exe",
        connection="ESTABLISHED 192.168.1.20:51522 -> 203.0.113.50:4444",
    )


def _suspicious_parent_powershell() -> CollectedArtifact:
    """Prozess gestartet von powershell.exe mit Netzwerkverbindung."""
    return _make_process_artifact(
        "updater.exe",
        parent="powershell.exe",
        signed=False,
        path=r"C:\Temp\updater.exe",
        connection="ESTABLISHED 10.0.0.1:52000 -> 198.51.100.10:443",
    )


def _suspicious_parent_wscript() -> CollectedArtifact:
    """Prozess gestartet von wscript.exe mit Netzwerkverbindung."""
    return _make_process_artifact(
        "helper.exe",
        parent="wscript.exe",
        signed=False,
        path=r"C:\Users\Admin\helper.exe",
        connection="ESTABLISHED 192.168.1.20:51522 -> 203.0.113.99:80",
    )


def _normal_parent() -> CollectedArtifact:
    """Prozess gestartet von explorer.exe (nicht verdaechtig)."""
    return _make_process_artifact(
        "app.exe",
        parent="explorer.exe",
        signed=False,
        path=r"C:\Program Files\App\app.exe",
        connection="ESTABLISHED 192.168.1.20:51522 -> 142.250.185.110:443",
    )


def _suspicious_parent_no_connection() -> CollectedArtifact:
    """Prozess von cmd.exe gestartet, aber ohne Netzwerkverbindung."""
    return _make_process_artifact(
        "tool.exe",
        parent="cmd.exe",
        signed=False,
        path=r"C:\Tools\tool.exe",
        connection="",
    )


def _temp_path_external() -> CollectedArtifact:
    """Prozess aus TEMP-Pfad mit externer ESTABLISHED-Verbindung."""
    return _make_process_artifact(
        "installer.exe",
        signed=True,
        path=r"C:\Users\Admin\AppData\Local\Temp\installer.exe",
        connection="ESTABLISHED 192.168.1.20:51522 -> 203.0.113.50:443",
    )


def _downloads_path_external() -> CollectedArtifact:
    """Prozess aus Downloads-Pfad mit externer ESTABLISHED-Verbindung."""
    return _make_process_artifact(
        "setup.exe",
        signed=False,
        path=r"C:\Users\Admin\Downloads\setup.exe",
        connection="ESTABLISHED 192.168.1.20:51522 -> 198.51.100.10:443",
    )


def _temp_path_private_ip() -> CollectedArtifact:
    """Prozess aus TEMP-Pfad mit Verbindung zu privater IP."""
    return _make_process_artifact(
        "localsetup.exe",
        signed=False,
        path=r"C:\Users\Admin\AppData\Local\Temp\localsetup.exe",
        connection="ESTABLISHED 192.168.1.20:51522 -> 10.0.0.1:8080",
    )


def _normal_path_external() -> CollectedArtifact:
    """Prozess aus normalem Pfad mit externer Verbindung."""
    return _make_process_artifact(
        "browser.exe",
        signed=False,
        path=r"C:\Program Files\Browser\browser.exe",
        connection="ESTABLISHED 192.168.1.20:51522 -> 142.250.185.110:443",
    )


def _non_process_artifact() -> CollectedArtifact:
    """Artefakt das kein process_context ist."""
    return CollectedArtifact(
        source="network",
        artifact_type="connection_established",
        name="svchost.exe",
        value="ESTABLISHED 192.168.1.20:135 -> 10.0.0.1:445",
        raw_ref=None,
        timestamp=_TS,
    )


# ─────────────────────────────────────────────────────────────
# Tests: Hilfsfunktionen
# ─────────────────────────────────────────────────────────────

class TestParseProcessContext(unittest.TestCase):
    """Tests fuer _parse_process_context Hilfsfunktion."""

    def test_parses_all_fields(self):
        """Alle Felder werden korrekt geparst."""
        value = (
            "pid:1234 | signed:False | signer: | parent:cmd.exe | "
            "cmd:evil.exe --flag | user:Admin | path:C:\\evil.exe | "
            "start:2026-05-25T10:00:00 | "
            "connection:ESTABLISHED 192.168.1.20:51522 -> 142.250.185.110:443"
        )
        fields = _parse_process_context(value)
        self.assertEqual(fields["pid"], "1234")
        self.assertEqual(fields["signed"], "False")
        self.assertEqual(fields["signer"], "")
        self.assertEqual(fields["parent"], "cmd.exe")
        self.assertEqual(fields["user"], "Admin")

    def test_connection_field_preserved(self):
        """Connection-Feld wird vollstaendig beibehalten (enthaelt Doppelpunkt)."""
        value = "pid:1 | connection:ESTABLISHED 10.0.0.1:80 -> 1.2.3.4:443"
        fields = _parse_process_context(value)
        self.assertIn("ESTABLISHED", fields["connection"])
        self.assertIn("1.2.3.4:443", fields["connection"])

    def test_empty_value(self):
        """Leerer Wert ergibt leeres Dictionary."""
        self.assertEqual(_parse_process_context(""), {})

    def test_missing_fields_are_absent(self):
        """Fehlende Felder sind nicht im Dictionary."""
        fields = _parse_process_context("pid:1234")
        self.assertNotIn("signed", fields)


class TestExtractRemoteIp(unittest.TestCase):
    """Tests fuer _extract_remote_ip Hilfsfunktion."""

    def test_standard_format(self):
        ip = _extract_remote_ip(
            "ESTABLISHED 192.168.1.20:51522 -> 142.250.185.110:443",
        )
        self.assertEqual(ip, "142.250.185.110")

    def test_no_arrow_returns_empty(self):
        self.assertEqual(_extract_remote_ip("LISTEN 0.0.0.0:80"), "")

    def test_empty_string(self):
        self.assertEqual(_extract_remote_ip(""), "")


class TestIsExternalIp(unittest.TestCase):
    """Tests fuer _is_external_ip Hilfsfunktion."""

    def test_public_ip_is_external(self):
        self.assertTrue(_is_external_ip("142.250.185.110"))

    def test_private_10_is_not_external(self):
        self.assertFalse(_is_external_ip("10.0.0.1"))

    def test_private_192_168_is_not_external(self):
        self.assertFalse(_is_external_ip("192.168.1.1"))

    def test_loopback_is_not_external(self):
        self.assertFalse(_is_external_ip("127.0.0.1"))

    def test_ipv6_loopback_is_not_external(self):
        self.assertFalse(_is_external_ip("::1"))

    def test_empty_is_not_external(self):
        self.assertFalse(_is_external_ip(""))

    def test_private_172_16_is_not_external(self):
        self.assertFalse(_is_external_ip("172.16.0.1"))

    def test_private_172_31_is_not_external(self):
        self.assertFalse(_is_external_ip("172.31.255.255"))


# ─────────────────────────────────────────────────────────────
# Tests: Regel hunt_unsigned_outbound
# ─────────────────────────────────────────────────────────────

class TestHuntUnsignedOutbound(unittest.TestCase):
    """Unsignierter Prozess + ESTABLISHED + externe IP → hunt_unsigned_outbound."""

    def _hunt(self, artifacts: list[CollectedArtifact]) -> list[Finding]:
        return [
            f for f in UnsignedProcessNetworkHunt().hunt(artifacts)
            if f.rule_id == "hunt_unsigned_outbound"
        ]

    def test_unsigned_external_creates_finding(self):
        """Unsignierter Prozess mit externer Verbindung erzeugt Finding."""
        result = self._hunt([_unsigned_external()])
        self.assertEqual(len(result), 1)

    def test_signed_process_no_finding(self):
        """Signierter Prozess erzeugt kein Finding."""
        result = self._hunt([_signed_external()])
        self.assertEqual(len(result), 0)

    def test_private_ip_no_finding(self):
        """Verbindung zu privater IP erzeugt kein Finding."""
        result = self._hunt([_unsigned_private_ip()])
        self.assertEqual(len(result), 0)

    def test_no_connection_no_finding(self):
        """Kein ESTABLISHED-Verbindung erzeugt kein Finding."""
        result = self._hunt([_unsigned_no_connection()])
        self.assertEqual(len(result), 0)

    def test_listen_only_no_finding(self):
        """Nur LISTEN (kein ESTABLISHED) erzeugt kein Finding."""
        result = self._hunt([_unsigned_listen_only()])
        self.assertEqual(len(result), 0)

    def test_allowlisted_process_no_finding(self):
        """Python (Allowlist) erzeugt kein Finding."""
        result = self._hunt([_allowlisted_unsigned()])
        self.assertEqual(len(result), 0)

    def test_node_allowlisted(self):
        """Node.exe (Allowlist) erzeugt kein Finding."""
        art = _make_process_artifact(
            "node.exe",
            signed=False,
            path=r"C:\nodejs\node.exe",
            connection="ESTABLISHED 10.0.0.1:3000 -> 151.101.1.63:443",
        )
        result = self._hunt([art])
        self.assertEqual(len(result), 0)

    def test_empty_artifacts_no_finding(self):
        """Leere Artefakt-Liste erzeugt keine Findings."""
        self.assertEqual(self._hunt([]), [])

    def test_non_process_artifact_ignored(self):
        """Artefakt mit anderem Typ wird ignoriert."""
        result = self._hunt([_non_process_artifact()])
        self.assertEqual(len(result), 0)

    def test_finding_id_format(self):
        result = self._hunt([_unsigned_external()])
        self.assertEqual(result[0].finding_id, "H-UPO-001")

    def test_finding_rule_id(self):
        result = self._hunt([_unsigned_external()])
        self.assertEqual(result[0].rule_id, "hunt_unsigned_outbound")

    def test_finding_severity_is_warning(self):
        result = self._hunt([_unsigned_external()])
        self.assertEqual(result[0].severity, "warning")

    def test_finding_confidence_is_medium(self):
        result = self._hunt([_unsigned_external()])
        self.assertEqual(result[0].confidence, "medium")

    def test_finding_category(self):
        result = self._hunt([_unsigned_external()])
        self.assertEqual(result[0].category, "unsigned_process")

    def test_finding_has_evidence(self):
        result = self._hunt([_unsigned_external()])
        self.assertGreaterEqual(len(result[0].evidence), 1)

    def test_dedup_same_process(self):
        """Zwei gleiche Prozesse erzeugen nur ein Finding."""
        result = self._hunt([_unsigned_external(), _unsigned_external()])
        self.assertEqual(len(result), 1)

    def test_multiple_different_processes(self):
        """Verschiedene unsignierte Prozesse erzeugen je ein Finding."""
        art1 = _unsigned_external()
        art2 = _make_process_artifact(
            "another.exe",
            signed=False,
            path=r"C:\Users\Admin\another.exe",
            connection="ESTABLISHED 192.168.1.20:52000 -> 203.0.113.50:80",
        )
        result = self._hunt([art1, art2])
        self.assertEqual(len(result), 2)

    def test_loopback_ip_no_finding(self):
        """Verbindung zu Loopback-IP erzeugt kein Finding."""
        art = _make_process_artifact(
            "test.exe",
            signed=False,
            path=r"C:\test.exe",
            connection="ESTABLISHED 127.0.0.1:1234 -> 127.0.0.1:5678",
        )
        result = self._hunt([art])
        self.assertEqual(len(result), 0)


# ─────────────────────────────────────────────────────────────
# Tests: Regel hunt_suspicious_parent
# ─────────────────────────────────────────────────────────────

class TestHuntSuspiciousParent(unittest.TestCase):
    """Netzwerkprozess von verdaechtigem Elternprozess → hunt_suspicious_parent."""

    def _hunt(self, artifacts: list[CollectedArtifact]) -> list[Finding]:
        return [
            f for f in UnsignedProcessNetworkHunt().hunt(artifacts)
            if f.rule_id == "hunt_suspicious_parent"
        ]

    def test_cmd_parent_creates_finding(self):
        """cmd.exe als Elternprozess erzeugt Finding."""
        result = self._hunt([_suspicious_parent_cmd()])
        self.assertEqual(len(result), 1)

    def test_powershell_parent_creates_finding(self):
        """powershell.exe als Elternprozess erzeugt Finding."""
        result = self._hunt([_suspicious_parent_powershell()])
        self.assertEqual(len(result), 1)

    def test_wscript_parent_creates_finding(self):
        """wscript.exe als Elternprozess erzeugt Finding."""
        result = self._hunt([_suspicious_parent_wscript()])
        self.assertEqual(len(result), 1)

    def test_mshta_parent_creates_finding(self):
        """mshta.exe als Elternprozess erzeugt Finding."""
        art = _make_process_artifact(
            "dropper.exe",
            parent="mshta.exe",
            connection="ESTABLISHED 192.168.1.20:51522 -> 203.0.113.50:443",
        )
        result = self._hunt([art])
        self.assertEqual(len(result), 1)

    def test_cscript_parent_creates_finding(self):
        """cscript.exe als Elternprozess erzeugt Finding."""
        art = _make_process_artifact(
            "script_child.exe",
            parent="cscript.exe",
            connection="ESTABLISHED 192.168.1.20:51522 -> 203.0.113.50:443",
        )
        result = self._hunt([art])
        self.assertEqual(len(result), 1)

    def test_rundll32_parent_creates_finding(self):
        """rundll32.exe als Elternprozess erzeugt Finding."""
        art = _make_process_artifact(
            "loaded.exe",
            parent="rundll32.exe",
            connection="ESTABLISHED 192.168.1.20:51522 -> 203.0.113.50:443",
        )
        result = self._hunt([art])
        self.assertEqual(len(result), 1)

    def test_normal_parent_no_finding(self):
        """explorer.exe als Elternprozess erzeugt kein Finding."""
        result = self._hunt([_normal_parent()])
        self.assertEqual(len(result), 0)

    def test_no_connection_no_finding(self):
        """Verdaechtiger Parent aber ohne Verbindung erzeugt kein Finding."""
        result = self._hunt([_suspicious_parent_no_connection()])
        self.assertEqual(len(result), 0)

    def test_empty_artifacts_no_finding(self):
        self.assertEqual(self._hunt([]), [])

    def test_non_process_artifact_ignored(self):
        result = self._hunt([_non_process_artifact()])
        self.assertEqual(len(result), 0)

    def test_finding_id_format(self):
        result = self._hunt([_suspicious_parent_cmd()])
        self.assertEqual(result[0].finding_id, "H-SPP-001")

    def test_finding_rule_id(self):
        result = self._hunt([_suspicious_parent_cmd()])
        self.assertEqual(result[0].rule_id, "hunt_suspicious_parent")

    def test_finding_severity_is_warning(self):
        result = self._hunt([_suspicious_parent_cmd()])
        self.assertEqual(result[0].severity, "warning")

    def test_finding_confidence_is_medium(self):
        result = self._hunt([_suspicious_parent_cmd()])
        self.assertEqual(result[0].confidence, "medium")

    def test_finding_category(self):
        result = self._hunt([_suspicious_parent_cmd()])
        self.assertEqual(result[0].category, "suspicious_parent")

    def test_finding_has_evidence(self):
        result = self._hunt([_suspicious_parent_cmd()])
        self.assertGreaterEqual(len(result[0].evidence), 1)

    def test_dedup_same_process_same_parent(self):
        """Gleicher Prozess und Elternprozess → nur ein Finding."""
        result = self._hunt([
            _suspicious_parent_cmd(),
            _suspicious_parent_cmd(),
        ])
        self.assertEqual(len(result), 1)

    def test_case_insensitive_parent_match(self):
        """Elternprozess-Matching ist case-insensitive."""
        art = _make_process_artifact(
            "child.exe",
            parent="CMD.EXE",
            connection="ESTABLISHED 192.168.1.20:51522 -> 203.0.113.50:443",
        )
        result = self._hunt([art])
        self.assertEqual(len(result), 1)

    def test_parent_with_listen_creates_finding(self):
        """Verdaechtiger Parent mit LISTEN-Verbindung erzeugt auch Finding."""
        art = _make_process_artifact(
            "listener.exe",
            parent="powershell.exe",
            connection="LISTEN 0.0.0.0:4444 -> 0.0.0.0:4444",
        )
        result = self._hunt([art])
        self.assertEqual(len(result), 1)


# ─────────────────────────────────────────────────────────────
# Tests: Regel hunt_temp_path_process
# ─────────────────────────────────────────────────────────────

class TestHuntTempPathProcess(unittest.TestCase):
    """Prozess aus TEMP/Downloads + ESTABLISHED + externe IP → hunt_temp_path_process."""

    def _hunt(self, artifacts: list[CollectedArtifact]) -> list[Finding]:
        return [
            f for f in UnsignedProcessNetworkHunt().hunt(artifacts)
            if f.rule_id == "hunt_temp_path_process"
        ]

    def test_temp_path_external_creates_finding(self):
        """Prozess aus TEMP-Pfad mit externer Verbindung erzeugt Finding."""
        result = self._hunt([_temp_path_external()])
        self.assertEqual(len(result), 1)

    def test_downloads_path_external_creates_finding(self):
        """Prozess aus Downloads-Pfad mit externer Verbindung erzeugt Finding."""
        result = self._hunt([_downloads_path_external()])
        self.assertEqual(len(result), 1)

    def test_temp_path_private_ip_no_finding(self):
        """Prozess aus TEMP-Pfad mit privater IP erzeugt kein Finding."""
        result = self._hunt([_temp_path_private_ip()])
        self.assertEqual(len(result), 0)

    def test_normal_path_no_finding(self):
        """Prozess aus normalem Pfad erzeugt kein Finding."""
        result = self._hunt([_normal_path_external()])
        self.assertEqual(len(result), 0)

    def test_temp_path_no_connection_no_finding(self):
        """Prozess aus TEMP-Pfad ohne Verbindung erzeugt kein Finding."""
        art = _make_process_artifact(
            "temp_noconn.exe",
            path=r"C:\Users\Admin\AppData\Local\Temp\temp_noconn.exe",
            connection="",
        )
        result = self._hunt([art])
        self.assertEqual(len(result), 0)

    def test_temp_path_listen_only_no_finding(self):
        """Prozess aus TEMP-Pfad mit nur LISTEN erzeugt kein Finding."""
        art = _make_process_artifact(
            "temp_listen.exe",
            path=r"C:\Users\Admin\AppData\Local\Temp\temp_listen.exe",
            connection="LISTEN 0.0.0.0:8080 -> 0.0.0.0:8080",
        )
        result = self._hunt([art])
        self.assertEqual(len(result), 0)

    def test_empty_artifacts_no_finding(self):
        self.assertEqual(self._hunt([]), [])

    def test_non_process_artifact_ignored(self):
        result = self._hunt([_non_process_artifact()])
        self.assertEqual(len(result), 0)

    def test_finding_id_format(self):
        result = self._hunt([_temp_path_external()])
        self.assertEqual(result[0].finding_id, "H-TPP-001")

    def test_finding_rule_id(self):
        result = self._hunt([_temp_path_external()])
        self.assertEqual(result[0].rule_id, "hunt_temp_path_process")

    def test_finding_severity_is_warning(self):
        result = self._hunt([_temp_path_external()])
        self.assertEqual(result[0].severity, "warning")

    def test_finding_confidence_is_medium(self):
        result = self._hunt([_temp_path_external()])
        self.assertEqual(result[0].confidence, "medium")

    def test_finding_category(self):
        result = self._hunt([_temp_path_external()])
        self.assertEqual(result[0].category, "temp_path_process")

    def test_finding_has_evidence(self):
        result = self._hunt([_temp_path_external()])
        self.assertGreaterEqual(len(result[0].evidence), 1)

    def test_dedup_same_process(self):
        """Gleicher Prozess aus TEMP erzeugt nur ein Finding."""
        result = self._hunt([_temp_path_external(), _temp_path_external()])
        self.assertEqual(len(result), 1)

    def test_case_insensitive_path_match(self):
        """Pfad-Matching ist case-insensitive (TEMP vs temp)."""
        art = _make_process_artifact(
            "upper.exe",
            path=r"C:\Users\Admin\AppData\Local\TEMP\upper.exe",
            connection="ESTABLISHED 192.168.1.20:51522 -> 203.0.113.50:443",
        )
        result = self._hunt([art])
        self.assertEqual(len(result), 1)

    def test_tmp_path_creates_finding(self):
        """\\tmp\\ Pfad-Fragment wird auch erkannt."""
        art = _make_process_artifact(
            "tmpapp.exe",
            path=r"C:\tmp\tmpapp.exe",
            connection="ESTABLISHED 192.168.1.20:51522 -> 203.0.113.50:443",
        )
        result = self._hunt([art])
        self.assertEqual(len(result), 1)


# ─────────────────────────────────────────────────────────────
# Tests: Gesamtes Hunt Pack
# ─────────────────────────────────────────────────────────────

class TestUnsignedProcessHuntGeneral(unittest.TestCase):
    """Allgemeine Hunt-Pack-Tests."""

    def test_hunt_returns_list(self):
        self.assertIsInstance(UnsignedProcessNetworkHunt().hunt([]), list)

    def test_hunt_returns_findings(self):
        artifacts = [_unsigned_external()]
        result = UnsignedProcessNetworkHunt().hunt(artifacts)
        self.assertTrue(all(isinstance(f, Finding) for f in result))

    def test_finding_does_not_claim_malware(self):
        """Kein Finding darf Malware-/Infektions-Aussagen enthalten."""
        artifacts = [
            _unsigned_external(),
            _suspicious_parent_cmd(),
            _temp_path_external(),
        ]
        for f in UnsignedProcessNetworkHunt().hunt(artifacts):
            full_text = " ".join([
                f.title, f.summary, f.recommendation,
                *(e.title for e in f.evidence),
                *(e.value for e in f.evidence),
            ]).lower()
            forbidden = [
                "malware", "infiziert", "kompromittiert", "gehackt",
                "trojaner", "backdoor", "infected",
            ]
            for word in forbidden:
                self.assertNotIn(
                    word, full_text,
                    f"Finding enthaelt verbotenes Wort: '{word}'",
                )

    def test_all_three_rules_can_fire_simultaneously(self):
        """Alle drei Regeln koennen in einem Hunt gleichzeitig ausloesen."""
        artifacts = [
            _unsigned_external(),
            _suspicious_parent_cmd(),
            _temp_path_external(),
        ]
        result = UnsignedProcessNetworkHunt().hunt(artifacts)
        rule_ids = {f.rule_id for f in result}
        self.assertIn("hunt_unsigned_outbound", rule_ids)
        self.assertIn("hunt_suspicious_parent", rule_ids)
        self.assertIn("hunt_temp_path_process", rule_ids)

    def test_evidence_contains_raw_ref(self):
        """Evidence soll raw_ref enthalten fuer Rueckverfolgbarkeit."""
        result = UnsignedProcessNetworkHunt().hunt([_unsigned_external()])
        raw_refs = [e.raw_ref for e in result[0].evidence if e.raw_ref]
        self.assertTrue(raw_refs, "Mindestens ein raw_ref muss gesetzt sein")

    def test_evidence_source_is_process(self):
        """Evidence-Quelle ist 'process'."""
        result = UnsignedProcessNetworkHunt().hunt([_unsigned_external()])
        sources = [e.source for e in result[0].evidence]
        self.assertIn("process", sources)

    def test_mixed_artifacts_only_process_context_used(self):
        """Nur process_context-Artefakte werden ausgewertet."""
        artifacts = [
            _unsigned_external(),
            _non_process_artifact(),
        ]
        result = UnsignedProcessNetworkHunt().hunt(artifacts)
        # Nur Finding von unsigned_external, kein Crash durch non-process
        finding_rules = {f.rule_id for f in result}
        self.assertIn("hunt_unsigned_outbound", finding_rules)

    def test_single_artifact_triggers_multiple_rules(self):
        """Ein Artefakt kann mehrere Regeln gleichzeitig ausloesen."""
        # Unsigniert + cmd.exe-Parent + Temp-Pfad + extern
        art = _make_process_artifact(
            "multihit.exe",
            signed=False,
            parent="cmd.exe",
            path=r"C:\Users\Admin\AppData\Local\Temp\multihit.exe",
            connection="ESTABLISHED 192.168.1.20:51522 -> 203.0.113.50:443",
        )
        result = UnsignedProcessNetworkHunt().hunt([art])
        rule_ids = {f.rule_id for f in result}
        self.assertIn("hunt_unsigned_outbound", rule_ids)
        self.assertIn("hunt_suspicious_parent", rule_ids)
        self.assertIn("hunt_temp_path_process", rule_ids)
        self.assertEqual(len(result), 3)


if __name__ == "__main__":
    unittest.main()
