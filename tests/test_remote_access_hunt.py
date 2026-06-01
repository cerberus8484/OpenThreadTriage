#!/usr/bin/env python3
"""Tests fuer RemoteAccessHunt (H3).

Testet:
- hunt_remote_access_stacking: RDP aktiv + Remote-Tool als Persistence-Eintrag
- hunt_remote_access_listening: Remote-Tool LISTEN auf Nicht-Loopback-Adresse
- Negativ-Faelle: Loopback, kein Remote-Tool, kein Match
- Evidence-Qualitaet
- Keine Malware-Sprache in Findings
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from collectors.base_collector import CollectedArtifact
from findings import Finding
from hunting.remote_access_hunt import RemoteAccessHunt

# ─────────────────────────────────────────────────────────────
# Fixtures
# ─────────────────────────────────────────────────────────────

def _make_artifact(
    source:        str,
    artifact_type: str,
    name:          str,
    value:         str,
    raw_ref:       str | None = None,
) -> CollectedArtifact:
    return CollectedArtifact(
        source=source, artifact_type=artifact_type,
        name=name, value=value,
        raw_ref=raw_ref, timestamp="2026-05-25T12:00:00",
    )


def _rdp_active_artifact() -> CollectedArtifact:
    """Security-Check-Artifact: RDP ist aktiv."""
    return _make_artifact(
        source="security_check", artifact_type="smb_rdp",
        name="Gefährliche Windows-Freigaben",
        value="warning: Kritische Konfiguration: Remote Desktop (RDP) aktiv",
        raw_ref="smb_rdp",
    )


def _rdp_inactive_artifact() -> CollectedArtifact:
    """Security-Check-Artifact: RDP ist deaktiviert."""
    return _make_artifact(
        source="security_check", artifact_type="smb_rdp",
        name="Gefährliche Windows-Freigaben",
        value="ok: Keine gefaehrlichen Freigaben aktiv.",
        raw_ref="smb_rdp",
    )


def _persistence_remote_tool(tool_name: str = "tvncontrol",
                              path: str = r"C:\TightVNC\tvnserver.exe") -> CollectedArtifact:
    """Persistence-Entry-Artifact: bekanntes Remote-Access-Tool im Autostart."""
    return _make_artifact(
        source="security_check", artifact_type="persistence_entry",
        name=tool_name,
        value=path,
        raw_ref="autostart",
    )


def _persistence_unknown_tool() -> CollectedArtifact:
    """Persistence-Entry-Artifact: unbekanntes, kein Remote-Tool."""
    return _make_artifact(
        source="security_check", artifact_type="persistence_entry",
        name="MyBackupApp",
        value=r"C:\MyApp\backup.exe",
        raw_ref="autostart",
    )


def _listen_remote_tool(
    proc_name: str = "tvnserver.exe",
    local_ip:  str = "0.0.0.0",
    port:      int = 5900,
) -> CollectedArtifact:
    """Network-Artifact: Remote-Tool LISTEN auf nicht-Loopback-Adresse."""
    local_addr = f"{local_ip}:{port}"
    return _make_artifact(
        source="network", artifact_type="connection_listen",
        name=proc_name,
        value=f"LISTEN {local_addr} -> {local_addr}",
        raw_ref=rf"C:\TightVNC\{proc_name}",
    )


def _listen_loopback_tool() -> CollectedArtifact:
    """Network-Artifact: Remote-Tool LISTEN nur auf Loopback."""
    return _make_artifact(
        source="network", artifact_type="connection_listen",
        name="tvnserver.exe",
        value="LISTEN 127.0.0.1:5900 -> 127.0.0.1:5900",
        raw_ref=r"C:\TightVNC\tvnserver.exe",
    )


def _established_remote_tool() -> CollectedArtifact:
    """Network-Artifact: Remote-Tool ESTABLISHED (kein LISTEN)."""
    return _make_artifact(
        source="network", artifact_type="connection_established",
        name="AnyDesk.exe",
        value="ESTABLISHED 192.168.1.1:52841 -> 1.2.3.4:7070",
        raw_ref=r"C:\AnyDesk\AnyDesk.exe",
    )


def _listen_non_remote_tool() -> CollectedArtifact:
    """Network-Artifact: Nicht-Remote-Tool LISTEN."""
    return _make_artifact(
        source="network", artifact_type="connection_listen",
        name="svchost.exe",
        value="LISTEN 0.0.0.0:135 -> 0.0.0.0:135",
        raw_ref=r"C:\Windows\System32\svchost.exe",
    )


# ─────────────────────────────────────────────────────────────
# Tests: Regel hunt_remote_access_stacking
# ─────────────────────────────────────────────────────────────

class TestHuntRemoteAccessStacking(unittest.TestCase):
    """RDP aktiv + Remote-Tool-Persistence-Eintrag → hunt_remote_access_stacking."""

    def _hunt(self, artifacts):
        return [f for f in RemoteAccessHunt().hunt(artifacts)
                if f.rule_id == "hunt_remote_access_stacking"]

    def test_rdp_plus_persistence_remote_tool_creates_finding(self):
        """RDP aktiv + Remote-Tool im Autostart → Finding."""
        result = self._hunt([_rdp_active_artifact(), _persistence_remote_tool()])
        self.assertEqual(len(result), 1)

    def test_rdp_inactive_no_finding(self):
        """RDP inaktiv → kein Stacking-Finding."""
        result = self._hunt([_rdp_inactive_artifact(), _persistence_remote_tool()])
        self.assertEqual(len(result), 0)

    def test_rdp_only_no_finding(self):
        """Nur RDP aktiv, kein Remote-Tool im Autostart → kein Finding."""
        result = self._hunt([_rdp_active_artifact(), _persistence_unknown_tool()])
        self.assertEqual(len(result), 0)

    def test_persistence_only_no_finding(self):
        """Nur Remote-Tool im Autostart, kein RDP → kein Finding."""
        result = self._hunt([_persistence_remote_tool()])
        self.assertEqual(len(result), 0)

    def test_empty_artifacts_no_finding(self):
        self.assertEqual(self._hunt([]), [])

    def test_finding_rule_id(self):
        result = self._hunt([_rdp_active_artifact(), _persistence_remote_tool()])
        self.assertEqual(result[0].rule_id, "hunt_remote_access_stacking")

    def test_finding_severity_is_warning(self):
        result = self._hunt([_rdp_active_artifact(), _persistence_remote_tool()])
        self.assertEqual(result[0].severity, "warning")

    def test_finding_confidence_is_medium(self):
        result = self._hunt([_rdp_active_artifact(), _persistence_remote_tool()])
        self.assertEqual(result[0].confidence, "medium")

    def test_finding_category_is_remote_access(self):
        result = self._hunt([_rdp_active_artifact(), _persistence_remote_tool()])
        self.assertEqual(result[0].category, "remote_access")

    def test_finding_has_two_evidence_entries(self):
        """Finding muss je ein Evidence fuer RDP und Persistence enthalten."""
        result = self._hunt([_rdp_active_artifact(), _persistence_remote_tool()])
        self.assertEqual(len(result[0].evidence), 2)

    def test_finding_evidence_contains_raw_ref(self):
        """Evidence soll raw_ref enthalten fuer Rueckverfolgbarkeit."""
        result = self._hunt([_rdp_active_artifact(), _persistence_remote_tool()])
        raw_refs = [e.raw_ref for e in result[0].evidence if e.raw_ref]
        self.assertTrue(raw_refs, "Mindestens ein raw_ref muss gesetzt sein")

    def test_anydesk_persistence_triggers_finding(self):
        """AnyDesk im Autostart + RDP → Finding."""
        result = self._hunt([
            _rdp_active_artifact(),
            _persistence_remote_tool("AnyDesk", r"C:\AnyDesk\AnyDesk.exe"),
        ])
        self.assertEqual(len(result), 1)


# ─────────────────────────────────────────────────────────────
# Tests: Regel hunt_remote_access_listening
# ─────────────────────────────────────────────────────────────

class TestHuntRemoteAccessListening(unittest.TestCase):
    """Remote-Tool LISTEN auf Nicht-Loopback → hunt_remote_access_listening."""

    def _hunt(self, artifacts):
        return [f for f in RemoteAccessHunt().hunt(artifacts)
                if f.rule_id == "hunt_remote_access_listening"]

    def test_listen_on_all_interfaces_creates_finding(self):
        """Remote-Tool LISTEN auf 0.0.0.0 → Finding."""
        result = self._hunt([_listen_remote_tool(local_ip="0.0.0.0")])
        self.assertEqual(len(result), 1)

    def test_listen_on_lan_ip_creates_finding(self):
        """Remote-Tool LISTEN auf LAN-IP → Finding."""
        result = self._hunt([_listen_remote_tool(local_ip="192.168.1.50")])
        self.assertEqual(len(result), 1)

    def test_loopback_listen_no_finding(self):
        """Remote-Tool LISTEN nur auf 127.0.0.1 → kein Finding."""
        result = self._hunt([_listen_loopback_tool()])
        self.assertEqual(len(result), 0)

    def test_established_only_no_finding(self):
        """ESTABLISHED (kein LISTEN) → kein Finding."""
        result = self._hunt([_established_remote_tool()])
        self.assertEqual(len(result), 0)

    def test_non_remote_tool_listen_no_finding(self):
        """LISTEN von Nicht-Remote-Tool (svchost) → kein Finding."""
        result = self._hunt([_listen_non_remote_tool()])
        self.assertEqual(len(result), 0)

    def test_empty_artifacts_no_finding(self):
        self.assertEqual(self._hunt([]), [])

    def test_finding_rule_id(self):
        result = self._hunt([_listen_remote_tool()])
        self.assertEqual(result[0].rule_id, "hunt_remote_access_listening")

    def test_finding_severity_is_warning(self):
        result = self._hunt([_listen_remote_tool()])
        self.assertEqual(result[0].severity, "warning")

    def test_finding_confidence_is_high(self):
        """LISTEN-Socket + bekanntes Tool = hohe Zuverlaessigkeit."""
        result = self._hunt([_listen_remote_tool()])
        self.assertEqual(result[0].confidence, "high")

    def test_finding_category_is_remote_access(self):
        result = self._hunt([_listen_remote_tool()])
        self.assertEqual(result[0].category, "remote_access")

    def test_finding_contains_network_evidence(self):
        result = self._hunt([_listen_remote_tool()])
        sources = [e.source for e in result[0].evidence]
        self.assertIn("network", sources)

    def test_anydesk_listen_creates_finding(self):
        result = self._hunt([_listen_remote_tool("AnyDesk.exe", "0.0.0.0", 7070)])
        self.assertEqual(len(result), 1)


# ─────────────────────────────────────────────────────────────
# Tests: Gesamtes Hunt Pack
# ─────────────────────────────────────────────────────────────

class TestRemoteAccessHuntGeneral(unittest.TestCase):
    """Allgemeine Hunt-Pack-Tests."""

    def test_hunt_returns_list(self):
        self.assertIsInstance(RemoteAccessHunt().hunt([]), list)

    def test_hunt_returns_findings(self):
        artifacts = [_rdp_active_artifact(), _persistence_remote_tool()]
        result = RemoteAccessHunt().hunt(artifacts)
        self.assertTrue(all(isinstance(f, Finding) for f in result))

    def test_finding_does_not_claim_malware(self):
        """Kein Finding darf Malware-/Infektions-Aussagen enthalten."""
        artifacts = [
            _rdp_active_artifact(), _persistence_remote_tool(),
            _listen_remote_tool(),
        ]
        for f in RemoteAccessHunt().hunt(artifacts):
            full_text = " ".join([
                f.title, f.summary, f.recommendation,
                *(e.title for e in f.evidence),
                *(e.value for e in f.evidence),
            ]).lower()
            forbidden = ["malware", "infiziert", "kompromittiert", "gehackt",
                         "trojaner", "backdoor"]
            for word in forbidden:
                self.assertNotIn(word, full_text,
                                 f"Finding enthaelt verbotenes Wort: '{word}'")

    def test_both_rules_can_fire_simultaneously(self):
        """Beide Regeln koennen in einem Hunt gleichzeitig ausloesen."""
        artifacts = [
            _rdp_active_artifact(), _persistence_remote_tool(), _listen_remote_tool(),
        ]
        result = RemoteAccessHunt().hunt(artifacts)
        rule_ids = {f.rule_id for f in result}
        self.assertIn("hunt_remote_access_stacking",  rule_ids)
        self.assertIn("hunt_remote_access_listening", rule_ids)


if __name__ == "__main__":
    unittest.main()
