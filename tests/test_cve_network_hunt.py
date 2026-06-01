#!/usr/bin/env python3
"""Tests fuer SuspiciousCveNetworkHunt (H6).

Testet:
- confirmed/likely CVE + passender Netzwerkprozess → Finding
- CVSS < 7.0 → kein Finding
- needs_review / filtered → kein Finding
- falscher Prozess → kein Finding
- Substring-Falle → kein Finding
- Alias-Tabelle (chrome, msedge, discord)
- Evidence enthaelt CVE + Netzwerk
- Kein Malware-Claim in Finding-Texten
- Dedup: ein Finding pro Paket+Prozess-Kombination
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from collectors.base_collector import CollectedArtifact
from findings import Finding
from hunting.cve_network_hunt import SuspiciousCveNetworkHunt

# ─────────────────────────────────────────────────────────────
# Fixtures
# ─────────────────────────────────────────────────────────────

def _make_cve_artifact(
    pkg_name: str,
    match_status: str,
    cvss: float,
    severity: str = "HIGH",
    cve_id: str = "CVE-2024-TEST",
    pkg_ver: str = "1.0",
) -> CollectedArtifact:
    """CVE-Artefakt wie von cve_results_to_artifacts() erzeugt."""
    score_str = f"{cvss:.1f}"
    return CollectedArtifact(
        source="cve",
        artifact_type="vulnerability",
        name=f"{pkg_name} — {cve_id}",
        value=f"{match_status} | CVSS {score_str} | {severity} | {pkg_name} v{pkg_ver}",
        raw_ref=cve_id,
        timestamp="2026-05-25T12:00:00",
    )


def _make_net_artifact(
    proc_name: str,
    status: str = "ESTABLISHED",
    remote: str = "1.2.3.4:443",
    local_addr: str = "192.168.1.1:52000",
) -> CollectedArtifact:
    """Netzwerk-Artefakt wie von network_results_to_artifacts() erzeugt."""
    artifact_type = f"connection_{status.lower()}"
    return CollectedArtifact(
        source="network",
        artifact_type=artifact_type,
        name=proc_name,
        value=f"{status} {local_addr} -> {remote}",
        raw_ref=f"C:/Programs/{proc_name}",
        timestamp="2026-05-25T12:00:00",
    )


# ─────────────────────────────────────────────────────────────
# Tests: Grundverhalten
# ─────────────────────────────────────────────────────────────

class TestSuspiciousCveNetworkHuntBasic(unittest.TestCase):

    def test_empty_artifacts_returns_empty(self):
        self.assertEqual(SuspiciousCveNetworkHunt().hunt([]), [])

    def test_returns_list(self):
        self.assertIsInstance(SuspiciousCveNetworkHunt().hunt([]), list)

    def test_only_cve_no_network_returns_empty(self):
        cve = _make_cve_artifact("Firefox", "confirmed", 9.0)
        self.assertEqual(SuspiciousCveNetworkHunt().hunt([cve]), [])

    def test_only_network_no_cve_returns_empty(self):
        net = _make_net_artifact("firefox.exe")
        self.assertEqual(SuspiciousCveNetworkHunt().hunt([net]), [])

    def test_result_contains_finding_objects(self):
        cve = _make_cve_artifact("Firefox", "confirmed", 9.0)
        net = _make_net_artifact("firefox.exe")
        result = SuspiciousCveNetworkHunt().hunt([cve, net])
        self.assertTrue(all(isinstance(f, Finding) for f in result))


# ─────────────────────────────────────────────────────────────
# Tests: Regel hunt_cve_network_exposure — Severity/Confidence
# ─────────────────────────────────────────────────────────────

class TestHuntCveNetworkExposure(unittest.TestCase):

    def _hunt(self, artifacts):
        return SuspiciousCveNetworkHunt().hunt(artifacts)

    def test_confirmed_cvss9_creates_warning_high(self):
        """confirmed + CVSS 9.0 + passender Prozess → warning/high."""
        result = self._hunt([
            _make_cve_artifact("Firefox", "confirmed", 9.0, "CRITICAL"),
            _make_net_artifact("firefox.exe"),
        ])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].severity, "warning")
        self.assertEqual(result[0].confidence, "high")

    def test_confirmed_cvss75_creates_warning_high(self):
        """confirmed + CVSS 7.5 → warning/high."""
        result = self._hunt([
            _make_cve_artifact("Firefox", "confirmed", 7.5, "HIGH"),
            _make_net_artifact("firefox.exe"),
        ])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].severity, "warning")
        self.assertEqual(result[0].confidence, "high")

    def test_likely_cvss78_creates_warning_medium(self):
        """likely + CVSS 7.8 → warning/medium."""
        result = self._hunt([
            _make_cve_artifact("Discord", "likely", 7.8, "HIGH"),
            _make_net_artifact("discord.exe"),
        ])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].severity, "warning")
        self.assertEqual(result[0].confidence, "medium")

    def test_likely_cvss_below_7_no_finding(self):
        """likely + CVSS 6.9 → kein Finding (unter Schwellenwert)."""
        result = self._hunt([
            _make_cve_artifact("Firefox", "likely", 6.9, "MEDIUM"),
            _make_net_artifact("firefox.exe"),
        ])
        self.assertEqual(result, [])

    def test_needs_review_no_finding(self):
        """needs_review wird ignoriert."""
        result = self._hunt([
            _make_cve_artifact("Firefox", "needs_review", 9.5, "CRITICAL"),
            _make_net_artifact("firefox.exe"),
        ])
        self.assertEqual(result, [])

    def test_filtered_no_finding(self):
        """filtered wird ignoriert."""
        result = self._hunt([
            _make_cve_artifact("Firefox", "filtered", 9.0, "CRITICAL"),
            _make_net_artifact("firefox.exe"),
        ])
        self.assertEqual(result, [])

    def test_wrong_process_no_finding(self):
        """Firefox-CVE + chrome.exe laeuft → kein Finding."""
        result = self._hunt([
            _make_cve_artifact("Firefox", "confirmed", 9.0, "CRITICAL"),
            _make_net_artifact("chrome.exe"),
        ])
        self.assertEqual(result, [])

    def test_substring_trap_no_finding(self):
        """Chromium != chrome — kein False Positive durch Substring."""
        result = self._hunt([
            _make_cve_artifact("Chromium", "confirmed", 9.0, "CRITICAL"),
            _make_net_artifact("chrome.exe"),
        ])
        self.assertEqual(result, [])

    def test_rule_id(self):
        result = self._hunt([
            _make_cve_artifact("Firefox", "confirmed", 9.0),
            _make_net_artifact("firefox.exe"),
        ])
        self.assertEqual(result[0].rule_id, "hunt_cve_network_exposure")

    def test_finding_severity_is_warning(self):
        result = self._hunt([
            _make_cve_artifact("Firefox", "confirmed", 9.0),
            _make_net_artifact("firefox.exe"),
        ])
        self.assertEqual(result[0].severity, "warning")

    def test_finding_category_is_vulnerability_exposure(self):
        result = self._hunt([
            _make_cve_artifact("Firefox", "confirmed", 9.0),
            _make_net_artifact("firefox.exe"),
        ])
        self.assertEqual(result[0].category, "vulnerability_exposure")

    def test_finding_has_two_evidence_entries(self):
        """Finding muss je ein Evidence fuer CVE und Netzwerk enthalten."""
        result = self._hunt([
            _make_cve_artifact("Firefox", "confirmed", 9.0),
            _make_net_artifact("firefox.exe"),
        ])
        self.assertEqual(len(result[0].evidence), 2)

    def test_evidence_includes_cve_source(self):
        result = self._hunt([
            _make_cve_artifact("Firefox", "confirmed", 9.0),
            _make_net_artifact("firefox.exe"),
        ])
        sources = {e.source for e in result[0].evidence}
        self.assertIn("cve", sources)

    def test_evidence_includes_network_source(self):
        result = self._hunt([
            _make_cve_artifact("Firefox", "confirmed", 9.0),
            _make_net_artifact("firefox.exe"),
        ])
        sources = {e.source for e in result[0].evidence}
        self.assertIn("network", sources)


# ─────────────────────────────────────────────────────────────
# Tests: Alias-Tabelle
# ─────────────────────────────────────────────────────────────

class TestCveNetworkHuntAliases(unittest.TestCase):

    def _hunt(self, pkg_name, proc_name):
        cve = _make_cve_artifact(pkg_name, "confirmed", 9.0, "CRITICAL")
        net = _make_net_artifact(proc_name)
        return SuspiciousCveNetworkHunt().hunt([cve, net])

    def test_google_chrome_matches_chrome_exe(self):
        self.assertEqual(len(self._hunt("Google Chrome", "chrome.exe")), 1)

    def test_microsoft_edge_matches_msedge_exe(self):
        self.assertEqual(len(self._hunt("Microsoft Edge", "msedge.exe")), 1)

    def test_mozilla_firefox_matches_firefox_exe(self):
        self.assertEqual(len(self._hunt("Mozilla Firefox", "firefox.exe")), 1)

    def test_discord_matches_discord_exe(self):
        self.assertEqual(len(self._hunt("Discord", "discord.exe")), 1)


# ─────────────────────────────────────────────────────────────
# Tests: Dedup + kein Malware-Claim
# ─────────────────────────────────────────────────────────────

class TestCveNetworkHuntQuality(unittest.TestCase):

    def test_dedup_multiple_cves_same_process_one_finding(self):
        """Mehrere CVEs fuer dasselbe Paket + ein Prozess → ein Finding."""
        artifacts = [
            _make_cve_artifact("Firefox", "confirmed", 9.0, cve_id="CVE-2024-0001"),
            _make_cve_artifact("Firefox", "confirmed", 8.0, cve_id="CVE-2024-0002"),
            _make_cve_artifact("Firefox", "likely",    7.5, cve_id="CVE-2024-0003"),
            _make_net_artifact("firefox.exe"),
        ]
        result = SuspiciousCveNetworkHunt().hunt(artifacts)
        self.assertEqual(len(result), 1, "Mehrere CVEs fuer gleichen Prozess: nur ein Finding")

    def test_listen_connection_also_triggers_finding(self):
        """LISTEN-Verbindung (nicht nur ESTABLISHED) loest ebenfalls Finding aus."""
        result = SuspiciousCveNetworkHunt().hunt([
            _make_cve_artifact("Firefox", "confirmed", 9.0),
            _make_net_artifact("firefox.exe", status="LISTEN"),
        ])
        self.assertEqual(len(result), 1)

    def test_finding_does_not_claim_malware(self):
        """Kein Finding darf Malware-/Exploit-Vokabular enthalten."""
        artifacts = [
            _make_cve_artifact("Firefox", "confirmed", 9.0),
            _make_net_artifact("firefox.exe"),
        ]
        forbidden = [
            "malware", "infiziert", "kompromittiert", "gehackt",
            "exploited", "trojaner", "backdoor", "angreifer hat",
        ]
        for finding in SuspiciousCveNetworkHunt().hunt(artifacts):
            full_text = " ".join([
                finding.title, finding.summary, finding.recommendation,
                *(e.title for e in finding.evidence),
                *(e.value for e in finding.evidence),
            ]).lower()
            for word in forbidden:
                self.assertNotIn(word, full_text,
                                 f"Finding enthaelt verbotenes Wort: '{word}'")


if __name__ == "__main__":
    unittest.main()
