"""Tests fuer N10: hunt_started_user_path_process_with_network.

Prueft Korrelation: gestarteter Benutzerpfad-Prozess + NetworkFlow-Link
→ staerkeres Hunt Finding (warning / high confidence).
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from hunting.process_network_activity_hunt import (
    CATEGORY,
    CONFIDENCE,
    RULE_ID,
    SEVERITY,
    TITLE,
    hunt_started_user_path_process_with_network,
)

# ─────────────────────────────────────────────────────────────
# Hilfsfunktionen
# ─────────────────────────────────────────────────────────────

_APPDATA_EXE = r"C:\Users\Admin\AppData\Local\SuspiciousTool\run.exe"
_TEMP_EXE    = r"C:\Users\Admin\AppData\Local\Temp\dropper.exe"
_DOWNLOAD_EXE = r"C:\Users\Admin\Downloads\installer.exe"
_NORMAL_EXE  = r"C:\Program Files\Legitimate\app.exe"


def _proc(
    pid: int = 1234,
    name: str = "run.exe",
    exe: str | None = None,
    cmdline: str | None = None,
    parent_pid: int = 100,
) -> dict:
    return {
        "pid": pid,
        "name": name,
        "exe": exe if exe is not None else _APPDATA_EXE,
        "cmdline": cmdline,
        "username": "Admin",
        "parent_pid": parent_pid,
        "created_at": 1748260000.0,
    }


def _flow(
    pid: int = 1234,
    process_name: str = "run.exe",
    direction: str = "outbound",
    dest_ip: str = "203.0.113.1",
    dest_port: int = 443,
    geoip_org: str = "",
    geoip_asn: str = "",
) -> dict:
    return {
        "pid": pid,
        "process_name": process_name,
        "direction": direction,
        "destination_ip": dest_ip,
        "destination_port": dest_port,
        "destination_fqdn": "",
        "source_ip": "192.168.1.10",
        "source_port": 51000,
        "protocol": "TCP",
        "status": "ESTABLISHED",
        "risk": "LOW",
        "geoip_country": "Germany",
        "geoip_city": "Berlin",
        "geoip_org": geoip_org,
        "geoip_asn": geoip_asn,
        "process_path": _APPDATA_EXE,
        "process_user": "Admin",
    }


def _link(
    proc: dict | None = None,
    flow: dict | None = None,
    match_reason: str = "pid",
) -> dict:
    return {
        "process": proc or _proc(),
        "flow": flow or _flow(),
        "match_reason": match_reason,
        "linked_at": "2026-05-27T10:00:00+00:00",
    }


# ─────────────────────────────────────────────────────────────
# Basic: Finding erzeugen
# ─────────────────────────────────────────────────────────────

class TestBasicFinding(unittest.TestCase):

    def setUp(self):
        links = [_link()]
        self.findings = hunt_started_user_path_process_with_network(links)

    def test_user_path_link_creates_finding(self):
        self.assertEqual(len(self.findings), 1)

    def test_finding_is_finding_instance(self):
        from findings import Finding
        self.assertIsInstance(self.findings[0], Finding)

    def test_finding_severity_is_warning(self):
        self.assertEqual(self.findings[0].severity, "warning")

    def test_finding_confidence_is_high(self):
        self.assertEqual(self.findings[0].confidence, "high")

    def test_finding_category(self):
        self.assertEqual(self.findings[0].category, CATEGORY)

    def test_finding_rule_id(self):
        self.assertEqual(self.findings[0].rule_id, RULE_ID)

    def test_finding_title(self):
        self.assertEqual(self.findings[0].title, TITLE)

    def test_finding_id_starts_with_n10(self):
        self.assertTrue(self.findings[0].finding_id.startswith("N10-"))

    def test_finding_not_critical(self):
        self.assertNotEqual(self.findings[0].severity, "critical")


# ─────────────────────────────────────────────────────────────
# Pfad-Klassifikation: kein Finding fuer normale Pfade
# ─────────────────────────────────────────────────────────────

class TestPathClassification(unittest.TestCase):

    def test_program_files_link_no_finding(self):
        links = [_link(proc=_proc(exe=_NORMAL_EXE))]
        result = hunt_started_user_path_process_with_network(links)
        self.assertEqual(len(result), 0)

    def test_temp_path_creates_finding(self):
        links = [_link(proc=_proc(exe=_TEMP_EXE))]
        result = hunt_started_user_path_process_with_network(links)
        self.assertEqual(len(result), 1)

    def test_downloads_path_creates_finding(self):
        links = [_link(proc=_proc(exe=_DOWNLOAD_EXE))]
        result = hunt_started_user_path_process_with_network(links)
        self.assertEqual(len(result), 1)

    def test_system32_no_finding(self):
        links = [_link(proc=_proc(exe=r"C:\Windows\System32\svchost.exe"))]
        result = hunt_started_user_path_process_with_network(links)
        self.assertEqual(len(result), 0)

    def test_program_files_x86_no_finding(self):
        links = [_link(proc=_proc(exe=r"C:\Program Files (x86)\App\app.exe"))]
        result = hunt_started_user_path_process_with_network(links)
        self.assertEqual(len(result), 0)


# ─────────────────────────────────────────────────────────────
# Allowlist: bekannte harmlose AppData-Pfade
# ─────────────────────────────────────────────────────────────

class TestAllowlist(unittest.TestCase):

    def _run(self, exe: str) -> int:
        return len(hunt_started_user_path_process_with_network([_link(proc=_proc(exe=exe))]))

    def test_windows_apps_no_finding(self):
        exe = r"C:\Users\Admin\AppData\Local\Microsoft\WindowsApps\wt.exe"
        self.assertEqual(self._run(exe), 0)

    def test_msix_packages_no_finding(self):
        exe = r"C:\Users\Admin\AppData\Local\Packages\Claude_pzs8sxrjxfjjc\LocalState\app.exe"
        self.assertEqual(self._run(exe), 0)

    def test_onedrive_no_finding(self):
        exe = r"C:\Users\Admin\AppData\Local\Microsoft\OneDrive\OneDrive.exe"
        self.assertEqual(self._run(exe), 0)

    def test_roaming_microsoft_windows_no_finding(self):
        exe = r"C:\Users\Admin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\x.lnk"
        self.assertEqual(self._run(exe), 0)

    def test_chrome_no_finding(self):
        exe = r"C:\Users\Admin\AppData\Local\Google\Chrome\Application\chrome.exe"
        self.assertEqual(self._run(exe), 0)

    def test_edge_no_finding(self):
        exe = r"C:\Users\Admin\AppData\Local\Microsoft\Edge\Application\msedge.exe"
        self.assertEqual(self._run(exe), 0)

    def test_local_programs_no_finding(self):
        exe = r"C:\Users\Admin\AppData\Local\Programs\MyApp\myapp.exe"
        self.assertEqual(self._run(exe), 0)

    def test_non_allowlisted_appdata_creates_finding(self):
        exe = r"C:\Users\Admin\AppData\Local\SuspiciousTool\payload.exe"
        self.assertEqual(self._run(exe), 1)


# ─────────────────────────────────────────────────────────────
# Dedup
# ─────────────────────────────────────────────────────────────

class TestDedup(unittest.TestCase):

    def test_same_pid_exe_dest_deduped(self):
        """Gleiche pid + exe + dest_ip + dest_port → nur ein Finding."""
        link = _link()
        result = hunt_started_user_path_process_with_network([link, link])
        self.assertEqual(len(result), 1)

    def test_different_dest_ip_two_findings(self):
        """Gleicher Prozess, unterschiedliche Ziel-IP → zwei Findings."""
        link_a = _link(flow=_flow(dest_ip="203.0.113.1", dest_port=443))
        link_b = _link(flow=_flow(dest_ip="198.51.100.1", dest_port=443))
        result = hunt_started_user_path_process_with_network([link_a, link_b])
        self.assertEqual(len(result), 2)

    def test_different_dest_port_two_findings(self):
        """Gleiche Ziel-IP, unterschiedlicher Port → zwei Findings."""
        link_a = _link(flow=_flow(dest_ip="203.0.113.1", dest_port=443))
        link_b = _link(flow=_flow(dest_ip="203.0.113.1", dest_port=80))
        result = hunt_started_user_path_process_with_network([link_a, link_b])
        self.assertEqual(len(result), 2)

    def test_different_pid_no_dedup(self):
        """Unterschiedliche PIDs → kein Dedup."""
        link_a = _link(proc=_proc(pid=111))
        link_b = _link(proc=_proc(pid=222))
        result = hunt_started_user_path_process_with_network([link_a, link_b])
        self.assertEqual(len(result), 2)


# ─────────────────────────────────────────────────────────────
# Evidence-Struktur
# ─────────────────────────────────────────────────────────────

class TestEvidenceStructure(unittest.TestCase):

    def setUp(self):
        links = [_link()]
        self.finding = hunt_started_user_path_process_with_network(links)[0]

    def test_evidence_has_at_least_two_entries(self):
        self.assertGreaterEqual(len(self.finding.evidence), 2)

    def test_evidence_contains_process_snapshot_source(self):
        sources = {e.source for e in self.finding.evidence}
        self.assertIn("process_snapshot_diff", sources)

    def test_evidence_contains_network_flow_source(self):
        sources = {e.source for e in self.finding.evidence}
        self.assertIn("network_flow", sources)

    def test_evidence_proc_check_id(self):
        proc_ev = next(e for e in self.finding.evidence if e.source == "process_snapshot_diff")
        self.assertEqual(proc_ev.check_id, "started_during_scan")

    def test_evidence_flow_check_id(self):
        flow_ev = next(e for e in self.finding.evidence if e.source == "network_flow")
        self.assertEqual(flow_ev.check_id, "linked_network_activity")


class TestGeoIpEvidence(unittest.TestCase):

    def test_geoip_evidence_included_when_org_present(self):
        flow = _flow(geoip_org="Amazon AWS", geoip_asn="AS16509")
        links = [_link(flow=flow)]
        finding = hunt_started_user_path_process_with_network(links)[0]
        sources = {e.source for e in finding.evidence}
        self.assertIn("geoip", sources)

    def test_geoip_evidence_included_when_asn_only(self):
        flow = _flow(geoip_org="", geoip_asn="AS16509")
        links = [_link(flow=flow)]
        finding = hunt_started_user_path_process_with_network(links)[0]
        sources = {e.source for e in finding.evidence}
        self.assertIn("geoip", sources)

    def test_geoip_evidence_absent_when_missing(self):
        flow = _flow(geoip_org="", geoip_asn="")
        links = [_link(flow=flow)]
        finding = hunt_started_user_path_process_with_network(links)[0]
        sources = {e.source for e in finding.evidence}
        self.assertNotIn("geoip", sources)

    def test_geoip_evidence_value_contains_org(self):
        flow = _flow(geoip_org="Amazon AWS", geoip_asn="AS16509")
        links = [_link(flow=flow)]
        finding = hunt_started_user_path_process_with_network(links)[0]
        geo_ev = next(e for e in finding.evidence if e.source == "geoip")
        self.assertIn("Amazon AWS", geo_ev.value)

    def test_geoip_evidence_value_contains_asn(self):
        flow = _flow(geoip_org="Amazon AWS", geoip_asn="AS16509")
        links = [_link(flow=flow)]
        finding = hunt_started_user_path_process_with_network(links)[0]
        geo_ev = next(e for e in finding.evidence if e.source == "geoip")
        self.assertIn("AS16509", geo_ev.value)

    def test_geoip_total_evidence_count_with_geo(self):
        flow = _flow(geoip_org="AWS", geoip_asn="AS16509")
        links = [_link(flow=flow)]
        finding = hunt_started_user_path_process_with_network(links)[0]
        self.assertEqual(len(finding.evidence), 3)

    def test_geoip_total_evidence_count_without_geo(self):
        flow = _flow(geoip_org="", geoip_asn="")
        links = [_link(flow=flow)]
        finding = hunt_started_user_path_process_with_network(links)[0]
        self.assertEqual(len(finding.evidence), 2)


# ─────────────────────────────────────────────────────────────
# Sprache / Inhalt — kein Malware-Claim
# ─────────────────────────────────────────────────────────────

class TestNoMalwareClaim(unittest.TestCase):

    def setUp(self):
        links = [_link()]
        self.finding = hunt_started_user_path_process_with_network(links)[0]

    def _full_text(self) -> str:
        return (self.finding.summary + " " + self.finding.recommendation).lower()

    def test_no_claim_malware_detected(self):
        self.assertNotIn("malware gefunden", self._full_text())

    def test_no_claim_infiziert(self):
        self.assertNotIn("ist infiziert", self._full_text())

    def test_no_claim_kompromittiert(self):
        self.assertNotIn("kompromittiert", self._full_text())

    def test_no_claim_gehackt(self):
        self.assertNotIn("gehackt", self._full_text())

    def test_summary_contains_triage_hinweis(self):
        self.assertIn("triage-hinweis", self.finding.summary.lower())

    def test_recommendation_mentions_path_check(self):
        self.assertIn("pfad", self.finding.recommendation.lower())


# ─────────────────────────────────────────────────────────────
# Edge Cases / Robustheit
# ─────────────────────────────────────────────────────────────

class TestEdgeCases(unittest.TestCase):

    def test_empty_links_returns_empty(self):
        result = hunt_started_user_path_process_with_network([])
        self.assertEqual(result, [])

    def test_returns_list(self):
        result = hunt_started_user_path_process_with_network([])
        self.assertIsInstance(result, list)

    def test_none_exe_falls_back_to_cmdline(self):
        proc = _proc(exe=None, cmdline=_APPDATA_EXE)
        proc["exe"] = None
        links = [_link(proc=proc)]
        result = hunt_started_user_path_process_with_network(links)
        self.assertEqual(len(result), 1)

    def test_none_exe_none_cmdline_no_finding(self):
        proc = {"pid": 1, "name": "x.exe", "exe": None, "cmdline": None, "username": "Admin"}
        links = [_link(proc=proc)]
        result = hunt_started_user_path_process_with_network(links)
        self.assertEqual(len(result), 0)

    def test_invalid_link_entry_skipped(self):
        links = ["not a dict", None, _link()]
        result = hunt_started_user_path_process_with_network(links)
        self.assertEqual(len(result), 1)

    def test_none_proc_in_link_skipped(self):
        links = [{"process": None, "flow": _flow(), "match_reason": "pid"}]
        result = hunt_started_user_path_process_with_network(links)
        self.assertEqual(len(result), 0)

    def test_none_flow_in_link_skipped(self):
        links = [{"process": _proc(), "flow": None, "match_reason": "pid"}]
        result = hunt_started_user_path_process_with_network(links)
        self.assertEqual(len(result), 0)

    def test_none_pid_no_crash(self):
        proc = dict(_proc())
        proc["pid"] = None
        links = [_link(proc=proc)]
        try:
            result = hunt_started_user_path_process_with_network(links)
        except Exception as exc:  # noqa: BLE001
            self.fail(f"Exception bei None-PID: {exc}")
        self.assertIsInstance(result, list)

    def test_none_destination_no_crash(self):
        flow = dict(_flow())
        flow["destination_ip"] = None
        flow["destination_port"] = None
        links = [_link(flow=flow)]
        try:
            result = hunt_started_user_path_process_with_network(links)
        except Exception as exc:  # noqa: BLE001
            self.fail(f"Exception bei None-Destination: {exc}")
        self.assertIsInstance(result, list)

    def test_very_long_exe_path_truncated_in_evidence(self):
        long_exe = r"C:\Users\Admin\AppData\Local\Tool\\" + "x" * 200 + ".exe"
        proc = _proc(exe=long_exe)
        links = [_link(proc=proc)]
        result = hunt_started_user_path_process_with_network(links)
        self.assertEqual(len(result), 1)
        proc_ev = next(e for e in result[0].evidence if e.source == "process_snapshot_diff")
        self.assertLessEqual(len(proc_ev.value), 300)  # Kein unkontrolliertes Wachstum


# ─────────────────────────────────────────────────────────────
# Konstanten
# ─────────────────────────────────────────────────────────────

class TestConstants(unittest.TestCase):

    def test_severity_constant(self):
        self.assertEqual(SEVERITY, "warning")

    def test_confidence_constant(self):
        self.assertEqual(CONFIDENCE, "high")

    def test_confidence_not_critical(self):
        self.assertNotEqual(SEVERITY, "critical")

    def test_category_constant(self):
        self.assertEqual(CATEGORY, "process_network_activity")

    def test_rule_id_constant(self):
        self.assertEqual(RULE_ID, "hunt_started_user_path_process_with_network")


# ─────────────────────────────────────────────────────────────
# Integration: run_default_hunts_safe
# ─────────────────────────────────────────────────────────────

_PATCH_EVENTLOG  = patch("hunting.default_engine._collect_eventlog_artifacts_safe", return_value=[])
_PATCH_ENRICH    = patch("hunting.default_engine._enrich_process_context_safe", return_value=[])


class TestDefaultEngineIntegration(unittest.TestCase):

    @_PATCH_EVENTLOG
    @_PATCH_ENRICH
    def test_n10_finding_when_links_provided(self, _enrich, _el):
        from hunting.default_engine import run_default_hunts_safe
        links = [_link()]
        result = run_default_hunts_safe(
            [], [], [],
            process_network_links=links,
        )
        rule_ids = {f.rule_id for f in result}
        self.assertIn(RULE_ID, rule_ids)

    @_PATCH_EVENTLOG
    @_PATCH_ENRICH
    def test_no_n10_when_links_is_none(self, _enrich, _el):
        from hunting.default_engine import run_default_hunts_safe
        result = run_default_hunts_safe([], [], [], process_network_links=None)
        rule_ids = {f.rule_id for f in result}
        self.assertNotIn(RULE_ID, rule_ids)

    @_PATCH_EVENTLOG
    @_PATCH_ENRICH
    def test_no_n10_when_links_is_empty(self, _enrich, _el):
        from hunting.default_engine import run_default_hunts_safe
        result = run_default_hunts_safe([], [], [], process_network_links=[])
        rule_ids = {f.rule_id for f in result}
        self.assertNotIn(RULE_ID, rule_ids)

    @_PATCH_EVENTLOG
    @_PATCH_ENRICH
    def test_normal_path_link_no_n10_finding(self, _enrich, _el):
        """Prozess aus Program Files → kein N10-Finding."""
        from hunting.default_engine import run_default_hunts_safe
        links = [_link(proc=_proc(exe=_NORMAL_EXE))]
        result = run_default_hunts_safe([], [], [], process_network_links=links)
        rule_ids = {f.rule_id for f in result}
        self.assertNotIn(RULE_ID, rule_ids)

    @_PATCH_EVENTLOG
    @_PATCH_ENRICH
    def test_n10_does_not_break_existing_hunts(self, _enrich, _el):
        """N10 laeuft parallel zu anderen Hunt Packs — kein gegenseitiger Einfluss."""
        from hunting.default_engine import run_default_hunts_safe
        links = [_link()]
        result = run_default_hunts_safe([], [], [], process_network_links=links)
        self.assertIsInstance(result, list)

    @_PATCH_EVENTLOG
    @_PATCH_ENRICH
    def test_n10_crash_safe_bad_links(self, _enrich, _el):
        """Defekte Links werfen keine Exception aus run_default_hunts_safe."""
        from hunting.default_engine import run_default_hunts_safe
        bad_links = ["not a dict", None, 42]
        try:
            result = run_default_hunts_safe([], [], [], process_network_links=bad_links)
        except Exception as exc:  # noqa: BLE001
            self.fail(f"run_default_hunts_safe warf Exception: {exc}")
        self.assertIsInstance(result, list)


# ─────────────────────────────────────────────────────────────
# Web-Integration: Full Scan uebergibt process_network_links
# ─────────────────────────────────────────────────────────────

class TestWebAppN10Integration(unittest.TestCase):

    def setUp(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()
        from web_app import create_app
        self.app = create_app()
        self.client = self.app.test_client()

    def tearDown(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()

    def test_hunt_events_page_200_with_n10_finding(self):
        """Seite laeuft fehlerfrei wenn N10-Finding in hunt_findings vorliegt."""
        from web_scan_store import save_latest_scan
        n10_finding = {
            "finding_id": "N10-UPNW-0000",
            "rule_id": RULE_ID,
            "severity": "warning",
            "confidence": "high",
            "category": CATEGORY,
            "title": TITLE,
            "summary": "Triage-Hinweis.",
            "recommendation": "Pfad prüfen.",
            "evidence": [{
                "source": "process_snapshot_diff",
                "check_id": "started_during_scan",
                "title": "Prozessstart",
                "value": "run.exe | PID 1234",
                "raw_ref": None,
            }],
        }
        save_latest_scan({
            "findings": [],
            "hunt_findings": [n10_finding],
            "network_flows": [],
            "summary": {},
            "process_snapshot_diff": {"started": [], "terminated": [], "unchanged_count": 0},
            "process_network_links": [],
        }, "full")
        r = self.client.get("/hunt-events")
        self.assertEqual(r.status_code, 200)

    def test_hunt_findings_page_200_with_n10_finding(self):
        """Findings-Seite zeigt N10-Finding ohne Fehler."""
        from web_scan_store import save_latest_scan
        n10_finding = {
            "finding_id": "N10-UPNW-0000",
            "rule_id": RULE_ID,
            "severity": "warning",
            "confidence": "high",
            "category": CATEGORY,
            "title": TITLE,
            "summary": "Triage-Hinweis.",
            "recommendation": "Pfad prüfen.",
            "evidence": [],
        }
        save_latest_scan({
            "findings": [],
            "hunt_findings": [n10_finding],
            "network_flows": [],
            "summary": {},
        }, "full")
        r = self.client.get("/findings")
        self.assertEqual(r.status_code, 200)


if __name__ == "__main__":
    unittest.main()
