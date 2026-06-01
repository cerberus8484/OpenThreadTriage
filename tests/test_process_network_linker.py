"""Tests fuer N9: process_network_linker — Prozess-NetworkFlow-Verknuepfung."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from process_network_linker import link_started_processes_to_network_flows

# ─────────────────────────────────────────────────────────────
# Hilfsfunktionen
# ─────────────────────────────────────────────────────────────

def _proc(pid=1234, name="chrome.exe", exe=None, cmdline=None):
    return {
        "pid": pid, "name": name,
        "exe": exe or rf"C:\Programs\{name}",
        "cmdline": cmdline, "username": "Admin",
        "parent_pid": 100, "created_at": 1748260000.0,
        "sha256": None, "signed": None, "signer": None,
    }


def _flow(pid=1234, process_name="chrome.exe", direction="outbound",
          dest_ip="8.8.8.8", dest_port=443):
    return {
        "flow_id": f"NF-test-{pid}-{dest_ip}",
        "pid": pid, "process_name": process_name,
        "direction": direction, "risk": "LOW",
        "protocol": "TCP", "status": "ESTABLISHED",
        "source_ip": "192.168.1.10", "source_port": 51000,
        "source_mac": "AA:BB:CC:DD:EE:FF", "source_interface": "Ethernet",
        "destination_ip": dest_ip, "destination_port": dest_port,
        "destination_fqdn": "", "process_path": rf"C:\Programs\{process_name}",
        "process_user": "Admin",
        "geoip_country": "Ireland", "geoip_city": "Dublin",
        "geoip_org": "Amazon.com", "geoip_asn": "AS16509",
    }


def _diff(started=None, terminated=None):
    return {
        "started": started or [],
        "terminated": terminated or [],
        "unchanged_count": 5,
    }


# ─────────────────────────────────────────────────────────────
# Matching
# ─────────────────────────────────────────────────────────────

class TestLinkPidMatch(unittest.TestCase):

    def test_pid_match_creates_link(self):
        diff  = _diff(started=[_proc(pid=1234)])
        flows = [_flow(pid=1234)]
        links = link_started_processes_to_network_flows(diff, flows)
        self.assertEqual(len(links), 1)

    def test_pid_match_reason_is_pid(self):
        diff  = _diff(started=[_proc(pid=999)])
        flows = [_flow(pid=999)]
        links = link_started_processes_to_network_flows(diff, flows)
        self.assertEqual(links[0]["match_reason"], "pid")

    def test_pid_mismatch_no_link(self):
        """PID-Mismatch und unterschiedliche Namen → kein Link."""
        diff  = _diff(started=[_proc(pid=1111, name="proc-a.exe")])
        flows = [_flow(pid=2222, process_name="proc-b.exe")]
        links = link_started_processes_to_network_flows(diff, flows)
        self.assertEqual(len(links), 0)


class TestLinkNameMatch(unittest.TestCase):

    def test_name_match_when_no_pid_overlap(self):
        diff  = _diff(started=[_proc(pid=9999, name="brave.exe")])
        flows = [_flow(pid=8888, process_name="brave.exe")]
        links = link_started_processes_to_network_flows(diff, flows)
        self.assertEqual(len(links), 1)

    def test_name_match_reason_is_process_name(self):
        diff  = _diff(started=[_proc(pid=9999, name="brave.exe")])
        flows = [_flow(pid=8888, process_name="brave.exe")]
        links = link_started_processes_to_network_flows(diff, flows)
        self.assertEqual(links[0]["match_reason"], "process_name")

    def test_name_match_is_case_insensitive(self):
        diff  = _diff(started=[_proc(pid=1, name="Chrome.exe")])
        flows = [_flow(pid=2, process_name="chrome.exe")]
        links = link_started_processes_to_network_flows(diff, flows)
        self.assertEqual(len(links), 1)

    def test_name_no_substring_match(self):
        """'chrome' darf nicht 'chrome.exe' matchen."""
        diff  = _diff(started=[_proc(pid=1, name="chrome")])
        flows = [_flow(pid=2, process_name="chrome.exe")]
        links = link_started_processes_to_network_flows(diff, flows)
        self.assertEqual(len(links), 0)

    def test_name_no_partial_match(self):
        diff  = _diff(started=[_proc(pid=1, name="chrom")])
        flows = [_flow(pid=2, process_name="chrome.exe")]
        links = link_started_processes_to_network_flows(diff, flows)
        self.assertEqual(len(links), 0)


class TestLinkPriority(unittest.TestCase):

    def test_pid_preferred_over_name(self):
        """Wenn PID matcht, wird PID verwendet (auch wenn Name auch matchen wuerde)."""
        diff  = _diff(started=[_proc(pid=1234, name="brave.exe")])
        # Flow hat gleiche PID UND gleichen Namen
        flows = [_flow(pid=1234, process_name="brave.exe")]
        links = link_started_processes_to_network_flows(diff, flows)
        self.assertEqual(links[0]["match_reason"], "pid")


# ─────────────────────────────────────────────────────────────
# Nur started, nicht terminated
# ─────────────────────────────────────────────────────────────

class TestOnlyStarted(unittest.TestCase):

    def test_terminated_processes_ignored(self):
        """Nur started-Prozesse werden verknuepft — terminated nie."""
        diff = {
            "started":    [],
            "terminated": [_proc(pid=1234, name="chrome.exe")],
            "unchanged_count": 0,
        }
        flows = [_flow(pid=1234)]
        links = link_started_processes_to_network_flows(diff, flows)
        self.assertEqual(len(links), 0)

    def test_started_processed_normally(self):
        diff = {
            "started":    [_proc(pid=1234)],
            "terminated": [_proc(pid=5678, name="other.exe")],
            "unchanged_count": 0,
        }
        flows = [_flow(pid=1234), _flow(pid=5678)]
        links = link_started_processes_to_network_flows(diff, flows)
        # Nur der started-Prozess darf matchen
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]["process"]["pid"], 1234)


# ─────────────────────────────────────────────────────────────
# Mehrere Flows pro Prozess
# ─────────────────────────────────────────────────────────────

class TestMultipleFlows(unittest.TestCase):

    def test_multiple_flows_same_pid(self):
        diff  = _diff(started=[_proc(pid=1234)])
        flows = [
            _flow(pid=1234, dest_ip="8.8.8.8",   dest_port=443),
            _flow(pid=1234, dest_ip="1.1.1.1",   dest_port=80),
            _flow(pid=1234, dest_ip="104.21.1.1", dest_port=443),
        ]
        links = link_started_processes_to_network_flows(diff, flows)
        self.assertEqual(len(links), 3)

    def test_multiple_procs_same_flow_name(self):
        diff  = _diff(started=[
            _proc(pid=11, name="node.exe"),
            _proc(pid=22, name="node.exe"),
        ])
        flows = [_flow(pid=99, process_name="node.exe", dest_ip="8.8.8.8")]
        # Beide Prozesse matchen per Name (PID nicht vorhanden in flows)
        links = link_started_processes_to_network_flows(diff, flows)
        self.assertEqual(len(links), 2)


# ─────────────────────────────────────────────────────────────
# Link-Struktur
# ─────────────────────────────────────────────────────────────

class TestLinkStructure(unittest.TestCase):

    def setUp(self):
        diff  = _diff(started=[_proc(pid=1234, name="test.exe")])
        flows = [_flow(pid=1234, process_name="test.exe",
                       direction="outbound", dest_ip="8.8.8.8", dest_port=443)]
        self.links = link_started_processes_to_network_flows(diff, flows)
        self.link  = self.links[0]

    def test_link_has_process_key(self):
        self.assertIn("process", self.link)

    def test_link_has_flow_key(self):
        self.assertIn("flow", self.link)

    def test_link_has_match_reason(self):
        self.assertIn("match_reason", self.link)

    def test_link_has_linked_at(self):
        self.assertIn("linked_at", self.link)

    def test_process_fields_preserved(self):
        p = self.link["process"]
        self.assertEqual(p["pid"],  1234)
        self.assertEqual(p["name"], "test.exe")

    def test_flow_destination_preserved(self):
        f = self.link["flow"]
        self.assertEqual(f["destination_ip"],   "8.8.8.8")
        self.assertEqual(f["destination_port"], 443)
        self.assertEqual(f["direction"],        "outbound")

    def test_flow_geoip_preserved(self):
        f = self.link["flow"]
        self.assertEqual(f["geoip_country"], "Ireland")
        self.assertEqual(f["geoip_org"],     "Amazon.com")

    def test_flow_user_mapped_from_process_user(self):
        """process_user → user im Flow-Output."""
        f = self.link["flow"]
        self.assertEqual(f["user"], "Admin")

    def test_linked_at_is_iso_string(self):
        ts = self.link["linked_at"]
        self.assertIsInstance(ts, str)
        self.assertIn("T", ts)  # ISO 8601 enthält T als Trennzeichen


# ─────────────────────────────────────────────────────────────
# Empty / None Faelle
# ─────────────────────────────────────────────────────────────

class TestEdgeCases(unittest.TestCase):

    def test_empty_started_returns_empty(self):
        links = link_started_processes_to_network_flows(_diff(), [_flow()])
        self.assertEqual(links, [])

    def test_empty_flows_returns_empty(self):
        links = link_started_processes_to_network_flows(
            _diff(started=[_proc()]), []
        )
        self.assertEqual(links, [])

    def test_both_empty_returns_empty(self):
        links = link_started_processes_to_network_flows(_diff(), [])
        self.assertEqual(links, [])

    def test_none_pid_falls_back_to_name_match(self):
        diff  = _diff(started=[_proc(pid=None, name="test.exe")])
        flows = [_flow(pid=None, process_name="test.exe")]
        links = link_started_processes_to_network_flows(diff, flows)
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]["match_reason"], "process_name")

    def test_none_name_no_name_match(self):
        diff  = _diff(started=[{"pid": 9999, "name": None}])
        flows = [_flow(pid=8888, process_name="other.exe")]
        links = link_started_processes_to_network_flows(diff, flows)
        self.assertEqual(len(links), 0)

    def test_invalid_entry_skipped(self):
        diff = _diff(started=["not a dict", None, _proc(pid=1234)])
        flows = [_flow(pid=1234)]
        links = link_started_processes_to_network_flows(diff, flows)
        # Nur der valide Eintrag wird verknuepft
        self.assertEqual(len(links), 1)

    def test_invalid_flow_skipped(self):
        diff  = _diff(started=[_proc(pid=1234)])
        flows = ["not a dict", None, _flow(pid=1234)]
        links = link_started_processes_to_network_flows(diff, flows)
        self.assertEqual(len(links), 1)

    def test_no_match_no_link(self):
        diff  = _diff(started=[_proc(pid=111, name="a.exe")])
        flows = [_flow(pid=222, process_name="b.exe")]
        links = link_started_processes_to_network_flows(diff, flows)
        self.assertEqual(links, [])

    def test_returns_list(self):
        result = link_started_processes_to_network_flows(_diff(), [])
        self.assertIsInstance(result, list)


# ─────────────────────────────────────────────────────────────
# Web-Integration: Hunt Events Page zeigt Links
# ─────────────────────────────────────────────────────────────

class TestWebIntegrationN9(unittest.TestCase):
    """Prueft dass /hunt-events proc_links_json korrekt rendert."""

    def setUp(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()
        from web_app import create_app
        self.app    = create_app()
        self.client = self.app.test_client()

    def tearDown(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()

    def _save_with_links(self, links=None):
        from web_scan_store import save_latest_scan
        save_latest_scan({
            "findings": [], "hunt_findings": [], "network_flows": [], "summary": {},
            "process_snapshot_diff": {"started": [], "terminated": [], "unchanged_count": 0},
            "process_network_links": links or [],
        }, "full")

    def test_page_returns_200_with_links(self):
        link = {
            "process": {"pid": 1234, "name": "test.exe", "exe": None,
                        "cmdline": None, "username": "Admin",
                        "parent_pid": 100, "created_at": 1748260000.0},
            "flow": {"direction": "outbound", "risk": "LOW",
                     "protocol": "TCP", "status": "ESTABLISHED",
                     "source_ip": "192.168.1.1", "source_port": 51000,
                     "source_mac": None, "source_interface": None,
                     "destination_ip": "8.8.8.8", "destination_port": 443,
                     "destination_fqdn": None,
                     "geoip_country": "Ireland", "geoip_city": "Dublin",
                     "geoip_org": "Amazon.com", "geoip_asn": "AS16509",
                     "process_name": "test.exe", "pid": 1234,
                     "process_path": None, "user": "Admin"},
            "match_reason": "pid",
            "linked_at": "2026-05-26T10:00:00+00:00",
        }
        self._save_with_links(links=[link])
        r = self.client.get("/hunt-events")
        self.assertEqual(r.status_code, 200)

    def test_proc_links_json_in_template(self):
        """proc_links_json wird an Template uebergeben und ist im HTML."""
        self._save_with_links(links=[])
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("procLinksData", html)

    def test_network_links_section_in_html(self):
        """dp-proc-links-section Element ist im HTML."""
        self._save_with_links()
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("dp-proc-links-section", html)

    def test_no_link_shows_no_activity_msg_in_js(self):
        """Hinweis-Text fuer 'kein Link' ist im JS enthalten."""
        self._save_with_links(links=[])
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("Keine Netzwerkaktivität", html)

    def test_page_no_crash_without_process_network_links_key(self):
        """Kein Crash wenn process_network_links nicht in report_data."""
        from web_scan_store import save_latest_scan
        save_latest_scan({
            "findings": [], "hunt_findings": [], "network_flows": [], "summary": {},
        }, "full")
        r = self.client.get("/hunt-events")
        self.assertEqual(r.status_code, 200)

    def test_showprocnetworklinks_in_js(self):
        """showProcNetworkLinks Funktion ist im HTML-JS vorhanden."""
        self._save_with_links()
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("showProcNetworkLinks", html)


if __name__ == "__main__":
    unittest.main()
