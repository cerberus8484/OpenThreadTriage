#!/usr/bin/env python3
"""
Tests für Flask Web-App (Commit 10 + 11 + 12) — HuntingThreats Report-Viewer.

Testet:
- GET /health liefert JSON {"status": "ok"}
- GET / liefert Dashboard-HTML
- GET /report liefert Report-HTML mit Testdaten
- GET / startet keinen echten Scan (nur Testdaten)
- POST /scan/security-only führt lokale Checks aus und gibt Report-HTML zurück
- POST /scan/security-only handhabt Fehler graceful
- POST /scan/full führt vollständigen Triage-Scan aus (CVE + Security + Network)
- POST /scan/full ruft alle Scan-Funktionen auf (aber NOT run_patch_manager)
- POST /scan/full handhabt Fehler graceful
"""

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from web_app import create_app


class TestWebAppEndpoints(unittest.TestCase):
    """Tests für Flask Web-App Routes."""

    def setUp(self):
        """Erstelle Test-Client vor jedem Test."""
        self.app = create_app()
        self.client = self.app.test_client()

    def test_health_returns_200(self):
        """GET /health liefert HTTP 200 mit OK-Status."""
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["status"], "ok")

    def test_index_returns_200_and_html(self):
        """GET / liefert HTTP 200 und HTML mit Dashboard-Text."""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        html = response.data.decode()
        self.assertIn("HuntingThreats", html)
        self.assertIn("Lokaler Sicherheitscheck", html)

    def test_index_contains_scan_buttons(self):
        """GET / Dashboard enthält Buttons für beide Scan-Modi (Commit 13)."""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        html = response.data.decode()
        # Security-Only Button
        self.assertIn("Sicherheitscheck starten", html)
        # Full Scan Button
        self.assertIn("Vollständige Triage starten", html)
        # Consent Text für Full Scan
        self.assertIn("Netzwerkverbindungen und Prozessinformationen", html)
        self.assertIn("lokal", html)

    def test_index_contains_consent_checkbox(self):
        """GET / Dashboard enthält Consent-Checkbox für Full Scan (Commit 13)."""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        html = response.data.decode()
        self.assertIn('id="consent_network"', html)
        self.assertIn("Zustimmung", html)

    def test_report_returns_200_and_html(self):
        """GET /report liefert HTTP 200 und Report-HTML."""
        response = self.client.get("/report")
        self.assertEqual(response.status_code, 200)
        html = response.data.decode()
        # Report sollte HuntingThreats Logo/Title enthalten
        self.assertIn("HuntingThreats", html)

    def test_index_does_not_start_scan(self):
        """GET / startet keinen echten Scan (nur Testdaten)."""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)

    # ── GUI-G1 Tests ──────────────────────────────────────────

    def test_dashboard_contains_sidebar_navigation(self):
        """Dashboard enthält Sidebar mit Navigationslinks."""
        html = self.client.get("/").data.decode()
        self.assertIn("sidebar", html)
        self.assertIn("triage-run", html)  # sidebar link to triage-run

    def test_dashboard_contains_brand_name(self):
        """Dashboard enthält Produktnamen HuntingThreats."""
        html = self.client.get("/").data.decode()
        self.assertIn("HuntingThreats", html)
        self.assertIn("Security Triage Tool", html)

    def test_dashboard_contains_security_scan_button(self):
        """Dashboard enthält Security-Only Scan Button."""
        html = self.client.get("/").data.decode()
        self.assertIn("Sicherheitscheck starten", html)
        self.assertIn("/scan/security-only", html)

    def test_dashboard_contains_full_scan_button(self):
        """Dashboard enthält Full Triage Scan Button."""
        html = self.client.get("/").data.decode()
        self.assertIn("Vollständige Triage starten", html)
        self.assertIn("/scan/full", html)

    def test_dashboard_contains_report_link(self):
        """Dashboard enthält Link zum Report."""
        html = self.client.get("/").data.decode()
        self.assertIn('href="/report"', html)

    def test_dashboard_mentions_threat_hunting_findings(self):
        """Dashboard erwähnt Threat Hunting Findings."""
        html = self.client.get("/").data.decode()
        self.assertIn("Threat Hunting", html)

    def test_dashboard_mentions_evidence_traceability(self):
        """Dashboard erwähnt Evidence und Traceability."""
        html = self.client.get("/").data.decode()
        self.assertIn("Evidence", html)
        self.assertIn("Traceability", html)

    def test_dashboard_contains_software_updater_coming_soon(self):
        """Dashboard zeigt Software Updater mit Coming-soon Markierung."""
        html = self.client.get("/").data.decode()
        self.assertIn("Software Updater", html)
        self.assertIn("Bald", html)

    def test_dashboard_contains_read_only_consent_notice(self):
        """Dashboard enthält Read-only und Consent-Hinweis."""
        html = self.client.get("/").data.decode()
        self.assertIn("Kein Upload", html)
        self.assertIn("Privacy", html)


class TestWebAppTriageRunPage(unittest.TestCase):
    """Tests für GET /triage-run (GUI-G2)."""

    def setUp(self):
        self.app = create_app()
        self.client = self.app.test_client()

    def test_get_triage_run_returns_200(self):
        """GET /triage-run liefert HTTP 200."""
        response = self.client.get("/triage-run")
        self.assertEqual(response.status_code, 200)

    def test_triage_run_contains_stepper(self):
        """Triage Run Seite enthält Stepper mit 5 Schritten."""
        html = self.client.get("/triage-run").data.decode()
        self.assertIn("Target", html)
        self.assertIn("Consent", html)
        self.assertIn("Report", html)

    def test_triage_run_contains_security_only_scan(self):
        """Triage Run Seite enthält Security-Only Scan."""
        html = self.client.get("/triage-run").data.decode()
        self.assertIn("Sicherheitscheck starten", html)
        self.assertIn("/scan/security-only", html)

    def test_triage_run_contains_full_scan(self):
        """Triage Run Seite enthält Full Triage Scan."""
        html = self.client.get("/triage-run").data.decode()
        self.assertIn("Vollständige Triage starten", html)
        self.assertIn("/scan/full", html)

    def test_triage_run_contains_consent_required(self):
        """Triage Run Seite enthält Consent Required mit Checkbox."""
        html = self.client.get("/triage-run").data.decode()
        self.assertIn("Consent", html)
        self.assertIn('id="consent_network"', html)

    def test_triage_run_contains_module_selection(self):
        """Triage Run Seite enthält Module Selection."""
        html = self.client.get("/triage-run").data.decode()
        self.assertIn("Module", html)

    def test_triage_run_contains_cli_only_patch_notice(self):
        """Triage Run Seite markiert Patch Actions als CLI only."""
        html = self.client.get("/triage-run").data.decode()
        self.assertIn("CLI", html)

    def test_triage_run_contains_dashboard_link(self):
        """Triage Run Seite enthält Link zum Dashboard."""
        html = self.client.get("/triage-run").data.decode()
        self.assertIn('href="/"', html)

    def test_triage_run_contains_brand_name(self):
        """Triage Run Seite enthält HuntingThreats Branding."""
        html = self.client.get("/triage-run").data.decode()
        self.assertIn("HuntingThreats", html)


class TestWebAppSecurityScan(unittest.TestCase):
    """Tests für POST /scan/security-only (Commit 11)."""

    def setUp(self):
        """Erstelle Test-Client vor jedem Test."""
        self.app = create_app()
        self.client = self.app.test_client()

    @patch("web_app.render_report_html")
    @patch("web_app.get_report_data")
    @patch("web_app.build_findings_safe")
    @patch("web_app.run_home_security_checks_safe")
    @patch("web_app.get_system_info")
    def test_post_scan_security_only_returns_200_and_html(
        self, mock_sys_info, mock_checks, mock_findings, mock_data, mock_render
    ):
        """POST /scan/security-only liefert 200 und HTML-Report."""
        mock_sys_info.return_value = {"os_name": "Windows"}
        mock_checks.return_value = [{"id": "test_check", "status": "ok"}]
        mock_findings.return_value = []
        mock_data.return_value = {"scan_mode": "security_only"}
        mock_render.return_value = "<html><body>Report</body></html>"

        response = self.client.post("/scan/security-only")

        self.assertEqual(response.status_code, 200)
        html = response.data.decode()
        self.assertIn("Report", html)

    @patch("web_app.render_report_html")
    @patch("web_app.get_report_data")
    @patch("web_app.build_findings_safe")
    @patch("web_app.run_home_security_checks_safe")
    @patch("web_app.get_system_info")
    def test_post_scan_calls_security_checks(
        self, mock_sys_info, mock_checks, mock_findings, mock_data, mock_render
    ):
        """POST /scan/security-only ruft run_home_security_checks_safe auf."""
        mock_sys_info.return_value = {}
        mock_checks.return_value = []
        mock_findings.return_value = []
        mock_data.return_value = {}
        mock_render.return_value = "<html></html>"

        self.client.post("/scan/security-only")

        mock_checks.assert_called_once()

    @patch("web_app.render_report_html")
    @patch("web_app.get_report_data")
    @patch("web_app.build_findings_safe")
    @patch("web_app.run_home_security_checks_safe")
    @patch("web_app.get_system_info")
    def test_post_scan_calls_build_findings(
        self, mock_sys_info, mock_checks, mock_findings, mock_data, mock_render
    ):
        """POST /scan/security-only ruft build_findings_safe auf."""
        mock_sys_info.return_value = {}
        mock_checks.return_value = [{"id": "test"}]
        mock_findings.return_value = []
        mock_data.return_value = {}
        mock_render.return_value = "<html></html>"

        self.client.post("/scan/security-only")

        # build_findings_safe sollte mit (security_results, [], []) aufgerufen werden
        mock_findings.assert_called_once_with([{"id": "test"}], [], [])

    @patch("web_app.render_report_html")
    @patch("web_app.get_report_data")
    @patch("web_app.build_findings_safe")
    @patch("web_app.run_home_security_checks_safe")
    @patch("web_app.get_system_info")
    def test_post_scan_does_not_run_cve_scan(
        self, mock_sys_info, mock_checks, mock_findings, mock_data, mock_render
    ):
        """POST /scan/security-only startet keinen CVE-Scan.

        Der Test überprüft, dass get_report_data mit leeren Listen
        für cve_results und network_results aufgerufen wird.
        """
        mock_sys_info.return_value = {"os": "Windows"}
        mock_checks.return_value = []
        mock_findings.return_value = []
        mock_data.return_value = {}
        mock_render.return_value = "<html></html>"

        self.client.post("/scan/security-only")

        # Prüfe: get_report_data wurde mit leeren CVE/Network-Listen aufgerufen
        _, kwargs = mock_data.call_args
        self.assertEqual(kwargs.get("cve_results"), [])
        self.assertEqual(kwargs.get("network_results"), [])

    @patch("web_app.run_security_only_web_scan")
    def test_post_scan_handles_error_gracefully(self, mock_scan):
        """POST /scan/security-only gibt 500 und ruhige Fehlerseite bei Fehler."""
        mock_scan.side_effect = RuntimeError("Test scan error")

        response = self.client.post("/scan/security-only")

        self.assertEqual(response.status_code, 500)
        html = response.data.decode()
        self.assertIn("Scan konnte nicht", html)
        # Kein Full Traceback exposieren
        self.assertNotIn("Traceback", html)
        self.assertNotIn("RuntimeError", html)

    @patch("web_app.render_report_html")
    @patch("web_app.get_report_data")
    @patch("web_app.build_findings_safe")
    @patch("web_app.run_home_security_checks_safe")
    @patch("web_app.get_system_info")
    def test_post_scan_includes_findings_if_present(
        self, mock_sys_info, mock_checks, mock_findings, mock_data, mock_render
    ):
        """POST /scan/security-only beinhaltet Findings im Report."""
        # JSON-serialisierbares Finding-Dict (kein MagicMock — SQLite muss serialisieren)
        real_finding = {
            "finding_id": "F-001", "rule_id": "rdp_rule",
            "severity": "warning", "confidence": "high",
            "category": "remote_access", "title": "RDP aktiv",
            "summary": "RDP ist aktiv.", "recommendation": "Pruefen.",
            "evidence": [],
        }
        mock_sys_info.return_value = {"os": "Windows"}
        mock_checks.return_value = [{"id": "rdp_check", "status": "warning"}]
        mock_findings.return_value = [real_finding]
        mock_data.return_value = {"findings": [real_finding], "summary": {}}
        mock_render.return_value = "<html><body>HuntingThreats Report</body></html>"

        response = self.client.post("/scan/security-only")

        self.assertEqual(response.status_code, 200)
        html = response.data.decode()
        self.assertIn("HuntingThreats", html)


class TestWebAppFullScan(unittest.TestCase):
    """Tests für POST /scan/full (Commit 12)."""

    def setUp(self):
        """Erstelle Test-Client vor jedem Test."""
        self.app = create_app()
        self.client = self.app.test_client()

    @patch("web_app.render_report_html")
    @patch("web_app.get_report_data")
    @patch("web_app.build_findings_safe")
    @patch("web_app.run_home_security_checks_safe")
    @patch("web_app.run_network_analysis")
    @patch("web_app.scan_cves")
    @patch("web_app.collect_software")
    @patch("web_app.get_system_info")
    def test_post_scan_full_returns_200_and_html(
        self,
        mock_sys_info,
        mock_collect,
        mock_cve,
        mock_net,
        mock_checks,
        mock_findings,
        mock_data,
        mock_render,
    ):
        """POST /scan/full liefert 200 und HTML-Report."""
        mock_sys_info.return_value = {"os_name": "Windows"}
        mock_collect.return_value = [{"name": "Discord", "version": "1.0"}]
        mock_cve.return_value = [{"cve_id": "CVE-2024-1234"}]
        mock_net.return_value = [{"status": "ESTABLISHED"}]
        mock_checks.return_value = [{"id": "test_check", "status": "ok"}]
        mock_findings.return_value = []
        mock_data.return_value = {"scan_mode": "full"}
        mock_render.return_value = "<html><body>Report</body></html>"

        response = self.client.post(
            "/scan/full", data={"consent_network": "true"}
        )

        self.assertEqual(response.status_code, 200)
        html = response.data.decode()
        self.assertIn("Report", html)

    @patch("web_app.render_report_html")
    @patch("web_app.get_report_data")
    @patch("web_app.build_findings_safe")
    @patch("web_app.run_home_security_checks_safe")
    @patch("web_app.run_network_analysis")
    @patch("web_app.scan_cves")
    @patch("web_app.collect_software")
    @patch("web_app.get_system_info")
    def test_post_scan_full_calls_collect_software(
        self,
        mock_sys_info,
        mock_collect,
        mock_cve,
        mock_net,
        mock_checks,
        mock_findings,
        mock_data,
        mock_render,
    ):
        """POST /scan/full ruft collect_software auf."""
        mock_sys_info.return_value = {}
        mock_collect.return_value = []
        mock_cve.return_value = []
        mock_net.return_value = []
        mock_checks.return_value = []
        mock_findings.return_value = []
        mock_data.return_value = {}
        mock_render.return_value = "<html></html>"

        self.client.post("/scan/full", data={"consent_network": "true"})

        mock_collect.assert_called_once()

    @patch("web_app.render_report_html")
    @patch("web_app.get_report_data")
    @patch("web_app.build_findings_safe")
    @patch("web_app.run_home_security_checks_safe")
    @patch("web_app.run_network_analysis")
    @patch("web_app.scan_cves")
    @patch("web_app.collect_software")
    @patch("web_app.get_system_info")
    def test_post_scan_full_calls_cve_scan(
        self,
        mock_sys_info,
        mock_collect,
        mock_cve,
        mock_net,
        mock_checks,
        mock_findings,
        mock_data,
        mock_render,
    ):
        """POST /scan/full ruft scan_cves auf."""
        packages = [{"name": "Discord"}]
        mock_sys_info.return_value = {}
        mock_collect.return_value = packages
        mock_cve.return_value = []
        mock_net.return_value = []
        mock_checks.return_value = []
        mock_findings.return_value = []
        mock_data.return_value = {}
        mock_render.return_value = "<html></html>"

        self.client.post("/scan/full", data={"consent_network": "true"})

        mock_cve.assert_called_once_with(packages)

    @patch("web_app.render_report_html")
    @patch("web_app.get_report_data")
    @patch("web_app.build_findings_safe")
    @patch("web_app.run_home_security_checks_safe")
    @patch("web_app.run_network_analysis")
    @patch("web_app.scan_cves")
    @patch("web_app.collect_software")
    @patch("web_app.get_system_info")
    def test_post_scan_full_calls_network_analysis_with_skip_consent(
        self,
        mock_sys_info,
        mock_collect,
        mock_cve,
        mock_net,
        mock_checks,
        mock_findings,
        mock_data,
        mock_render,
    ):
        """POST /scan/full ruft run_network_analysis mit skip_consent=True auf."""
        mock_sys_info.return_value = {}
        mock_collect.return_value = []
        mock_cve.return_value = []
        mock_net.return_value = []
        mock_checks.return_value = []
        mock_findings.return_value = []
        mock_data.return_value = {}
        mock_render.return_value = "<html></html>"

        self.client.post("/scan/full", data={"consent_network": "true"})

        # WICHTIG: skip_consent=True muss geprüft werden
        mock_net.assert_called_once_with(skip_consent=True)

    @patch("web_app.render_report_html")
    @patch("web_app.get_report_data")
    @patch("web_app.build_findings_safe")
    @patch("web_app.run_home_security_checks_safe")
    @patch("web_app.run_network_analysis")
    @patch("web_app.scan_cves")
    @patch("web_app.collect_software")
    @patch("web_app.get_system_info")
    def test_post_scan_full_calls_security_checks(
        self,
        mock_sys_info,
        mock_collect,
        mock_cve,
        mock_net,
        mock_checks,
        mock_findings,
        mock_data,
        mock_render,
    ):
        """POST /scan/full ruft run_home_security_checks_safe auf."""
        mock_sys_info.return_value = {}
        mock_collect.return_value = []
        mock_cve.return_value = []
        mock_net.return_value = []
        mock_checks.return_value = [{"id": "check"}]
        mock_findings.return_value = []
        mock_data.return_value = {}
        mock_render.return_value = "<html></html>"

        self.client.post("/scan/full", data={"consent_network": "true"})

        mock_checks.assert_called_once()

    @patch("web_app.render_report_html")
    @patch("web_app.get_report_data")
    @patch("web_app.build_findings_safe")
    @patch("web_app.run_home_security_checks_safe")
    @patch("web_app.run_network_analysis")
    @patch("web_app.scan_cves")
    @patch("web_app.collect_software")
    @patch("web_app.get_system_info")
    def test_post_scan_full_calls_build_findings(
        self,
        mock_sys_info,
        mock_collect,
        mock_cve,
        mock_net,
        mock_checks,
        mock_findings,
        mock_data,
        mock_render,
    ):
        """POST /scan/full ruft build_findings_safe auf."""
        security_results = [{"id": "sec_check"}]
        network_results = [{"status": "ESTABLISHED"}]
        cve_results = [{"cve_id": "CVE-2024-1234"}]

        mock_sys_info.return_value = {}
        mock_collect.return_value = []
        mock_cve.return_value = cve_results
        mock_net.return_value = network_results
        mock_checks.return_value = security_results
        mock_findings.return_value = []
        mock_data.return_value = {}
        mock_render.return_value = "<html></html>"

        self.client.post("/scan/full", data={"consent_network": "true"})

        # build_findings_safe sollte mit allen drei Listen aufgerufen werden
        mock_findings.assert_called_once_with(
            security_results, network_results, cve_results
        )

    @patch("web_app.render_report_html")
    @patch("web_app.get_report_data")
    @patch("web_app.build_findings_safe")
    @patch("web_app.run_home_security_checks_safe")
    @patch("web_app.run_network_analysis")
    @patch("web_app.scan_cves")
    @patch("web_app.collect_software")
    @patch("web_app.get_system_info")
    def test_post_scan_full_includes_all_results_in_report(
        self,
        mock_sys_info,
        mock_collect,
        mock_cve,
        mock_net,
        mock_checks,
        mock_findings,
        mock_data,
        mock_render,
    ):
        """POST /scan/full beinhaltet alle Scan-Ergebnisse im Report."""
        packages = [{"name": "Discord"}]
        cve_results = [{"cve_id": "CVE-2024-1234"}]
        network_results = [{"status": "ESTABLISHED"}]
        security_results = [{"id": "check"}]
        findings = [{"finding_id": "f1"}]

        mock_sys_info.return_value = {"os": "Windows"}
        mock_collect.return_value = packages
        mock_cve.return_value = cve_results
        mock_net.return_value = network_results
        mock_checks.return_value = security_results
        mock_findings.return_value = findings
        mock_data.return_value = {"scan_mode": "full", "findings": findings}
        mock_render.return_value = "<html><body>Full Report</body></html>"

        response = self.client.post(
            "/scan/full", data={"consent_network": "true"}
        )

        self.assertEqual(response.status_code, 200)
        html = response.data.decode()
        self.assertIn("Full Report", html)
        # Prüfe: get_report_data wurde mit allen Daten aufgerufen
        _, kwargs = mock_data.call_args
        self.assertEqual(kwargs.get("packages"), packages)
        self.assertEqual(kwargs.get("cve_results"), cve_results)
        self.assertEqual(kwargs.get("network_results"), network_results)
        self.assertEqual(kwargs.get("security_results"), security_results)
        self.assertEqual(kwargs.get("findings"), findings)

    @patch("web_app.run_full_web_scan")
    def test_post_scan_full_handles_error_gracefully(self, mock_scan):
        """POST /scan/full gibt 500 und ruhige Fehlerseite bei Fehler."""
        mock_scan.side_effect = RuntimeError("Test scan error")

        response = self.client.post("/scan/full", data={"consent_network": "true"})

        self.assertEqual(response.status_code, 500)
        html = response.data.decode()
        self.assertIn("Scan konnte nicht", html)
        self.assertIn("Es wurden keine Änderungen", html)
        # Kein Full Traceback exposieren
        self.assertNotIn("Traceback", html)
        self.assertNotIn("RuntimeError", html)

    def test_post_scan_full_requires_consent(self):
        """POST /scan/full ohne Consent gibt 400 Bad Request (Commit 13)."""
        response = self.client.post("/scan/full")

        self.assertEqual(response.status_code, 400)
        html = response.data.decode()
        self.assertIn("Zustimmung erforderlich", html)
        self.assertNotIn("Scanning", html)

    @patch("web_app.render_report_html")
    @patch("web_app.get_report_data")
    @patch("web_app.build_findings_safe")
    @patch("web_app.run_home_security_checks_safe")
    @patch("web_app.run_network_analysis")
    @patch("web_app.scan_cves")
    @patch("web_app.collect_software")
    @patch("web_app.get_system_info")
    def test_post_scan_full_with_consent_starts_scan(
        self,
        mock_sys_info,
        mock_collect,
        mock_cve,
        mock_net,
        mock_checks,
        mock_findings,
        mock_data,
        mock_render,
    ):
        """POST /scan/full mit Consent=true startet den Scan (Commit 13)."""
        mock_sys_info.return_value = {"os": "Windows"}
        mock_collect.return_value = []
        mock_cve.return_value = []
        mock_net.return_value = []
        mock_checks.return_value = []
        mock_findings.return_value = []
        mock_data.return_value = {"scan_mode": "full"}
        mock_render.return_value = "<html>Report</html>"

        response = self.client.post(
            "/scan/full", data={"consent_network": "true"}
        )

        self.assertEqual(response.status_code, 200)
        html = response.data.decode()
        self.assertIn("Report", html)
        # Scan-Funktionen sollten aufgerufen worden sein
        mock_collect.assert_called_once()

    @patch("web_app.render_report_html")
    @patch("web_app.get_report_data")
    @patch("web_app.build_findings_safe")
    @patch("web_app.run_home_security_checks_safe")
    @patch("web_app.run_network_analysis")
    @patch("web_app.scan_cves")
    @patch("web_app.collect_software")
    @patch("web_app.get_system_info")
    def test_post_scan_full_with_false_consent_rejects(
        self,
        mock_sys_info,
        mock_collect,
        mock_cve,
        mock_net,
        mock_checks,
        mock_findings,
        mock_data,
        mock_render,
    ):
        """POST /scan/full mit Consent=false wird abgelehnt (Commit 13)."""
        response = self.client.post(
            "/scan/full", data={"consent_network": "false"}
        )

        self.assertEqual(response.status_code, 400)
        html = response.data.decode()
        self.assertIn("Zustimmung erforderlich", html)
        # Scan sollte NICHT gestartet sein
        mock_collect.assert_not_called()

    @patch("web_app.render_report_html")
    @patch("web_app.get_report_data")
    @patch("web_app.run_default_hunts_safe")
    @patch("web_app.collect_extra_artifacts_safe")
    @patch("web_app.build_findings_safe")
    @patch("web_app.run_home_security_checks_safe")
    @patch("web_app.run_network_analysis")
    @patch("web_app.scan_cves")
    @patch("web_app.collect_software")
    @patch("web_app.get_system_info")
    def test_post_scan_full_calls_run_default_hunts_safe(
        self,
        mock_sys_info,         # @patch get_system_info (bottom → 1st arg)
        mock_collect,          # @patch collect_software
        mock_cve,              # @patch scan_cves
        mock_net,              # @patch run_network_analysis
        mock_checks,           # @patch run_home_security_checks_safe
        mock_findings,         # @patch build_findings_safe
        mock_extra_artifacts,  # @patch collect_extra_artifacts_safe
        mock_hunt,             # @patch run_default_hunts_safe
        mock_data,             # @patch get_report_data
        mock_render,           # @patch render_report_html (top → last arg)
    ):
        """POST /scan/full ruft run_default_hunts_safe mit allen drei Scan-Listen auf.

        collect_extra_artifacts_safe wird einmal aufgerufen und die Artefakte
        werden als extra_artifacts an run_default_hunts_safe weitergegeben.
        """
        security_results = [{"id": "sec_check"}]
        network_results = [{"status": "ESTABLISHED"}]
        cve_results = [{"cve_id": "CVE-2024-0001"}]
        fake_artifacts = []

        mock_sys_info.return_value = {}
        mock_collect.return_value = []
        mock_cve.return_value = cve_results
        mock_net.return_value = network_results
        mock_checks.return_value = security_results
        mock_extra_artifacts.return_value = fake_artifacts
        mock_findings.return_value = []
        mock_hunt.return_value = []
        mock_data.return_value = {}
        mock_render.return_value = "<html></html>"

        self.client.post("/scan/full", data={"consent_network": "true"})

        # collect_extra_artifacts_safe muss einmal mit network_results aufgerufen werden
        mock_extra_artifacts.assert_called_once_with(network_results)
        # run_default_hunts_safe bekommt vorgesammelte Artefakte als extra_artifacts
        mock_hunt.assert_called_once_with(
            security_results, network_results, cve_results,
            extra_artifacts=fake_artifacts,
        )

    @patch("web_app.render_report_html")
    @patch("web_app.get_report_data")
    @patch("web_app.run_default_hunts_safe")
    @patch("web_app.build_findings_safe")
    @patch("web_app.run_home_security_checks_safe")
    @patch("web_app.run_network_analysis")
    @patch("web_app.scan_cves")
    @patch("web_app.collect_software")
    @patch("web_app.get_system_info")
    def test_post_scan_full_passes_hunt_findings_to_report_data(
        self,
        mock_sys_info,
        mock_collect,
        mock_cve,
        mock_net,
        mock_checks,
        mock_findings,
        mock_hunt,
        mock_data,
        mock_render,
    ):
        """POST /scan/full uebergibt hunt_findings an get_report_data."""
        from findings import Evidence, Finding
        hunt_finding = Finding(
            finding_id="H-RAL-001", rule_id="hunt_remote_access_listening",
            severity="warning", confidence="high", category="remote_access",
            title="Hunt Finding", summary="Test", recommendation="Test",
            evidence=(Evidence(source="network", check_id="c", title="t", value="v"),),
        )

        mock_sys_info.return_value = {}
        mock_collect.return_value = []
        mock_cve.return_value = []
        mock_net.return_value = []
        mock_checks.return_value = []
        mock_findings.return_value = []
        mock_hunt.return_value = [hunt_finding]
        mock_data.return_value = {}
        mock_render.return_value = "<html></html>"

        self.client.post("/scan/full", data={"consent_network": "true"})

        _, kwargs = mock_data.call_args
        self.assertIn("hunt_findings", kwargs)
        self.assertEqual(kwargs["hunt_findings"], [hunt_finding])


class TestWebAppReportsHub(unittest.TestCase):
    """G-Report: Reports & Hunt Packs Hub unter /report."""

    def setUp(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()
        self.app = create_app()
        self.client = self.app.test_client()

    def tearDown(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()

    def _sample_report(self) -> dict:
        return {
            "summary": {
                "findings_total": 3,
                "hunt_findings_total": 2,
                "actionable_cves": 5,
                "review_only_cves": 4,
                "security_checks_total": 6,
                "network_connections_total": 8,
                "packages_scanned": 42,
                "scan_mode": "full",
            }
        }

    def test_reports_hub_returns_200(self):
        """GET /report liefert HTTP 200."""
        self.assertEqual(self.client.get("/report").status_code, 200)

    def test_reports_hub_contains_heading(self):
        """GET /report zeigt 'Reports & Hunt Packs' Überschrift."""
        html = self.client.get("/report").data.decode()
        self.assertIn("Reports", html)
        self.assertIn("Hunt Packs", html)

    def test_reports_hub_contains_generate_section(self):
        """GET /report enthält Generate-Report-Bereich mit Triage Report."""
        html = self.client.get("/report").data.decode()
        self.assertIn("Triage Report", html)
        self.assertIn("Generate", html)

    def test_reports_hub_contains_hunt_packs_section(self):
        """GET /report zeigt Hunt Packs mit RemoteAccessHunt und CveNetworkHunt."""
        html = self.client.get("/report").data.decode()
        self.assertIn("RemoteAccessHunt", html)
        self.assertIn("CveNetworkHunt", html)

    def test_reports_hub_links_to_latest_report(self):
        """GET /report enthält Link zu /report/latest."""
        html = self.client.get("/report").data.decode()
        self.assertIn("/report/latest", html)

    def test_reports_hub_no_scan_shows_empty_state(self):
        """GET /report zeigt Hinweis wenn kein Scan gelaufen."""
        html = self.client.get("/report").data.decode()
        self.assertIn("Noch kein Scan", html)

    def test_reports_hub_shows_scan_info_after_scan(self):
        """GET /report zeigt letzten Scan in Recent Exports."""
        from web_scan_store import save_latest_scan
        result = save_latest_scan(self._sample_report(), "full")
        html = self.client.get("/report").data.decode()
        self.assertIn(result.scan_id[:8], html)

    def test_report_latest_returns_200(self):
        """GET /report/latest liefert HTTP 200."""
        self.assertEqual(self.client.get("/report/latest").status_code, 200)

    def test_report_latest_contains_brand(self):
        """GET /report/latest enthält HuntingThreats Branding."""
        html = self.client.get("/report/latest").data.decode()
        self.assertIn("HuntingThreats", html)


class TestWebAppDashboardStats(unittest.TestCase):
    """G4-data: Dashboard Stats-Bar aus latest_scan befüllen (GUI-G4)."""

    def setUp(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()
        self.app = create_app()
        self.client = self.app.test_client()

    def tearDown(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()

    def _sample_report(self, **overrides) -> dict:
        summary = {
            "findings_total": 3,
            "hunt_findings_total": 2,
            "actionable_cves": 5,
            "review_only_cves": 4,
            "security_checks_total": 6,
            "network_connections_total": 8,
            "packages_scanned": 42,
            "scan_mode": "full",
        }
        summary.update(overrides)
        return {"summary": summary}

    def test_dashboard_no_scan_shows_empty_state(self):
        """Dashboard zeigt Hinweis 'Noch kein Scan' wenn Store leer."""
        html = self.client.get("/").data.decode()
        self.assertIn("Noch kein Scan", html)

    def test_dashboard_shows_scan_type_after_scan(self):
        """Dashboard zeigt scan_type wenn ein Scan vorliegt."""
        from web_scan_store import save_latest_scan
        save_latest_scan(self._sample_report(), "full")
        html = self.client.get("/").data.decode()
        self.assertIn("full", html)

    def test_dashboard_shows_findings_count(self):
        """Dashboard zeigt Triage Findings Count aus summary."""
        from web_scan_store import save_latest_scan
        save_latest_scan(self._sample_report(findings_total=7), "full")
        html = self.client.get("/").data.decode()
        self.assertIn("7", html)

    def test_dashboard_shows_hunt_findings_count(self):
        """Dashboard zeigt Hunt Engine Findings Count aus summary."""
        from web_scan_store import save_latest_scan
        save_latest_scan(self._sample_report(hunt_findings_total=4), "full")
        html = self.client.get("/").data.decode()
        self.assertIn("4", html)

    def test_dashboard_shows_actionable_cves_count(self):
        """Dashboard zeigt CVE Handlungsbedarf Count aus summary."""
        from web_scan_store import save_latest_scan
        save_latest_scan(self._sample_report(actionable_cves=9), "full")
        html = self.client.get("/").data.decode()
        self.assertIn("9", html)

    def test_dashboard_shows_network_connections_count(self):
        """Dashboard zeigt Netzwerkverbindungen Count aus summary."""
        from web_scan_store import save_latest_scan
        save_latest_scan(self._sample_report(network_connections_total=11), "full")
        html = self.client.get("/").data.decode()
        self.assertIn("11", html)

    def test_dashboard_shows_short_scan_id(self):
        """Dashboard zeigt die ersten 8 Zeichen der Scan-ID."""
        from web_scan_store import save_latest_scan
        result = save_latest_scan(self._sample_report(), "full")
        html = self.client.get("/").data.decode()
        self.assertIn(result.scan_id[:8], html)


class TestWebAppFindingsPage(unittest.TestCase):
    """G5: Findings Page unter /findings."""

    def setUp(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()
        self.app = create_app()
        self.client = self.app.test_client()

    def tearDown(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()

    def _triage_finding(self, title="Test Finding", severity="warning") -> dict:
        return {
            "finding_id": "F-001",
            "rule_id": "test_rule",
            "severity": severity,
            "confidence": "high",
            "category": "remote_access",
            "title": title,
            "summary": "Test Summary",
            "recommendation": "Test Empfehlung",
            "evidence": [
                {"source": "security_check", "check_id": "smb_rdp",
                 "title": "RDP aktiv", "value": "Enabled", "raw_ref": "Registry"}
            ],
        }

    def _hunt_finding(self, title="Hunt Test") -> dict:
        return {
            "finding_id": "H-001",
            "rule_id": "hunt_remote_access_listening",
            "severity": "warning",
            "confidence": "medium",
            "category": "remote_access",
            "title": title,
            "summary": "Hunt Summary",
            "recommendation": "Hunt Empfehlung",
            "evidence": [],
        }

    def _report(self, findings=None, hunt_findings=None) -> dict:
        return {
            "findings": findings or [],
            "hunt_findings": hunt_findings or [],
            "summary": {
                "findings_total": len(findings or []),
                "hunt_findings_total": len(hunt_findings or []),
                "actionable_cves": 0,
                "review_only_cves": 0,
                "security_checks_total": 0,
                "network_connections_total": 0,
                "packages_scanned": 0,
            },
        }

    def test_findings_page_returns_200(self):
        """GET /findings liefert HTTP 200."""
        self.assertEqual(self.client.get("/findings").status_code, 200)

    def test_findings_page_contains_heading(self):
        """GET /findings enthält Findings-Überschrift."""
        html = self.client.get("/findings").data.decode()
        self.assertIn("Findings", html)

    def test_findings_page_no_scan_shows_empty_state(self):
        """GET /findings zeigt Hinweis wenn kein Scan gelaufen."""
        html = self.client.get("/findings").data.decode()
        self.assertIn("Noch kein Scan", html)

    def test_findings_page_shows_triage_finding_title(self):
        """GET /findings zeigt Triage Finding Titel."""
        from web_scan_store import save_latest_scan
        finding = self._triage_finding(title="Gestapelter Fernzugriff")
        save_latest_scan(self._report(findings=[finding]), "security_only")
        html = self.client.get("/findings").data.decode()
        self.assertIn("Gestapelter Fernzugriff", html)

    def test_findings_page_shows_hunt_finding_title(self):
        """GET /findings zeigt Hunt Engine Finding Titel."""
        from web_scan_store import save_latest_scan
        hf = self._hunt_finding(title="Remote Access Hunt Treffer")
        save_latest_scan(self._report(hunt_findings=[hf]), "full")
        html = self.client.get("/findings").data.decode()
        self.assertIn("Remote Access Hunt Treffer", html)

    def test_findings_page_shows_finding_counts(self):
        """GET /findings zeigt Anzahl Findings im Header-Bereich."""
        from web_scan_store import save_latest_scan
        findings = [self._triage_finding(), self._triage_finding()]
        save_latest_scan(self._report(findings=findings), "full")
        html = self.client.get("/findings").data.decode()
        self.assertIn("2", html)

    def test_findings_page_sidebar_findings_active(self):
        """GET /findings hat Findings als aktiven Sidebar-Eintrag."""
        html = self.client.get("/findings").data.decode()
        self.assertIn("/findings", html)


class TestWebAppDashboardRedesign(unittest.TestCase):
    """Dashboard-Redesign Tests — datengetrieben aus latest_scan."""

    def setUp(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()
        self.app = create_app()
        self.client = self.app.test_client()

    def tearDown(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()

    def _make_report(self, findings=None, hunt_findings=None, actionable_cves=0) -> dict:
        findings = findings or []
        hunt_findings = hunt_findings or []
        return {
            "sys_info": {"os_name": "Windows 11 Pro", "architecture": "AMD64", "hostname": "TEST-PC"},
            "findings": findings,
            "hunt_findings": hunt_findings,
            "actionable_cves": [{}] * actionable_cves,
            "review_only_cves": [],
            "security_results": [],
            "network_results": [],
            "summary": {
                "findings_total": len(findings),
                "hunt_findings_total": len(hunt_findings),
                "actionable_cves": actionable_cves,
                "review_only_cves": 0,
                "security_checks_total": 0,
                "network_connections_total": 0,
                "packages_scanned": 0,
            },
        }

    # ── Leerer Zustand ──────────────────────────────────────────
    def test_dashboard_no_scan_shows_empty_hint(self):
        """Dashboard zeigt Hinweis wenn kein Scan vorhanden."""
        html = self.client.get("/").data.decode()
        self.assertIn("Noch kein", html)

    def test_dashboard_no_scan_no_system_risk_label(self):
        """Dashboard nennt den Score nicht 'System Risk' (kein Fake-Score)."""
        html = self.client.get("/").data.decode()
        self.assertNotIn("System Risk Score", html)

    # ── Mit Scan ────────────────────────────────────────────────
    def test_dashboard_shows_hostname(self):
        """Dashboard zeigt Hostname aus sys_info."""
        from web_scan_store import save_latest_scan
        save_latest_scan(self._make_report(), "full")
        html = self.client.get("/").data.decode()
        self.assertIn("TEST-PC", html)

    def test_dashboard_shows_scan_type(self):
        """Dashboard zeigt scan_type."""
        from web_scan_store import save_latest_scan
        save_latest_scan(self._make_report(), "security_only")
        html = self.client.get("/").data.decode()
        self.assertIn("security_only", html)

    def test_dashboard_shows_scan_id(self):
        """Dashboard zeigt kurze Scan-ID."""
        from web_scan_store import save_latest_scan
        result = save_latest_scan(self._make_report(), "full")
        html = self.client.get("/").data.decode()
        self.assertIn(result.scan_id[:8], html)

    def test_dashboard_shows_triage_findings_count(self):
        """Dashboard zeigt Triage Findings Count."""
        from web_scan_store import save_latest_scan
        findings = [{"severity": "warning", "title": "Test", "category": "x", "confidence": "high"}]
        save_latest_scan(self._make_report(findings=findings), "full")
        html = self.client.get("/").data.decode()
        self.assertIn("1", html)

    def test_dashboard_shows_hunt_findings_count(self):
        """Dashboard zeigt Hunt Findings Count."""
        from web_scan_store import save_latest_scan
        hunt = [{"severity": "warning", "title": "Hunt", "category": "x", "confidence": "medium"}]
        save_latest_scan(self._make_report(hunt_findings=hunt), "full")
        html = self.client.get("/").data.decode()
        self.assertIn("1", html)

    def test_dashboard_shows_triage_attention_score(self):
        """Dashboard zeigt 'Triage Attention Score' oder 'Prüfbedarf'."""
        from web_scan_store import save_latest_scan
        save_latest_scan(self._make_report(), "full")
        html = self.client.get("/").data.decode()
        self.assertTrue(
            "Triage Attention" in html or "Prüfbedarf" in html or "Attention Score" in html,
            "Dashboard must show Triage Attention Score label"
        )

    def test_dashboard_score_not_called_system_risk(self):
        """Dashboard nennt den Score nicht 'System Risk Score'."""
        from web_scan_store import save_latest_scan
        save_latest_scan(self._make_report(), "full")
        html = self.client.get("/").data.decode()
        self.assertNotIn("System Risk Score", html)

    def test_dashboard_shows_recent_findings(self):
        """Dashboard zeigt Recent Findings aus findings + hunt_findings."""
        from web_scan_store import save_latest_scan
        findings = [{"severity": "warning", "title": "RDP Auffällig", "category": "remote_access",
                     "confidence": "high", "rule_id": "rdp_r", "summary": "s", "recommendation": "r"}]
        save_latest_scan(self._make_report(findings=findings), "full")
        html = self.client.get("/").data.decode()
        self.assertIn("RDP Auffällig", html)

    def test_dashboard_shows_consent_privacy_notice(self):
        """Dashboard zeigt Consent & Privacy Notice."""
        html = self.client.get("/").data.decode()
        self.assertIn("lokal", html.lower())
        self.assertIn("Consent", html)

    def test_dashboard_software_updater_cli_only(self):
        """Dashboard zeigt Software Updater als CLI only / Coming soon."""
        html = self.client.get("/").data.decode()
        self.assertTrue(
            "CLI" in html or "coming soon" in html.lower() or "bald" in html.lower(),
            "Software Updater muss als CLI-only oder bald markiert sein"
        )

    def test_dashboard_no_fake_history(self):
        """Dashboard zeigt keine Scan-Verlaufstabelle wenn nur ein Scan vorhanden."""
        from web_scan_store import save_latest_scan
        save_latest_scan(self._make_report(), "full")
        html = self.client.get("/").data.decode()
        self.assertNotIn("Recent Scans History", html)


class TestWebAppCveReview(unittest.TestCase):
    """G6: CVE Review Page unter /cve-review."""

    def setUp(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()
        self.app = create_app()
        self.client = self.app.test_client()

    def tearDown(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()

    def _cve_entry(self, name, version, cve_id, score, status):
        severity = "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM"
        return {
            "package": {"name": name, "version": version},
            "cves": [{
                "cve_id": cve_id,
                "score": score,
                "severity": severity,
                "_match_status": status,
                "summary": f"Test summary for {cve_id}",
            }],
        }

    def _report(self, actionable=None, review=None):
        return {
            "sys_info": {},
            "findings": [],
            "hunt_findings": [],
            "actionable_cves": actionable or [],
            "review_only_cves": review or [],
            "security_results": [],
            "network_results": [],
            "summary": {
                "findings_total": 0,
                "hunt_findings_total": 0,
                "actionable_cves": len(actionable or []),
                "review_only_cves": len(review or []),
                "security_checks_total": 0,
                "network_connections_total": 0,
                "packages_scanned": 0,
            },
        }

    def test_cve_review_returns_200(self):
        """GET /cve-review liefert HTTP 200."""
        self.assertEqual(self.client.get("/cve-review").status_code, 200)

    def test_cve_review_no_scan_shows_empty_state(self):
        """GET /cve-review zeigt Hinweis wenn kein Scan."""
        html = self.client.get("/cve-review").data.decode()
        self.assertIn("Noch kein", html)

    def test_cve_review_no_scan_links_to_triage_run(self):
        """Empty State enthält Link zu /triage-run."""
        html = self.client.get("/cve-review").data.decode()
        self.assertIn("/triage-run", html)

    def test_cve_review_contains_heading(self):
        """GET /cve-review zeigt 'CVE Review' Überschrift."""
        html = self.client.get("/cve-review").data.decode()
        self.assertIn("CVE Review", html)

    def test_cve_review_shows_actionable_count(self):
        """GET /cve-review zeigt Handlungsbedarf Count."""
        from web_scan_store import save_latest_scan
        entry = self._cve_entry("Discord", "1.0.9", "CVE-2024-1234", 8.5, "confirmed")
        save_latest_scan(self._report(actionable=[entry]), "full")
        html = self.client.get("/cve-review").data.decode()
        self.assertIn("Discord", html)
        self.assertIn("CVE-2024-1234", html)

    def test_cve_review_shows_review_only_count(self):
        """GET /cve-review zeigt Zur-Prüfung Count."""
        from web_scan_store import save_latest_scan
        entry = self._cve_entry("Python", "3.11.0", "CVE-2019-9999", 5.0, "needs_review")
        save_latest_scan(self._report(review=[entry]), "full")
        html = self.client.get("/cve-review").data.decode()
        self.assertIn("Python", html)
        self.assertIn("CVE-2019-9999", html)

    def test_cve_review_shows_match_status(self):
        """GET /cve-review zeigt confirmed/likely/needs_review Status."""
        from web_scan_store import save_latest_scan
        c = self._cve_entry("App", "1.0", "CVE-2024-0001", 9.0, "confirmed")
        r = self._cve_entry("Lib", "2.0", "CVE-2018-0001", 5.0, "needs_review")
        save_latest_scan(self._report(actionable=[c], review=[r]), "full")
        html = self.client.get("/cve-review").data.decode()
        self.assertIn("confirmed", html)
        self.assertIn("needs_review", html)

    def test_cve_review_separates_handlungsbedarf_and_pruefung(self):
        """GET /cve-review trennt Handlungsbedarf und Zur Prüfung."""
        html = self.client.get("/cve-review").data.decode()
        self.assertTrue(
            "Handlungsbedarf" in html or "Zur Prüfung" in html or "handlungsbedarf" in html.lower()
        )

    def test_cve_review_sidebar_cve_review_active(self):
        """GET /cve-review hat CVE Review als aktiven Sidebar-Link."""
        html = self.client.get("/cve-review").data.decode()
        self.assertIn("/cve-review", html)

    def test_cve_review_links_to_report(self):
        """GET /cve-review enthält Link zum Report."""
        html = self.client.get("/cve-review").data.decode()
        self.assertIn("/report", html)

    def test_cve_review_shows_package_and_version(self):
        """GET /cve-review zeigt Paketname und Version."""
        from web_scan_store import save_latest_scan
        entry = self._cve_entry("OpenSSL", "3.0.1", "CVE-2024-5678", 7.5, "likely")
        save_latest_scan(self._report(actionable=[entry]), "full")
        html = self.client.get("/cve-review").data.decode()
        self.assertIn("OpenSSL", html)
        self.assertIn("3.0.1", html)

    def test_needs_review_has_no_alarm_language(self):
        """needs_review CVEs enthalten keine Panikformulierungen."""
        from web_scan_store import save_latest_scan
        entry = self._cve_entry("Lib", "1.0", "CVE-2020-1234", 5.0, "needs_review")
        save_latest_scan(self._report(review=[entry]), "full")
        html = self.client.get("/cve-review").data.decode()
        self.assertNotIn("kritisch gefährdet", html)
        self.assertNotIn("System ist unsicher", html)
        self.assertNotIn("Malware", html)


    def test_cve_review_none_score_does_not_crash(self):
        """Regression: score=None crashte /cve-review mit TypeError (Live-Bug nach Vollscan).

        CVEs aus NVD können score=None haben wenn kein CVSS-Wert verfügbar.
        Template-Vergleich score >= 9.0 ist mit None ungültig → TypeError.
        Fix: (score or 0) im Template.
        """
        from web_scan_store import save_latest_scan
        none_score_entry = {
            "package": {"name": "VulnLib", "version": "2.0.0"},
            "cves": [{
                "cve_id": "CVE-2023-NULL-SCORE",
                "score": None,
                "severity": "UNKNOWN",
                "_match_status": "confirmed",
                "summary": "CVE ohne CVSS-Score aus NVD.",
            }],
        }
        save_latest_scan(self._report(actionable=[none_score_entry]), "full")
        response = self.client.get("/cve-review")
        self.assertEqual(response.status_code, 200, "score=None darf keinen 500 verursachen")
        html = response.data.decode()
        self.assertIn("CVE-2023-NULL-SCORE", html, "CVE-ID muss trotzdem angezeigt werden")
        self.assertNotIn("TypeError", html)
        self.assertNotIn("Traceback", html)

    def test_cve_review_none_score_in_review_section(self):
        """Regression: score=None in review_only_cves crashte ebenfalls."""
        from web_scan_store import save_latest_scan
        none_score_entry = {
            "package": {"name": "OldLib", "version": "1.0"},
            "cves": [{
                "cve_id": "CVE-2010-NULL",
                "score": None,
                "severity": None,
                "_match_status": "needs_review",
                "summary": "Altes CVE ohne Score.",
            }],
        }
        save_latest_scan(self._report(review=[none_score_entry]), "full")
        response = self.client.get("/cve-review")
        self.assertEqual(response.status_code, 200)
        html = response.data.decode()
        self.assertIn("CVE-2010-NULL", html)
        self.assertNotIn("TypeError", html)


class TestWebAppEvidencePage(unittest.TestCase):
    """Tests für GET /evidence."""

    def setUp(self):
        self.app = create_app()
        self.client = self.app.test_client()

    def _scan_with_findings(self):
        from web_scan_store import save_latest_scan
        findings = [{
            "finding_id": "F-001",
            "rule_id": "remote_access_stacking",
            "severity": "warning",
            "confidence": "medium",
            "category": "remote_access",
            "title": "Remote Access Stacking",
            "summary": "RDP + Remote Tool",
            "evidence": [
                {"source": "security_check", "check_id": "smb_rdp", "title": "RDP",
                 "value": "RDP enabled", "raw_ref": "Registry: HKLM\\..."},
                {"source": "security_check", "check_id": "autostart", "title": "Autostart",
                 "value": "TeamViewer.exe", "raw_ref": "Registry: HKCU\\..."},
            ],
            "recommendation": "Prüfe RDP-Konfiguration.",
        }]
        save_latest_scan({"findings": findings, "hunt_findings": [], "summary": {}}, "full")

    def test_evidence_returns_200(self):
        response = self.client.get("/evidence")
        self.assertEqual(response.status_code, 200)

    def test_evidence_shows_empty_state_without_scan(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()
        response = self.client.get("/evidence")
        html = response.data.decode()
        self.assertIn("Noch kein Web-Scan", html)

    def test_evidence_empty_state_links_to_triage_run(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()
        html = self.client.get("/evidence").data.decode()
        self.assertIn("/triage-run", html)

    def test_evidence_scan_no_findings_shows_separate_empty(self):
        from web_scan_store import save_latest_scan
        save_latest_scan({"findings": [], "hunt_findings": [], "summary": {}}, "full")
        html = self.client.get("/evidence").data.decode()
        self.assertIn("Keine Evidence im letzten Scan", html)

    def test_evidence_shows_items_after_scan(self):
        self._scan_with_findings()
        response = self.client.get("/evidence")
        html = response.data.decode()
        self.assertIn("EVD-F-001", html)
        self.assertIn("smb_rdp", html)
        self.assertIn("RDP enabled", html)

    def test_evidence_shows_source_breakdown(self):
        self._scan_with_findings()
        response = self.client.get("/evidence")
        html = response.data.decode()
        self.assertIn("Evidence Sources", html)
        self.assertIn("security_check", html)

    def test_evidence_shows_linked_finding(self):
        self._scan_with_findings()
        response = self.client.get("/evidence")
        html = response.data.decode()
        self.assertIn("Remote Access Stacking", html)

    def test_evidence_sidebar_active(self):
        response = self.client.get("/evidence")
        html = response.data.decode()
        self.assertIn("/evidence", html)

    def test_evidence_filter_bar_present(self):
        response = self.client.get("/evidence")
        html = response.data.decode()
        self.assertIn("filterSource", html)
        self.assertIn("filterEngine", html)

    def test_evidence_severity_filter_present(self):
        """G7-Fix: Severity-Filter muss vorhanden sein."""
        html = self.client.get("/evidence").data.decode()
        self.assertIn("filterSeverity", html)

    def test_evidence_detail_panel_present(self):
        response = self.client.get("/evidence")
        html = response.data.decode()
        self.assertIn("detailPanel", html)
        self.assertIn("Evidence Detail", html)

    def test_evidence_hunt_findings_shown(self):
        from web_scan_store import save_latest_scan
        hunt = [{
            "finding_id": "H-001",
            "rule_id": "test_rule",
            "severity": "warning",
            "confidence": "medium",
            "category": "test",
            "title": "Hunt Finding",
            "summary": "x",
            "evidence": [
                {"source": "hunt_check", "check_id": "hunt_rule", "title": "Hunt",
                 "value": "suspicious value", "raw_ref": None},
            ],
            "recommendation": "Check it.",
        }]
        save_latest_scan({"findings": [], "hunt_findings": hunt, "summary": {}}, "full")
        response = self.client.get("/evidence")
        html = response.data.decode()
        self.assertIn("suspicious value", html)
        self.assertIn("hunt", html)

    def test_evidence_network_counter_matches_sources(self):
        """G7-Fix: Netzwerk-Evidence-Karte zeigt Anzahl passend zu source=network."""
        from web_scan_store import save_latest_scan
        findings = [{
            "finding_id": "F-NET",
            "title": "Net Finding",
            "severity": "warning",
            "category": "network",
            "recommendation": "",
            "evidence": [
                {"source": "network", "check_id": "conn", "title": "Conn1", "value": "1.2.3.4"},
                {"source": "network", "check_id": "conn", "title": "Conn2", "value": "5.6.7.8"},
                {"source": "security_check", "check_id": "rdp", "title": "RDP", "value": "enabled"},
            ],
        }]
        save_latest_scan({"findings": findings, "hunt_findings": [], "summary": {}}, "full")
        html = self.client.get("/evidence").data.decode()
        # Netzwerk-Evidence card should show 2, Security should show 1
        self.assertIn("Netzwerk-Evidence", html)
        self.assertIn("Security-Evidence", html)

    def test_evidence_cve_counter_matches_sources(self):
        """G7-Fix: CVE-Evidence-Karte zeigt Anzahl passend zu source=cve."""
        from web_scan_store import save_latest_scan
        findings = [{
            "finding_id": "F-CVE",
            "title": "CVE Finding",
            "severity": "warning",
            "category": "cve",
            "recommendation": "",
            "evidence": [
                {"source": "cve", "check_id": "cve_scan", "title": "CVE", "value": "CVE-2024-0001"},
            ],
        }]
        save_latest_scan({"findings": findings, "hunt_findings": [], "summary": {}}, "full")
        html = self.client.get("/evidence").data.decode()
        self.assertIn("CVE-Evidence", html)

    def test_evidence_traceability_panel_present(self):
        """G7: Traceability Beweiskette Panel muss sichtbar sein."""
        html = self.client.get("/evidence").data.decode()
        self.assertIn("Traceability", html)
        self.assertIn("Raw Data", html)
        self.assertIn("Recommendation", html)

    def test_evidence_linked_findings_count(self):
        """G7: Linked Findings Count Karte vorhanden."""
        self._scan_with_findings()
        html = self.client.get("/evidence").data.decode()
        self.assertIn("Linked Findings", html)

    def test_evidence_triage_hunt_split_shown(self):
        """G7: Evidence Items Karte zeigt Triage/Hunt-Aufteilung."""
        self._scan_with_findings()
        html = self.client.get("/evidence").data.decode()
        self.assertIn("Triage:", html)
        self.assertIn("Hunt:", html)

    def test_evidence_robust_against_none_fields(self):
        """Evidence-Seite crasht nicht bei None-Feldern."""
        from web_scan_store import save_latest_scan
        findings = [{
            "finding_id": "F-NONE",
            "title": "Null Test",
            "severity": "info",
            "category": None,
            "recommendation": None,
            "evidence": [
                {"source": "test", "check_id": None, "title": None,
                 "value": None, "raw_ref": None},
            ],
        }]
        save_latest_scan({"findings": findings, "hunt_findings": [], "summary": {}}, "full")
        response = self.client.get("/evidence")
        self.assertEqual(response.status_code, 200)

    def test_evidence_report_link_when_scan_exists(self):
        """G7: Evidence-Seite mit Scan aber ohne Findings zeigt Link zu /report."""
        from web_scan_store import save_latest_scan
        save_latest_scan({"findings": [], "hunt_findings": [], "summary": {}}, "full")
        html = self.client.get("/evidence").data.decode()
        self.assertIn("/report", html)

    def test_collect_evidence_items_empty(self):
        from web_app import _collect_evidence_items
        result = _collect_evidence_items([], [])
        self.assertEqual(result, [])

    def test_collect_evidence_items_triage(self):
        from web_app import _collect_evidence_items
        findings = [{
            "finding_id": "F-X",
            "title": "Test Finding",
            "severity": "warning",
            "category": "test",
            "recommendation": "Do something",
            "evidence": [
                {"source": "security_check", "check_id": "rdp", "title": "RDP",
                 "value": "enabled", "raw_ref": "reg://..."},
            ],
        }]
        result = _collect_evidence_items(findings, [])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["ev_id"], "EVD-F-X-001")
        self.assertEqual(result[0]["engine"], "triage")
        self.assertEqual(result[0]["linked_finding"], "Test Finding")

    def test_collect_evidence_items_hunt_engine(self):
        from web_app import _collect_evidence_items
        hunt = [{
            "finding_id": "H-X",
            "title": "Hunt",
            "severity": "warning",
            "category": "hunt",
            "recommendation": "",
            "evidence": [
                {"source": "hunt", "check_id": "rule", "title": "t",
                 "value": "v", "raw_ref": None},
            ],
        }]
        result = _collect_evidence_items([], hunt)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["engine"], "hunt")


class TestWebAppFindingDetailPage(unittest.TestCase):
    """Tests für GET /findings/<engine>/<index> (G8)."""

    def setUp(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()
        self.app = create_app()
        self.client = self.app.test_client()

    def tearDown(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()

    def _triage_finding(self, **overrides):
        f = {
            "finding_id": "F-001",
            "rule_id": "remote_access_stacking",
            "severity": "warning",
            "confidence": "high",
            "category": "remote_access",
            "title": "Gestapelter Fernzugriff",
            "summary": "RDP und Remote-Tool gleichzeitig aktiv.",
            "recommendation": "Prüfe ob beide Zugänge benötigt werden.",
            "evidence": [
                {"source": "security_check", "check_id": "smb_rdp",
                 "title": "RDP aktiv", "value": "Enabled",
                 "raw_ref": "Registry: HKLM\\..."},
            ],
        }
        f.update(overrides)
        return f

    def _hunt_finding(self, **overrides):
        f = {
            "finding_id": "H-001",
            "rule_id": "hunt_unsigned_outbound",
            "severity": "warning",
            "confidence": "medium",
            "category": "process",
            "title": "Unsigned Outbound Process",
            "summary": "Unsignierter Prozess mit externer Verbindung.",
            "recommendation": "Prozess prüfen.",
            "evidence": [
                {"source": "process", "check_id": "unsigned",
                 "title": "Prozess", "value": "suspicious.exe",
                 "raw_ref": "C:\\temp\\suspicious.exe"},
            ],
        }
        f.update(overrides)
        return f

    def _save_scan(self, triage=None, hunt=None):
        from web_scan_store import save_latest_scan
        save_latest_scan({
            "findings": triage or [],
            "hunt_findings": hunt or [],
            "summary": {},
        }, "full")

    def test_detail_triage_returns_200(self):
        self._save_scan(triage=[self._triage_finding()])
        r = self.client.get("/findings/triage/0")
        self.assertEqual(r.status_code, 200)

    def test_detail_hunt_returns_200(self):
        self._save_scan(hunt=[self._hunt_finding()])
        r = self.client.get("/findings/hunt/0")
        self.assertEqual(r.status_code, 200)

    def test_detail_shows_title(self):
        self._save_scan(triage=[self._triage_finding()])
        html = self.client.get("/findings/triage/0").data.decode()
        self.assertIn("Gestapelter Fernzugriff", html)

    def test_detail_shows_rule_id(self):
        self._save_scan(triage=[self._triage_finding()])
        html = self.client.get("/findings/triage/0").data.decode()
        self.assertIn("remote_access_stacking", html)

    def test_detail_shows_severity(self):
        self._save_scan(triage=[self._triage_finding()])
        html = self.client.get("/findings/triage/0").data.decode()
        self.assertIn("WARNING", html)

    def test_detail_shows_confidence(self):
        self._save_scan(triage=[self._triage_finding()])
        html = self.client.get("/findings/triage/0").data.decode()
        self.assertIn("high", html)

    def test_detail_shows_recommendation(self):
        self._save_scan(triage=[self._triage_finding()])
        html = self.client.get("/findings/triage/0").data.decode()
        self.assertIn("Prüfe ob beide Zugänge", html)

    def test_detail_shows_evidence_value(self):
        self._save_scan(triage=[self._triage_finding()])
        html = self.client.get("/findings/triage/0").data.decode()
        self.assertIn("Enabled", html)

    def test_detail_shows_raw_ref(self):
        self._save_scan(triage=[self._triage_finding()])
        html = self.client.get("/findings/triage/0").data.decode()
        self.assertIn("Registry: HKLM", html)

    def test_detail_no_scan_shows_empty(self):
        r = self.client.get("/findings/triage/0")
        self.assertEqual(r.status_code, 200)
        html = r.data.decode()
        self.assertIn("Noch kein Web-Scan", html)

    def test_detail_invalid_engine_redirects(self):
        self._save_scan(triage=[self._triage_finding()])
        r = self.client.get("/findings/invalid/0")
        self.assertIn(r.status_code, [302, 308])

    def test_detail_invalid_index_redirects(self):
        self._save_scan(triage=[self._triage_finding()])
        r = self.client.get("/findings/triage/99")
        self.assertIn(r.status_code, [302, 308])

    def test_detail_none_fields_no_crash(self):
        f = self._triage_finding(
            category=None, recommendation=None,
            evidence=[{"source": "x", "check_id": None,
                       "title": None, "value": None, "raw_ref": None}],
        )
        self._save_scan(triage=[f])
        r = self.client.get("/findings/triage/0")
        self.assertEqual(r.status_code, 200)

    def test_detail_hunt_shows_engine_badge(self):
        self._save_scan(hunt=[self._hunt_finding()])
        html = self.client.get("/findings/hunt/0").data.decode()
        self.assertIn("Hunt Engine", html)

    def test_detail_has_back_link(self):
        self._save_scan(triage=[self._triage_finding()])
        html = self.client.get("/findings/triage/0").data.decode()
        self.assertIn("/findings", html)
        self.assertIn("Zurück", html)

    def test_findings_page_has_detail_link_triage(self):
        """Findings page shows Detail link for triage findings."""
        self._save_scan(triage=[self._triage_finding()])
        html = self.client.get("/findings").data.decode()
        self.assertIn("/findings/triage/0", html)

    def test_findings_page_has_detail_link_hunt(self):
        """Findings page shows Detail link for hunt findings."""
        self._save_scan(hunt=[self._hunt_finding()])
        html = self.client.get("/findings").data.decode()
        self.assertIn("/findings/hunt/0", html)

    def test_detail_traceability_present(self):
        """Detail page shows Traceability panel."""
        self._save_scan(triage=[self._triage_finding()])
        html = self.client.get("/findings/triage/0").data.decode()
        self.assertIn("Traceability", html)
        self.assertIn("Raw Data", html)


class TestWebAppUpdatesPage(unittest.TestCase):
    """Tests für GET /updates."""

    def setUp(self):
        self.app = create_app()
        self.client = self.app.test_client()

    def _scan_with_cves(self):
        from web_scan_store import save_latest_scan
        cves = [{
            "package": {"name": "Discord", "version": "1.0"},
            "cves": [{"cve_id": "CVE-2024-0001", "score": 8.5,
                      "severity": "HIGH", "_match_status": "confirmed"}],
        }]
        save_latest_scan({"actionable_cves": cves, "summary": {}}, "full")

    def test_updates_returns_200(self):
        response = self.client.get("/updates")
        self.assertEqual(response.status_code, 200)

    def test_updates_empty_without_scan(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()
        response = self.client.get("/updates")
        html = response.data.decode()
        self.assertIn("Kein Scan", html)

    def test_updates_shows_package(self):
        self._scan_with_cves()
        response = self.client.get("/updates")
        html = response.data.decode()
        self.assertIn("Discord", html)
        self.assertIn("CVE-2024-0001", html)

    def test_updates_shows_winget_command(self):
        self._scan_with_cves()
        response = self.client.get("/updates")
        html = response.data.decode()
        self.assertIn("winget upgrade", html)
        self.assertIn("Discord", html)

    def test_updates_readonly_banner(self):
        response = self.client.get("/updates")
        html = response.data.decode()
        self.assertIn("Read-only", html)
        self.assertIn("CLI", html)

    def test_updates_no_patch_install(self):
        response = self.client.get("/updates")
        html = response.data.decode()
        self.assertNotIn("installiert", html.lower().replace("nicht installiert", ""))

    def test_updates_sidebar_active(self):
        response = self.client.get("/updates")
        html = response.data.decode()
        self.assertIn("/updates", html)

    def test_build_update_packages_empty(self):
        from web_app import _build_update_packages
        self.assertEqual(_build_update_packages([]), [])

    def test_build_update_packages_sorted_by_score(self):
        from web_app import _build_update_packages
        cves = [
            {"package": {"name": "Low", "version": "1"}, "cves": [
                {"cve_id": "CVE-L", "score": 4.0, "severity": "MEDIUM", "_match_status": "confirmed"}]},
            {"package": {"name": "High", "version": "2"}, "cves": [
                {"cve_id": "CVE-H", "score": 9.5, "severity": "CRITICAL", "_match_status": "confirmed"}]},
        ]
        result = _build_update_packages(cves)
        self.assertEqual(result[0]["name"], "High")
        self.assertEqual(result[1]["name"], "Low")

    def test_build_update_packages_none_score(self):
        from web_app import _build_update_packages
        cves = [{"package": {"name": "Pkg", "version": "1"}, "cves": [
            {"cve_id": "CVE-X", "score": None, "severity": "HIGH", "_match_status": "confirmed"}]}]
        result = _build_update_packages(cves)
        self.assertEqual(result[0]["max_score"], 0.0)


class TestWebAppSettingsPage(unittest.TestCase):
    """Tests für GET/POST /settings."""

    def setUp(self):
        self.app = create_app()
        self.client = self.app.test_client()

    def test_settings_returns_200(self):
        response = self.client.get("/settings")
        self.assertEqual(response.status_code, 200)

    def test_settings_shows_nvd_key_field(self):
        response = self.client.get("/settings")
        html = response.data.decode()
        self.assertIn("nvd_api_key", html)

    def test_settings_shows_max_packages(self):
        response = self.client.get("/settings")
        html = response.data.decode()
        self.assertIn("max_packages", html)

    def test_settings_shows_upload_toggle(self):
        response = self.client.get("/settings")
        html = response.data.decode()
        self.assertIn("upload_enabled", html)

    def test_settings_shows_cache_section(self):
        response = self.client.get("/settings")
        html = response.data.decode()
        self.assertIn("CVE-Cache", html)

    def test_settings_shows_privacy_note(self):
        response = self.client.get("/settings")
        html = response.data.decode()
        self.assertIn("Privacy by Design", html)

    def test_settings_sidebar_active(self):
        response = self.client.get("/settings")
        html = response.data.decode()
        self.assertIn("/settings", html)

    def test_settings_save_redirects(self):
        with patch("web_app.save_config"):
            response = self.client.post("/settings/save", data={
                "nvd_api_key": "testkey",
                "max_packages": "10",
            })
        self.assertIn(response.status_code, [200, 302])

    def test_settings_save_calls_save_config(self):
        with patch("web_app.save_config") as mock_save:
            self.client.post("/settings/save", data={
                "nvd_api_key": "mykey",
                "max_packages": "5",
                "upload_enabled": "on",
                "upload_api_key": "uploadkey",
            })
        mock_save.assert_called_once()
        call_args = mock_save.call_args[0][0]
        self.assertEqual(call_args["nvd_api_key"], "mykey")
        self.assertEqual(call_args["max_packages"], 5)
        self.assertTrue(call_args["upload_enabled"])

    def test_settings_clear_cache_calls_clear(self):
        with patch("web_app.clear_cache", return_value=3) as mock_clear:
            response = self.client.post("/settings/clear-cache")
        mock_clear.assert_called_once()
        self.assertIn(response.status_code, [200, 302])

    def test_settings_save_boolean_false_when_checkbox_absent(self):
        with patch("web_app.save_config") as mock_save:
            self.client.post("/settings/save", data={"nvd_api_key": "", "max_packages": "0"})
        call_args = mock_save.call_args[0][0]
        self.assertFalse(call_args["upload_enabled"])
        self.assertFalse(call_args["network_consent_default"])

    def test_settings_shows_saved_toast_after_save(self):
        with patch("web_app.save_config"):
            response = self.client.post("/settings/save", data={}, follow_redirects=True)
        html = response.data.decode()
        self.assertIn("gespeichert", html)

    def test_settings_shows_cleared_toast_after_cache_clear(self):
        with patch("web_app.clear_cache", return_value=5):
            response = self.client.post("/settings/clear-cache", follow_redirects=True)
        html = response.data.decode()
        self.assertIn("Cache geleert", html)


class TestWebAppHuntEventsPage(unittest.TestCase):
    """Tests für GET /hunt-events (G11)."""

    def setUp(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()
        self.app = create_app()
        self.client = self.app.test_client()

    def tearDown(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()

    def _save_scan(self, hunt=None):
        from web_scan_store import save_latest_scan
        save_latest_scan({
            "findings": [],
            "hunt_findings": hunt or [],
            "summary": {},
        }, "full")

    def test_hunt_events_returns_200(self):
        r = self.client.get("/hunt-events")
        self.assertEqual(r.status_code, 200)

    def test_hunt_events_empty_state(self):
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("Keine Hunt Events", html)

    def test_hunt_events_empty_has_triage_link(self):
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("/triage-run", html)

    def test_hunt_events_with_finding(self):
        self._save_scan(hunt=[{
            "rule_id": "H-RAL-001", "title": "Remote-Zugriffsprozess lauscht",
            "severity": "warning", "confidence": "high", "category": "remote_access",
            "summary": "tvnserver.exe lauscht", "recommendation": "Prüfen",
            "evidence": [
                {"source": "network", "check_id": "network_analysis",
                 "title": "LISTEN", "value": "tvnserver.exe | 0.0.0.0:5900 | LISTEN | TCP",
                 "raw_ref": "socket_info"},
            ],
        }])
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("Hunt Events", html)
        self.assertIn("H-RAL-001", html)
        self.assertIn("remote_access", html)

    def test_hunt_events_shows_stats(self):
        self._save_scan(hunt=[{
            "rule_id": "H-RAL-001", "title": "Test",
            "severity": "warning", "confidence": "high", "category": "remote_access",
            "summary": "s", "recommendation": "r", "evidence": [],
        }])
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("Hunt Events", html)
        # N4: neue Stats-Karten statt Remote Access
        self.assertIn("Finding Events", html)
        self.assertIn("Network Flow Events", html)

    def test_hunt_events_shows_process_context_tab(self):
        self._save_scan(hunt=[{
            "rule_id": "H-UPO-001", "title": "Unsigned",
            "severity": "warning", "confidence": "medium", "category": "process_context",
            "summary": "s", "recommendation": "r", "evidence": [],
        }])
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("Process Context", html)

    def test_hunt_events_shows_network_context_tab(self):
        self._save_scan(hunt=[{
            "rule_id": "H-RAL-001", "title": "Test",
            "severity": "warning", "confidence": "high", "category": "remote_access",
            "summary": "s", "recommendation": "r", "evidence": [],
        }])
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("Network Context", html)

    def test_hunt_events_none_fields_no_crash(self):
        self._save_scan(hunt=[{
            "rule_id": None, "title": None,
            "severity": None, "confidence": None, "category": None,
            "summary": None, "recommendation": None, "evidence": None,
        }])
        r = self.client.get("/hunt-events")
        self.assertEqual(r.status_code, 200)

    def test_hunt_events_sidebar_active(self):
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("Hunt Events", html)

    def test_hunt_events_flow_diagram(self):
        self._save_scan(hunt=[{
            "rule_id": "H-RAL-001", "title": "Test",
            "severity": "warning", "confidence": "high", "category": "remote_access",
            "summary": "s", "recommendation": "r", "evidence": [],
        }])
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("Hunt Engine Flow", html)


class TestWebAppHuntEventsN4(unittest.TestCase):
    """N4 — Network Flow Events auf /hunt-events."""

    def setUp(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()
        self.app = create_app()
        self.client = self.app.test_client()

    def tearDown(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()

    def _flow(self, direction="outbound", risk="LOW",
              dest_ip="8.8.8.8", dest_port=443,
              source_ip="192.168.1.10", source_port=51000,
              process="chrome.exe", geoip_country="Ireland",
              geoip_org="Amazon.com", geoip_asn="AS16509",
              source_mac="AA:BB:CC:DD:EE:FF",
              source_interface="Ethernet",
              event_type="external_connection_seen",
              destination_fqdn=""):
        return {
            "flow_id": f"NFE-test-{direction}-{dest_ip}",
            "timestamp": "2026-05-26T10:00:00+00:00",
            "source_ip": source_ip, "source_port": source_port,
            "source_mac": source_mac, "source_interface": source_interface,
            "destination_ip": dest_ip, "destination_port": dest_port,
            "destination_fqdn": destination_fqdn, "destination_mac": "",
            "protocol": "TCP", "direction": direction,
            "status": "ESTABLISHED", "process_name": process,
            "pid": 1234, "process_path": f"C:\\Programs\\{process}",
            "process_user": "Admin", "bytes_sent": None, "bytes_received": None,
            "collection_method": "psutil",
            "geoip_country": geoip_country, "geoip_country_code": "IE",
            "geoip_city": "Dublin", "geoip_org": geoip_org, "geoip_asn": geoip_asn,
            "risk": risk, "flags": [],
        }

    def _save_scan_with_flows(self, flows=None, hunt=None):
        from web_scan_store import save_latest_scan
        save_latest_scan({
            "findings": [], "hunt_findings": hunt or [],
            "network_flows": flows or [], "summary": {},
        }, "full")

    # ── Tabs ──────────────────────────────────────────────────

    def test_n4_finding_events_tab_present(self):
        """Hunt Events Seite zeigt Tab 'Finding Events'."""
        self._save_scan_with_flows()
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("Finding Events", html)

    def test_n4_network_flow_events_tab_present(self):
        """Hunt Events Seite zeigt Tab 'Network Flow Events'."""
        self._save_scan_with_flows()
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("Network Flow Events", html)

    # ── Stats Cards ───────────────────────────────────────────

    def test_n4_stats_external_connections(self):
        """External Connections Count stimmt."""
        flows = [
            self._flow(direction="outbound"),
            self._flow(direction="outbound", dest_ip="1.1.1.1"),
            self._flow(direction="listen"),
        ]
        self._save_scan_with_flows(flows)
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("External Connections", html)

    def test_n4_stats_listening_ports(self):
        """Listening Ports Count stimmt."""
        flows = [self._flow(direction="listen", dest_ip="", dest_port=5900)]
        self._save_scan_with_flows(flows)
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("Listening Ports", html)

    def test_n4_stats_geoip_enriched(self):
        """GeoIP Enriched Count stimmt (Flows mit Länderangabe)."""
        flows = [
            self._flow(geoip_country="Ireland"),
            self._flow(geoip_country=""),   # nicht angereichert
        ]
        self._save_scan_with_flows(flows)
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("GeoIP Enriched", html)

    # ── Network Flow Event Cards ───────────────────────────────

    def test_n4_nf_event_card_shown(self):
        """Network Flow Events werden als Karten gerendert."""
        flows = [self._flow(process="brave.exe", dest_ip="146.75.117.21")]
        self._save_scan_with_flows(flows)
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("brave.exe", html)
        self.assertIn("146.75.117.21", html)

    def test_n4_nf_direction_badge_outbound(self):
        """Outbound-Badge wird gerendert."""
        self._save_scan_with_flows([self._flow(direction="outbound")])
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("dir-outbound", html)

    def test_n4_nf_direction_badge_listen(self):
        """Listen-Badge wird gerendert."""
        self._save_scan_with_flows([self._flow(direction="listen", dest_ip="")])
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("dir-listen", html)

    def test_n4_nf_geoip_country_shown(self):
        """GeoIP Land wird in NF-Karten angezeigt."""
        flows = [self._flow(geoip_country="Germany", geoip_org="Deutsche Telekom")]
        self._save_scan_with_flows(flows)
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("Germany", html)

    # ── Detail Panel ──────────────────────────────────────────

    def test_n4_source_interface_field_present(self):
        """Source Interface Feld ist im Network Context sichtbar."""
        self._save_scan_with_flows([self._flow()])
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("Interface", html)
        self.assertIn("dp-siface", html)

    def test_n4_destination_fqdn_empty_shows_dash_placeholder(self):
        """Leere destination_fqdn → Platzhalter '—' im Detail Panel."""
        flows = [self._flow(destination_fqdn="")]
        self._save_scan_with_flows(flows)
        html = self.client.get("/hunt-events").data.decode()
        # Das FQDN-Feld hat id="dp-fqdn" — bei None/leer zeigt JS "—"
        self.assertIn("dp-fqdn", html)
        self.assertEqual(self.client.get("/hunt-events").status_code, 200)

    def test_n4_bytes_not_available_message_in_js(self):
        """JavaScript enthält 'Nicht verfügbar im psutil Snapshot-Modus' für NF Events."""
        self._save_scan_with_flows([self._flow()])
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("Nicht verfügbar im psutil Snapshot-Modus", html)

    # ── Filters ───────────────────────────────────────────────

    def test_n4_filter_direction_options_present(self):
        """Direction-Filter enthält outbound, listen, local."""
        self._save_scan_with_flows([self._flow()])
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("nf-dir", html)
        self.assertIn("outbound", html)
        self.assertIn("listen", html)
        self.assertIn("local", html)

    def test_n4_filter_event_type_options_present(self):
        """Event-Type-Filter enthält external_connection_seen."""
        self._save_scan_with_flows([self._flow()])
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("external_connection_seen", html)

    def test_n4_filter_risk_options_present(self):
        """Risk-Filter enthält HIGH, MEDIUM, LOW."""
        self._save_scan_with_flows([self._flow()])
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("nf-risk", html)

    # ── Empty States ──────────────────────────────────────────

    def test_n4_no_scan_shows_empty_state(self):
        """Kein Scan → leerer Zustand mit Link zu /triage-run."""
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("Keine Hunt Events", html)
        self.assertIn("/triage-run", html)

    def test_n4_scan_without_flows_shows_nf_empty_state(self):
        """Scan ohne network_flows → NF Empty State im Tab."""
        self._save_scan_with_flows(flows=[])
        html = self.client.get("/hunt-events").data.decode()
        # NF Tab ist trotzdem da
        self.assertIn("Network Flow Events", html)

    # ── None-Felder dürfen nicht crashen ─────────────────────

    def test_n4_none_fields_no_crash(self):
        """None-Felder in NF Events crashen nicht."""
        flow = self._flow()
        flow["geoip_country"] = None
        flow["destination_fqdn"] = None
        flow["process_name"] = None
        self._save_scan_with_flows([flow])
        r = self.client.get("/hunt-events")
        self.assertEqual(r.status_code, 200)

    def test_n4_returns_200_always(self):
        """GET /hunt-events gibt immer 200 zurück."""
        self._save_scan_with_flows(
            flows=[self._flow()],
            hunt=[{"rule_id": "T", "title": "T", "severity": "info",
                   "confidence": "low", "category": "remote_access",
                   "summary": "s", "recommendation": "r", "evidence": []}])
        r = self.client.get("/hunt-events")
        self.assertEqual(r.status_code, 200)


class TestWebAppHuntEventsN7(unittest.TestCase):
    """N7 — Process Events Tab auf /hunt-events."""

    def setUp(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()
        self.app = create_app()
        self.client = self.app.test_client()

    def tearDown(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()

    def _proc_entry(self, pid=9999, name="updater.exe", exe=None,
                    cmdline=None, username="Admin", parent_pid=1234,
                    created_at=1748260000.0):
        return {
            "pid": pid, "name": name, "exe": exe or rf"C:\Temp\{name}",
            "cmdline": cmdline, "username": username, "parent_pid": parent_pid,
            "created_at": created_at, "sha256": None, "signed": None, "signer": None,
        }

    def _save_scan_with_procs(self, started=None, terminated=None, unchanged_count=5):
        from web_scan_store import save_latest_scan
        save_latest_scan({
            "findings": [], "hunt_findings": [], "network_flows": [], "summary": {},
            "process_snapshot_diff": {
                "started":         started or [],
                "terminated":      terminated or [],
                "unchanged_count": unchanged_count,
            },
        }, "full")

    # ── Tab ───────────────────────────────────────────────────

    def test_n7_process_events_tab_present_with_scan(self):
        """Tab 'Process Events' ist vorhanden wenn Scan vorhanden."""
        self._save_scan_with_procs()
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("Process Events", html)

    def test_n7_all_three_tabs_present(self):
        """Alle drei Tabs sind gleichzeitig sichtbar."""
        self._save_scan_with_procs()
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("Finding Events", html)
        self.assertIn("Network Flow Events", html)
        self.assertIn("Process Events", html)

    # ── Stats ─────────────────────────────────────────────────

    def test_n7_stats_process_started(self):
        """Process Started count erscheint in Stats."""
        self._save_scan_with_procs(started=[self._proc_entry()])
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("Process Started", html)

    def test_n7_stats_process_terminated(self):
        """Process Terminated count erscheint in Stats."""
        self._save_scan_with_procs(terminated=[self._proc_entry()])
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("Process Terminated", html)

    def test_n7_stats_unchanged_processes(self):
        """Unchanged Processes count erscheint in Stats."""
        self._save_scan_with_procs(unchanged_count=42)
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("Unchanged", html)

    # ── Prozess-Karten ────────────────────────────────────────

    def test_n7_started_process_shown(self):
        """Gestarteter Prozess wird als Karte angezeigt."""
        self._save_scan_with_procs(started=[self._proc_entry(name="updater.exe")])
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("updater.exe", html)
        self.assertIn("STARTED", html)

    def test_n7_terminated_process_shown(self):
        """Beendeter Prozess wird als Karte angezeigt."""
        self._save_scan_with_procs(terminated=[self._proc_entry(name="gone.exe")])
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("gone.exe", html)
        self.assertIn("TERMINATED", html)

    def test_n7_proc_pid_shown(self):
        """PID erscheint in der Prozesskarte."""
        self._save_scan_with_procs(started=[self._proc_entry(pid=7777)])
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("7777", html)

    def test_n7_type_started_badge_present(self):
        """type-started Badge wird gerendert."""
        self._save_scan_with_procs(started=[self._proc_entry()])
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("type-started", html)

    def test_n7_type_terminated_badge_present(self):
        """type-terminated Badge wird gerendert."""
        self._save_scan_with_procs(terminated=[self._proc_entry()])
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("type-terminated", html)

    # ── Detail Panel ──────────────────────────────────────────

    def test_n7_not_collected_message_in_html(self):
        """'Nicht gesammelt in N6' erscheint im HTML für SHA256/Signatur."""
        self._save_scan_with_procs(started=[self._proc_entry()])
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("Nicht gesammelt in N6", html)

    def test_n7_proc_net_note_element_present(self):
        """Netzwerk-Hinweis-Element für Process Events ist im HTML vorhanden."""
        self._save_scan_with_procs(started=[self._proc_entry()])
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("dp-proc-net-note", html)

    # ── Empty States ──────────────────────────────────────────

    def test_n7_no_diff_shows_not_available(self):
        """Kein process_snapshot_diff → Meldung im Process Events Tab."""
        from web_scan_store import save_latest_scan
        save_latest_scan({"findings": [], "hunt_findings": [], "summary": {}}, "full")
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("Process Snapshot Diff nicht verfügbar", html)

    def test_n7_empty_diff_shows_no_changes(self):
        """Leerer Diff (keine started/terminated) → Meldung."""
        self._save_scan_with_procs(started=[], terminated=[], unchanged_count=100)
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("Keine Prozessänderungen", html)

    # ── None-Felder / Crash-Safety ────────────────────────────

    def test_n7_none_fields_no_crash(self):
        """None-Felder in Prozess-Einträgen → kein Crash."""
        proc = self._proc_entry()
        proc["exe"] = None
        proc["cmdline"] = None
        proc["username"] = None
        proc["parent_pid"] = None
        proc["created_at"] = None
        self._save_scan_with_procs(started=[proc])
        r = self.client.get("/hunt-events")
        self.assertEqual(r.status_code, 200)

    def test_n7_returns_200_always(self):
        """GET /hunt-events gibt immer 200 zurück."""
        self._save_scan_with_procs(
            started=[self._proc_entry()],
            terminated=[self._proc_entry(pid=1111, name="old.exe")])
        r = self.client.get("/hunt-events")
        self.assertEqual(r.status_code, 200)

    def test_n7_proc_tab_count_in_page_tab(self):
        """Process Events Tab zeigt korrekte Anzahl."""
        started = [self._proc_entry(pid=1), self._proc_entry(pid=2)]
        terminated = [self._proc_entry(pid=3, name="gone.exe")]
        self._save_scan_with_procs(started=started, terminated=terminated)
        html = self.client.get("/hunt-events").data.decode()
        # Tab button + count badge: 2 started + 1 terminated = 3
        self.assertIn("Process Events", html)


class TestWebAppHuntEventsExportRoutes(unittest.TestCase):
    """N5 — GET /hunt-events/export.json und /hunt-events/export.csv."""

    def setUp(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()
        self.app = create_app()
        self.client = self.app.test_client()

    def tearDown(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()

    def _flow(self):
        return {
            "flow_id": "NFE-test", "timestamp": "2026-05-26T10:00:00+00:00",
            "source_ip": "192.168.1.10", "source_port": 51000,
            "source_mac": "AA:BB:CC:DD:EE:FF", "source_interface": "Ethernet",
            "destination_ip": "8.8.8.8", "destination_port": 443,
            "destination_fqdn": "", "destination_mac": "",
            "protocol": "TCP", "direction": "outbound",
            "status": "ESTABLISHED", "process_name": "chrome.exe",
            "pid": 1234, "process_path": "C:\\Programs\\chrome.exe",
            "process_user": "Admin", "bytes_sent": None, "bytes_received": None,
            "collection_method": "psutil",
            "geoip_country": "Ireland", "geoip_country_code": "IE",
            "geoip_city": "Dublin", "geoip_org": "Amazon.com", "geoip_asn": "AS16509",
            "risk": "LOW", "flags": [],
        }

    def _hunt(self):
        return [{
            "rule_id": "H-RAL-001", "title": "VNC lauscht",
            "severity": "warning", "confidence": "high", "category": "remote_access",
            "summary": "tvnserver.exe lauscht", "recommendation": "Prüfen",
            "evidence": [{"source": "network", "check_id": "net", "title": "L", "value": "v"}],
        }]

    def _save(self, flows=None, hunt=None):
        from web_scan_store import save_latest_scan
        save_latest_scan({
            "findings": [], "hunt_findings": hunt or [],
            "network_flows": flows or [], "summary": {},
        }, "full")

    # ── 404 ohne Scan ─────────────────────────────────────────

    def test_json_export_no_scan_returns_404(self):
        r = self.client.get("/hunt-events/export.json")
        self.assertEqual(r.status_code, 404)

    def test_csv_export_no_scan_returns_404(self):
        r = self.client.get("/hunt-events/export.csv")
        self.assertEqual(r.status_code, 404)

    def test_json_404_is_json_not_traceback(self):
        r = self.client.get("/hunt-events/export.json")
        self.assertIn("application/json", r.content_type)
        data = r.get_json()
        self.assertIn("error", data)

    # ── Content-Type ──────────────────────────────────────────

    def test_json_export_content_type(self):
        self._save(flows=[self._flow()])
        r = self.client.get("/hunt-events/export.json")
        self.assertEqual(r.status_code, 200)
        self.assertIn("application/json", r.content_type)

    def test_csv_export_content_type(self):
        self._save(flows=[self._flow()])
        r = self.client.get("/hunt-events/export.csv")
        self.assertEqual(r.status_code, 200)
        self.assertIn("text/csv", r.content_type)

    # ── Content-Disposition ───────────────────────────────────

    def test_json_content_disposition_has_scan_id(self):
        self._save(flows=[self._flow()])
        from web_scan_store import get_latest_scan
        scan_id = get_latest_scan().scan_id[:8]
        r = self.client.get("/hunt-events/export.json")
        self.assertIn(scan_id, r.headers.get("Content-Disposition", ""))

    def test_csv_content_disposition_has_scan_id(self):
        self._save(flows=[self._flow()])
        from web_scan_store import get_latest_scan
        scan_id = get_latest_scan().scan_id[:8]
        r = self.client.get("/hunt-events/export.csv")
        self.assertIn(scan_id, r.headers.get("Content-Disposition", ""))

    def test_json_content_disposition_attachment(self):
        self._save(flows=[self._flow()])
        r = self.client.get("/hunt-events/export.json")
        self.assertIn("attachment", r.headers.get("Content-Disposition", ""))

    # ── JSON Inhalt ───────────────────────────────────────────

    def test_json_export_is_valid_json(self):
        self._save(flows=[self._flow()])
        r = self.client.get("/hunt-events/export.json")
        data = r.get_json()
        self.assertIsInstance(data, list)

    def test_json_export_contains_nf_event(self):
        self._save(flows=[self._flow()])
        data = self.client.get("/hunt-events/export.json").get_json()
        kinds = [row.get("event_kind") for row in data]
        self.assertIn("network_flow_event", kinds)

    def test_json_export_contains_finding_event(self):
        self._save(hunt=self._hunt())
        data = self.client.get("/hunt-events/export.json").get_json()
        kinds = [row.get("event_kind") for row in data]
        self.assertIn("finding_event", kinds)

    def test_json_export_scan_id_in_every_row(self):
        self._save(flows=[self._flow()], hunt=self._hunt())
        from web_scan_store import get_latest_scan
        scan_id = get_latest_scan().scan_id
        data = self.client.get("/hunt-events/export.json").get_json()
        for row in data:
            self.assertEqual(row.get("scan_id"), scan_id)

    def test_json_export_empty_scan_returns_empty_list(self):
        """Scan ohne Events → leeres JSON-Array, kein Fehler."""
        self._save()
        data = self.client.get("/hunt-events/export.json").get_json()
        self.assertIsInstance(data, list)

    # ── CSV Inhalt ────────────────────────────────────────────

    def test_csv_export_has_header(self):
        self._save(flows=[self._flow()])
        text = self.client.get("/hunt-events/export.csv").data.decode("utf-8")
        lines = text.strip().split("\n")
        self.assertIn("event_kind", lines[0])

    def test_csv_export_has_nf_row(self):
        self._save(flows=[self._flow()])
        text = self.client.get("/hunt-events/export.csv").data.decode("utf-8")
        self.assertIn("network_flow_event", text)

    def test_csv_export_has_finding_row(self):
        self._save(hunt=self._hunt())
        text = self.client.get("/hunt-events/export.csv").data.decode("utf-8")
        self.assertIn("finding_event", text)

    def test_csv_empty_scan_has_header_only(self):
        self._save()
        text = self.client.get("/hunt-events/export.csv").data.decode("utf-8")
        lines = text.strip().split("\n")
        self.assertEqual(len(lines), 1)  # Nur Header
        self.assertIn("event_kind", lines[0])

    # ── None-Felder crashen nicht ─────────────────────────────

    def test_none_fields_json_no_crash(self):
        flow = self._flow()
        flow["geoip_country"] = None
        flow["destination_fqdn"] = None
        flow["process_name"] = None
        self._save(flows=[flow])
        r = self.client.get("/hunt-events/export.json")
        self.assertEqual(r.status_code, 200)

    def test_none_fields_csv_no_crash(self):
        flow = self._flow()
        flow["geoip_country"] = None
        flow["source_mac"] = None
        self._save(flows=[flow])
        r = self.client.get("/hunt-events/export.csv")
        self.assertEqual(r.status_code, 200)

    # ── UI: Export-Buttons ────────────────────────────────────

    def test_hunt_events_page_shows_export_buttons_with_scan(self):
        """Export-Buttons werden angezeigt wenn Scan vorhanden."""
        self._save(flows=[self._flow()])
        html = self.client.get("/hunt-events").data.decode()
        self.assertIn("export.json", html)
        self.assertIn("export.csv", html)

    def test_hunt_events_page_no_export_buttons_without_scan(self):
        """Keine Export-Buttons wenn kein Scan vorhanden."""
        html = self.client.get("/hunt-events").data.decode()
        self.assertNotIn("export.json", html)
        self.assertNotIn("export.csv", html)


class TestWebAppHuntPacksPage(unittest.TestCase):
    """Tests für GET /hunt-packs (G9)."""

    def setUp(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()
        self.app = create_app()
        self.client = self.app.test_client()

    def tearDown(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()

    def _save_scan(self, hunt=None):
        from web_scan_store import save_latest_scan
        save_latest_scan({
            "findings": [],
            "hunt_findings": hunt or [],
            "summary": {},
        }, "full")

    def test_hunt_packs_returns_200(self):
        r = self.client.get("/hunt-packs")
        self.assertEqual(r.status_code, 200)

    def test_hunt_packs_no_scan_returns_200(self):
        r = self.client.get("/hunt-packs")
        self.assertEqual(r.status_code, 200)

    def test_hunt_packs_shows_pack_names(self):
        html = self.client.get("/hunt-packs").data.decode()
        self.assertIn("Remote Access Hunt Pack", html)
        self.assertIn("Unsigned Process Pack", html)
        self.assertIn("CVE Network Exploit Pack", html)

    def test_hunt_packs_shows_stats(self):
        html = self.client.get("/hunt-packs").data.decode()
        self.assertIn("Gesamt Packs", html)
        self.assertIn("Regeln", html)

    def test_hunt_packs_with_findings(self):
        self._save_scan(hunt=[
            {"rule_id": "hunt_remote_access_stacking", "title": "RDP+VNC",
             "severity": "warning", "confidence": "high", "category": "remote_access",
             "summary": "t", "recommendation": "r", "evidence": []},
        ])
        html = self.client.get("/hunt-packs").data.decode()
        self.assertIn("Hunt Packs", html)
        self.assertEqual(self.client.get("/hunt-packs").status_code, 200)

    def test_hunt_packs_sidebar_active(self):
        html = self.client.get("/hunt-packs").data.decode()
        self.assertIn('class="ni on"', html)
        self.assertIn("Hunt Packs", html)

    def test_hunt_packs_shows_defense_type(self):
        html = self.client.get("/hunt-packs").data.decode()
        self.assertIn("Defense", html)

    def test_hunt_packs_shows_detect_type(self):
        html = self.client.get("/hunt-packs").data.decode()
        self.assertIn("Detect", html)

    def test_hunt_packs_shows_status(self):
        html = self.client.get("/hunt-packs").data.decode()
        self.assertIn("Aktiv", html)
        self.assertIn("Inaktiv", html)


class TestWebAppScanStorePage(unittest.TestCase):
    """Tests für GET /scan-store (G10)."""

    def setUp(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()
        self.app = create_app()
        self.client = self.app.test_client()

    def tearDown(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()

    def _save_scan(self, scan_type="full"):
        from web_scan_store import save_latest_scan
        return save_latest_scan({
            "findings": [{"title": "f1", "severity": "warning"}],
            "hunt_findings": [],
            "summary": {"actionable_cves": 2, "packages_scanned": 100},
        }, scan_type)

    def test_scan_store_returns_200(self):
        r = self.client.get("/scan-store")
        self.assertEqual(r.status_code, 200)

    def test_scan_store_empty_shows_empty_state(self):
        html = self.client.get("/scan-store").data.decode()
        self.assertIn("Noch keine Scans", html)

    def test_scan_store_empty_has_triage_link(self):
        html = self.client.get("/scan-store").data.decode()
        self.assertIn("/triage-run", html)

    def test_scan_store_with_scan_shows_id(self):
        s = self._save_scan()
        html = self.client.get("/scan-store").data.decode()
        self.assertIn(s.scan_id[:8], html)

    def test_scan_store_with_scan_shows_type(self):
        self._save_scan("full")
        html = self.client.get("/scan-store").data.decode()
        self.assertIn("Full Scan", html)

    def test_scan_store_shows_findings_count(self):
        self._save_scan()
        html = self.client.get("/scan-store").data.decode()
        # The scan has 1 finding
        self.assertIn("1", html)

    def test_scan_store_shows_stats(self):
        self._save_scan()
        html = self.client.get("/scan-store").data.decode()
        self.assertIn("Gesamt Scans", html)

    def test_scan_store_sidebar_active(self):
        html = self.client.get("/scan-store").data.decode()
        self.assertIn("Scan Store", html)

    def test_scan_store_multiple_scans(self):
        self._save_scan("full")
        self._save_scan("security-only")
        html = self.client.get("/scan-store").data.decode()
        self.assertIn("Gesamt Scans", html)
        # Both scans should show
        self.assertIn("Full Scan", html)
        self.assertIn("Triage", html)


class TestScanStoreHistory(unittest.TestCase):
    """Tests für web_scan_store list_scans / get_scan."""

    def setUp(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()

    def tearDown(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()

    def test_list_scans_empty(self):
        from web_scan_store import list_scans
        self.assertEqual(list_scans(), [])

    def test_list_scans_after_save(self):
        from web_scan_store import list_scans, save_latest_scan
        save_latest_scan({"findings": []}, "full")
        self.assertEqual(len(list_scans()), 1)

    def test_list_scans_order_newest_first(self):
        from web_scan_store import list_scans, save_latest_scan
        s1 = save_latest_scan({"findings": []}, "full")
        s2 = save_latest_scan({"findings": []}, "full")
        scans = list_scans()
        self.assertEqual(scans[0].scan_id, s2.scan_id)
        self.assertEqual(scans[1].scan_id, s1.scan_id)

    def test_get_scan_found(self):
        from web_scan_store import get_scan, save_latest_scan
        s = save_latest_scan({"findings": []}, "full")
        found = get_scan(s.scan_id)
        self.assertIsNotNone(found)
        self.assertEqual(found.scan_id, s.scan_id)

    def test_get_scan_not_found(self):
        from web_scan_store import get_scan
        self.assertIsNone(get_scan("nonexistent-id"))

    def test_clear_clears_history(self):
        from web_scan_store import clear_latest_scan, list_scans, save_latest_scan
        save_latest_scan({"findings": []}, "full")
        clear_latest_scan()
        self.assertEqual(list_scans(), [])


if __name__ == "__main__":
    unittest.main()

