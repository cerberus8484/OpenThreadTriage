#!/usr/bin/env python3
"""
Flask Web-App für HuntingThreats Report-Viewer — Commit 10 + 11 + 12

Minimal Web-Application für das Betrachten von Security-Triage-Reports.
Nutzt report_renderer.render_report_html() für die HTML-Generierung.

Routes:
- GET /health → JSON {"status": "ok"}
- GET / → Dashboard-Startseite
- GET /report → Report-Viewer mit Testdaten
- POST /scan/security-only → Lokale Security-Only Scans
- POST /scan/full → Vollständiger Triage-Scan (CVE + Security + Network, Read-Only)

Commit 11: Erste Scan-Integration (nur lokale Checks, kein CVE/Network).
Commit 12: Vollständiger Triage-Scan (CVE + Security + Network), aber Read-Only für Patching.
Kein echtes Patching über Web-GUI, keine Progress-Anzeige, keine Launcher-Änderung.
CLI bleibt unverändert und unabhängig.
"""

import dataclasses
import json
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, redirect, render_template, request, url_for

sys.path.insert(0, str(Path(__file__).parent))

from collectors.geoip import enrich_network_results, lookup_geoip
from config import clear_cache, get_cache_info, load_config, save_config
from false_positive_store import (
    list_false_positives,
    mark_false_positive,
    unmark_false_positive,
)
from hunting.default_engine import collect_extra_artifacts_safe, run_default_hunts_safe
from network_flow import flows_to_dicts, network_results_to_flows
from network_flow_events import network_flows_to_hunt_events as nf_to_events
from process_snapshot import collect_process_snapshot, diff_process_snapshots
from report_renderer import render_report_html
from scan_job_store import create_job, get_job, update_job
from score import calculate_triage_attention_score
from triage import (
    build_findings_safe,
    collect_software,
    get_report_data,
    get_system_info,
    run_home_security_checks_safe,
    run_network_analysis,
    scan_cves,
)
from web_scan_store import ScanResult, get_latest_scan, list_scans, save_latest_scan

# Verhindert parallele Scans (doppelter Klick, Race Condition)
_scan_lock = threading.Lock()


def create_app() -> Flask:
    """Erstelle Flask-App für HuntingThreats Web-Viewer.

    Returns:
        Flask: Konfigurierte Flask-Application-Instanz
    """
    app = Flask(__name__)

    @app.route("/health")
    def health() -> tuple[dict, int]:
        """Health-Check Endpoint.

        Returns:
            tuple: JSON response {"status": "ok"} mit HTTP 200
        """
        return {"status": "ok"}, 200

    @app.route("/")
    def index() -> tuple[str, int]:
        """Dashboard — datengetrieben aus latest_scan (G4 / Dashboard-Redesign)."""
        latest = get_latest_scan()
        if latest is not None:
            rd = latest.report_data
            summary = rd.get("summary", {})
            sys_info = rd.get("sys_info", {})
            findings = rd.get("findings") or []
            hunt_findings = rd.get("hunt_findings") or []
            actionable_cves = rd.get("actionable_cves") or []
            security_results = rd.get("security_results") or []
            network_results = rd.get("network_results") or []
            attention_score = calculate_triage_attention_score(summary, findings, hunt_findings)
        else:
            summary = {}
            sys_info = {}
            findings = []
            hunt_findings = []
            actionable_cves = []
            security_results = []
            network_results = []
            attention_score = None

        recent_findings = (list(findings) + list(hunt_findings))[:5]

        return render_template(
            "dashboard.html",
            scan_result=latest,
            summary=summary,
            sys_info=sys_info,
            findings=findings,
            hunt_findings=hunt_findings,
            actionable_cves=actionable_cves,
            security_results=security_results,
            network_results=network_results,
            recent_findings=recent_findings,
            attention_score=attention_score,
        ), 200

    @app.route("/triage-run")
    def triage_run() -> tuple[str, int]:
        """Triage Run Workflow-Seite mit Stepper, Modul-Auswahl und Scan-Aktionen."""
        return render_template("triage_run.html"), 200

    @app.route("/cve-review")
    def cve_review() -> tuple[str, int]:
        """CVE Review Page — actionable + review_only CVEs aus latest_scan (G6)."""
        latest = get_latest_scan()
        if latest is not None:
            rd = latest.report_data
            actionable_cves = rd.get("actionable_cves") or []
            review_only_cves = rd.get("review_only_cves") or []
            summary = rd.get("summary", {})
        else:
            actionable_cves = []
            review_only_cves = []
            summary = {}

        cve_stats = {"confirmed": 0, "likely": 0, "needs_review": 0, "max_score": 0.0}
        cvss_dist = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        pkg_cve_counts: dict[str, int] = {}
        total_cves = 0

        for pkg_result in list(actionable_cves) + list(review_only_cves):
            pkg = (
                pkg_result.get("package", {})
                if isinstance(pkg_result, dict)
                else getattr(pkg_result, "package", {})
            )
            cves = (
                pkg_result.get("cves", [])
                if isinstance(pkg_result, dict)
                else getattr(pkg_result, "cves", [])
            )
            pkg_name = (
                pkg.get("name", "Unknown")
                if isinstance(pkg, dict)
                else getattr(pkg, "name", "Unknown")
            )
            for cve in cves:
                total_cves += 1
                status = (
                    cve.get("_match_status", "")
                    if isinstance(cve, dict)
                    else getattr(cve, "_match_status", "")
                )
                score = float(
                    cve.get("score", 0) or 0
                    if isinstance(cve, dict)
                    else getattr(cve, "score", 0) or 0
                )
                cve_stats[status] = cve_stats.get(status, 0) + 1
                cve_stats["max_score"] = max(cve_stats["max_score"], score)
                if score >= 9.0:
                    cvss_dist["critical"] += 1
                elif score >= 7.0:
                    cvss_dist["high"] += 1
                elif score >= 4.0:
                    cvss_dist["medium"] += 1
                else:
                    cvss_dist["low"] += 1
                pkg_cve_counts[pkg_name] = pkg_cve_counts.get(pkg_name, 0) + 1

        top_products = sorted(pkg_cve_counts.items(), key=lambda x: x[1], reverse=True)[:5]
        max_pkg_count = top_products[0][1] if top_products else 1

        return render_template(
            "cve_review.html",
            scan_result=latest,
            actionable_cves=actionable_cves,
            review_only_cves=review_only_cves,
            summary=summary,
            cve_stats=cve_stats,
            cvss_dist=cvss_dist,
            total_cves=total_cves,
            top_products=top_products,
            max_pkg_count=max_pkg_count,
        ), 200

    @app.route("/findings")
    def findings() -> tuple[str, int]:
        """Findings Page — Triage + Hunt Engine Findings (G5)."""
        latest = get_latest_scan()
        if latest is not None:
            report_data = latest.report_data
            triage_findings = report_data.get("findings") or []
            hunt_findings = report_data.get("hunt_findings") or []
            summary = report_data.get("summary", {})
        else:
            triage_findings = []
            hunt_findings = []
            summary = {}

        sev_counts = {"critical": 0, "warning": 0, "info": 0}
        for f in list(triage_findings) + list(hunt_findings):
            s = f.get("severity", "") if isinstance(f, dict) else getattr(f, "severity", "")
            sev_counts[s] = sev_counts.get(s, 0) + 1

        return render_template(
            "findings.html",
            scan_result=latest,
            triage_findings=triage_findings,
            hunt_findings=hunt_findings,
            summary=summary,
            sev_counts=sev_counts,
        ), 200

    @app.route("/findings/<engine>/<int:index>")
    def finding_detail(engine: str, index: int) -> tuple[str, int]:
        """Finding Detail Page — einzelnes Finding mit Evidence (G8)."""
        latest = get_latest_scan()
        if latest is None:
            return render_template("finding_detail.html", scan_result=None,
                                   finding=None, engine=engine, index=index,
                                   evidence_items=[]), 200

        rd = latest.report_data
        if engine == "triage":
            finding_list = rd.get("findings") or []
        elif engine == "hunt":
            finding_list = rd.get("hunt_findings") or []
        else:
            return redirect(url_for("findings"))

        if index < 0 or index >= len(finding_list):
            return redirect(url_for("findings"))

        f = finding_list[index]
        # Evidence extrahieren (robust gegen dict/dataclass)
        if isinstance(f, dict):
            evidences = f.get("evidence", []) or []
        else:
            evidences = getattr(f, "evidence", []) or []

        evidence_items = []
        for ev in evidences:
            if isinstance(ev, dict):
                evidence_items.append({
                    "source": ev.get("source", "") or "",
                    "check_id": ev.get("check_id", "") or "",
                    "title": ev.get("title", "") or "",
                    "value": str(ev.get("value", "") or ""),
                    "raw_ref": ev.get("raw_ref", "") or "",
                })
            else:
                evidence_items.append({
                    "source": getattr(ev, "source", "") or "",
                    "check_id": getattr(ev, "check_id", "") or "",
                    "title": getattr(ev, "title", "") or "",
                    "value": str(getattr(ev, "value", "") or ""),
                    "raw_ref": getattr(ev, "raw_ref", "") or "",
                })

        return render_template(
            "finding_detail.html",
            scan_result=latest,
            finding=f if isinstance(f, dict) else {
                "finding_id": getattr(f, "finding_id", ""),
                "rule_id": getattr(f, "rule_id", ""),
                "severity": getattr(f, "severity", ""),
                "confidence": getattr(f, "confidence", ""),
                "category": getattr(f, "category", ""),
                "title": getattr(f, "title", ""),
                "summary": getattr(f, "summary", ""),
                "recommendation": getattr(f, "recommendation", ""),
            },
            engine=engine,
            index=index,
            evidence_items=evidence_items,
        ), 200

    @app.route("/report")
    def report() -> tuple[str, int]:
        """Reports & Hunt Packs Hub (G-Report).

        Zeigt Übersicht über generierte Reports, Hunt Packs und Exporte.
        Liest get_latest_scan() für echte Scan-Metadaten.

        Returns:
            tuple: Reports-Hub HTML mit HTTP 200
        """
        latest = get_latest_scan()
        summary = latest.report_data.get("summary", {}) if latest is not None else {}
        return render_template("reports_hub.html", scan_result=latest, summary=summary), 200

    @app.route("/report/latest")
    def report_latest() -> tuple[str, int]:
        """Eingebetteter Scan-Report in App-Shell.

        Zeigt letzten Scan in der App-Shell (Sidebar + Topbar).
        Fällt auf Testdaten zurück wenn noch kein Scan gelaufen ist.

        Returns:
            tuple: App-Shell mit eingebettetem Report und HTTP 200
        """
        latest = get_latest_scan()
        if latest is not None:
            report_data = latest.report_data
            scan_meta: ScanResult | None = latest
        else:
            report_data = _get_test_report_data()
            scan_meta = None
        content = render_report_html(report_data, embedded=True)
        return render_template("app_report.html", report_content=content, scan_meta=scan_meta), 200

    @app.post("/scan/security-only")
    def scan_security_only() -> tuple[str, int]:
        """Lokale Security-Only Scan als Web-Endpoint.

        Führt nur lokale PC-Sicherheitschecks aus (wie CLI --security-only).
        Keine CVE-Scans, keine Netzwerk-Analyse.
        Bei Fehler: ruhige Fehlerseite statt Crash.

        Returns:
            tuple: HTML-Report mit HTTP 200, oder Fehlerseite mit HTTP 500
        """
        try:
            report_data = run_security_only_web_scan()
            result = save_latest_scan(report_data, "security_only")
            content = render_report_html(report_data, embedded=True)
            return render_template("app_report.html", report_content=content, scan_meta=result), 200
        except Exception:  # noqa: BLE001
            error_html = """
            <!DOCTYPE html>
            <html lang="de">
            <head>
                <meta charset="UTF-8">
                <title>Scan Error</title>
                <style>
                    body {
                        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
                        background: #080c14;
                        color: #f5f7fb;
                        padding: 2rem;
                    }
                    h1 { color: #ff5a36; }
                    a { color: #00d4ff; }
                </style>
            </head>
            <body>
                <h1>Scan konnte nicht abgeschlossen werden</h1>
                <p>Bitte überprüfen Sie die CLI oder versuchen Sie es später erneut.</p>
                <p><a href="/">&#8592; Zurück zum Dashboard</a></p>
            </body>
            </html>
            """
            return error_html, 500

    @app.post("/scan/full")
    def scan_full() -> tuple[str, int]:
        """Vollständiger Triage-Scan als Web-Endpoint (Commit 13).

        Führt aus wie CLI `triage.py` ohne --no-network / --no-patch:
        1. Sammelt Software-Inventar
        2. Führt CVE-Scan durch
        3. Führt Netzwerk-Analyse durch (skip_consent=True für Web)
        4. Führt lokale Sicherheitschecks durch
        5. Baut Findings via Korrelation-Engine
        6. Strukturiert Report-Daten

        Wichtig: READ-ONLY für Patching. Keine Installation, nur Status-Anzeige.
        Benötigt consent_network=true als POST Parameter.
        Bei Fehler: ruhige Fehlerseite statt Crash.

        Returns:
            tuple: HTML-Report mit HTTP 200, Fehlerseite mit HTTP 500, oder
                   Consent-Fehler mit HTTP 400
        """
        # Überprüfe Consent (Commit 13: User muss explizit zustimmen)
        consent = request.form.get("consent_network", "false")
        if consent.lower() != "true":
            error_html = """
            <!DOCTYPE html>
            <html lang="de">
            <head>
                <meta charset="UTF-8">
                <title>Zustimmung erforderlich</title>
                <style>
                    body {
                        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
                        background: #080c14;
                        color: #f5f7fb;
                        padding: 2rem;
                    }
                    h1 { color: #ff6b00; }
                    a { color: #00d4ff; }
                </style>
            </head>
            <body>
                <h1>Zustimmung erforderlich</h1>
                <p>
                    Bitte akzeptieren Sie die Zustimmung zur Netzwerk-Analyse
                    um die vollständige Triage durchzuführen.
                </p>
                <p><a href="/">Zurück zum Dashboard</a></p>
            </body>
            </html>
            """
            return error_html, 400

        try:
            report_data = run_full_web_scan()
            result = save_latest_scan(report_data, "full")
            content = render_report_html(report_data, embedded=True)
            return render_template("app_report.html", report_content=content, scan_meta=result), 200
        except Exception:  # noqa: BLE001
            error_html = """
            <!DOCTYPE html>
            <html lang="de">
            <head>
                <meta charset="UTF-8">
                <title>Scan Error</title>
                <style>
                    body {
                        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
                        background: #080c14;
                        color: #f5f7fb;
                        padding: 2rem;
                    }
                    h1 { color: #ff5a36; }
                    a { color: #00d4ff; }
                </style>
            </head>
            <body>
                <h1>Scan konnte nicht abgeschlossen werden</h1>
                <p>
                    Es wurden keine Änderungen am System vorgenommen.
                    Bitte erneut versuchen oder CLI nutzen.
                </p>
                <p><a href="/">Zurück zum Dashboard</a></p>
            </body>
            </html>
            """
            return error_html, 500

    @app.route("/evidence")
    def evidence() -> tuple[str, int]:
        """Evidence Page — alle Evidence-Objekte aus Findings, pro Finding aufgelistet."""
        latest = get_latest_scan()
        if latest is not None:
            rd = latest.report_data
            triage_findings = rd.get("findings") or []
            hunt_findings = rd.get("hunt_findings") or []
        else:
            triage_findings = []
            hunt_findings = []

        evidence_items = _collect_evidence_items(triage_findings, hunt_findings)

        source_counts: dict[str, int] = {}
        sev_counts: dict[str, int] = {}
        triage_ev_count = 0
        hunt_ev_count = 0
        linked_finding_ids: set[str] = set()
        for ev in evidence_items:
            s = ev["source"]
            source_counts[s] = source_counts.get(s, 0) + 1
            sev = ev["linked_severity"]
            sev_counts[sev] = sev_counts.get(sev, 0) + 1
            if ev["engine"] == "hunt":
                hunt_ev_count += 1
            else:
                triage_ev_count += 1
            linked_finding_ids.add(ev["linked_finding_id"])

        return render_template(
            "evidence.html",
            scan_result=latest,
            triage_findings=triage_findings,
            hunt_findings=hunt_findings,
            evidence_items=evidence_items,
            source_counts=source_counts,
            sev_counts=sev_counts,
            total=len(evidence_items),
            triage_ev_count=triage_ev_count,
            hunt_ev_count=hunt_ev_count,
            linked_findings_count=len(linked_finding_ids),
        ), 200

    @app.route("/updates")
    def updates() -> tuple[str, int]:
        """Software Updates — CVE-betroffene Pakete mit winget-Hinweisen (read-only)."""
        latest = get_latest_scan()
        if latest is not None:
            rd = latest.report_data
            actionable_cves = rd.get("actionable_cves") or []
        else:
            actionable_cves = []

        update_packages = _build_update_packages(actionable_cves)
        crit_count = sum(1 for p in update_packages if p["max_score"] >= 9.0)
        high_count = sum(1 for p in update_packages if 7.0 <= p["max_score"] < 9.0)

        return render_template(
            "updates.html",
            scan_result=latest,
            update_packages=update_packages,
            total_packages=len(update_packages),
            crit_count=crit_count,
            high_count=high_count,
        ), 200

    @app.route("/settings", methods=["GET"])
    def settings() -> tuple[str, int]:
        """Settings Page — NVD API Key, Cache, Scan-Einstellungen, Datenschutz."""
        cfg = load_config()
        cache_info = get_cache_info()
        cleared = request.args.get("cleared")
        saved = request.args.get("saved")
        return render_template(
            "settings.html",
            cfg=cfg,
            cache_info=cache_info,
            cleared=cleared,
            saved=saved,
        ), 200

    @app.post("/settings/save")
    def settings_save() -> object:
        """Speichere Settings aus dem Formular in config.json."""
        cfg = {
            "nvd_api_key": request.form.get("nvd_api_key", "").strip(),
            "max_packages": int(request.form.get("max_packages", 0) or 0),
            "network_consent_default": request.form.get("network_consent_default") == "on",
            "upload_enabled": request.form.get("upload_enabled") == "on",
            "upload_api_key": request.form.get("upload_api_key", "").strip(),
        }
        save_config(cfg)
        return redirect(url_for("settings", saved="1"))

    @app.post("/settings/clear-cache")
    def settings_clear_cache() -> object:
        """Leere den NVD-Cache."""
        deleted = clear_cache()
        return redirect(url_for("settings", cleared=str(deleted)))

    @app.route("/hunt-events")
    def hunt_events_page() -> tuple[str, int]:
        """Hunt Events Page — SOC Event Viewer mit Prozess/Netzwerk-Kontext (G11)."""
        import json
        import socket

        from hunting.hunt_events import hunt_findings_to_flow_events

        latest = get_latest_scan()
        hunt_findings = []
        all_artifacts = []
        # GeoIP-Index: destination_ip → {country, city, org, asn}
        _geoip_index: dict[str, dict] = {}
        if latest is not None:
            hunt_findings = latest.report_data.get("hunt_findings") or []
            all_artifacts = latest.report_data.get("collected_artifacts") or []
            # NetworkFlows aus gespeichertem Scan für GeoIP-Lookup
            for nf in (latest.report_data.get("network_flows") or []):
                ip = nf.get("destination_ip", "")
                if ip and ip not in _geoip_index:
                    _geoip_index[ip] = {
                        "geoip_country": nf.get("geoip_country", ""),
                        "geoip_city":    nf.get("geoip_city", ""),
                        "geoip_org":     nf.get("geoip_org", ""),
                        "geoip_asn":     nf.get("geoip_asn", ""),
                    }

        # NetworkFlowEvents erzeugen
        hostname = ""
        try:
            hostname = socket.gethostname()
        except Exception:
            pass

        # Lokale Interfaces fuer MAC-Lookup
        local_identities = []
        try:
            from hunting.network_identity import get_local_network_identities
            local_identities = get_local_network_identities()
        except Exception:
            pass

        # N3: NetworkFlow → HuntEvents aus gespeicherten network_flows
        nf_events = nf_to_events(
            latest.report_data.get("network_flows", []) if latest else []
        )

        # Findings-basierte Hunt Events (wie bisher)
        flow_events = hunt_findings_to_flow_events(
            hunt_findings,
            local_identities=local_identities,
            hostname=hostname,
            all_artifacts=all_artifacts,
        )

        # GeoIP Fallback: Fuer Finding Events ohne GeoIP im gespeicherten Index
        # → fresh lookup via lookup_geoip() (gecacht, 24h TTL).
        # Greift wenn Scan-Zeit-Lookup fehlschlug (Rate-Limit, kurze API-Downtime, ...).
        # lookup_geoip() schlaegt intern Memory-Cache → Datei-Cache → API-Call nach.
        _geoip_miss = {
            e.destination_ip for e in flow_events
            if e.destination_ip
            and not _geoip_index.get(e.destination_ip, {}).get("geoip_country")
        }
        for _miss_ip in _geoip_miss:
            try:
                _geo = lookup_geoip(_miss_ip)
                if _geo.country and _geo.country != "Unknown":
                    _geoip_index[_miss_ip] = {
                        "geoip_country": _geo.country,
                        "geoip_city":    _geo.city,
                        "geoip_org":     _geo.org,
                        "geoip_asn":     _geo.asn,
                    }
            except Exception:
                pass  # GeoIP Fallback nicht kritisch — kein Logging noetig

        # N7: Process Snapshot Diff aus gespeichertem Scan
        proc_diff: dict = {}
        if latest is not None:
            proc_diff = latest.report_data.get("process_snapshot_diff") or {}
        proc_started         = proc_diff.get("started")      or []
        proc_terminated      = proc_diff.get("terminated")   or []
        proc_unchanged_count = proc_diff.get("unchanged_count") or 0
        # N9: Process-Network-Links
        proc_links: list = []
        if latest is not None:
            proc_links = latest.report_data.get("process_network_links") or []

        # Stats berechnen (Findings-Events + NetworkFlow-Events + Process Events)
        stats = {
            "remote_access":   sum(1 for e in flow_events if "remote" in (e.category or "")),
            "process_context": sum(1 for e in flow_events if "process" in (e.category or "")),
            "high_confidence": sum(1 for e in flow_events if e.confidence == "high"),
            "evidence_total":  sum(len(e.evidence) for e in flow_events),
            # N3 NetworkFlow Events
            "nf_total":        len(nf_events),
            "nf_outbound":     sum(1 for e in nf_events if e.direction == "outbound"),
            "nf_listen":       sum(1 for e in nf_events if e.direction == "listen"),
            "nf_local":        sum(1 for e in nf_events if e.direction == "local"),
            # N4: GeoIP-angereicherte Flows
            "nf_geoip":        sum(1 for e in nf_events if e.geoip_country),
            # N7: Process Snapshot Diff
            "proc_started":         len(proc_started),
            "proc_terminated":      len(proc_terminated),
            "proc_unchanged_count": proc_unchanged_count,
        }

        # Flow Events als JSON für JS
        flow_dicts = []
        for e in flow_events:
            flow_dicts.append({
                "event_id": e.event_id, "timestamp": e.timestamp,
                "rule_id": e.rule_id, "category": e.category,
                "severity": e.severity, "confidence": e.confidence,
                "title": e.title, "summary": e.summary,
                "recommendation": e.recommendation,
                "source_host": e.source_host, "source_ip": e.source_ip,
                "source_port": e.source_port, "source_mac": e.source_mac,
                "destination_ip": e.destination_ip,
                "destination_port": e.destination_port,
                "destination_fqdn": e.destination_fqdn,
                "destination_mac": e.destination_mac,
                "protocol": e.protocol, "state": e.state,
                "direction": e.direction,
                "process_name": e.process_name, "pid": e.pid,
                "process_path": e.process_path, "user": e.user,
                "parent_process": e.parent_process,
                "command_line": e.command_line,
                "sha256": e.sha256, "signed": e.signed,
                "signer": e.signer,
                "bytes_sent": e.bytes_sent,
                "bytes_received": e.bytes_received,
                "payload": e.payload,
                "evidence": e.evidence,
                # GeoIP — aus network_flows per destination_ip
                **_geoip_index.get(e.destination_ip or "", {
                    "geoip_country": "", "geoip_city": "",
                    "geoip_org": "", "geoip_asn": "",
                }),
            })

        # N3 NetworkFlow Events als JSON für JS
        nf_dicts = []
        for nfe in nf_events:
            nf_dicts.append({
                "event_id": nfe.event_id, "event_type": nfe.event_type,
                "timestamp": nfe.timestamp, "direction": nfe.direction,
                "status": nfe.status, "protocol": nfe.protocol,
                "source_ip": nfe.source_ip, "source_port": nfe.source_port,
                "source_mac": nfe.source_mac, "source_interface": nfe.source_interface,
                "destination_ip": nfe.destination_ip,
                "destination_port": nfe.destination_port,
                "destination_fqdn": nfe.destination_fqdn,
                "process_name": nfe.process_name, "pid": nfe.pid,
                "process_path": nfe.process_path, "process_user": nfe.process_user,
                "geoip_country": nfe.geoip_country, "geoip_city": nfe.geoip_city,
                "geoip_org": nfe.geoip_org, "geoip_asn": nfe.geoip_asn,
                "risk": nfe.risk, "severity": nfe.severity, "flags": nfe.flags,
                "title": nfe.title, "summary": nfe.summary,
                # Felder die das Template erwartet (Kompatibilität mit FindingFlowEvent)
                "rule_id": nfe.event_type, "category": "network_flow",
                "confidence": "medium" if nfe.risk == "HIGH" else "low",
                "recommendation": "",
                "source_host": "",
                "destination_mac": "", "state": nfe.status,
                "user": nfe.process_user, "parent_process": "",
                "command_line": "", "sha256": "", "signed": "", "signer": "",
                "bytes_sent": "—", "bytes_received": "—",
                "payload": "", "evidence": [],
                **_geoip_index.get(nfe.destination_ip or "", {
                    "geoip_country": nfe.geoip_country,
                    "geoip_city": nfe.geoip_city,
                    "geoip_org": nfe.geoip_org,
                    "geoip_asn": nfe.geoip_asn,
                }),
            })

        return render_template(
            "hunt_events.html",
            scan_result=latest,
            flow_events=flow_events,
            flow_events_json=json.dumps(flow_dicts, ensure_ascii=False),
            nf_events=nf_events,
            nf_events_json=json.dumps(nf_dicts, ensure_ascii=False),
            # N7 Process Snapshot Diff
            proc_started=proc_started,
            proc_terminated=proc_terminated,
            proc_unchanged_count=proc_unchanged_count,
            proc_diff_available=(proc_diff != {}),
            proc_started_json=json.dumps(proc_started, ensure_ascii=False, default=str),
            proc_terminated_json=json.dumps(proc_terminated, ensure_ascii=False, default=str),
            # N9: Process-Network-Links
            proc_links_json=json.dumps(proc_links, ensure_ascii=False, default=str),
            stats=stats,
        ), 200

    # ── N5: Hunt Events Export ────────────────────────────────

    @app.get("/hunt-events/export.json")
    def hunt_events_export_json() -> tuple:
        """N5: Exportiert Finding Events + Network Flow Events als JSON.

        Returns:
            application/json mit Content-Disposition (scan_id im Dateinamen).
            404 wenn kein Scan vorhanden.
        """
        from flask import Response

        from hunt_events_export import build_export_rows, rows_to_json
        from hunting.hunt_events import hunt_findings_to_flow_events

        latest = get_latest_scan()
        if latest is None:
            return (
                json.dumps({"error": "Kein Scan vorhanden — bitte zuerst einen Scan starten."}),
                404,
                {"Content-Type": "application/json"},
            )

        hunt_findings = latest.report_data.get("hunt_findings") or []
        network_flows = latest.report_data.get("network_flows") or []
        _nf = nf_to_events(network_flows)
        _fe = hunt_findings_to_flow_events(hunt_findings, local_identities=[], hostname="",
                                           all_artifacts=[])

        rows = build_export_rows(_fe, _nf, latest.scan_id, latest.scan_type, latest.created_at)
        body = rows_to_json(rows)
        filename = f"hunt_events_{latest.scan_id[:8]}.json"
        return Response(
            body,
            mimetype="application/json",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.get("/hunt-events/export.csv")
    def hunt_events_export_csv() -> tuple:
        """N5: Exportiert Finding Events + Network Flow Events als CSV.

        Returns:
            text/csv mit Content-Disposition (scan_id im Dateinamen).
            404 wenn kein Scan vorhanden.
        """
        from flask import Response

        from hunt_events_export import build_export_rows, rows_to_csv
        from hunting.hunt_events import hunt_findings_to_flow_events

        latest = get_latest_scan()
        if latest is None:
            return (
                json.dumps({"error": "Kein Scan vorhanden — bitte zuerst einen Scan starten."}),
                404,
                {"Content-Type": "application/json"},
            )

        hunt_findings = latest.report_data.get("hunt_findings") or []
        network_flows = latest.report_data.get("network_flows") or []
        _nf = nf_to_events(network_flows)
        _fe = hunt_findings_to_flow_events(hunt_findings, local_identities=[], hostname="",
                                           all_artifacts=[])

        rows = build_export_rows(_fe, _nf, latest.scan_id, latest.scan_type, latest.created_at)
        body = rows_to_csv(rows)
        filename = f"hunt_events_{latest.scan_id[:8]}.csv"
        return Response(
            body,
            mimetype="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.route("/hunt-packs")
    def hunt_packs() -> tuple[str, int]:
        """Hunt Packs Page — Übersicht über alle Hunt Packs und Regeln (G9)."""
        latest = get_latest_scan()
        hunt_findings = []
        if latest is not None:
            hunt_findings = latest.report_data.get("hunt_findings") or []

        # Hunt Packs definieren (statisch aus dem Code)
        packs = _build_hunt_packs(hunt_findings)
        total_rules = sum(p["rules"] for p in packs)
        active_packs = sum(1 for p in packs if p["status"] == "Aktiv")

        return render_template(
            "hunt_packs.html",
            scan_result=latest,
            packs=packs,
            hunt_findings=hunt_findings,
            total_rules=total_rules,
            active_packs=active_packs,
        ), 200

    @app.route("/scan-store")
    def scan_store() -> tuple[str, int]:
        """Scan Store Page — Übersicht aller gespeicherten Scans (G10)."""
        scans = list_scans()
        scan_summaries = []
        for s in scans:
            rd = s.report_data
            summary = rd.get("summary", {}) or {}
            findings = rd.get("findings") or []
            hunt_f = rd.get("hunt_findings") or []
            scan_failed = rd.get("_scan_status") == "failed"
            scan_summaries.append({
                "scan_id": s.scan_id,
                "scan_type": s.scan_type,
                "created_at": s.created_at,
                "findings_count": len(findings),
                "hunt_findings_count": len(hunt_f),
                "cve_count": summary.get("actionable_cves", 0) or 0,
                "artifacts_count": len(rd.get("collected_artifacts") or []),
                "status": "Fehlgeschlagen" if scan_failed else "Abgeschlossen",
                "error": rd.get("_scan_error", "") if scan_failed else "",
            })

        # Stats
        total = len(scans)
        triage_count = sum(1 for s in scans if s.scan_type != "full")
        full_count = sum(1 for s in scans if s.scan_type == "full")
        oldest = scans[-1].created_at[:10] if scans else "—"
        newest = scans[0].created_at[:10] if scans else "—"

        return render_template(
            "scan_store.html",
            scans=scan_summaries,
            total=total,
            triage_count=triage_count,
            full_count=full_count,
            oldest=oldest,
            newest=newest,
        ), 200

    # ── False Positive API ────────────────────────────────

    @app.get("/api/false-positive")
    def api_fp_list() -> tuple[str, int]:
        """Gibt alle False-Positive-Markierungen als JSON-Liste zurück."""
        fps = list_false_positives()
        return json.dumps([
            {"rule_id": f.rule_id, "reason": f.reason, "marked_at": f.marked_at}
            for f in fps
        ]), 200

    @app.post("/api/false-positive")
    def api_fp_mark() -> tuple[str, int]:
        """Markiert eine rule_id als False Positive.

        Body (JSON oder Form): {"rule_id": "...", "reason": "..."}
        """
        data = request.get_json(silent=True) or {}
        rule_id = str(data.get("rule_id", "") or "").strip()
        reason  = str(data.get("reason",  "") or "").strip()
        if not rule_id:
            return json.dumps({"error": "rule_id fehlt"}), 400
        fp = mark_false_positive(rule_id, reason)
        return json.dumps({
            "rule_id": fp.rule_id, "reason": fp.reason, "marked_at": fp.marked_at,
        }), 200

    @app.delete("/api/false-positive/<rule_id>")
    def api_fp_unmark(rule_id: str) -> tuple[str, int]:
        """Entfernt die False-Positive-Markierung für eine rule_id."""
        removed = unmark_false_positive(rule_id)
        if removed:
            return json.dumps({"status": "removed", "rule_id": rule_id}), 200
        return json.dumps({"error": "Keine Markierung gefunden", "rule_id": rule_id}), 404

    # ── G11: Scan Progress UX ─────────────────────────────

    @app.post("/scan/start/security-only")
    def scan_start_security_only() -> tuple[str, int]:
        """Startet Security-Only Scan als Background-Job.

        Lehnt einen zweiten Scan ab solange einer läuft (Lock).

        Returns:
            JSON {"scan_id": "...", "redirect": "/scan/progress/..."}
            oder 409 wenn bereits ein Scan läuft.
        """
        if not _scan_lock.acquire(blocking=False):
            return json.dumps({"error": "Ein Scan läuft bereits — bitte warten."}), 409
        job = create_job("security_only")
        t = threading.Thread(
            target=_run_security_only_job,
            args=(job.scan_id,),
            daemon=True,
        )
        t.start()
        return json.dumps({"scan_id": job.scan_id,
                           "redirect": f"/scan/progress/{job.scan_id}"}), 200

    @app.post("/scan/start/full")
    def scan_start_full_bg() -> tuple[str, int]:
        """Startet Full Scan als Background-Job.

        Lehnt einen zweiten Scan ab solange einer läuft (Lock).

        Returns:
            JSON {"scan_id": "...", "redirect": "/scan/progress/..."}
            oder 400 ohne Consent, oder 409 wenn bereits laufend.
        """
        consent = request.form.get("consent_network", "false")
        if consent.lower() != "true":
            return json.dumps({"error": "Zustimmung zur Netzwerkanalyse erforderlich"}), 400
        if not _scan_lock.acquire(blocking=False):
            return json.dumps({"error": "Ein Scan läuft bereits — bitte warten."}), 409
        job = create_job("full")
        t = threading.Thread(
            target=_run_full_job,
            args=(job.scan_id,),
            daemon=True,
        )
        t.start()
        return json.dumps({"scan_id": job.scan_id,
                           "redirect": f"/scan/progress/{job.scan_id}"}), 200

    @app.get("/scan/status/<scan_id>")
    def scan_status(scan_id: str) -> tuple[str, int]:
        """Gibt den aktuellen Job-Status als JSON zurueck."""
        job = get_job(scan_id)
        if job is None:
            return json.dumps({"error": "Scan nicht gefunden"}), 404
        return json.dumps(job.to_dict()), 200

    @app.get("/scan/progress/<scan_id>")
    def scan_progress_page(scan_id: str) -> tuple[str, int]:
        """Zeigt die Fortschritts-Seite fuer einen laufenden Scan."""
        job = get_job(scan_id)
        if job is None:
            return redirect("/")
        return render_template("scan_progress.html", job=job.to_dict()), 200

    @app.get("/scan/result/<scan_id>")
    def scan_result(scan_id: str) -> tuple[str, int]:
        """Gibt Scan-Ergebnis-Status zurueck.

        Returns:
            200 wenn completed, 202 wenn laufend, 500 wenn failed, 404 wenn unbekannt.
        """
        job = get_job(scan_id)
        if job is None:
            return json.dumps({"error": "Scan nicht gefunden"}), 404
        if job.status == "completed":
            return json.dumps({
                "status": "completed",
                "redirect": "/scan-store",
                "result_scan_id": job.result_scan_id,
            }), 200
        if job.status == "failed":
            return json.dumps({
                "status": "failed",
                "error": job.error or "Scan fehlgeschlagen",
            }), 500
        return json.dumps({"status": job.status, "percent": job.percent,
                           "message": job.message}), 202

    return app


def _collect_evidence_items(
    triage_findings: list,
    hunt_findings: list,
) -> list[dict]:
    """Sammle alle Evidence-Objekte aus Findings als flache Liste."""
    items: list[dict] = []
    for engine, finding_list in [("triage", triage_findings), ("hunt", hunt_findings)]:
        for f in finding_list:
            if isinstance(f, dict):
                finding_id = f.get("finding_id", "")
                finding_title = f.get("title", "")
                finding_severity = f.get("severity", "")
                finding_category = f.get("category", "")
                finding_recommendation = f.get("recommendation", "")
                evidences = f.get("evidence", []) or []
            else:
                finding_id = getattr(f, "finding_id", "")
                finding_title = getattr(f, "title", "")
                finding_severity = getattr(f, "severity", "")
                finding_category = getattr(f, "category", "")
                finding_recommendation = getattr(f, "recommendation", "")
                evidences = getattr(f, "evidence", []) or []

            for i, ev in enumerate(evidences, 1):
                if isinstance(ev, dict):
                    source = ev.get("source", "")
                    check_id = ev.get("check_id", "")
                    title = ev.get("title", "")
                    value = ev.get("value", "")
                    raw_ref = ev.get("raw_ref", "") or ""
                    timestamp = ev.get("timestamp", "") or ""
                else:
                    source = getattr(ev, "source", "")
                    check_id = getattr(ev, "check_id", "")
                    title = getattr(ev, "title", "")
                    value = getattr(ev, "value", "")
                    raw_ref = getattr(ev, "raw_ref", "") or ""
                    timestamp = getattr(ev, "timestamp", "") or ""

                items.append({
                    "ev_id": f"EVD-{finding_id}-{i:03d}",
                    "source": source,
                    "check_id": check_id,
                    "title": title,
                    "value": str(value),
                    "raw_ref": raw_ref,
                    "timestamp": timestamp,
                    "linked_finding": finding_title,
                    "linked_finding_id": finding_id,
                    "linked_severity": finding_severity,
                    "linked_category": finding_category,
                    "linked_recommendation": finding_recommendation,
                    "engine": engine,
                })
    return items


def _build_update_packages(actionable_cves: list) -> list[dict]:
    """Extrahiere Paket-Update-Infos aus actionable_cves."""
    packages: list[dict] = []
    for pkg_result in actionable_cves:
        if isinstance(pkg_result, dict):
            pkg = pkg_result.get("package", {})
            cves = pkg_result.get("cves", [])
        else:
            pkg = getattr(pkg_result, "package", {})
            cves = getattr(pkg_result, "cves", [])

        if isinstance(pkg, dict):
            pkg_name = pkg.get("name", "Unknown")
            pkg_version = pkg.get("version", "")
        else:
            pkg_name = getattr(pkg, "name", "Unknown")
            pkg_version = getattr(pkg, "version", "")

        cve_details: list[dict] = []
        max_score = 0.0
        for cve in (cves or []):
            if isinstance(cve, dict):
                cve_id = cve.get("cve_id", "")
                score = float(cve.get("score", 0) or 0)
                severity = cve.get("severity", "")
                status = cve.get("_match_status", "")
            else:
                cve_id = getattr(cve, "cve_id", "")
                score = float(getattr(cve, "score", 0) or 0)
                severity = getattr(cve, "severity", "")
                status = getattr(cve, "_match_status", "")
            max_score = max(max_score, score)
            cve_details.append({"cve_id": cve_id, "score": score, "severity": severity, "status": status})

        packages.append({
            "name": pkg_name,
            "version": pkg_version,
            "cves": cve_details,
            "cve_count": len(cve_details),
            "max_score": max_score,
            "winget_cmd": f"winget upgrade --id \"{pkg_name}\"",
        })

    packages.sort(key=lambda p: p["max_score"], reverse=True)
    return packages


def _get_test_report_data() -> dict:
    """Erzeuge Testdaten für Report-Viewer.

    Strukturiert wie get_report_data() aus triage.py.
    Kopiert von scripts/render_template_preview.py.

    Returns:
        dict: Strukturierte Report-Daten mit Mock-Werten
    """
    return {
        "scan_mode": "full",
        "generated_at": datetime.now().isoformat(),
        "sys_info": {
            "os_name": "Windows 11",
            "architecture": "x86_64",
            "hostname": "PREVIEW-TEST-PC",
        },
        "packages": [
            {
                "name": "Discord",
                "version": "1.0.9001",
                "source": "windows_registry",
            },
            {
                "name": "OneDrive",
                "version": "24.001.0.1",
                "source": "windows_registry",
            },
            {
                "name": "Python",
                "version": "3.12.1",
                "source": "windows_registry",
            },
            {
                "name": "7-Zip",
                "version": "23.01",
                "source": "windows_registry",
            },
        ],
        "summary": {
            "scan_mode": "full",
            "packages_scanned": 4,
            "cves_total": 6,
            "actionable_cves": 1,
            "findings_total": 1,
            "security_checks_total": 5,
            "network_connections_total": 3,
        },
        "actionable_cves": [
            {
                "package": {"name": "Discord", "version": "1.0.9001"},
                "cves": [
                    {
                        "cve_id": "CVE-2024-43610",
                        "score": 8.5,
                        "severity": "HIGH",
                        "_match_status": "confirmed",
                        "summary": "Remote Code Execution via crafted message",
                    }
                ],
            }
        ],
        "review_only_cves": [
            {
                "package": {"name": "OneDrive", "version": "24.001.0.1"},
                "cves": [
                    {
                        "cve_id": "CVE-2018-0593",
                        "score": 7.1,
                        "severity": "HIGH",
                        "_match_status": "needs_review",
                        "summary": "Old CVE without version range — manual check required",
                    }
                ],
            },
            {
                "package": {"name": "Python", "version": "3.12.1"},
                "cves": [
                    {
                        "cve_id": "CVE-2005-4048",
                        "score": 5.3,
                        "severity": "MEDIUM",
                        "_match_status": "needs_review",
                        "summary": "Very old CVE (21 years) — needs analyst judgment",
                    }
                ],
            },
        ],
        "findings": [
            {
                "finding_id": "finding_001",
                "rule_id": "remote_access_stacking",
                "severity": "warning",
                "confidence": "medium",
                "category": "remote_access",
                "title": "Remote Access Stacking Detected",
                "summary": (
                    "RDP is enabled AND a remote access tool is in Autostart. "
                    "Potential lateral movement vector."
                ),
                "evidence": [
                    {
                        "source": "security_check",
                        "check_id": "smb_rdp",
                        "title": "RDP Check",
                        "value": "RDP enabled",
                        "raw_ref": (
                            "Registry: HKLM\\SYSTEM\\CurrentControlSet\\"
                            "Control\\Terminal Server"
                        ),
                    },
                    {
                        "source": "security_check",
                        "check_id": "autostart_scanner",
                        "title": "Autostart Entry",
                        "value": (
                            "TeamViewer (HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\"
                            "Windows\\CurrentVersion\\Run)"
                        ),
                        "raw_ref": "Registry: HKLM\\SOFTWARE\\...",
                    },
                ],
                "recommendation": (
                    "Review if RDP + TeamViewer combination is intentional. "
                    "If not needed, disable one of them."
                ),
            }
        ],
        "security_results": [
            {
                "id": "windows_update",
                "title": "Windows Update Status",
                "status": "ok",
                "summary": "Latest updates installed (May 2026).",
                "details": ["Last update: 2026-05-20"],
                "recommendation": None,
            },
            {
                "id": "antivirus",
                "title": "Antivirus Status",
                "status": "ok",
                "summary": "Windows Defender is active.",
                "details": ["Status: Active", "Real-time protection: Enabled"],
                "recommendation": None,
            },
            {
                "id": "smb_rdp",
                "title": "RDP / SMBv1 Status",
                "status": "warning",
                "summary": "RDP is enabled. SMBv1 is disabled (good).",
                "details": [
                    "RDP: Enabled (0 = disabled, 1 = enabled)",
                    "SMBv1: Disabled",
                ],
                "recommendation": "Disable RDP if not needed. If needed, use VPN.",
            },
            {
                "id": "hosts_file",
                "title": "Hosts File Check",
                "status": "ok",
                "summary": "No suspicious DNS hijacking detected.",
                "details": ["Standard entries only (localhost, loopback)"],
                "recommendation": None,
            },
            {
                "id": "autostart",
                "title": "Autostart Programs",
                "status": "warning",
                "summary": "5 known vendors, 2 unknown entries.",
                "details": [
                    "Known: Windows Update, Defender, OneDrive, Discord, 7-Zip",
                    "Unknown: CustomToolA, MysteryService",
                ],
                "recommendation": (
                    "Investigate CustomToolA and MysteryService if you "
                    "don't recognize them."
                ),
            },
        ],
        "network_results": [
            {
                "status": "ESTABLISHED",
                "pid": 2048,
                "process_name": "discord.exe",
                "proc_user": "Administrator",
                "proc_exe": (
                    "C:\\Users\\Admin\\AppData\\Local\\Discord\\"
                    "app-1.0.9001\\Discord.exe"
                ),
                "local_address": "192.168.1.100",
                "local_port": 52841,
                "remote_address": "1.2.3.4",
                "remote_port": 443,
                "country": "US",
                "asn": "AS12389",
                "organization": "Discord Inc.",
                "city": "San Francisco",
            },
            {
                "status": "ESTABLISHED",
                "pid": 3456,
                "process_name": "chrome.exe",
                "proc_user": "Administrator",
                "proc_exe": (
                    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"
                ),
                "local_address": "192.168.1.100",
                "local_port": 52842,
                "remote_address": "142.251.41.14",
                "remote_port": 443,
                "country": "US",
                "asn": "AS15169",
                "organization": "Google",
                "city": "Mountain View",
            },
            {
                "status": "LISTEN",
                "pid": 4567,
                "process_name": "sshd.exe",
                "proc_user": "SYSTEM",
                "proc_exe": "C:\\Program Files\\OpenSSH\\sshd.exe",
                "local_address": "0.0.0.0",
                "local_port": 22,
                "remote_address": "N/A",
                "remote_port": 0,
                "country": None,
                "asn": None,
                "organization": "Listening",
                "city": "Local",
            },
        ],
        "patchable_names": ["Discord", "OneDrive"],
    }


def run_security_only_web_scan() -> dict:
    """Lokale Security-Only Scan für Web-Endpoint (Commit 11).

    Führt aus wie CLI `triage.py --security-only`:
    1. Sammelt System-Informationen
    2. Führt nur lokale Sicherheitschecks aus
    3. Baut Findings via Korrelation-Engine
    4. Strukturiert Report-Daten

    Keine CVE-Scans, keine Netzwerk-Analyse, keine Patch-Manager.

    Returns:
        dict: Strukturierte Report-Daten für render_report_html()

    Raises:
        Exception: Falls Scan-Funktion fehlschlägt (wird in Route gehandhabt)
    """
    sys_info = get_system_info()
    security_results = run_home_security_checks_safe()
    findings = build_findings_safe(security_results, [], [])

    # Artefakte für Security-Only: kein Process-Enrichment (kein Netzwerk),
    # aber EventLog Artefakte für Hunt Events / Scan Store
    extra_artifacts = collect_extra_artifacts_safe([])

    hunt_findings = run_default_hunts_safe(
        security_results, [], [],
        extra_artifacts=extra_artifacts,
    )

    report_data = get_report_data(
        sys_info=sys_info,
        packages=[],
        cve_results=[],
        network_results=[],
        security_results=security_results,
        findings=findings,
        hunt_findings=hunt_findings,
        patchable_names=None,
    )

    # Extra-Artefakte in report_data einbetten
    report_data["collected_artifacts"] = [
        dataclasses.asdict(a) if dataclasses.is_dataclass(a) else dict(a)
        for a in extra_artifacts
    ]

    return report_data


def run_full_web_scan() -> dict:
    """Vollständiger Triage-Scan für Web-Endpoint (Commit 12).

    Führt aus wie CLI `triage.py` ohne --no-network / --no-patch:
    1. Sammelt System-Informationen
    2. Sammelt Software-Inventar
    3. Führt CVE-Scan durch
    4. Führt Netzwerk-Analyse durch (skip_consent=True für Web-GUI)
    5. Führt lokale Sicherheitschecks durch
    6. Baut Findings via Korrelation-Engine (findings.py)
    7. Führt Hunt Engine parallel aus (hunting/default_engine.py — crash-sicher)
    8. Strukturiert Report-Daten

    Wichtig: READ-ONLY für Patching. Keine Installation, nur Status.

    Returns:
        dict: Strukturierte Report-Daten für render_report_html()

    Raises:
        Exception: Falls eine Scan-Funktion fehlschlägt (wird in Route gehandhabt)
    """
    # 1. System-Info
    sys_info = get_system_info()

    # 2. Software-Inventar
    packages = collect_software()

    # 3. CVE-Scan
    cve_results = scan_cves(packages)

    # 4. Netzwerk-Analyse
    # WICHTIG: skip_consent=True für Web-GUI (kein User-Dialog am Terminal)
    network_results = run_network_analysis(skip_consent=True)

    # 5. Lokale Sicherheitschecks
    security_results = run_home_security_checks_safe()

    # 6. Findings bauen
    findings = build_findings_safe(security_results, network_results, cve_results)

    # 7. Artefakte sammeln (Process Context + EventLog) — einmal, für Hunt + Persistenz
    extra_artifacts = collect_extra_artifacts_safe(network_results)

    # 8. Hunt Engine ausfuehren mit vorgesammelten Artefakten (kein doppelter PS-Aufruf)
    hunt_findings = run_default_hunts_safe(
        security_results, network_results, cve_results,
        extra_artifacts=extra_artifacts,
    )

    # 9. Report-Daten strukturieren
    report_data = get_report_data(
        sys_info=sys_info,
        packages=packages,
        cve_results=cve_results,
        network_results=network_results,
        security_results=security_results,
        findings=findings,
        hunt_findings=hunt_findings,
        patchable_names=None,  # Keine Patch-Installation, also None
    )

    # 10. Extra-Artefakte in report_data einbetten (für Hunt Events / Scan Store)
    report_data["collected_artifacts"] = [
        dataclasses.asdict(a) if dataclasses.is_dataclass(a) else dict(a)
        for a in extra_artifacts
    ]

    return report_data


def _build_hunt_packs(hunt_findings: list) -> list[dict]:
    """Erstelle die statische Hunt-Pack-Liste mit Finding-Counts.

    Die Packs sind im Code definiert (keine Konfigurationsdateien).
    Finding-Counts kommen aus dem letzten Scan.
    """
    # Zähle Findings pro rule_id Prefix
    rule_counts: dict[str, int] = {}
    for f in hunt_findings:
        rid = f.get("rule_id", "") if isinstance(f, dict) else getattr(f, "rule_id", "")
        if rid:
            rule_counts[rid] = rule_counts.get(rid, 0) + 1

    def _count_for(prefixes: list[str]) -> int:
        return sum(v for k, v in rule_counts.items() if any(k.startswith(p) for p in prefixes))

    return [
        {
            "name": "Remote Access Hunt Pack",
            "version": "v1.2.0",
            "author": "HuntingThreats",
            "typ": "Defense",
            "rules": 8,
            "description": "Erkennt Remote-Zugriffs-Tools und verschlüsselte Dienste",
            "status": "Aktiv",
            "updated": "25.05.2026",
            "findings": _count_for(["hunt_remote_access", "remote_access"]),
            "top_rules": [
                {"id": "H-RA-001", "name": "RDP Dienst aktiv", "sev": "warning"},
                {"id": "H-RA-002", "name": "TightVNC / VNC Server", "sev": "warning"},
                {"id": "H-RA-003", "name": "AnyDesk erkannt", "sev": "info"},
                {"id": "H-RA-004", "name": "TeamViewer erkannt", "sev": "info"},
                {"id": "H-RA-005", "name": "Offener RDP Port extern erreichbar", "sev": "critical"},
            ],
        },
        {
            "name": "Unsigned Process Pack",
            "version": "v1.1.0",
            "author": "HuntingThreats",
            "typ": "Defense",
            "rules": 7,
            "description": "Unsignierte Prozesse mit Netzwerkaktivität",
            "status": "Aktiv",
            "updated": "24.05.2026",
            "findings": _count_for(["hunt_unsigned"]),
            "top_rules": [
                {"id": "H-UPO-001", "name": "Unsigned Outbound Process", "sev": "warning"},
                {"id": "H-SPP-001", "name": "Suspicious Parent Process", "sev": "warning"},
                {"id": "H-TPP-001", "name": "Temp Path Network Process", "sev": "warning"},
            ],
        },
        {
            "name": "Persistence Hunt Pack",
            "version": "v1.1.0",
            "author": "HuntingThreats",
            "typ": "Defense",
            "rules": 9,
            "description": "Autostart, Scheduled Tasks, Dienste und mehr",
            "status": "Aktiv",
            "updated": "23.05.2026",
            "findings": _count_for(["persistence", "autostart"]),
            "top_rules": [
                {"id": "H-PS-001", "name": "Unbekannter Autostart-Eintrag", "sev": "warning"},
                {"id": "H-PS-002", "name": "Scheduled Task in Temp-Pfad", "sev": "warning"},
            ],
        },
        {
            "name": "Network Anomaly Pack",
            "version": "v1.0.0",
            "author": "HuntingThreats",
            "typ": "Detect",
            "rules": 6,
            "description": "Ungewöhnliche Netzwerkverbindungen und Muster",
            "status": "Aktiv",
            "updated": "22.05.2026",
            "findings": _count_for(["network_", "cve_network"]),
            "top_rules": [
                {"id": "H-NA-001", "name": "Listening auf 0.0.0.0", "sev": "warning"},
                {"id": "H-NA-002", "name": "Verbindung zu unbekanntem Port", "sev": "info"},
            ],
        },
        {
            "name": "CVE Network Exploit Pack",
            "version": "v1.0.0",
            "author": "HuntingThreats",
            "typ": "Detect",
            "rules": 12,
            "description": "Potenzielle CVE-basierte Netzwerkangriffe erkennen",
            "status": "Aktiv",
            "updated": "22.05.2026",
            "findings": _count_for(["cve_network_hunt"]),
            "top_rules": [
                {"id": "H-CVE-001", "name": "CVE mit Netzwerk-Exposure", "sev": "critical"},
                {"id": "H-CVE-002", "name": "CVE auf Listening Port", "sev": "warning"},
            ],
        },
        {
            "name": "Data Exfiltration Pack",
            "version": "v0.9.0",
            "author": "HuntingThreats",
            "typ": "Detect",
            "rules": 5,
            "description": "Mögliche Datenabfluss-Aktivitäten identifizieren",
            "status": "Inaktiv",
            "updated": "20.05.2026",
            "findings": 0,
            "top_rules": [
                {"id": "H-DE-001", "name": "Große ausgehende Transfers", "sev": "warning"},
            ],
        },
    ]


# ─────────────────────────────────────────────────────────────
# G11 — Background-Job-Funktionen
# ─────────────────────────────────────────────────────────────

def _step(scan_id: str, name: str, percent: int, msg: str,
          prev_steps: list[str]) -> None:
    """Markiert vorherige Schritte als done, startet aktuellen Schritt."""
    for prev in prev_steps:
        update_job(scan_id, step_name=prev, step_status="done")
    update_job(
        scan_id,
        status="running",
        current_step=name,
        percent=percent,
        message=msg,
        step_name=name,
        step_status="running",
    )


def _release_scan_lock() -> None:
    """Gibt den globalen Scan-Lock frei (crash-sicher)."""
    try:
        _scan_lock.release()
    except RuntimeError:
        pass  # War nicht gesetzt — ignorieren


def _save_failed_scan(scan_type: str, error: str, partial: dict | None = None) -> None:
    """Speichert einen fehlgeschlagenen Scan mit Fehler-Metadaten.

    Verhindert leeren Scan Store bei Background-Job-Fehler.
    Der Eintrag ist als 'failed' markiert und enthält die Fehlermeldung.
    """
    try:
        base = partial or {}
        report_data: dict = {
            **base,
            "_scan_status": "failed",
            "_scan_error": error[:300],
            "hunt_findings": base.get("hunt_findings", []),
            "findings":      base.get("findings", []),
            "collected_artifacts": base.get("collected_artifacts", []),
            "network_flows": base.get("network_flows", []),
        }
        save_latest_scan(report_data, scan_type)
    except Exception:
        pass  # Letzte Verteidigungslinie — darf nie crashen


def _apply_process_snapshot_diff(report_data: dict, before_snapshot: list) -> None:
    """N6: Berechnet Process Snapshot Diff und fügt ihn zu report_data hinzu.

    Sammelt einen zweiten Snapshot (nach dem Scan) und vergleicht ihn mit
    dem ersten (vor dem Scan). Crash-sicher — ein Fehler bricht den Scan nicht ab.

    Args:
        report_data:     Report-Dict, das um "process_snapshot_diff" ergänzt wird.
        before_snapshot: Prozess-Snapshot vor dem Scan.
    """
    try:
        after_snapshot = collect_process_snapshot()
        diff = diff_process_snapshots(before_snapshot, after_snapshot)
        report_data["process_snapshot_diff"] = {
            "started":         [dataclasses.asdict(e) for e in diff.started],
            "terminated":      [dataclasses.asdict(e) for e in diff.terminated],
            "unchanged_count": len(diff.unchanged),
        }
    except Exception:  # noqa: BLE001
        report_data.setdefault(
            "process_snapshot_diff",
            {"started": [], "terminated": [], "unchanged_count": 0},
        )


def _run_security_only_job(scan_id: str) -> None:
    """Fuehrt Security-Only Scan als Background-Thread aus.

    Aktualisiert den ScanJob in scan_job_store mit Schritt- und Prozentfortschritt.
    Crasht nie — alle Exceptions werden gefangen und als 'failed' markiert.
    """
    from scan_job_store import STEPS_SECURITY_ONLY

    steps = STEPS_SECURITY_ONLY
    done: list[str] = []

    def adv(idx: int, msg: str) -> None:
        pct = int((idx / len(steps)) * 95) + 2
        _step(scan_id, steps[idx], pct, msg, done)
        done.append(steps[idx])

    try:
        update_job(scan_id, status="running", percent=1,
                   message="Scan gestartet...")

        # 0 Systemdaten sammeln
        adv(0, "Systemdaten werden gesammelt...")
        sys_info = get_system_info()

        # 1 Sicherheitschecks
        adv(1, "Lokale Sicherheitschecks werden durchgeführt...")
        security_results = run_home_security_checks_safe()

        # 2 Artefakte sammeln
        adv(2, "EventLog und Prozess-Artefakte werden gesammelt...")
        extra_artifacts = collect_extra_artifacts_safe([])

        # 3 Findings korrelieren
        adv(3, "Findings werden korreliert...")
        findings = build_findings_safe(security_results, [], [])
        hunt_findings = run_default_hunts_safe(
            security_results, [], [],
            extra_artifacts=extra_artifacts,
        )

        # 4 Report speichern
        adv(4, "Report wird gespeichert...")
        report_data = get_report_data(
            sys_info=sys_info,
            packages=[],
            cve_results=[],
            network_results=[],
            security_results=security_results,
            findings=findings,
            hunt_findings=hunt_findings,
            patchable_names=None,
        )
        report_data["collected_artifacts"] = [
            dataclasses.asdict(a) if dataclasses.is_dataclass(a) else dict(a)
            for a in extra_artifacts
        ]
        result = save_latest_scan(report_data, "security_only")

        # Alle Schritte abschließen
        for s in steps:
            update_job(scan_id, step_name=s, step_status="done")

        update_job(
            scan_id,
            status="completed",
            percent=100,
            message="Scan abgeschlossen! Ergebnisse sind bereit.",
            current_step="",
            finished_at=datetime.now(tz=timezone.utc).isoformat(),
            result_scan_id=result.scan_id,
        )
    except Exception as exc:  # noqa: BLE001
        err = str(exc)[:300]
        update_job(
            scan_id,
            status="failed",
            message="Scan fehlgeschlagen.",
            error=err,
            finished_at=datetime.now(tz=timezone.utc).isoformat(),
        )
        # Immer etwas im Scan Store speichern — auch bei Fehler
        _save_failed_scan("security_only", err)
    finally:
        _release_scan_lock()


def _run_full_job(scan_id: str) -> None:
    """Fuehrt vollstaendigen Triage-Scan als Background-Thread aus.

    Alle Exceptions werden gefangen und als 'failed' markiert.
    """
    from scan_job_store import STEPS_FULL

    steps = STEPS_FULL
    done: list[str] = []

    def adv(idx: int, msg: str) -> None:
        pct = int((idx / len(steps)) * 93) + 2
        _step(scan_id, steps[idx], pct, msg, done)
        done.append(steps[idx])

    try:
        update_job(scan_id, status="running", percent=1,
                   message="Scan gestartet...")

        # N6: Prozess-Snapshot vor dem Scan (crash-sicher)
        try:
            before_snapshot = collect_process_snapshot()
        except Exception:  # noqa: BLE001
            before_snapshot = []

        # 0 Systemdaten
        adv(0, "Systemdaten werden gesammelt...")
        sys_info = get_system_info()

        # 1 Software
        adv(1, "Software-Inventar wird erstellt...")
        packages = collect_software()

        # 2 CVEs
        adv(2, "CVEs werden gegen NVD-Datenbank geprüft...")
        cve_results = scan_cves(packages)

        # 3 Netzwerk
        adv(3, "Netzwerkverbindungen werden analysiert...")
        network_results = run_network_analysis(skip_consent=True)
        # GeoIP-Enrichment (gecacht, nur öffentliche IPs)
        network_results = enrich_network_results(network_results)

        # 4 Sicherheitschecks
        adv(4, "Lokale Sicherheitschecks werden durchgeführt...")
        security_results = run_home_security_checks_safe()

        # 5 Artefakte
        adv(5, "EventLog und Prozess-Artefakte werden gesammelt...")
        extra_artifacts = collect_extra_artifacts_safe(network_results)

        # N6/N8: Process Snapshot Diff vor dem Hunt berechnen (nach Artefakt-Sammlung)
        try:
            after_snapshot = collect_process_snapshot()
            _diff = diff_process_snapshots(before_snapshot, after_snapshot)
            proc_diff: dict = {
                "started":         [dataclasses.asdict(e) for e in _diff.started],
                "terminated":      [dataclasses.asdict(e) for e in _diff.terminated],
                "unchanged_count": len(_diff.unchanged),
            }
        except Exception:  # noqa: BLE001
            proc_diff = {"started": [], "terminated": [], "unchanged_count": 0}

        # N9/N10: NetworkFlows + Process-Network-Links vor der Hunt Engine berechnen.
        # N10 benoetigt process_network_links als Input fuer die Korrelation.
        network_flows_dicts: list[dict] = flows_to_dicts(
            network_results_to_flows(network_results)
        )
        try:
            from process_network_linker import link_started_processes_to_network_flows
            process_network_links: list[dict] = link_started_processes_to_network_flows(
                proc_diff, network_flows_dicts
            )
        except Exception:  # noqa: BLE001
            process_network_links = []

        # 6 Findings korrelieren (inkl. N8 + N10 Process/Network Hunts)
        adv(6, "Findings werden korreliert und bewertet...")
        findings = build_findings_safe(security_results, network_results, cve_results)
        hunt_findings = run_default_hunts_safe(
            security_results, network_results, cve_results,
            extra_artifacts=extra_artifacts,
            process_snapshot_diff=proc_diff,          # N8
            process_network_links=process_network_links,  # N10
        )

        # 7 Report speichern
        adv(7, "Report wird gespeichert...")
        report_data = get_report_data(
            sys_info=sys_info,
            packages=packages,
            cve_results=cve_results,
            network_results=network_results,
            security_results=security_results,
            findings=findings,
            hunt_findings=hunt_findings,
            patchable_names=None,
        )
        report_data["collected_artifacts"] = [
            dataclasses.asdict(a) if dataclasses.is_dataclass(a) else dict(a)
            for a in extra_artifacts
        ]
        # NetworkFlow-Modell + N6/N9/N10-Daten persistieren
        report_data["network_flows"]         = network_flows_dicts
        report_data["process_snapshot_diff"] = proc_diff
        report_data["process_network_links"] = process_network_links
        result = save_latest_scan(report_data, "full")

        for s in steps:
            update_job(scan_id, step_name=s, step_status="done")

        update_job(
            scan_id,
            status="completed",
            percent=100,
            message="Scan abgeschlossen! Ergebnisse sind bereit.",
            current_step="",
            finished_at=datetime.now(tz=timezone.utc).isoformat(),
            result_scan_id=result.scan_id,
        )
    except Exception as exc:  # noqa: BLE001
        err = str(exc)[:300]
        update_job(
            scan_id,
            status="failed",
            message="Scan fehlgeschlagen.",
            error=err,
            finished_at=datetime.now(tz=timezone.utc).isoformat(),
        )
        # Immer etwas im Scan Store speichern — auch bei Fehler
        _save_failed_scan("full", err)
    finally:
        _release_scan_lock()


if __name__ == "__main__":
    app = create_app()
    # use_reloader=False: verhindert dass Flask Background-Threads killt
    # wenn Python-Dateien gespeichert werden (reloader startet neuen Prozess)
    app.run(debug=True, use_reloader=False, port=5000)

