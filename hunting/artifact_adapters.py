"""Hunt Engine H2 — Artifact Adapters.

Normalisiert bestehende Scan-Ergebnisse zu CollectedArtifact-Objekten,
damit Hunt Packs auf einheitliche Artefakte zugreifen koennen.

Kein neuer Systemcall — nur Daten-Transformation.
Keine Integration in triage.py noetig: Adapters werden von Hunt Packs
aufgerufen, die die Scan-Daten uebergeben bekommen.

Architektur-Fluss:
  security_results / network_results / cve_results
  → artifact_adapters
  → CollectedArtifact
  → BaseHunt.hunt()
  → Finding
"""

from __future__ import annotations

import json
from datetime import datetime

from collectors.base_collector import CollectedArtifact


def _now() -> str:
    """Gibt den aktuellen Zeitpunkt als ISO-String zurueck."""
    return datetime.now().isoformat()


# ─────────────────────────────────────────────────────────────
# Security-Check Adapter
# ─────────────────────────────────────────────────────────────

def security_results_to_artifacts(security_results: list[dict]) -> list[CollectedArtifact]:
    """Wandelt Security-Check-Ergebnisse in CollectedArtifact-Objekte um.

    Jeder Check wird zu einem Artefakt. Fehlende Keys werden mit
    Fallback-Werten behandelt — kein Crash bei unvollstaendigen Daten.

    Args:
        security_results: Liste aus run_home_security_checks_safe() —
            Dicts mit 'id', 'title', 'status', 'summary', ...

    Returns:
        Eine CollectedArtifact-Liste, ein Eintrag pro Check.
    """
    results: list[CollectedArtifact] = []
    ts = _now()

    for check in security_results:
        check_id = check.get("id", "")
        title    = check.get("title", check_id or "security_check")
        status   = check.get("status", "unknown")
        summary  = check.get("summary", "")

        results.append(CollectedArtifact(
            source        = "security_check",
            artifact_type = check_id or "security_check",
            name          = title,
            value         = f"{status}: {summary}" if summary else status,
            raw_ref       = check_id or None,
            timestamp     = ts,
        ))

        # Fuer Autostart-Checks: je unbekannten Eintrag ein eigenes Persistence-Artifact.
        # Ermoeglicht Hunt Packs, auf spezifische Tool-Namen zu pruefen.
        if check_id == "autostart" and status == "warning":
            for detail in check.get("details", []):
                if not detail.strip().startswith("⚠"):
                    continue
                body = detail.strip().lstrip("⚠").strip()
                if "|" in body:
                    name_part, rest = body.split("|", 1)
                    entry_name = name_part.strip()
                    path_str   = rest.strip()
                    if "[" in path_str:
                        path_str = path_str[:path_str.rfind("[")].strip()
                else:
                    entry_name = body
                    if "[" in entry_name:
                        entry_name = entry_name[:entry_name.rfind("[")].strip()
                    path_str = ""
                if not entry_name:
                    continue
                results.append(CollectedArtifact(
                    source        = "security_check",
                    artifact_type = "persistence_entry",
                    name          = entry_name,
                    value         = path_str if path_str else entry_name,
                    raw_ref       = check_id,
                    timestamp     = ts,
                ))

        # S2/S3: Fuer Scheduled-Tasks-Checks: je pruefwuerdigen Task ein Artefakt.
        # Detail-Zeilen-Format: "⚠ TaskName  |  Execute  [TaskPath]  (reason)"
        # Nur ⚠-Zeilen (suspicious) werden zu Artefakten — ✓-Zeilen (ok) werden ignoriert.
        # S3: raw_ref enthaelt ein JSON-Dict mit vollstaendigen Task-Rohdaten:
        #     {"task_path": "...", "reason": "..."}  — beide Felder koennen None sein.
        if check_id == "scheduled_tasks" and status == "warning":
            for detail in check.get("details", []):
                if not detail.strip().startswith("⚠"):
                    continue
                body = detail.strip().lstrip("⚠").strip()
                if "|" not in body:
                    continue
                task_name, rest = body.split("|", 1)
                task_name = task_name.strip()
                rest      = rest.strip()
                if not task_name:
                    continue
                # Execute: alles vor dem letzten "[" (TaskPath-Klammer)
                # TaskPath: Inhalt zwischen letztem "[" und dem nachfolgenden "]"
                # Reason:   Inhalt nach dem letzten "]" — in runden Klammern "(reason)"
                execute   = rest
                task_path = None
                reason    = None
                bracket_start = rest.rfind("[")
                if bracket_start != -1:
                    bracket_end = rest.find("]", bracket_start)
                    if bracket_end > bracket_start:
                        task_path = rest[bracket_start + 1 : bracket_end].strip() or None
                        execute   = rest[:bracket_start].strip()
                        # Reason: Text nach dem "]" — entferne umgebende "()" falls vorhanden
                        after_bracket = rest[bracket_end + 1 :].strip()
                        if after_bracket.startswith("(") and after_bracket.endswith(")"):
                            reason = after_bracket[1:-1].strip() or None
                        elif after_bracket:
                            reason = after_bracket
                results.append(CollectedArtifact(
                    source        = "security_check",
                    artifact_type = "scheduled_task",
                    name          = task_name,
                    value         = execute if execute else task_name,
                    raw_ref       = json.dumps({"task_path": task_path, "reason": reason}),
                    timestamp     = ts,
                ))

        # SVC-1: Fuer Windows-Dienste-Checks: je pruefwuerdigen Dienst ein Artefakt.
        # Detail-Zeilen-Format: "⚠ Name  |  PathName  [StartMode|StartName]  (reason)"
        # Nur ⚠-Zeilen werden zu Artefakten.
        # raw_ref enthaelt JSON-Dict: {"start_mode": ..., "start_name": ..., "reason": ...}
        if check_id == "windows_services" and status == "warning":
            for detail in check.get("details", []):
                if not detail.strip().startswith("⚠"):
                    continue
                body = detail.strip().lstrip("⚠").strip()
                if "|" not in body:
                    continue
                svc_name, rest = body.split("|", 1)
                svc_name = svc_name.strip()
                rest     = rest.strip()
                if not svc_name:
                    continue
                # PathName: alles vor dem letzten "["
                # Bracket-Inhalt: "StartMode|StartName"
                # Reason: Text nach dem letzten "]" in runden Klammern
                path_name  = rest
                start_mode = None
                start_name = None
                reason     = None
                bracket_start = rest.rfind("[")
                if bracket_start != -1:
                    bracket_end = rest.find("]", bracket_start)
                    if bracket_end > bracket_start:
                        bracket_content = rest[bracket_start + 1 : bracket_end].strip()
                        path_name = rest[:bracket_start].strip()
                        if "|" in bracket_content:
                            mode_part, name_part = bracket_content.split("|", 1)
                            start_mode = mode_part.strip() or None
                            start_name = name_part.strip() or None
                        else:
                            start_mode = bracket_content or None
                        after_bracket = rest[bracket_end + 1 :].strip()
                        if after_bracket.startswith("(") and after_bracket.endswith(")"):
                            reason = after_bracket[1:-1].strip() or None
                        elif after_bracket:
                            reason = after_bracket
                results.append(CollectedArtifact(
                    source        = "security_check",
                    artifact_type = "windows_service",
                    name          = svc_name,
                    value         = path_name if path_name else svc_name,
                    raw_ref       = json.dumps({
                        "start_mode": start_mode,
                        "start_name": start_name,
                        "reason":     reason,
                    }),
                    timestamp     = ts,
                ))

    return results


# ─────────────────────────────────────────────────────────────
# Netzwerk Adapter
# ─────────────────────────────────────────────────────────────

def network_results_to_artifacts(network_results: list[dict]) -> list[CollectedArtifact]:
    """Wandelt Netzwerkverbindungen in CollectedArtifact-Objekte um.

    Jede Verbindung wird zu einem Artefakt. ESTABLISHED und LISTEN werden
    als eigene artifact_type unterschieden.

    Args:
        network_results: Liste aus run_network_analysis() —
            Dicts mit 'status', 'process', 'proc_exe', 'remote_ip', ...

    Returns:
        Eine CollectedArtifact-Liste, ein Eintrag pro Verbindung.
    """
    results: list[CollectedArtifact] = []
    ts = _now()

    for conn in network_results:
        status     = conn.get("status", "")
        proc_name  = conn.get("process", "") or ""
        proc_exe   = conn.get("proc_exe", "") or ""
        pid        = conn.get("pid")
        remote_ip  = conn.get("remote_ip", "") or ""
        remote_port = conn.get("remote_port", 0)
        local_addr = conn.get("local_addr", "") or ""

        artifact_type = f"connection_{status.lower()}" if status else "connection"
        name          = proc_name or f"pid:{pid}" if pid else "unknown_process"
        remote_str    = f"{remote_ip}:{remote_port}" if remote_ip else local_addr
        value         = f"{status} {local_addr} -> {remote_str}" if remote_str else status
        raw_ref       = proc_exe if proc_exe else (str(pid) if pid else None)

        results.append(CollectedArtifact(
            source        = "network",
            artifact_type = artifact_type,
            name          = name,
            value         = value,
            raw_ref       = raw_ref,
            timestamp     = ts,
        ))

    return results


# ─────────────────────────────────────────────────────────────
# CVE Adapter
# ─────────────────────────────────────────────────────────────

def cve_results_to_artifacts(cve_results: list[dict]) -> list[CollectedArtifact]:
    """Wandelt CVE-Scan-Ergebnisse in CollectedArtifact-Objekte um.

    Ein Artefakt pro CVE (nicht pro Paket), damit Hunt Packs einzelne
    Schwachstellen als Signale verarbeiten koennen.

    Pakete ohne CVEs erzeugen keine Artefakte.

    Args:
        cve_results: Liste aus scan_cves() —
            Dicts mit 'package', 'cves' (Liste), 'max_score', ...

    Returns:
        Eine CollectedArtifact-Liste, ein Eintrag pro CVE.
    """
    results: list[CollectedArtifact] = []
    ts = _now()

    for result in cve_results:
        package  = result.get("package", {})
        pkg_name = package.get("name", "")
        pkg_ver  = package.get("version", "")

        for cve in result.get("cves", []):
            cve_id       = cve.get("cve_id", "")
            score        = cve.get("score")
            match_status = cve.get("_match_status", "")
            severity     = cve.get("severity", "")

            if not cve_id:
                continue

            score_str = f"{score:.1f}" if score is not None else "N/A"

            results.append(CollectedArtifact(
                source        = "cve",
                artifact_type = "vulnerability",
                name          = f"{pkg_name} — {cve_id}" if pkg_name else cve_id,
                value         = (
                    f"{match_status} | CVSS {score_str} | {severity} | "
                    f"{pkg_name} v{pkg_ver}"
                ).strip(" |"),
                raw_ref       = cve_id,
                timestamp     = ts,
            ))

    return results
