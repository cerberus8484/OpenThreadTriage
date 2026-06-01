"""N10 — Correlate Started User-Path Processes with Network Activity.

Wenn ein Prozess waehrend des Scans aus einem Benutzer-/Temp-Pfad gestartet
wurde UND Netzwerkaktivitaet hatte (NetworkFlow-Link aus N9), erzeugt diese
Regel ein staerkeres Hunt Finding als N8 alleine.

Zwei unabhaengige Signale zusammen:
  1. Prozessstart waehrend Scan (N6/N8)
  2. Aktive Netzwerkverbindung (N9-Link)
  = confidence: high — beide Signale bestaetigter Kontext

Hunt-Regel:
  rule_id:    hunt_started_user_path_process_with_network
  Severity:   warning
  Confidence: high
  Category:   process_network_activity

Architekturprinzip:
  Kein Malware-Claim. Kein ETW. Kein Payload-Capture. Keine Remediation.
  Nur Korrelation aus vorhandenen Daten: process_network_links (N9-Output).
  Allowlist-Logik aus N8 (_is_user_path) wird wiederverwendet (DRY).

Input:
  process_network_links — Liste von Link-Dicts aus process_network_linker.py
  Jeder Link: {process: dict, flow: dict, match_reason: str, linked_at: str}

Output:
  list[Finding] — leer wenn kein auffaelliger Link erkannt.
"""

from __future__ import annotations

import logging

from findings import Evidence, Finding

# DRY: Pfadklassifikation + Allowlist aus N8 wiederverwenden
from hunting.process_diff_hunt import _is_user_path

log = logging.getLogger(__name__)

RULE_ID    = "hunt_started_user_path_process_with_network"
SEVERITY   = "warning"
CONFIDENCE = "high"
CATEGORY   = "process_network_activity"
TITLE      = "Neu gestarteter Benutzerpfad-Prozess mit Netzwerkaktivitaet"


# ── Öffentliche API ────────────────────────────────────────────────────────

def hunt_started_user_path_process_with_network(
    process_network_links: list[dict],
) -> list[Finding]:
    """Prueft verknuepfte Prozesse auf Benutzer-/Temp-Pfade.

    Fuer jeden Link aus process_network_links (N9-Output):
    Wenn der Prozess aus einem Benutzer-/Temp-Pfad stammt, wird ein Finding
    mit Prozess- und Netzwerk-Evidence erzeugt.

    Dedup: gleiche (pid, exe, destination_ip, destination_port) erzeugen
    nur ein Finding, auch wenn mehrere identische Links vorliegen.

    Crash-sicher: defekte Eintraege werden uebersprungen.

    Args:
        process_network_links: Liste von Link-Dicts.
                               Erwartet: {process: dict, flow: dict, ...}

    Returns:
        Finding-Liste — leer wenn nichts auffaelliges erkannt.
    """
    seen: set[tuple] = set()
    findings: list[Finding] = []
    for idx, link in enumerate(process_network_links):
        try:
            if not isinstance(link, dict):
                continue
            proc = link.get("process")
            flow = link.get("flow")
            if not isinstance(proc, dict) or not isinstance(flow, dict):
                continue
            finding = _check_link(idx, proc, flow, seen)
            if finding is not None:
                findings.append(finding)
        except Exception:  # noqa: BLE001
            log.debug("N10 process_network_activity_hunt: Link konnte nicht geprueft werden — uebersprungen")
    return findings


# ── Interne Helfer ─────────────────────────────────────────────────────────

def _check_link(
    idx: int,
    proc: dict,
    flow: dict,
    seen: set[tuple],
) -> Finding | None:
    """Erzeugt Finding wenn Prozess-Pfad als Benutzer-/Temp-Pfad gilt.

    Returns None wenn:
    - Pfad nicht als user-writable gilt (inkl. Allowlist)
    - Dedup-Key bereits gesehen wurde
    - Kein gueltiger Pfad im Prozess-Eintrag
    """
    exe     = str(proc.get("exe")     or "").strip()
    cmdline = str(proc.get("cmdline") or "").strip()
    path    = exe or cmdline

    if not path or not _is_user_path(path):
        return None

    pid       = proc.get("pid")
    name      = str(proc.get("name") or "")
    dest_ip   = str(flow.get("destination_ip") or "")
    dest_port = flow.get("destination_port")
    direction = str(flow.get("direction") or "")

    # Dedup: gleiche Kombination aus pid + exe + Zieladresse
    dedup_key = (pid, exe, dest_ip, dest_port)
    if dedup_key in seen:
        return None
    seen.add(dedup_key)

    display_path = path[:120] + ("..." if len(path) > 120 else "")
    dest_str = _format_dest(dest_ip, dest_port)

    return Finding(
        finding_id=f"N10-UPNW-{idx:04d}",
        rule_id=RULE_ID,
        severity=SEVERITY,
        confidence=CONFIDENCE,
        category=CATEGORY,
        title=TITLE,
        summary=(
            f"Waehrend des Scans wurde '{name}' (PID {pid}) aus einem "
            f"Benutzer- oder temporaeren Pfad gestartet und hatte Netzwerkaktivitaet "
            f"zu {dest_str} ({direction}). "
            f"Bitte Prozesspfad, Parent-Prozess, Ziel-IP/FQDN und Signatur pruefen. "
            f"Dies ist ein Triage-Hinweis, kein Malware-Beweis."
        ),
        recommendation=(
            "1. Prozesspfad pruefen: Ist dieser Pfad fuer das Programm erwartet? "
            "2. Parent-Prozess pruefen: Wer hat den Prozess gestartet? "
            "3. Ziel-IP pruefen: Ist die Verbindung zu dieser Adresse erwartet? "
            "4. SHA256 / Signatur pruefen. "
            "5. FQDN / Reputationsdatenbank konsultieren (z. B. VirusTotal, Shodan)."
        ),
        evidence=tuple(_build_evidence(proc, flow, name, pid, display_path, dest_str, direction, dest_ip)),
    )


def _format_dest(dest_ip: str, dest_port: object) -> str:
    """Formatiert Zieladresse als 'ip:port' oder nur IP/Port wenn jeweils leer."""
    if dest_ip and dest_port is not None:
        return f"{dest_ip}:{dest_port}"
    return dest_ip or str(dest_port or "")


def _build_evidence(
    proc: dict,
    flow: dict,
    name: str,
    pid: object,
    display_path: str,
    dest_str: str,
    direction: str,
    dest_ip: str,
) -> list[Evidence]:
    """Baut die Evidence-Liste fuer ein N10-Finding.

    Immer: process_snapshot_diff + network_flow
    Optional: geoip wenn geoip_org oder geoip_asn vorhanden.
    """
    evidence: list[Evidence] = [
        Evidence(
            source="process_snapshot_diff",
            check_id="started_during_scan",
            title="Prozessstart waehrend Scan",
            value=f"{name} | PID {pid} | {display_path}",
            raw_ref=str(proc.get("exe") or proc.get("cmdline") or ""),
        ),
        Evidence(
            source="network_flow",
            check_id="linked_network_activity",
            title="Verknuepfte Netzwerkaktivitaet",
            value=f"{direction} → {dest_str}",
            raw_ref=str(flow.get("destination_fqdn") or dest_ip or ""),
        ),
    ]

    # Optionale GeoIP/ASN-Evidence
    geoip_org = str(flow.get("geoip_org") or "").strip()
    geoip_asn = str(flow.get("geoip_asn") or "").strip()
    if geoip_org or geoip_asn:
        geo_val = " | ".join(filter(None, [geoip_org, geoip_asn]))
        evidence.append(Evidence(
            source="geoip",
            check_id="geoip_asn",
            title="Netzwerkziel (GeoIP/ASN)",
            value=geo_val,
            raw_ref=dest_ip or None,
        ))

    return evidence
