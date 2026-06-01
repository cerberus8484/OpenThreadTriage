"""N3 — NetworkFlow → HuntEvent Adapter.

Wandelt typisierte NetworkFlow-Objekte in HuntEvents um die direkt in der
Hunt Events Page angezeigt werden — nicht nur aus Hunt Findings abgeleitet.

Event-Typen:
  external_connection_seen  — ESTABLISHED zu öffentlicher IP
  listening_port_seen       — LISTEN-Socket auf Nicht-Loopback
  local_connection_seen     — Verbindung im LAN

Diese Events ergänzen die Findings-basierten Hunt Events:
  Findings-Events   → was die Hunt Engine als verdächtig bewertet
  Flow-Events (N3)  → alle Verbindungen als nachvollziehbare Beobachtungen

Damit ist die Hunt Events Page ein vollständiges SOC-Bild:
  Rohdaten (alle Verbindungen) + Hunt-Bewertung (Findings) in einer Ansicht.

Architekturprinzip: Events bewerten nicht — sie normalisieren nur.
Kein Risk-Score, kein Malware-Claim, keine Severity-Eskalation.
Risk → Severity-Mapping ist konservativ: HIGH=warning, alles andere=info.
"""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone

log = logging.getLogger(__name__)

# Alle bekannten Event-Typen (für Validierung und Filter-UI)
FLOW_EVENT_TYPES: frozenset[str] = frozenset({
    "external_connection_seen",  # ESTABLISHED → öffentliche IP
    "listening_port_seen",       # LISTEN-Socket
    "local_connection_seen",     # Verbindung im LAN
    "unknown_connection_seen",   # Unbekannte Richtung
})

_RISK_TO_SEVERITY: dict[str, str] = {
    "HIGH":    "warning",
    "MEDIUM":  "info",
    "LOW":     "info",
    "INFO":    "info",
    "UNKNOWN": "info",
}


@dataclass(frozen=True)
class NetworkFlowHuntEvent:
    """Ein HuntEvent das direkt aus einem NetworkFlow abgeleitet wurde.

    Unterschied zu FindingFlowEvent (aus hunt_events.py):
      - Kommt direkt aus network_results, nicht aus Hunt Findings
      - Keine Korrelations-Logik — reine Normalisierung
      - Alle Verbindungen werden erfasst, nicht nur verdächtige
    """

    event_id:   str
    event_type: str       # aus FLOW_EVENT_TYPES
    timestamp:  str

    # Netzwerk
    source_ip:        str
    source_port:      int | None
    source_mac:       str
    source_interface: str
    destination_ip:   str
    destination_port: int | None
    destination_fqdn: str
    protocol:         str
    direction:        str   # outbound | listen | local | unknown
    status:           str   # ESTABLISHED | LISTEN | ...

    # Prozess
    process_name: str
    pid:          int | None
    process_path: str
    process_user: str

    # GeoIP
    geoip_country:      str
    geoip_country_code: str
    geoip_city:         str
    geoip_org:          str
    geoip_asn:          str

    # Bewertung (aus triage.py risk-Feld)
    risk:     str   # HIGH | MEDIUM | LOW | INFO | UNKNOWN
    severity: str   # warning | info (abgeleitet aus risk)
    flags:    list  = field(default_factory=list)

    # Anzeige
    title:   str = ""
    summary: str = ""

    # Rohdaten
    raw: dict = field(default_factory=dict)


def network_flows_to_hunt_events(
    network_flows: list[dict],
) -> list[NetworkFlowHuntEvent]:
    """Wandelt NetworkFlow-Dicts in HuntEvents um.

    Crash-sicher: defekte Einträge werden übersprungen.

    Args:
        network_flows: Liste von flows_to_dicts()-Ergebnissen aus network_flow.py.

    Returns:
        Liste von NetworkFlowHuntEvents, eine pro NetworkFlow.
    """
    ts = datetime.now(tz=timezone.utc).isoformat()
    events: list[NetworkFlowHuntEvent] = []

    for flow in network_flows:
        try:
            if not isinstance(flow, dict):
                continue
            event = _flow_to_event(flow, ts)
            events.append(event)
        except Exception:  # noqa: BLE001
            log.debug("network_flow_events: Eintrag konnte nicht konvertiert werden")

    return events


def _flow_to_event(flow: dict, ts: str) -> NetworkFlowHuntEvent:
    """Konvertiert einen einzelnen NetworkFlow-Dict in ein NetworkFlowHuntEvent."""
    direction  = str(flow.get("direction", "unknown") or "unknown").lower()
    status     = str(flow.get("status", "") or "").upper()
    risk       = str(flow.get("risk", "UNKNOWN") or "UNKNOWN").upper()
    process    = str(flow.get("process_name", "") or "")
    dst_ip     = str(flow.get("destination_ip", "") or "")
    dst_port   = _to_int(flow.get("destination_port"))
    src_port   = _to_int(flow.get("source_port"))
    protocol   = str(flow.get("protocol", "TCP") or "TCP")

    event_type = _event_type(direction)
    severity   = _RISK_TO_SEVERITY.get(risk, "info")
    title      = _make_title(event_type, process, dst_ip, dst_port, src_port)
    summary    = _make_summary(event_type, process, dst_ip, dst_port,
                               flow.get("geoip_country", ""),
                               flow.get("geoip_org", ""))

    # event_id: flow_id + source_port als Tiebreaker (flow_ids können identisch sein
    # wenn sie aus Fixtures kommen oder bei LISTEN-Sockets ohne eindeutige remote)
    event_id = _make_event_id(
        f"{flow.get('flow_id', '') or ''}"
        f"-{flow.get('source_ip', '')}:{src_port}"
        f"-{dst_ip}:{dst_port}-{process}"
    )

    return NetworkFlowHuntEvent(
        event_id=event_id,
        event_type=event_type,
        timestamp=flow.get("timestamp", ts) or ts,
        source_ip=str(flow.get("source_ip", "") or ""),
        source_port=src_port,
        source_mac=str(flow.get("source_mac", "") or ""),
        source_interface=str(flow.get("source_interface", "") or ""),
        destination_ip=dst_ip,
        destination_port=dst_port,
        destination_fqdn=str(flow.get("destination_fqdn", "") or ""),
        protocol=protocol,
        direction=direction,
        status=status,
        process_name=process,
        pid=_to_int(flow.get("pid")),
        process_path=str(flow.get("process_path", "") or ""),
        process_user=str(flow.get("process_user", "") or ""),
        geoip_country=str(flow.get("geoip_country", "") or ""),
        geoip_country_code=str(flow.get("geoip_country_code", "") or ""),
        geoip_city=str(flow.get("geoip_city", "") or ""),
        geoip_org=str(flow.get("geoip_org", "") or ""),
        geoip_asn=str(flow.get("geoip_asn", "") or ""),
        risk=risk,
        severity=severity,
        flags=list(flow.get("flags", []) or []),
        title=title,
        summary=summary,
        raw={"flow_id": flow.get("flow_id", ""), "direction": direction,
             "status": status, "risk": risk},
    )


def _event_type(direction: str) -> str:
    return {
        "outbound": "external_connection_seen",
        "listen":   "listening_port_seen",
        "local":    "local_connection_seen",
    }.get(direction, "unknown_connection_seen")


def _make_title(event_type: str, process: str, dst_ip: str,
                dst_port: int | None, src_port: int | None) -> str:
    proc = process or "Unbekannter Prozess"
    if event_type == "external_connection_seen":
        dst = f"{dst_ip}:{dst_port}" if dst_port else dst_ip
        return f"{proc} → {dst}"
    if event_type == "listening_port_seen":
        port = f":{src_port}" if src_port else ""
        return f"{proc} lauscht auf Port{port}"
    if event_type == "local_connection_seen":
        dst = f"{dst_ip}:{dst_port}" if dst_port else dst_ip
        return f"{proc} → {dst} (LAN)"
    return f"{proc} — Verbindung unbekannte Richtung"


def _make_summary(event_type: str, process: str, dst_ip: str,
                  dst_port: int | None, country: str, org: str) -> str:
    proc = process or "Unbekannter Prozess"
    geo  = ""
    if country and org:
        geo = f" ({country} / {org})"
    elif country:
        geo = f" ({country})"
    elif org:
        geo = f" ({org})"

    if event_type == "external_connection_seen":
        dst = f"{dst_ip}:{dst_port}" if dst_port else dst_ip
        return f"{proc} hat eine aktive Verbindung zu {dst}{geo}."
    if event_type == "listening_port_seen":
        port = str(dst_port or "?")
        return f"{proc} wartet auf eingehende Verbindungen auf Port {port}."
    if event_type == "local_connection_seen":
        return f"{proc} kommuniziert im lokalen Netzwerk mit {dst_ip}."
    return f"{proc} hat eine aktive Netzwerkverbindung."


def _make_event_id(discriminator: str) -> str:
    safe = hashlib.md5(discriminator.encode(), usedforsecurity=False).hexdigest()[:16]
    return f"NFE-{safe}"


def _to_int(value: object) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (ValueError, TypeError):
        return None
