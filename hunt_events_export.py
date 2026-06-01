"""N5 — Hunt Events Export: CSV und JSON.

Wandelt Finding Events (aus Hunt Engine) und Network Flow Events (aus N3)
in exportierbare Zeilen um.

Architekturprinzip: kein Enrichment, kein Filter — nur Normalisierung.
Alle Felder aus den Event-Objekten werden 1:1 übernommen.
None-Felder bleiben None (JSON) bzw. werden zu "" (CSV).
"""

from __future__ import annotations

import csv
import io
import json
from typing import Any

# ── Spalten Finding Events ─────────────────────────────────────────────────
_FINDING_COLS: list[str] = [
    "event_kind", "scan_id", "scan_type", "scan_created_at",
    "event_id", "timestamp", "title", "rule_id", "category",
    "severity", "confidence", "finding_ref", "evidence_count", "message",
]

# ── Spalten Network Flow Events ────────────────────────────────────────────
_NF_COLS: list[str] = [
    "event_kind", "scan_id", "scan_type", "scan_created_at",
    "event_id", "timestamp", "event_type", "direction", "risk",
    "protocol", "status",
    "source_ip", "source_port", "source_mac", "source_interface",
    "destination_ip", "destination_port", "destination_fqdn",
    "geoip_country", "geoip_city", "geoip_org", "geoip_asn",
    "process_name", "pid", "process_path", "user",
    "collection_method", "bytes_sent", "bytes_received",
]

# Vereinigung aller Spalten (Reihenfolge: Finding-Spalten zuerst)
ALL_COLS: list[str] = list(dict.fromkeys(_FINDING_COLS + _NF_COLS))


# ── Öffentliche API ────────────────────────────────────────────────────────

def build_export_rows(
    flow_events: list,
    nf_events: list,
    scan_id: str,
    scan_type: str,
    scan_created_at: str,
) -> list[dict[str, Any]]:
    """Erstellt alle Export-Zeilen aus Finding Events und Network Flow Events.

    Args:
        flow_events:      Liste von NetworkFlowEvent-Objekten (Hunt Engine Findings).
        nf_events:        Liste von NetworkFlowHuntEvent-Objekten (N3 Flow Events).
        scan_id:          UUID des Scans.
        scan_type:        "full" | "security_only".
        scan_created_at:  ISO-Timestamp des Scans.

    Returns:
        Geordnete Liste von Export-Dicts (Finding Events zuerst, dann NF Events).
    """
    meta: dict[str, str] = {
        "scan_id": scan_id,
        "scan_type": scan_type,
        "scan_created_at": scan_created_at,
    }
    rows: list[dict[str, Any]] = []
    for ev in flow_events:
        rows.append(_finding_row(ev, meta))
    for nf in nf_events:
        rows.append(_nf_row(nf, meta))
    return rows


def rows_to_json(rows: list[dict[str, Any]]) -> str:
    """Serialisiert Export-Zeilen als JSON-String.

    None bleibt null in JSON.
    """
    return json.dumps(rows, ensure_ascii=False, indent=2, default=str)


def rows_to_csv(rows: list[dict[str, Any]]) -> str:
    """Serialisiert Export-Zeilen als CSV-String (UTF-8, LF).

    None wird zu "" (leerer String) in CSV.
    """
    buf = io.StringIO()
    writer = csv.DictWriter(
        buf,
        fieldnames=ALL_COLS,
        extrasaction="ignore",
        lineterminator="\n",
    )
    writer.writeheader()
    for row in rows:
        sanitized = {k: ("" if v is None else v) for k, v in row.items()}
        writer.writerow(sanitized)
    return buf.getvalue()


# ── Interne Helfer ─────────────────────────────────────────────────────────

def _get(obj: Any, attr: str, default: Any = None) -> Any:
    """Liest ein Attribut aus Dataclass-Instanz oder Dict."""
    if isinstance(obj, dict):
        return obj.get(attr, default)
    return getattr(obj, attr, default)


def _finding_row(ev: Any, meta: dict[str, str]) -> dict[str, Any]:
    """Baut eine Finding-Event-Exportzeile."""
    evidence = _get(ev, "evidence") or []
    try:
        ev_count = len(evidence)
    except TypeError:
        ev_count = 0

    return {
        "event_kind":   "finding_event",
        **meta,
        "event_id":     _get(ev, "event_id"),
        "timestamp":    _get(ev, "timestamp"),
        "title":        _get(ev, "title"),
        "rule_id":      _get(ev, "rule_id"),
        "category":     _get(ev, "category"),
        "severity":     _get(ev, "severity"),
        "confidence":   _get(ev, "confidence"),
        "finding_ref":  _get(ev, "rule_id"),   # Alias für rule_id
        "evidence_count": ev_count,
        "message":      _get(ev, "summary"),
    }


def _nf_row(nf: Any, meta: dict[str, str]) -> dict[str, Any]:
    """Baut eine Network-Flow-Event-Exportzeile."""
    return {
        "event_kind":         "network_flow_event",
        **meta,
        "event_id":           _get(nf, "event_id"),
        "timestamp":          _get(nf, "timestamp"),
        "event_type":         _get(nf, "event_type"),
        "direction":          _get(nf, "direction"),
        "risk":               _get(nf, "risk"),
        "protocol":           _get(nf, "protocol"),
        "status":             _get(nf, "status"),
        "source_ip":          _get(nf, "source_ip"),
        "source_port":        _get(nf, "source_port"),
        "source_mac":         _get(nf, "source_mac"),
        "source_interface":   _get(nf, "source_interface"),
        "destination_ip":     _get(nf, "destination_ip"),
        "destination_port":   _get(nf, "destination_port"),
        "destination_fqdn":   _get(nf, "destination_fqdn"),
        "geoip_country":      _get(nf, "geoip_country"),
        "geoip_city":         _get(nf, "geoip_city"),
        "geoip_org":          _get(nf, "geoip_org"),
        "geoip_asn":          _get(nf, "geoip_asn"),
        "process_name":       _get(nf, "process_name"),
        "pid":                _get(nf, "pid"),
        "process_path":       _get(nf, "process_path"),
        "user":               _get(nf, "process_user"),   # process_user → user
        # psutil Snapshot-Modus: keine Per-Flow-Bytes verfügbar
        "collection_method":  None,
        "bytes_sent":         None,
        "bytes_received":     None,
    }
