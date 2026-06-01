"""N9 — Process Network Linker: gestartete Prozesse mit NetworkFlows verknuepfen.

Keine neue Detection. Kein Alarm. Kein Finding.
Nur Enrichment: welche gestarteten Prozesse haben auch Netzwerkaktivitaet?

Matching-Strategie (Prioritaet):
  1. PID-Match:  started.pid == flow.pid                    (praezise)
  2. Name-Match: started.name.lower() == flow.process_name.lower()  (Fallback)

Kein Substring-Match — zu viele False Positives.

Input:
  process_snapshot_diff["started"]  — ProcessSnapshotEntry-Dicts
  network_flows                     — NetworkFlow-Dicts aus N1/N2

Output pro Link:
  process:      pid, name, exe, cmdline, username, parent_pid, created_at
  flow:         direction, risk, protocol, status, source, destination, geoip
  match_reason: "pid" | "process_name"
  linked_at:    ISO-Timestamp
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

log = logging.getLogger(__name__)


def link_started_processes_to_network_flows(
    process_snapshot_diff: dict,
    network_flows: list[dict],
) -> list[dict]:
    """Verknuepft gestartete Prozesse mit NetworkFlow-Daten.

    Nur started-Prozesse werden betrachtet (terminated wird ignoriert).
    Ein Prozess kann mehrere Links haben (z. B. mehrere Verbindungen).

    Args:
        process_snapshot_diff: report_data["process_snapshot_diff"] mit "started"-Liste.
        network_flows:         report_data["network_flows"] — NetworkFlow-Dicts.

    Returns:
        Liste von Link-Dicts (kann leer sein). Crash-sicher.
    """
    started = process_snapshot_diff.get("started") or []
    if not started or not network_flows:
        return []

    # Flow-Index aufbauen: PID → [flows], name_lower → [flows]
    flows_by_pid:  dict[int, list[dict]] = {}
    flows_by_name: dict[str, list[dict]] = {}

    for flow in network_flows:
        if not isinstance(flow, dict):
            continue
        pid  = flow.get("pid")
        name = str(flow.get("process_name") or "").strip().lower()
        if pid is not None:
            flows_by_pid.setdefault(pid, []).append(flow)
        if name:
            flows_by_name.setdefault(name, []).append(flow)

    ts = datetime.now(tz=timezone.utc).isoformat()
    links: list[dict] = []

    for entry in started:
        try:
            if not isinstance(entry, dict):
                continue
            pid  = entry.get("pid")
            name = str(entry.get("name") or "").strip().lower()

            # PID bevorzugt, Prozessname als Fallback
            matched_flows: list[dict] = []
            reason = ""

            if pid is not None and pid in flows_by_pid:
                matched_flows = flows_by_pid[pid]
                reason = "pid"
            elif name and name in flows_by_name:
                matched_flows = flows_by_name[name]
                reason = "process_name"

            for flow in matched_flows:
                links.append({
                    "process": {
                        "pid":        entry.get("pid"),
                        "name":       entry.get("name"),
                        "exe":        entry.get("exe"),
                        "cmdline":    entry.get("cmdline"),
                        "username":   entry.get("username"),
                        "parent_pid": entry.get("parent_pid"),
                        "created_at": entry.get("created_at"),
                    },
                    "flow": {
                        "flow_id":          flow.get("flow_id"),
                        "direction":        flow.get("direction"),
                        "risk":             flow.get("risk"),
                        "protocol":         flow.get("protocol"),
                        "status":           flow.get("status"),
                        "source_ip":        flow.get("source_ip"),
                        "source_port":      flow.get("source_port"),
                        "source_mac":       flow.get("source_mac"),
                        "source_interface": flow.get("source_interface"),
                        "destination_ip":   flow.get("destination_ip"),
                        "destination_port": flow.get("destination_port"),
                        "destination_fqdn": flow.get("destination_fqdn"),
                        "geoip_country":    flow.get("geoip_country"),
                        "geoip_city":       flow.get("geoip_city"),
                        "geoip_org":        flow.get("geoip_org"),
                        "geoip_asn":        flow.get("geoip_asn"),
                        "process_name":     flow.get("process_name"),
                        "pid":              flow.get("pid"),
                        "process_path":     flow.get("process_path"),
                        "user":             flow.get("process_user"),
                    },
                    "match_reason": reason,
                    "linked_at":    ts,
                })
        except Exception:  # noqa: BLE001
            log.debug("N9 process_network_linker: Eintrag konnte nicht verknuepft werden")

    return links
