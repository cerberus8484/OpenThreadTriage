"""Hunt Events — typisierte Beobachtungen aus Collectors.

HuntEvent ist das Bindeglied zwischen rohen CollectedArtifacts und
den Hunt-Regeln/Findings. Jedes Event repraesentiert eine einzelne,
nachvollziehbare Beobachtung:

  CollectedArtifact  ->  HuntEvent  ->  Evidence  ->  Finding

Event-Typen folgen dem Schema <quelle>_<beobachtung>, z.B.:
  network_interface_seen, connection_seen, listening_port_seen

Architekturprinzip: Events bewerten nicht. Sie normalisieren nur.
Keine Risk-Scores, keine Malware-Claims, keine Severity.
"""

from __future__ import annotations

import logging
import socket
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class HuntEvent:
    """Eine einzelne, typisierte Beobachtung aus einem Collector.

    event_id:      Stabile, eindeutige ID (z.B. "EVT-conn-192.168.1.1:443-tcp")
    event_type:    Typ der Beobachtung (z.B. "connection_seen")
    source:        Collector-Quelle (z.B. "network_snapshot")
    title:         Menschenlesbare Kurzbezeichnung
    value:         Menschenlesbarer Wert (z.B. "192.168.1.1:443 (TCP ESTABLISHED)")
    timestamp:     Erfassungszeitpunkt als ISO-String
    artifact_refs: Referenzen auf die zugrundeliegenden Artifacts
    raw:           Originaldaten als dict (fuer spaetere Korrelation)
    """

    event_id: str
    event_type: str
    source: str
    title: str
    value: str
    timestamp: str
    artifact_refs: tuple[str, ...] = ()
    raw: dict = field(default_factory=dict)


def _make_event_id(event_type: str, discriminator: str) -> str:
    """Erzeuge eine stabile Event-ID aus Typ und Unterscheidungsmerkmal."""
    # Sanitize: nur alphanumerisch, Punkt, Doppelpunkt, Bindestrich
    safe = "".join(c if c.isalnum() or c in ".:_-" else "_" for c in discriminator)
    return f"EVT-{event_type}-{safe}"[:120]


def _now_iso() -> str:
    """Aktueller Zeitstempel als ISO-String."""
    return datetime.now(timezone.utc).isoformat()


def _format_bytes(value: str) -> str:
    """Formatiert einen Byte-Wert als menschenlesbare Groesse.

    Eingabe: roher String wie '1234567' oder '0' oder ''.
    Ausgabe: '1.2 MB' oder '0 B' oder '—'.
    """
    if not value or value == "0":
        return "—"
    try:
        n = int(value)
    except (ValueError, TypeError):
        return "—"
    if n <= 0:
        return "—"
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    if n < 1024 * 1024 * 1024:
        return f"{n / (1024 * 1024):.1f} MB"
    return f"{n / (1024 * 1024 * 1024):.2f} GB"


@lru_cache(maxsize=256)
def _resolve_fqdn(ip: str) -> str:
    """Reverse-DNS-Lookup fuer eine IP-Adresse (gecacht).

    Gibt den Hostnamen zurueck oder '' bei Fehler/Timeout.
    """
    if not ip or ip in ("0.0.0.0", "::", "::1", "127.0.0.1"):
        return ""
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except (socket.herror, socket.gaierror, OSError):
        return ""


def _build_arp_table() -> dict[str, str]:
    """Liest die ARP-Tabelle des Systems und gibt ein IP->MAC dict zurueck."""
    table: dict[str, str] = {}
    try:
        result = subprocess.run(
            ["arp", "-a"],
            capture_output=True, text=True, timeout=5,
        )
        for line in result.stdout.splitlines():
            parts = line.split()
            # Windows: "  192.168.1.1  aa-bb-cc-dd-ee-ff  dynamic"
            if len(parts) >= 3:
                ip_candidate = parts[0].strip()
                mac_candidate = parts[1].strip()
                # MAC hat immer - oder : als Trennzeichen
                if ("." in ip_candidate and
                        any(c.isdigit() for c in ip_candidate) and
                        (len(mac_candidate) >= 11) and
                        ("-" in mac_candidate or ":" in mac_candidate)):
                    # Normalisiere: aa-bb-cc -> AA:BB:CC
                    mac_norm = mac_candidate.upper().replace("-", ":")
                    table[ip_candidate] = mac_norm
    except (OSError, subprocess.TimeoutExpired):
        log.debug("ARP-Tabelle konnte nicht gelesen werden")
    return table


def network_artifacts_to_hunt_events(
    artifacts: list,
) -> list[HuntEvent]:
    """Wandelt Network-Snapshot-Artifacts in typisierte Hunt Events um.

    Mapping:
      network_interface  -> network_interface_seen
      dns_config         -> dns_config_seen
      route_entry        -> route_seen
      active_connection  -> connection_seen
      listening_port     -> listening_port_seen
      arp_entry          -> arp_neighbor_seen

    Args:
        artifacts: Liste von CollectedArtifact-Objekten aus dem Network
                   Snapshot Collector.

    Returns:
        Liste von HuntEvent-Objekten. Ein Event pro Artifact.
    """
    type_map = {
        "network_interface": "network_interface_seen",
        "dns_config": "dns_config_seen",
        "route_entry": "route_seen",
        "active_connection": "connection_seen",
        "listening_port": "listening_port_seen",
        "arp_entry": "arp_neighbor_seen",
    }

    events: list[HuntEvent] = []
    ts = _now_iso()

    for art in artifacts:
        # Robust gegen dict und Dataclass
        if isinstance(art, dict):
            a_type = art.get("artifact_type", "")
            a_name = art.get("name", "")
            a_value = art.get("value", "")
            a_source = art.get("source", "")
            a_raw_ref = art.get("raw_ref", "") or ""
            a_timestamp = art.get("timestamp", ts)
        else:
            a_type = getattr(art, "artifact_type", "")
            a_name = getattr(art, "name", "")
            a_value = getattr(art, "value", "")
            a_source = getattr(art, "source", "")
            a_raw_ref = getattr(art, "raw_ref", "") or ""
            a_timestamp = getattr(art, "timestamp", ts)

        event_type = type_map.get(a_type)
        if event_type is None:
            # Unbekannter Artifact-Typ — ueberspringen
            continue

        event_id = _make_event_id(event_type, a_value or a_name)

        events.append(HuntEvent(
            event_id=event_id,
            event_type=event_type,
            source=a_source or "network_snapshot",
            title=a_name,
            value=a_value,
            timestamp=a_timestamp,
            artifact_refs=(a_raw_ref,) if a_raw_ref else (),
            raw={"artifact_type": a_type, "name": a_name,
                 "value": a_value, "raw_ref": a_raw_ref},
        ))

    return events


# ─────────────────────────────────────────────────────────────
# NetworkFlowEvent — erweitertes Event mit Netzwerk-/Prozesskontext
# ─────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class NetworkFlowEvent:
    """Ein Hunt Finding mit vollstaendigem Netzwerk- und Prozesskontext.

    Verbindet Hunt Findings mit:
    - Source Host / MAC / IP
    - Destination IP / Port / FQDN
    - Richtung (outbound / listen / local)
    - Prozesskontext (PID, Pfad, Hash, Signatur, Parent)
    - Transfer-Info (Bytes, wenn verfuegbar)
    """

    event_id: str
    timestamp: str

    # Finding-Daten
    rule_id: str
    category: str
    severity: str
    confidence: str
    title: str
    summary: str
    recommendation: str

    # Netzwerk-Kontext
    source_host: str
    source_ip: str
    source_port: str
    source_mac: str
    interface_name: str

    destination_ip: str
    destination_port: str
    destination_fqdn: str
    destination_mac: str

    protocol: str
    state: str
    direction: str

    # Prozess-Kontext
    process_name: str
    pid: str
    process_path: str
    user: str
    parent_process: str
    command_line: str
    sha256: str
    signed: str
    signer: str

    # Transfer
    bytes_sent: str
    bytes_received: str

    # Windows Event Log — rohe Message (erste 400 Zeichen, dedizierter Payload-Block)
    payload: str = ""

    # Evidence
    evidence: list = field(default_factory=list)
    raw: dict = field(default_factory=dict)


def _find_matching_process_artifact(
    evidence_items: list,
    all_artifacts: list,
) -> list:
    """Sucht das passende process_context-Artifact fuer ein Finding.

    Wenn ein Finding keinen process_context in seiner Evidence hat,
    versuchen wir den Prozessnamen aus dem Finding-Titel oder der
    Evidence zu extrahieren und das passende Artifact zu finden.

    Returns:
        Erweiterte Evidence-Liste mit angehängtem process_context.
    """
    # Prüfe ob schon process evidence vorhanden
    for ev in evidence_items:
        if isinstance(ev, dict):
            src = ev.get("source", "")
            cid = ev.get("check_id", "")
        else:
            src = getattr(ev, "source", "")
            cid = getattr(ev, "check_id", "")
        if src == "process" or cid in ("process_context", "unsigned_network_process"):
            return evidence_items  # schon vorhanden

    if not all_artifacts:
        return evidence_items

    # Prozessnamen aus Evidence extrahieren (aus Titeln)
    proc_names: set[str] = set()
    for ev in evidence_items:
        if isinstance(ev, dict):
            title = (ev.get("title", "") or "").lower()
            raw = (ev.get("raw_ref", "") or "").lower()
        else:
            title = (getattr(ev, "title", "") or "").lower()
            raw = (getattr(ev, "raw_ref", "") or "").lower()
        if ".exe" in title:
            proc_names.add(title.strip())
        if ".exe" in raw:
            # Dateiname extrahieren
            name = raw.replace("\\", "/").rsplit("/", 1)[-1].strip()
            if name:
                proc_names.add(name)

    if not proc_names:
        return evidence_items

    # Passendes process_context Artifact suchen
    for art in all_artifacts:
        if isinstance(art, dict):
            a_type = art.get("artifact_type", "")
            a_name = (art.get("name", "") or "").lower()
            a_src = art.get("source", "")
            a_val = art.get("value", "")
            a_ref = art.get("raw_ref", "")
        else:
            a_type = getattr(art, "artifact_type", "")
            a_name = (getattr(art, "name", "") or "").lower()
            a_src = getattr(art, "source", "")
            a_val = getattr(art, "value", "")
            a_ref = getattr(art, "raw_ref", "")

        if a_type not in ("process_context", "unsigned_network_process"):
            continue
        if a_name in proc_names:
            # Match! Als dict anhängen
            enriched = list(evidence_items)
            enriched.append({
                "source": a_src or "process",
                "check_id": a_type,
                "title": getattr(art, "name", "") if not isinstance(art, dict) else art.get("name", ""),
                "value": a_val,
                "raw_ref": a_ref,
            })
            return enriched

    return evidence_items


def hunt_findings_to_flow_events(
    hunt_findings: list,
    local_identities: list | None = None,
    hostname: str = "",
    all_artifacts: list | None = None,
) -> list[NetworkFlowEvent]:
    """Wandelt Hunt Findings in NetworkFlowEvents mit vollem Kontext um.

    Extrahiert aus dem Finding und seiner Evidence:
    - Prozessname, PID, Pfad, Hash, Signatur
    - Netzwerk-Ziel, Port, Richtung
    - Source-MAC via local_identities Lookup
    - Destination FQDN via Reverse-DNS
    - Destination MAC via ARP-Tabelle

    Wenn all_artifacts uebergeben wird, werden Findings die keinen
    process_context haben automatisch mit dem passenden Artifact
    angereichert (generisches Auto-Enrichment).

    Args:
        hunt_findings: Liste von Hunt-Finding-Dicts aus dem Scan.
        local_identities: Optionale LocalInterface-Liste fuer MAC-Lookup.
        hostname: Hostname des lokalen Rechners.
        all_artifacts: Optionale vollstaendige Artifact-Liste fuer
            Auto-Enrichment von Findings ohne process_context.

    Returns:
        Liste von NetworkFlowEvents.
    """
    from hunting.network_identity import determine_flow_direction, find_mac_for_ip

    events: list[NetworkFlowEvent] = []
    ts = _now_iso()
    identities = local_identities or []
    artifacts_pool = all_artifacts or []

    # ARP-Tabelle einmal lesen fuer Destination-MAC Lookup
    arp_table: dict[str, str] = {}
    try:
        arp_table = _build_arp_table()
    except Exception:
        pass

    def _fg(f: object, k: str, d: object = "") -> object:
        """Hole Attribut aus Finding — dict oder dataclass."""
        return f.get(k, d) if isinstance(f, dict) else getattr(f, k, d)

    for i, f in enumerate(hunt_findings):
        rule_id = _fg(f, "rule_id", "") or ""
        category = _fg(f, "category", "") or ""
        severity = _fg(f, "severity", "") or ""
        confidence = _fg(f, "confidence", "") or ""
        title = _fg(f, "title", "") or ""
        summary = _fg(f, "summary", "") or ""
        recommendation = _fg(f, "recommendation", "") or ""
        evidence_items = _fg(f, "evidence", []) or []

        # Auto-Enrichment: fehlende process_context aus Artifact-Pool ergänzen
        if artifacts_pool:
            evidence_items = _find_matching_process_artifact(
                evidence_items, artifacts_pool,
            )

        # Prozess- und Netzwerk-Kontext aus Evidence extrahieren
        proc = _extract_process_context(evidence_items)
        net = _extract_network_context(evidence_items)

        # EventLog-Kontext: füllt fehlende Felder aus Event Log Daten
        el_proc, el_net, el_payload = _extract_eventlog_context(evidence_items)
        for k, v in el_proc.items():
            if v:
                proc.setdefault(k, v)
        for k, v in el_net.items():
            if v:
                net.setdefault(k, v)

        # Merge: Process-Evidence liefert oft connection-Details
        # die in Network-Evidence fehlen (und umgekehrt)
        source_ip = net.get("local_ip", "") or proc.get("local_ip", "")
        remote_ip = net.get("remote_ip", "") or proc.get("remote_ip", "")
        source_port = net.get("local_port", "") or proc.get("local_port", "")
        remote_port = net.get("remote_port", "") or proc.get("remote_port", "")
        state = net.get("state", "") or proc.get("state", "")
        protocol = net.get("protocol", "") or proc.get("protocol", "TCP")

        # Fallback: keine verwertbare source_ip (leer oder LISTEN-Wildcard) →
        # primäre lokale Interface-IP verwenden. Ermöglicht MAC-Lookup und
        # zeigt die echte Host-IP statt 0.0.0.0 / — im Network Context Tab.
        # APIPA (169.254.x.x) und ungültige Strings werden übersprungen.
        resolved_iface_name = ""
        if (not source_ip or source_ip in ("0.0.0.0", "::", "::1")) and identities:
            _found = False
            for _iface in identities:
                # LocalInterface hat ip_addresses: tuple[str,...]; dict hat "ip"
                if isinstance(_iface, dict):
                    _ips: tuple = (_iface.get("ip", ""),)
                    _candidate_name = _iface.get("name", "")
                else:
                    _ips = getattr(_iface, "ip_addresses", ())
                    _candidate_name = getattr(_iface, "name", "")
                for _ip in _ips:
                    if not _ip:
                        continue
                    # Nur echte routable IPs — kein Loopback, kein APIPA, kein Wildcard
                    _bad = (
                        _ip.startswith("127.")
                        or _ip.startswith("169.254.")  # APIPA
                        or _ip.startswith("fe80:")  # link-local IPv6
                        or _ip in ("0.0.0.0", "::", "::1")
                        or " " in _ip  # Parsing-Artefakt (kein valides Oktett)
                    )
                    if not _bad:
                        source_ip = _ip
                        resolved_iface_name = _candidate_name
                        _found = True
                        break
                if _found:
                    break

        direction = determine_flow_direction(source_ip, remote_ip, state)
        source_mac = find_mac_for_ip(source_ip, identities) or ""

        # Destination enrichment
        dest_fqdn = _resolve_fqdn(remote_ip) if remote_ip else ""
        dest_mac = arp_table.get(remote_ip, "") if remote_ip else ""

        event_id = _make_event_id("hunt_flow", f"{rule_id}_{i}")

        events.append(NetworkFlowEvent(
            event_id=event_id,
            timestamp=ts,
            rule_id=rule_id,
            category=category,
            severity=severity,
            confidence=confidence,
            title=title,
            summary=summary,
            recommendation=recommendation,
            source_host=hostname or "",
            source_ip=source_ip,
            source_port=source_port,
            source_mac=source_mac,
            interface_name=resolved_iface_name,
            destination_ip=remote_ip,
            destination_port=remote_port,
            destination_fqdn=dest_fqdn,
            destination_mac=dest_mac,
            protocol=protocol,
            state=state,
            direction=direction,
            process_name=proc.get("name", ""),
            pid=proc.get("pid", ""),
            process_path=proc.get("path", ""),
            user=proc.get("user", ""),
            parent_process=proc.get("parent", ""),
            command_line=proc.get("command_line", ""),
            sha256=proc.get("sha256", ""),
            signed=proc.get("signed", ""),
            signer=proc.get("signer", ""),
            bytes_sent=_format_bytes(proc.get("io_write", "")),
            bytes_received=_format_bytes(proc.get("io_read", "")),
            payload=el_payload,
            evidence=[_ev_to_dict(e) for e in evidence_items],
            raw={"finding_index": i, "rule_id": rule_id},
        ))

    return events


def _ev_to_dict(ev: object) -> dict:
    """Wandelt ein Evidence-Objekt in ein dict um (robust)."""
    if isinstance(ev, dict):
        return ev
    try:
        return {
            "source": getattr(ev, "source", ""),
            "check_id": getattr(ev, "check_id", ""),
            "title": getattr(ev, "title", ""),
            "value": getattr(ev, "value", ""),
            "raw_ref": getattr(ev, "raw_ref", ""),
        }
    except Exception:
        return {}


def _extract_process_context(evidence_items: list) -> dict:
    """Extrahiert Prozess-Kontext aus Evidence-Items.

    Echtes Format (process_context_adapter.py):
      pid:7004 | signed:False | signer:Microsoft | parent:services.exe
      | cmd:"C:\\..." | user:SYSTEM | path:C:\\...\\agent.exe | start:...
      | connection:108.128.9.231:443 ESTABLISHED TCP

    Evidence-Name ist der Prozessname.
    """
    ctx: dict = {}
    for ev in evidence_items:
        if isinstance(ev, dict):
            src = ev.get("source", "")
            val = ev.get("value", "") or ""
            check_id = ev.get("check_id", "")
            ev_title = ev.get("title", "") or ""
        else:
            src = getattr(ev, "source", "")
            val = getattr(ev, "value", "") or ""
            check_id = getattr(ev, "check_id", "")
            ev_title = getattr(ev, "title", "") or ""

        if src == "process" or check_id in ("process_context", "unsigned_network_process"):
            # Prozessname ist der Evidence-Titel
            if ev_title and ".exe" in ev_title.lower():
                ctx.setdefault("name", ev_title)

            # key:value Paare aus pipe-separiertem Format
            parts = [p.strip() for p in str(val).split("|")]
            for part in parts:
                if ":" not in part:
                    continue
                key, _, value = part.partition(":")
                key = key.strip().lower()
                value = value.strip()
                if not value:
                    continue
                if key == "pid":
                    ctx.setdefault("pid", value)
                elif key == "signed":
                    ctx.setdefault("signed", value)
                elif key == "signer":
                    ctx.setdefault("signer", value)
                elif key == "parent":
                    ctx.setdefault("parent", value)
                elif key == "cmd":
                    ctx.setdefault("command_line", value)
                elif key == "user":
                    ctx.setdefault("user", value)
                elif key == "path":
                    ctx.setdefault("path", value)
                elif key == "start":
                    ctx.setdefault("start_time", value)
                elif key == "connection":
                    # Echtes Format: ESTABLISHED 192.168.1.102:53910 -> 34.245.252.231:443
                    # Oder: LISTEN 0.0.0.0:5900
                    # Oder: 108.128.9.231:443 ESTABLISHED TCP
                    ctx.setdefault("connection_info", value)
                    if "->" in value:
                        # Arrow format: STATE local -> remote
                        before_arrow, _, after_arrow = value.partition("->")
                        before_parts = before_arrow.strip().split()
                        remote_addr = after_arrow.strip().split()[0] if after_arrow.strip() else ""
                        # State
                        if before_parts:
                            st = before_parts[0].upper()
                            if st in ("ESTABLISHED", "LISTEN", "LISTENING", "TIME_WAIT",
                                      "CLOSE_WAIT", "SYN_SENT"):
                                ctx.setdefault("state", st)
                            # Local address
                            if len(before_parts) >= 2 and ":" in before_parts[1]:
                                lip, _, lp = before_parts[1].rpartition(":")
                                ctx.setdefault("local_ip", lip)
                                ctx.setdefault("local_port", lp)
                        # Remote address
                        if remote_addr and ":" in remote_addr:
                            rip, _, rp = remote_addr.rpartition(":")
                            ctx.setdefault("remote_ip", rip)
                            ctx.setdefault("remote_port", rp)
                    else:
                        # Non-arrow: LISTEN 0.0.0.0:5900 or IP:PORT STATE PROTO
                        conn_parts = value.split()
                        for cp in conn_parts:
                            cp_upper = cp.upper()
                            if cp_upper in ("ESTABLISHED", "LISTEN", "LISTENING",
                                            "TIME_WAIT", "CLOSE_WAIT", "SYN_SENT"):
                                ctx.setdefault("state", cp_upper)
                            elif cp_upper in ("TCP", "UDP"):
                                ctx.setdefault("protocol", cp_upper)
                            elif ":" in cp and any(c.isdigit() for c in cp):
                                ip, _, port = cp.rpartition(":")
                                if port.isdigit():
                                    if _is_local_ip(ip):
                                        ctx.setdefault("local_ip", ip)
                                        ctx.setdefault("local_port", port)
                                    else:
                                        ctx.setdefault("remote_ip", ip)
                                        ctx.setdefault("remote_port", port)
                elif key == "io_read":
                    ctx.setdefault("io_read", value)
                elif key == "io_write":
                    ctx.setdefault("io_write", value)

        # Fallback: Prozessname aus Network-Evidence
        if src == "network":
            parts = [p.strip() for p in str(val).split("|")]
            if parts and parts[0] and ".exe" in parts[0].lower():
                ctx.setdefault("name", parts[0])
            # Evidence-Titel könnte Prozessname sein
            if ev_title and ".exe" in ev_title.lower():
                ctx.setdefault("name", ev_title)

        # Persistence-Entry: Autostart-Eintrag (z.B. tvncontrol aus RemoteAccessHunt).
        # Hat Vorrang vor smb_rdp — das Remote-Tool ist der relevante Prozess.
        if check_id == "persistence_entry":
            if ev_title:
                ctx["name"] = ev_title  # Override: Remote-Tool hat Vorrang
            val_stripped = str(val).strip()
            if val_stripped and val_stripped not in ("-", "—", ""):
                ctx["command_line"] = val_stripped[:200]
                # Pfad extrahieren wenn Value ein Pfad ist (enthält \ oder /)
                if "\\" in val_stripped or "/" in val_stripped:
                    ctx["path"] = val_stripped[:300]

        # Security Check smb_rdp: RDP läuft via svchost — nur als Fallback wenn
        # kein spezifischerer Prozess (z.B. Remote-Tool) aus persistence_entry kommt.
        if check_id == "smb_rdp":
            ctx.setdefault("name", "svchost.exe (TermService / RDP)")
            ctx.setdefault("path", r"C:\Windows\System32\svchost.exe")

    return ctx


def _extract_network_context(evidence_items: list) -> dict:
    """Extrahiert Netzwerk-Kontext aus Evidence-Items.

    Echtes Format (artifact_adapters.py):
      "ESTABLISHED 0.0.0.0:49731 -> 108.128.9.231:443"
      "LISTEN 0.0.0.0:5900"

    Process-Evidence hat connection-Felder:
      "connection:108.128.9.231:443 ESTABLISHED TCP"
    """
    ctx: dict = {}
    for ev in evidence_items:
        if isinstance(ev, dict):
            src = ev.get("source", "")
            val = ev.get("value", "") or ""
            check_id = ev.get("check_id", "")
        else:
            src = getattr(ev, "source", "")
            val = getattr(ev, "value", "") or ""
            check_id = getattr(ev, "check_id", "")

        val_str = str(val).strip()

        # Process-Evidence: connection:ESTABLISHED local -> remote
        if src == "process" or check_id in ("process_context", "unsigned_network_process"):
            parts = [p.strip() for p in val_str.split("|")]
            for part in parts:
                if part.lower().startswith("connection:"):
                    conn_val = part.partition(":")[2].strip()
                    if "->" in conn_val:
                        # Arrow: ESTABLISHED 192.168.1.102:53910 -> 34.245.252.231:443
                        before_a, _, after_a = conn_val.partition("->")
                        bp = before_a.strip().split()
                        ra = after_a.strip().split()[0] if after_a.strip() else ""
                        if bp:
                            st = bp[0].upper()
                            if st in ("ESTABLISHED", "LISTEN", "LISTENING", "TIME_WAIT",
                                      "CLOSE_WAIT", "SYN_SENT"):
                                ctx.setdefault("state", st)
                            if len(bp) >= 2 and ":" in bp[1]:
                                lip, _, lp = bp[1].rpartition(":")
                                if _is_local_ip(lip):
                                    ctx.setdefault("local_ip", lip)
                                    ctx.setdefault("local_port", lp)
                                else:
                                    ctx.setdefault("remote_ip", lip)
                                    ctx.setdefault("remote_port", lp)
                        if ra and ":" in ra:
                            rip, _, rp = ra.rpartition(":")
                            ctx.setdefault("remote_ip", rip)
                            ctx.setdefault("remote_port", rp)
                    else:
                        # Non-arrow: LISTEN 0.0.0.0:5900
                        conn_parts = conn_val.split()
                        for cp in conn_parts:
                            cp_u = cp.upper()
                            if cp_u in ("ESTABLISHED", "LISTEN", "LISTENING",
                                        "TIME_WAIT", "CLOSE_WAIT", "SYN_SENT"):
                                ctx.setdefault("state", cp_u)
                            elif cp_u in ("TCP", "UDP"):
                                ctx.setdefault("protocol", cp_u)
                            elif ":" in cp and any(c.isdigit() for c in cp):
                                ip, _, port = cp.rpartition(":")
                                if port.isdigit():
                                    if _is_local_ip(ip):
                                        ctx.setdefault("local_ip", ip)
                                        ctx.setdefault("local_port", port)
                                    else:
                                        ctx.setdefault("remote_ip", ip)
                                        ctx.setdefault("remote_port", port)

        # Security-Check smb_rdp: RDP ist bekannt auf Port 3389 (Standard)
        if check_id == "smb_rdp":
            ctx.setdefault("local_port", "3389")
            ctx.setdefault("state", "LISTEN")
            ctx.setdefault("protocol", "TCP")

        # Network-Evidence: "ESTABLISHED local -> remote" oder "LISTEN addr"
        if src == "network":
            # Format: "ESTABLISHED 0.0.0.0:49731 -> 108.128.9.231:443"
            if "->" in val_str:
                # Arrow format
                before_arrow, _, after_arrow = val_str.partition("->")
                before_parts = before_arrow.strip().split()
                remote_addr = after_arrow.strip()

                # State
                if before_parts:
                    state = before_parts[0].upper()
                    if state in ("ESTABLISHED", "LISTEN", "LISTENING", "TIME_WAIT",
                                 "CLOSE_WAIT", "SYN_SENT"):
                        ctx.setdefault("state", state)
                    # Local address
                    if len(before_parts) >= 2:
                        local_addr = before_parts[1]
                        if ":" in local_addr:
                            lip, _, lp = local_addr.rpartition(":")
                            ctx.setdefault("local_ip", lip)
                            ctx.setdefault("local_port", lp)

                # Remote address
                if ":" in remote_addr:
                    remote_clean = remote_addr.split()[0]  # Remove trailing junk
                    rip, _, rp = remote_clean.rpartition(":")
                    if rip and any(c.isdigit() for c in rip):
                        ctx.setdefault("remote_ip", rip)
                        ctx.setdefault("remote_port", rp)

            else:
                # Format: "LISTEN 0.0.0.0:5900" oder single address
                words = val_str.split()
                for word in words:
                    w_upper = word.upper()
                    if w_upper in ("ESTABLISHED", "LISTEN", "LISTENING", "TIME_WAIT",
                                   "CLOSE_WAIT", "SYN_SENT"):
                        ctx.setdefault("state", w_upper)
                    elif ":" in word and any(c.isdigit() for c in word):
                        ip, _, port = word.rpartition(":")
                        if ip and port.isdigit():
                            if _is_local_ip(ip):
                                ctx.setdefault("local_ip", ip)
                                ctx.setdefault("local_port", port)
                            else:
                                ctx.setdefault("remote_ip", ip)
                                ctx.setdefault("remote_port", port)
                    if w_upper in ("TCP", "UDP"):
                        ctx.setdefault("protocol", w_upper)

    return ctx


def _extract_eventlog_context(evidence_items: list) -> tuple[dict, dict, str]:
    """Extrahiert Prozess- und Netzwerk-Kontext aus Windows Event Log Evidence.

    Parst das pipe-separierte Key:Value Format aus den EventLog-Artefakten,
    das von windows_eventlog._parse_structured_fields() erzeugt wird.

    Returns:
        (proc_dict, net_dict, payload_text) — proc/net wie _extract_process_context()
        / _extract_network_context(); payload_text ist die rohe Windows-Event-Message
        (erste Zeile oder RawMsg, bis 400 Zeichen) für den dedizierten Payload-Block.
    """
    proc: dict = {}
    net: dict = {}
    payload_text: str = ""

    for ev in evidence_items:
        if isinstance(ev, dict):
            src = ev.get("source", "")
            val = ev.get("value", "") or ""
        else:
            src = getattr(ev, "source", "")
            val = getattr(ev, "value", "") or ""

        if src != "windows_eventlog":
            continue

        # Pipe-separierte Key:Value Paare parsen
        fields: dict[str, str] = {}
        for part in str(val).split(" | "):
            part = part.strip()
            if ":" in part:
                k, _, v = part.partition(":")
                fields[k.strip().lower()] = v.strip()

        eid_str = fields.get("eventid", "")
        try:
            eid = int(eid_str)
        except (ValueError, TypeError):
            eid = 0

        # ── Process Context ──────────────────────────────────
        if eid == 4688:  # Prozess erstellt
            proc.setdefault("name", fields.get("processname", ""))
            proc.setdefault("pid", fields.get("pid", ""))
            proc.setdefault("parent", fields.get("parentprocess", ""))
            proc.setdefault("user", fields.get("user", ""))
            proc.setdefault("command_line", fields.get("commandline", ""))

        elif eid in (4697, 7045):  # Neuer Dienst
            name = fields.get("servicename", "")
            path = fields.get("servicepath", "")
            acc = fields.get("serviceaccount", "")
            stype = fields.get("servicetype", "")
            if name:
                proc.setdefault("name", name)
            if path:
                proc.setdefault("path", path)
            if acc:
                proc.setdefault("user", acc)
            if stype:
                proc.setdefault("command_line", f"Typ: {stype}")

        elif eid == 4698:  # Geplante Aufgabe
            task = fields.get("taskname", "")
            user = fields.get("user", "")
            if task:
                proc.setdefault("name", f"Task: {task}")
            if user:
                proc.setdefault("user", user)

        elif eid in (4720, 4722, 4725, 4726):  # Konto-Änderungen
            acc = fields.get("newaccount", "") or fields.get("targetaccount", "")
            if acc:
                proc.setdefault("name", f"Account: {acc}")

        elif eid in (4732, 4733):  # Gruppe
            member = fields.get("membername", "")
            group = fields.get("groupname", "")
            if member:
                proc.setdefault("name", f"Member: {member}")
            if group:
                proc.setdefault("parent", f"Group: {group}")

        elif eid == 4672:  # Sonderrechte
            user = fields.get("user", "")
            privs = fields.get("privileges", "")
            if user:
                proc.setdefault("name", f"Account: {user}")
            if privs:
                proc.setdefault("command_line", f"Privileges: {privs}")

        elif eid in (1102, 104):  # Log gelöscht
            cleared = fields.get("clearedby", "")
            if cleared:
                proc.setdefault("name", f"ClearedBy: {cleared}")

        elif eid == 4648:  # Explicit credentials
            target = fields.get("targetaccount", "")
            server = fields.get("targetserver", "")
            if target:
                proc.setdefault("name", f"Account: {target}")
            if server:
                proc.setdefault("parent", f"Server: {server}")

        # ── Payload sammeln (dedizierter Block im UI) ────────
        # Payload = erste Zeile der Windows Event Message.
        # RawMsg  = vollständige Message (bis 400 Zeichen, Zeilenumbrüche → " / ").
        # Wird NICHT in command_line geschrieben — hat eigenen Payload-Block im Template.
        if not payload_text:
            _payload = fields.get("payload", "").strip()
            _rawmsg = fields.get("rawmsg", "").strip()
            if _rawmsg:
                payload_text = _rawmsg[:400]
            elif _payload:
                payload_text = _payload[:200]

        # ── Network Context ───────────────────────────────────
        if eid == 4625:  # Failed Logon — Source ist Angreifer
            src_ip = fields.get("sourceip", "")
            src_port = fields.get("sourceport", "")
            workstation = fields.get("workstation", "")
            target_acc = fields.get("targetaccount", "")
            if src_ip and src_ip not in ("-", "::1", "127.0.0.1", "—"):
                net.setdefault("remote_ip", src_ip)
            if src_port and src_port not in ("0", "-"):
                net.setdefault("remote_port", src_port)
            if workstation:
                net.setdefault("state", f"Workstation: {workstation}")
            if target_acc:
                proc.setdefault("name", f"Account: {target_acc}")
            net.setdefault("protocol", "SMB/NTLM")

        # EventLog-Typ immer als state anzeigen wenn kein echter State
        if eid and "eventid" in fields and not net.get("state"):
            from collectors.eventlog.windows_eventlog import WATCH_EVENT_IDS
            _, _, desc = WATCH_EVENT_IDS.get(eid, ("", "", f"EventID {eid}"))
            net.setdefault("state", desc)

    return proc, net, payload_text


def _is_local_ip(ip: str) -> bool:
    """Prüft ob eine IP eine lokale/Listen-Adresse ist."""
    if not ip:
        return True
    return (
        ip.startswith("0.")
        or ip == "0.0.0.0"
        or ip.startswith("127.")
        or ip.startswith("192.168.")
        or ip.startswith("10.")
        or ip.startswith("172.16.") or ip.startswith("172.17.")
        or ip == "::" or ip == "::1"
    )


