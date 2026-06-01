"""NetworkFlow — sauberes Datenmodell fuer Netzwerkverbindungen.

Wandelt die rohen network_results aus triage.py in typisierte,
unveraenderliche NetworkFlow-Objekte um.

Design-Entscheidungen:
  - bytes_sent / bytes_received = None (psutil liefert keine per-Connection-Bytes)
    → ETW/WFP/Packet-Capture als spätere Ergänzung vorgesehen
  - collection_method = "psutil" (explizit, für spätere Erweiterung)
  - direction wird berechnet, nicht aus dem rohen Dict übernommen
  - GeoIP-Felder kommen aus den angereicherten network_results
  - "Unknown" country wird als None gespeichert (kein Wert = kein Display)

Architektur:
  CollectedArtifact  →  NetworkFlow  →  Hunt Events / Report
"""

from __future__ import annotations

import hashlib
import logging
import socket
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache

log = logging.getLogger(__name__)

# Private IP-Ranges (fuer Richtungsbestimmung)
_PRIVATE_PREFIXES = (
    "10.", "192.168.",
    "172.16.", "172.17.", "172.18.", "172.19.",
    "172.2", "172.3",
    "127.", "169.254.",
    "0.0.0.0", "224.", "240.",
)


def _is_private(ip: str) -> bool:
    if not ip:
        return True
    return any(ip.startswith(p) for p in _PRIVATE_PREFIXES) or ip in ("::", "::1")


def _direction(source_ip: str, dest_ip: str, status: str) -> str:
    """Berechnet die Flussrichtung.

    Returns:
        "listen"   — LISTEN-Socket (wartet auf Verbindungen)
        "outbound" — Verbindung zu öffentlicher IP
        "local"    — Verbindung im LAN/Loopback
        "unknown"  — Richtung nicht bestimmbar
    """
    s = (status or "").upper()
    if "LISTEN" in s:
        return "listen"
    if not dest_ip or dest_ip in ("", "0.0.0.0", "::", "::1"):
        return "listen"
    if _is_private(dest_ip):
        return "local"
    return "outbound"


def _now_iso() -> str:
    return datetime.now(tz=timezone.utc).isoformat()


def _flow_id(source_ip: str, source_port: int | None,
             dest_ip: str, dest_port: int | None,
             protocol: str, process: str) -> str:
    """Stabile, deterministische Flow-ID aus den Verbindungs-Schlüsseln."""
    key = f"{source_ip}:{source_port}-{dest_ip}:{dest_port}-{protocol}-{process}"
    return "NF-" + hashlib.md5(key.encode(), usedforsecurity=False).hexdigest()[:16]


@lru_cache(maxsize=512)
def _resolve_fqdn_for_flow(ip: str) -> str:
    """Reverse-DNS-Lookup fuer eine Destination IP (gecacht).

    Verwendet den System-DNS-Resolver. Gibt den Hostnamen zurueck
    oder '' wenn kein PTR-Eintrag vorhanden oder Lookup fehlschlaegt.

    Nur fuer oeffentliche IPs aufrufen — private IPs sind bereits
    herausgefiltert bevor diese Funktion erreicht wird.

    Cache: lru_cache mit maxsize=512 — gleiche IP wird innerhalb
    einer Server-Session nur einmal aufgeloest.
    """
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except (socket.herror, socket.gaierror, OSError):
        return ""


@dataclass(frozen=True)
class NetworkFlow:
    """Eine einzelne Netzwerkverbindung mit vollstaendigem Kontext.

    Alle Felder die nicht bekannt sind, sind None (nicht leer-string).
    Bytes sind grundsaetzlich None bei psutil als Collection-Methode.
    """

    flow_id:   str
    timestamp: str

    # ── Source (lokaler Rechner) ──────────────────────────
    source_ip:        str
    source_port:      int | None
    source_mac:       str | None   # aus local_identities, None wenn unbekannt
    source_interface: str | None   # Interface-Name, None wenn unbekannt

    # ── Destination (Gegenstelle) ─────────────────────────
    destination_ip:   str
    destination_port: int | None
    destination_fqdn: str | None   # Reverse-DNS, None wenn nicht auflösbar
    destination_mac:  str | None   # Nur LAN/Gateway, None bei Internet

    # ── Flow-Metadaten ────────────────────────────────────
    protocol:  str   # TCP | UDP
    direction: str   # outbound | listen | local | unknown
    status:    str   # ESTABLISHED | LISTEN | TIME_WAIT | CLOSE_WAIT | ...

    # ── Prozess-Kontext ───────────────────────────────────
    process_name: str | None
    pid:          int | None
    process_path: str | None
    process_user: str | None

    # ── Transfer (best-effort) ────────────────────────────
    bytes_sent:        int | None  # None = unbekannt (psutil-Limitation)
    bytes_received:    int | None  # None = unbekannt (psutil-Limitation)
    collection_method: str         # "psutil" | "etw" | "wfp"

    # ── GeoIP-Anreicherung (nur öffentliche IPs) ─────────
    geoip_country:      str | None  # "Ireland"  | None
    geoip_country_code: str | None  # "IE"       | None
    geoip_city:         str | None  # "Dublin"   | None
    geoip_org:          str | None  # "Amazon.com, Inc." | None
    geoip_asn:          str | None  # "AS16509 Amazon.com" | None

    # ── Rohdaten ─────────────────────────────────────────
    risk: str = "UNKNOWN"   # aus triage.py: LOW | MEDIUM | HIGH
    flags: list = field(default_factory=list)
    raw: dict = field(default_factory=dict)


def network_result_to_flow(
    net: dict,
    source_mac: str | None = None,
    source_interface: str | None = None,
    destination_mac: str | None = None,
    destination_fqdn: str | None = None,
    timestamp: str | None = None,
) -> NetworkFlow:
    """Wandelt einen network_result-Dict in ein NetworkFlow-Objekt um.

    Args:
        net:               Roher network_result-Dict aus triage.py.
        source_mac:        MAC-Adresse des lokalen Interfaces (optional).
        source_interface:  Name des lokalen Interfaces (optional).
        destination_mac:   MAC-Adresse der Gegenstelle (optional, nur LAN).
        destination_fqdn:  Reverse-DNS des Ziels (optional).
        timestamp:         ISO-Zeitstempel (optional, Default: jetzt).

    Returns:
        Unveraenderliches NetworkFlow-Objekt.
    """
    src_ip   = str(net.get("local_ip", "") or "")
    src_port = _to_int(net.get("local_port"))
    dst_ip   = str(net.get("remote_ip", "") or "")
    dst_port = _to_int(net.get("remote_port"))
    protocol = str(net.get("protocol", "TCP") or "TCP").upper()
    status   = str(net.get("status", "") or "").upper()
    process  = str(net.get("process", "") or "")
    pid      = _to_int(net.get("pid"))

    # GeoIP-Felder aus angereicherten network_results lesen
    country = str(net.get("country", "") or "")
    geoip_country      = _none_if_empty(country, also={"Unknown", "unknown"})
    geoip_country_code = _none_if_empty(net.get("country_code", ""))
    geoip_city         = _none_if_empty(net.get("city", ""))
    geoip_org          = _none_if_empty(net.get("org", ""))
    geoip_asn          = _none_if_empty(net.get("asn", ""))

    # Kein GeoIP für private Ziel-IPs
    if _is_private(dst_ip):
        geoip_country = geoip_country_code = geoip_city = None
        geoip_org = geoip_asn = None

    return NetworkFlow(
        flow_id=_flow_id(src_ip, src_port, dst_ip, dst_port, protocol, process),
        timestamp=timestamp or _now_iso(),
        source_ip=src_ip,
        source_port=src_port,
        source_mac=source_mac,
        source_interface=source_interface,
        destination_ip=dst_ip,
        destination_port=dst_port,
        destination_fqdn=destination_fqdn,
        destination_mac=destination_mac,
        protocol=protocol,
        direction=_direction(src_ip, dst_ip, status),
        status=status,
        process_name=process or None,
        pid=pid,
        process_path=_none_if_empty(net.get("proc_exe", "")),
        process_user=_none_if_empty(net.get("proc_user", "")),
        bytes_sent=None,       # psutil liefert keine per-connection Bytes
        bytes_received=None,   # ETW/WFP/Packet-Capture als spätere Ergänzung
        collection_method="psutil",
        geoip_country=geoip_country,
        geoip_country_code=geoip_country_code,
        geoip_city=geoip_city,
        geoip_org=geoip_org,
        geoip_asn=geoip_asn,
        risk=str(net.get("risk", "UNKNOWN") or "UNKNOWN"),
        flags=list(net.get("flags", []) or []),
        raw=dict(net),
    )


def network_results_to_flows(
    network_results: list[dict],
    source_mac: str | None = None,
    source_interface: str | None = None,
) -> list[NetworkFlow]:
    """Wandelt eine Liste von network_results in NetworkFlow-Objekte um.

    Fuer jede oeffentliche Destination IP wird ein Reverse-DNS-Lookup
    durchgefuehrt (_resolve_fqdn_for_flow, lru_cache). Private IPs werden
    nicht aufgeloest. DNS-Fehler fuehren zu destination_fqdn=None — kein
    Scan-Abbruch.

    Defekte Eintraege werden uebersprungen (crash-sicher).

    Args:
        network_results: Liste von Netzwerk-Verbindungs-Dicts.
        source_mac:      MAC-Adresse des lokalen Interfaces (optional).
        source_interface: Interface-Name (optional).

    Returns:
        Liste von NetworkFlow-Objekten.
    """
    ts = _now_iso()
    flows: list[NetworkFlow] = []
    for net in network_results:
        try:
            if not isinstance(net, dict):
                continue
            dst_ip = str(net.get("remote_ip", "") or "")
            fqdn: str | None = None
            if dst_ip and not _is_private(dst_ip):
                try:
                    resolved = _resolve_fqdn_for_flow(dst_ip)
                    fqdn = resolved or None
                except Exception:  # noqa: BLE001
                    pass  # DNS-Fehler: destination_fqdn bleibt None
            flows.append(network_result_to_flow(
                net,
                source_mac=source_mac,
                source_interface=source_interface,
                destination_fqdn=fqdn,
                timestamp=ts,
            ))
        except Exception:  # noqa: BLE001
            log.debug("network_flow: Eintrag konnte nicht konvertiert werden: %s", net)
    return flows


def flows_to_dicts(flows: list[NetworkFlow]) -> list[dict]:
    """Serialisiert NetworkFlow-Objekte fuer JSON-Speicherung.

    Ersetzt None-Werte durch leere Strings fuer Template-Kompatibilitaet.
    """
    result = []
    for f in flows:
        result.append({
            "flow_id":           f.flow_id,
            "timestamp":         f.timestamp,
            "source_ip":         f.source_ip or "",
            "source_port":       f.source_port,
            "source_mac":        f.source_mac or "",
            "source_interface":  f.source_interface or "",
            "destination_ip":    f.destination_ip or "",
            "destination_port":  f.destination_port,
            "destination_fqdn":  f.destination_fqdn or "",
            "destination_mac":   f.destination_mac or "",
            "protocol":          f.protocol,
            "direction":         f.direction,
            "status":            f.status,
            "process_name":      f.process_name or "",
            "pid":               f.pid,
            "process_path":      f.process_path or "",
            "process_user":      f.process_user or "",
            "bytes_sent":        f.bytes_sent,
            "bytes_received":    f.bytes_received,
            "collection_method": f.collection_method,
            "geoip_country":     f.geoip_country or "",
            "geoip_country_code": f.geoip_country_code or "",
            "geoip_city":        f.geoip_city or "",
            "geoip_org":         f.geoip_org or "",
            "geoip_asn":         f.geoip_asn or "",
            "risk":              f.risk,
            "flags":             f.flags,
        })
    return result


# ─────────────────────────────────────────────────────────────
# Hilfsfunktionen
# ─────────────────────────────────────────────────────────────

def _to_int(value: object) -> int | None:
    """Wandelt einen Wert in int um, oder gibt None zurück."""
    if value is None:
        return None
    try:
        return int(value)
    except (ValueError, TypeError):
        return None


def _none_if_empty(value: object, also: set[str] | None = None) -> str | None:
    """Gibt None zurück wenn value leer ist oder in 'also' enthalten ist."""
    v = str(value or "").strip()
    if not v:
        return None
    if also and v in also:
        return None
    return v
