"""Network Snapshot Collector — lokale Netzwerkdaten sammeln.

Sammelt read-only einen Snapshot der lokalen Netzwerkkonfiguration:
  - Interfaces (IP, MAC, Status)
  - DNS-Konfiguration
  - Routing-Tabelle
  - Aktive Verbindungen
  - Listening Ports
  - ARP Cache

Architekturprinzip:
  - Keine aktiven Scans, kein Netzwerkverkehr
  - Kein Admin erforderlich
  - Crash-safe: einzelne Quellen duerfen fehlschlagen
  - Ergebnis: CollectedArtifact-Objekte
"""

from __future__ import annotations

import platform
import subprocess
from datetime import datetime, timezone

from collectors.base_collector import CollectedArtifact


def _now_iso() -> str:
    """Aktueller Zeitstempel als ISO-String."""
    return datetime.now(timezone.utc).isoformat()


def _run_cmd(args: list[str], timeout: int = 15) -> str:
    """Fuehrt ein Kommando aus und gibt stdout zurueck. Crash-safe."""
    try:
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
        return result.stdout.strip()
    except Exception:
        return ""


def _collect_interfaces(ts: str) -> list[CollectedArtifact]:
    """Sammelt Netzwerk-Interface-Informationen."""
    artifacts: list[CollectedArtifact] = []
    try:
        if platform.system() == "Windows":
            output = _run_cmd(["powershell", "-Command",
                "Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
                "Select-Object InterfaceAlias, IPAddress, PrefixLength | "
                "Format-Table -AutoSize | Out-String -Width 300"])
            if output:
                for line in output.splitlines():
                    line = line.strip()
                    if not line or line.startswith("-") or line.startswith("Interface"):
                        continue
                    parts = line.split(None, 2)
                    if len(parts) >= 2:
                        alias = parts[0]
                        ip = parts[1]
                        prefix = parts[2] if len(parts) > 2 else ""
                        artifacts.append(CollectedArtifact(
                            source="network",
                            artifact_type="network_interface",
                            name=alias,
                            value=f"{ip}/{prefix}" if prefix else ip,
                            raw_ref=f"Get-NetIPAddress:{alias}",
                            timestamp=ts,
                        ))
        else:
            # Linux/Mac fallback
            output = _run_cmd(["ip", "addr", "show"])
            if output:
                artifacts.append(CollectedArtifact(
                    source="network",
                    artifact_type="network_interface",
                    name="ip_addr_output",
                    value=output[:500],
                    raw_ref="ip addr show",
                    timestamp=ts,
                ))
    except Exception:
        pass
    return artifacts


def _collect_dns_config(ts: str) -> list[CollectedArtifact]:
    """Sammelt DNS-Konfiguration."""
    artifacts: list[CollectedArtifact] = []
    try:
        if platform.system() == "Windows":
            output = _run_cmd(["powershell", "-Command",
                "Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
                "Select-Object InterfaceAlias, ServerAddresses | "
                "Format-Table -AutoSize | Out-String -Width 300"])
            if output:
                for line in output.splitlines():
                    line = line.strip()
                    if not line or line.startswith("-") or line.startswith("Interface"):
                        continue
                    parts = line.split(None, 1)
                    if len(parts) >= 2:
                        alias = parts[0]
                        servers = parts[1].strip("{} ")
                        if servers:
                            artifacts.append(CollectedArtifact(
                                source="network",
                                artifact_type="dns_config",
                                name=f"DNS:{alias}",
                                value=servers,
                                raw_ref=f"Get-DnsClientServerAddress:{alias}",
                                timestamp=ts,
                            ))
        else:
            output = _run_cmd(["cat", "/etc/resolv.conf"])
            if output:
                for line in output.splitlines():
                    if line.strip().startswith("nameserver"):
                        server = line.split(None, 1)[1] if len(line.split()) > 1 else ""
                        artifacts.append(CollectedArtifact(
                            source="network",
                            artifact_type="dns_config",
                            name="nameserver",
                            value=server,
                            raw_ref="/etc/resolv.conf",
                            timestamp=ts,
                        ))
    except Exception:
        pass
    return artifacts


def _collect_routing_table(ts: str) -> list[CollectedArtifact]:
    """Sammelt Routing-Tabelle."""
    artifacts: list[CollectedArtifact] = []
    try:
        if platform.system() == "Windows":
            output = _run_cmd(["route", "print", "-4"])
        else:
            output = _run_cmd(["ip", "route", "show"])
        if output:
            for line in output.splitlines():
                line = line.strip()
                if not line:
                    continue
                # Nur Zeilen mit Netzwerk-/IP-Mustern behalten
                if any(c.isdigit() for c in line) and ("." in line or "/" in line):
                    artifacts.append(CollectedArtifact(
                        source="network",
                        artifact_type="route_entry",
                        name="route",
                        value=line[:200],
                        raw_ref="route print" if platform.system() == "Windows" else "ip route",
                        timestamp=ts,
                    ))
    except Exception:
        pass
    return artifacts


def _collect_active_connections(ts: str) -> list[CollectedArtifact]:
    """Sammelt aktive TCP-Verbindungen (ESTABLISHED)."""
    artifacts: list[CollectedArtifact] = []
    try:
        if platform.system() == "Windows":
            output = _run_cmd(["netstat", "-n", "-p", "tcp"])
        else:
            output = _run_cmd(["ss", "-tna"])
        if output:
            for line in output.splitlines():
                line = line.strip()
                if "ESTABLISHED" not in line.upper() and "ESTAB" not in line.upper():
                    continue
                artifacts.append(CollectedArtifact(
                    source="network",
                    artifact_type="active_connection",
                    name="tcp_connection",
                    value=line[:200],
                    raw_ref="netstat" if platform.system() == "Windows" else "ss",
                    timestamp=ts,
                ))
    except Exception:
        pass
    return artifacts


def _collect_listening_ports(ts: str) -> list[CollectedArtifact]:
    """Sammelt Listening Ports."""
    artifacts: list[CollectedArtifact] = []
    try:
        if platform.system() == "Windows":
            output = _run_cmd(["netstat", "-n", "-a", "-p", "tcp"])
        else:
            output = _run_cmd(["ss", "-tlna"])
        if output:
            for line in output.splitlines():
                line = line.strip()
                if "LISTENING" not in line.upper() and "LISTEN" not in line.upper():
                    continue
                artifacts.append(CollectedArtifact(
                    source="network",
                    artifact_type="listening_port",
                    name="listening",
                    value=line[:200],
                    raw_ref="netstat" if platform.system() == "Windows" else "ss",
                    timestamp=ts,
                ))
    except Exception:
        pass
    return artifacts


def _collect_arp_cache(ts: str) -> list[CollectedArtifact]:
    """Sammelt ARP Cache."""
    artifacts: list[CollectedArtifact] = []
    try:
        output = _run_cmd(["arp", "-a"])
        if output:
            for line in output.splitlines():
                line = line.strip()
                if not line or "---" in line or "Interface" in line:
                    continue
                # Nur Zeilen mit IP-Adressen
                if "." in line and any(c.isdigit() for c in line):
                    artifacts.append(CollectedArtifact(
                        source="network",
                        artifact_type="arp_entry",
                        name="arp_neighbor",
                        value=line[:200],
                        raw_ref="arp -a",
                        timestamp=ts,
                    ))
    except Exception:
        pass
    return artifacts


def collect_network_snapshot() -> list[CollectedArtifact]:
    """Sammelt einen vollstaendigen lokalen Netzwerk-Snapshot.

    Ruft alle Sub-Collectors auf. Jeder darf einzeln fehlschlagen
    ohne den Gesamtlauf abzubrechen.

    Returns:
        Liste aller gesammelten CollectedArtifact-Objekte.
        Kann leer sein wenn alle Quellen fehlschlagen.
    """
    ts = _now_iso()
    all_artifacts: list[CollectedArtifact] = []

    collectors = [
        _collect_interfaces,
        _collect_dns_config,
        _collect_routing_table,
        _collect_active_connections,
        _collect_listening_ports,
        _collect_arp_cache,
    ]

    for collector_fn in collectors:
        try:
            artifacts = collector_fn(ts)
            all_artifacts.extend(artifacts)
        except Exception:
            # Einzelner Collector darf nicht den ganzen Snapshot crashen
            pass

    return all_artifacts
