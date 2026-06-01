"""Network Identity — lokale Netzwerk-Interfaces und MAC-Adressen.

Liefert Interface-Daten fuer die Zuordnung von
Source-MAC zu Verbindungen.

Crash-safe: keine Exceptions nach aussen, keine Netzwerk-Anfragen.
"""

from __future__ import annotations

import json
import platform
import subprocess
from dataclasses import dataclass


@dataclass(frozen=True)
class LocalInterface:
    """Ein lokales Netzwerk-Interface mit IP- und MAC-Informationen."""

    name: str
    mac_address: str | None
    ip_addresses: tuple[str, ...] = ()
    status: str = "unknown"


def _run_cmd(args: list[str], timeout: int = 10) -> str:
    """Fuehrt Kommando aus, gibt stdout zurueck. Crash-safe."""
    try:
        result = subprocess.run(
            args, capture_output=True, text=True,
            timeout=timeout, encoding="utf-8", errors="replace",
        )
        return result.stdout.strip()
    except Exception:
        return ""


def get_local_network_identities() -> list[LocalInterface]:
    """Sammelt lokale Netzwerk-Interfaces mit MAC und IPs.

    Keine externen Netzwerkanfragen, kein Admin noetig.

    Returns:
        Liste von LocalInterface-Objekten. Leer wenn Sammlung fehlschlaegt.
    """
    try:
        if platform.system() == "Windows":
            return _get_windows_interfaces()
        return _get_unix_interfaces()
    except Exception:
        return []


def _get_windows_interfaces() -> list[LocalInterface]:
    """Windows: getmac + PowerShell fuer IP-Zuordnung."""
    interfaces: list[LocalInterface] = []
    try:
        # getmac liefert MAC + Interface-Namen
        output = _run_cmd(["getmac", "/v", "/fo", "csv", "/nh"])
        if not output:
            return []

        mac_map: dict[str, str] = {}  # name -> mac
        for line in output.splitlines():
            parts = line.strip().strip('"').split('","')
            if len(parts) >= 3:
                conn_name = parts[0].strip('"')
                mac = parts[2].strip('"')
                if mac and mac != "N/A" and "-" in mac:
                    mac_map[conn_name] = mac.replace("-", ":").upper()

        # PowerShell: IPs pro Interface (JSON — robust gegen Interface-Namen mit Leerzeichen)
        ip_output = _run_cmd(["powershell", "-Command",
            "Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
            "Select-Object InterfaceAlias, IPAddress | ConvertTo-Json -Compress"])

        ip_map: dict[str, list[str]] = {}  # alias -> [ips]
        if ip_output:
            try:
                data = json.loads(ip_output)
                if isinstance(data, dict):
                    data = [data]
                if isinstance(data, list):
                    for item in data:
                        alias = str(item.get("InterfaceAlias") or "").strip()
                        ip = str(item.get("IPAddress") or "").strip()
                        # Nur valide IPv4-Adressen aufnehmen
                        if alias and _is_valid_ipv4(ip):
                            ip_map.setdefault(alias, []).append(ip)
            except (json.JSONDecodeError, KeyError, TypeError, AttributeError):
                pass

        # Zusammenführen
        all_names = set(mac_map.keys()) | set(ip_map.keys())
        for name in all_names:
            mac = mac_map.get(name)
            ips = tuple(ip_map.get(name, []))
            interfaces.append(LocalInterface(
                name=name,
                mac_address=mac,
                ip_addresses=ips,
                status="up" if ips else "unknown",
            ))
    except Exception:
        pass
    return interfaces


def _get_unix_interfaces() -> list[LocalInterface]:
    """Linux/Mac fallback mit ip addr."""
    interfaces: list[LocalInterface] = []
    try:
        output = _run_cmd(["ip", "addr", "show"])
        if output:
            interfaces.append(LocalInterface(
                name="unknown",
                mac_address=None,
                ip_addresses=(),
            ))
    except Exception:
        pass
    return interfaces


def _is_valid_ipv4(ip: str) -> bool:
    """Prüft ob ein String eine valide IPv4-Adresse ist (z.B. '192.168.1.1')."""
    if not ip:
        return False
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


def find_mac_for_ip(
    ip: str, identities: list[LocalInterface],
) -> str | None:
    """Sucht die MAC-Adresse fuer eine lokale IP.

    Returns:
        MAC-String oder None wenn keine Zuordnung moeglich.
    """
    if not ip:
        return None
    for iface in identities:
        if ip in iface.ip_addresses:
            return iface.mac_address
    return None


def determine_flow_direction(
    local_ip: str | None,
    remote_ip: str | None,
    state: str | None,
) -> str:
    """Bestimmt die Richtung einer Netzwerkverbindung.

    Returns:
        "listen" | "outbound" | "local" | "unknown"
    """
    state_upper = (state or "").upper()

    # LISTEN → listening
    if "LISTEN" in state_upper:
        return "listen"

    if not remote_ip or remote_ip in ("", "*", "0.0.0.0", "::"):
        return "listen"

    # Privat → local
    if _is_private_ip(remote_ip):
        return "local"

    # Öffentlich → outbound
    return "outbound"


def _is_private_ip(ip: str) -> bool:
    """Prüft ob eine IP privat/lokal ist."""
    if not ip:
        return False
    return (
        ip.startswith("10.")
        or ip.startswith("192.168.")
        or ip.startswith("172.16.") or ip.startswith("172.17.")
        or ip.startswith("172.18.") or ip.startswith("172.19.")
        or ip.startswith("172.2") or ip.startswith("172.3")
        or ip.startswith("127.")
        or ip.startswith("169.254.")
        or ip == "0.0.0.0"
        or ip == "::"
        or ip.startswith("fe80:")
        or ip.startswith("::1")
    )
