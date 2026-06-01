"""GeoIP Collector — Länder- und ASN-Lookup fuer öffentliche IPs.

Strategie:
  1. In-Memory-Cache (für aktuelle Session)
  2. Datei-Cache in data/geoip_cache.json (TTL 24h, survives Restart)
  3. API-Call via ip-api.com (kostenlos, HTTP, 45 req/min)

Privatsphäre:
  - Nur öffentliche IPs werden nachgeschlagen
  - Keine privaten Daten (nur die IP wird gesendet)
  - Datei-Cache lokal, kein Cloud-Sync

Performance:
  - In-Memory-Cache: O(1) Lookup
  - Datei-Cache: kein API-Call bei bekannten IPs
  - API: max 1 Call pro IP (danach gecacht)
  - enrich_network_results(): dedupliziert IPs → min. API-Calls
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import asdict, dataclass
from pathlib import Path

import requests

log = logging.getLogger(__name__)

_DATA_DIR   = Path(__file__).parent.parent / "data"
_CACHE_FILE = _DATA_DIR / "geoip_cache.json"
_CACHE_TTL  = 86_400  # 24 Stunden in Sekunden
_API_URL    = "http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,org,as"
_API_TIMEOUT = 5  # Sekunden

# In-Memory-Cache: ip → (GeoIPResult, timestamp)
_memory_cache: dict[str, tuple[GeoIPResult, float]] = {}


@dataclass(frozen=True)
class GeoIPResult:
    """GeoIP-Ergebnis fuer eine IP-Adresse."""

    ip:           str
    country:      str        # "Ireland" | "Unknown"
    country_code: str        # "IE" | ""
    city:         str        # "Dublin" | ""
    org:          str        # "Amazon.com, Inc." | ""
    asn:          str        # "AS16509 Amazon.com, Inc." | ""
    raw:          dict       # Ursprüngliche API-Antwort

    @staticmethod
    def unknown(ip: str) -> "GeoIPResult":
        """Erstellt ein Unknown-Ergebnis (für private/fehlerhafte IPs)."""
        return GeoIPResult(
            ip=ip, country="Unknown", country_code="",
            city="", org="", asn="", raw={},
        )


def _is_public_ip(ip: str) -> bool:
    """Gibt True zurück wenn die IP eine öffentlich routbare Adresse ist."""
    if not ip or not isinstance(ip, str):
        return False
    # Private / reservierte Ranges
    private = (
        ip.startswith("10."),
        ip.startswith("192.168."),
        ip.startswith("172.16.") or ip.startswith("172.17.") or
        ip.startswith("172.18.") or ip.startswith("172.19.") or
        ip.startswith("172.2")   or ip.startswith("172.3"),
        ip.startswith("127."),
        ip.startswith("169.254."),  # APIPA
        ip.startswith("224."),      # Multicast
        ip.startswith("240."),      # Reserved
        ip.startswith("fe80:"),     # IPv6 link-local
        ip in ("0.0.0.0", "::", "::1"),
    )
    return not any(private)


def _load_file_cache() -> dict[str, dict]:
    """Lädt den Datei-Cache. Gibt {} bei Fehler zurück."""
    if not _CACHE_FILE.exists():
        return {}
    try:
        return json.loads(_CACHE_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _save_file_cache(cache: dict[str, dict]) -> None:
    """Speichert den Datei-Cache (crash-sicher)."""
    try:
        _DATA_DIR.mkdir(parents=True, exist_ok=True)
        _CACHE_FILE.write_text(
            json.dumps(cache, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    except Exception:
        log.debug("geoip: Datei-Cache konnte nicht gespeichert werden")


def _from_file_cache(ip: str) -> GeoIPResult | None:
    """Gibt gecachtes Ergebnis zurück wenn TTL nicht abgelaufen. Sonst None."""
    cache = _load_file_cache()
    entry = cache.get(ip)
    if entry is None:
        return None
    age = time.time() - entry.get("_cached_at", 0)
    if age > _CACHE_TTL:
        return None
    try:
        return GeoIPResult(
            ip=entry["ip"],
            country=entry["country"],
            country_code=entry["country_code"],
            city=entry["city"],
            org=entry["org"],
            asn=entry["asn"],
            raw=entry.get("raw", {}),
        )
    except (KeyError, TypeError):
        return None


def _to_file_cache(result: GeoIPResult) -> None:
    """Schreibt ein Ergebnis in den Datei-Cache."""
    cache = _load_file_cache()
    cache[result.ip] = {
        **asdict(result),
        "_cached_at": time.time(),
    }
    _save_file_cache(cache)


def lookup_geoip(ip: str) -> GeoIPResult:
    """Gibt GeoIP-Informationen fuer eine IP-Adresse zurück.

    Reihenfolge:
      1. In-Memory-Cache
      2. Datei-Cache (TTL 24h)
      3. API-Call (nur öffentliche IPs)

    Private IPs geben sofort Unknown zurück ohne API-Call.
    Fehler in API oder Cache geben Unknown zurück — niemals Exception.

    Args:
        ip: IPv4-Adresse als String.

    Returns:
        GeoIPResult mit Länder- und ASN-Informationen.
    """
    if not _is_public_ip(ip):
        return GeoIPResult.unknown(ip)

    # 1. In-Memory-Cache
    cached = _memory_cache.get(ip)
    if cached:
        result, ts = cached
        if time.time() - ts < _CACHE_TTL:
            return result

    # 2. Datei-Cache
    file_result = _from_file_cache(ip)
    if file_result is not None:
        _memory_cache[ip] = (file_result, time.time())
        return file_result

    # 3. API-Call
    result = _api_lookup(ip)
    _memory_cache[ip] = (result, time.time())
    if result.country != "Unknown":
        _to_file_cache(result)
    return result


def _api_lookup(ip: str) -> GeoIPResult:
    """Ruft die ip-api.com API auf. Gibt Unknown bei Fehler zurück."""
    try:
        resp = requests.get(
            _API_URL.format(ip=ip),
            timeout=_API_TIMEOUT,
            headers={"User-Agent": "HuntingThreats-Triage/1.0"},
        )
        if resp.status_code != 200:
            return GeoIPResult.unknown(ip)
        data = resp.json()
        if data.get("status") != "success":
            return GeoIPResult.unknown(ip)
        return GeoIPResult(
            ip=ip,
            country=data.get("country", "Unknown") or "Unknown",
            country_code=data.get("countryCode", "") or "",
            city=data.get("city", "") or "",
            org=data.get("org", "") or "",
            asn=data.get("as", "") or "",
            raw=data,
        )
    except Exception:
        log.debug("geoip: API-Lookup fuer %s fehlgeschlagen", ip)
        return GeoIPResult.unknown(ip)


def enrich_network_results(
    network_results: list[dict],
) -> list[dict]:
    """Reichert network_results mit GeoIP-Daten an.

    Dedupliziert IPs vor dem Lookup um API-Calls zu minimieren.
    Überschreibt vorhandene leere/Unknown country/org/asn Felder.

    Args:
        network_results: Liste von Netzwerk-Verbindungs-Dicts aus triage.py.

    Returns:
        Neue Liste mit angereicherten Dicts (unveraenderte Eintraege bleiben gleich).
    """
    if not network_results:
        return []

    # Eindeutige öffentliche IPs sammeln
    public_ips = {
        r.get("remote_ip", "")
        for r in network_results
        if _is_public_ip(r.get("remote_ip", ""))
    }

    # GeoIP für alle öffentlichen IPs (Cache schützt vor doppelten API-Calls)
    geo_cache: dict[str, GeoIPResult] = {
        ip: lookup_geoip(ip) for ip in public_ips
    }

    enriched = []
    for net in network_results:
        remote_ip = net.get("remote_ip", "")
        geo = geo_cache.get(remote_ip)
        if geo and geo.country != "Unknown":
            enriched.append({
                **net,
                "country": geo.country,
                "country_code": geo.country_code,
                "org": geo.org,
                "asn": geo.asn,
                "city": geo.city,
            })
        else:
            enriched.append(net)
    return enriched


def clear_cache() -> None:
    """Leert In-Memory- und Datei-Cache (fuer Tests und Reset)."""
    _memory_cache.clear()
    if _CACHE_FILE.exists():
        try:
            _CACHE_FILE.unlink()
        except Exception:
            pass
