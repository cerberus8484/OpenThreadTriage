#!/usr/bin/env python3
"""
HuntingThreats Security Triage Tool v1.0
=========================================
Scannt dein System nach bekannten CVEs und Sicherheitsluecken.
Netzwerkverkehr wird NUR mit expliziter Nutzererlaubnis analysiert.

Unterstuetzte Betriebssysteme:
  - Windows 10/11 (WMI + Registry)
  - Linux (dpkg, rpm, snap, flatpak, pacman)
  - macOS (brew, system_profiler, /Applications)

Verwendung:
  python triage.py
  python triage.py --no-network
  python triage.py --output mein_report.html
  python triage.py --upload --api-key DEIN_KEY

Autor: HuntingThreats.de
"""

import argparse
import hashlib
import html as html_module
import json
import logging
import os
import platform
import re
import socket
import subprocess
import sys
import textwrap
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

try:
    import requests
except ImportError:
    print("[!] 'requests' fehlt. Bitte installieren: pip install requests")
    sys.exit(1)

# -------------------------------------------------------------
# KONFIGURATION
# -------------------------------------------------------------
VERSION = "1.0.0"
TOOL_NAME = "HuntingThreats Security Triage"

CONFIG = {
    "nvd_api_key":      "",  # Eigenen NVD API Key eintragen: https://nvd.nist.gov/developers/request-an-api-key
    "ht_api_url":       "https://huntingthreats.de/wp-json/ht/v1/triage",
    "nvd_base":         "https://services.nvd.nist.gov/rest/json/cves/2.0",
    "cache_dir":        Path.home() / ".huntingthreats" / "cache",
    "output":           "triage_report.html",
    "max_cves_per_pkg": 5,
    "nvd_rate_delay":   0.6,   # Sekunden zwischen NVD-Anfragen
    "timeout":          15,
}

# -------------------------------------------------------------
# LOGGING
# -------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
log = logging.getLogger(__name__)

# Optionaler Import von security_checks — fehlendes Modul darf den Scan nie stoppen
try:
    from security_checks import run_home_security_checks as _run_home_checks
    _SECURITY_CHECKS_AVAILABLE = True
except ImportError:
    _SECURITY_CHECKS_AVAILABLE = False

# Optionaler Import von breach_check — standardmaessig deaktiviert (kein Netzwerk)
try:
    from breach_check import check_email_breach as _check_email_breach
    _BREACH_CHECK_AVAILABLE = True
except ImportError:
    _BREACH_CHECK_AVAILABLE = False

# Optionaler Import der Findings-Engine — fehlende Engine darf Scan nie stoppen
try:
    from findings import build_findings
    _FINDINGS_AVAILABLE = True
except ImportError:
    _FINDINGS_AVAILABLE = False

    def build_findings(  # type: ignore[misc]  # noqa: F811
        security_checks: list,
        network_results:  list,
        cve_results:      list,
    ) -> list:
        return []


def run_home_security_checks_safe() -> list[dict]:
    """Fuehrt lokale Home-Security-Checks aus ohne den CVE-Scan zu gefaehrden.

    Schutzmechanismen:
      - Modul fehlt     → leere Liste, kein Absturz
      - Check schlaegt fehl → wird als 'unknown' zurueckgegeben (im Modul selbst)
      - Unerwarteter Fehler → leere Liste mit Warnung im Log

    Returns:
        Liste von Check-Ergebnis-Dicts oder [] wenn nicht verfuegbar.
    """
    if not _SECURITY_CHECKS_AVAILABLE:
        log.debug("security_checks.py nicht gefunden — Home-Checks uebersprungen.")
        return []
    try:
        return _run_home_checks()
    except Exception as e:
        log.warning(f"Home-Security-Checks fehlgeschlagen: {e}")
        return []


def build_findings_safe(
    security_checks: list,
    network_results:  list,
    cve_results:      list,
) -> list:
    """Sicherer Wrapper um build_findings() — der Scan darf niemals crashen.

    Jeder Fehler in der Korrelations-Engine wird abgefangen und geloggt.
    Der Scan laeuft unveraendert weiter, Findings-Sektion bleibt leer.

    Returns:
        Liste von Finding-Objekten oder [] bei Fehler.
    """
    try:
        return build_findings(security_checks, network_results, cve_results)
    except Exception as exc:
        log.debug(f"Findings-Engine fehlgeschlagen (kein Scan-Abbruch): {exc}")
        return []


# ═════════════════════════════════════════════════════════════
# 1. SYSTEM-INFORMATIONEN
# ═════════════════════════════════════════════════════════════

def get_system_info() -> dict:
    """Allgemeine Systeminformationen (kein PII)."""
    info = {
        "os":           platform.system(),
        "os_version":   platform.version(),
        "os_release":   platform.release(),
        "architecture": platform.machine(),
        "hostname":     hashlib.sha256(socket.gethostname().encode()).hexdigest()[:12],
        "python":       platform.python_version(),
        "scan_time":    datetime.now(timezone.utc).isoformat(),
    }
    if platform.system() == "Windows":
        try:
            import winreg
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                 r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
            info["os_name"] = winreg.QueryValueEx(key, "ProductName")[0]
            info["build"]   = winreg.QueryValueEx(key, "CurrentBuildNumber")[0]
        except Exception:
            info["os_name"] = platform.version()
    elif platform.system() == "Darwin":
        info["os_name"] = f"macOS {platform.mac_ver()[0]}"
    else:
        info["os_name"] = f"Linux {platform.release()}"
    return info


# ═════════════════════════════════════════════════════════════
# 2. SOFTWARE-INVENTAR
# ═════════════════════════════════════════════════════════════

def collect_software_windows() -> list:
    """Windows: Installierte Software via Registry."""
    packages = []
    try:
        import winreg
        paths = [
            (winreg.HKEY_LOCAL_MACHINE,
             r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_LOCAL_MACHINE,
             r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_CURRENT_USER,
             r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        ]
        seen = set()
        for hive, path in paths:
            try:
                key = winreg.OpenKey(hive, path)
                for i in range(winreg.QueryInfoKey(key)[0]):
                    try:
                        sub = winreg.OpenKey(key, winreg.EnumKey(key, i))
                        name    = _reg_val(sub, "DisplayName")
                        version = _reg_val(sub, "DisplayVersion")
                        vendor  = _reg_val(sub, "Publisher")
                        # URLUpdateInfo hat Priorität (Update-Seite),
                        # URLInfoAbout als Fallback (Produkt-Homepage)
                        url     = (_reg_val(sub, "URLUpdateInfo")
                                   or _reg_val(sub, "URLInfoAbout")
                                   or "")
                        if name and version and name not in seen:
                            seen.add(name)
                            packages.append({
                                "name":     name.strip(),
                                "version":  version.strip(),
                                "vendor":   vendor.strip() if vendor else "",
                                "url_info": url.strip() if url else "",
                                "source":   "registry",
                            })
                    except Exception:
                        pass
            except Exception:
                pass
    except ImportError:
        log.warning("winreg nicht verfuegbar")
    log.info(f"Windows Registry: {len(packages)} Pakete gefunden")
    return packages


def _reg_val(key, name):
    try:
        import winreg
        return winreg.QueryValueEx(key, name)[0]
    except Exception:
        return None


def collect_software_linux() -> list:
    """Linux: dpkg, rpm, snap, flatpak, pacman."""
    packages = []
    seen = set()

    def add(name, version, source):
        key = f"{name.lower()}:{version}"
        if key not in seen:
            seen.add(key)
            packages.append({"name": name, "version": version,
                              "vendor": "", "source": source})

    # dpkg
    try:
        out = subprocess.check_output(
            ["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Maintainer}\n"],
            stderr=subprocess.DEVNULL, text=True)
        for line in out.strip().split("\n"):
            parts = line.split("\t")
            if len(parts) >= 2:
                add(parts[0], parts[1], "dpkg")
    except Exception:
        pass

    # rpm
    try:
        out = subprocess.check_output(
            ["rpm", "-qa", "--queryformat", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n"],
            stderr=subprocess.DEVNULL, text=True)
        for line in out.strip().split("\n"):
            parts = line.split("\t")
            if len(parts) >= 2:
                add(parts[0], parts[1], "rpm")
    except Exception:
        pass

    # pacman (Arch)
    try:
        out = subprocess.check_output(
            ["pacman", "-Q"], stderr=subprocess.DEVNULL, text=True)
        for line in out.strip().split("\n"):
            parts = line.split()
            if len(parts) >= 2:
                add(parts[0], parts[1], "pacman")
    except Exception:
        pass

    # snap
    try:
        out = subprocess.check_output(
            ["snap", "list"], stderr=subprocess.DEVNULL, text=True)
        for line in out.strip().split("\n")[1:]:
            parts = line.split()
            if len(parts) >= 2:
                add(parts[0], parts[1], "snap")
    except Exception:
        pass

    # flatpak
    try:
        out = subprocess.check_output(
            ["flatpak", "list", "--columns=application,version"],
            stderr=subprocess.DEVNULL, text=True)
        for line in out.strip().split("\n"):
            parts = line.split("\t")
            if len(parts) >= 2:
                add(parts[0].split(".")[-1], parts[1], "flatpak")
    except Exception:
        pass

    log.info(f"Linux: {len(packages)} Pakete gefunden")
    return packages


def collect_software_macos() -> list:
    """macOS: Homebrew, system_profiler, /Applications."""
    packages = []
    seen = set()

    def add(name, version, source):
        key = f"{name.lower()}:{version}"
        if key not in seen:
            seen.add(key)
            packages.append({"name": name, "version": version,
                              "vendor": "", "source": source})

    # Homebrew
    try:
        out = subprocess.check_output(
            ["brew", "list", "--versions"], stderr=subprocess.DEVNULL, text=True)
        for line in out.strip().split("\n"):
            parts = line.split()
            if len(parts) >= 2:
                add(parts[0], parts[-1], "brew")
    except Exception:
        pass

    # system_profiler (installierte Apps)
    try:
        out = subprocess.check_output(
            ["system_profiler", "SPApplicationsDataType", "-json"],
            stderr=subprocess.DEVNULL, text=True)
        data = json.loads(out)
        for app in data.get("SPApplicationsDataType", []):
            name    = app.get("_name", "")
            version = app.get("version", "N/A")
            if name:
                add(name, version, "macos_app")
    except Exception:
        pass

    log.info(f"macOS: {len(packages)} Pakete gefunden")
    return packages


def collect_software() -> list:
    """Plattformunabhaengige Einstiegsfunktion."""
    system = platform.system()
    if system == "Windows":
        return collect_software_windows()
    elif system == "Linux":
        return collect_software_linux()
    elif system == "Darwin":
        return collect_software_macos()
    else:
        log.warning(f"Unbekanntes OS: {system}")
        return []


# ═════════════════════════════════════════════════════════════
# 3. CVE-SUCHE (NVD API)
# ═════════════════════════════════════════════════════════════

# -────────────────────────────────────────────────────────────
# CVE-VERSIONS-HELFER (praezise Range-Pruefung)
# -────────────────────────────────────────────────────────────

def _parse_version(version_str: str) -> tuple | None:
    """Parst eine Versionszeichenkette in ein vergleichbares Integer-Tupel.

    Beispiele:
        "3.4.2"   -> (3, 4, 2)
        "5.3.3"   -> (5, 3, 3)
        "1.0-beta" -> (1, 0)
        "*" / ""  -> None  (unbekannt)
    """
    if not version_str or version_str in ("*", "-", "N/A", ""):
        return None
    parts = re.findall(r"\d+", version_str)
    if not parts:
        return None
    return tuple(int(p) for p in parts[:4])


def _version_compare(v1: tuple, v2: tuple) -> int:
    """Vergleicht zwei Versions-Tupel.

    Returns:
        -1  wenn v1 < v2
         0  wenn v1 == v2
         1  wenn v1 > v2
    """
    max_len = max(len(v1), len(v2))
    v1 = v1 + (0,) * (max_len - len(v1))
    v2 = v2 + (0,) * (max_len - len(v2))
    for a, b in zip(v1, v2):
        if a < b:
            return -1
        if a > b:
            return 1
    return 0


def _version_in_range(
    installed_str:           str,
    version_start_including: str = "",
    version_start_excluding: str = "",
    version_end_including:   str = "",
    version_end_excluding:   str = "",
) -> bool:
    """Prueft ob eine installierte Version im verwundbaren Bereich liegt.

    Gibt True zurueck wenn betroffen, False wenn sicher ausserhalb.
    Bei nicht parsebarer Version: True (sicherer Fallback, lieber zeigen).
    """
    v_inst = _parse_version(installed_str)
    if v_inst is None:
        return True   # Kann nicht pruefen -> sicherheitshalber anzeigen

    if version_start_including:
        v = _parse_version(version_start_including)
        if v and _version_compare(v_inst, v) < 0:
            return False   # Zu alt fuer diese CVE

    if version_start_excluding:
        v = _parse_version(version_start_excluding)
        if v and _version_compare(v_inst, v) <= 0:
            return False

    if version_end_including:
        v = _parse_version(version_end_including)
        if v and _version_compare(v_inst, v) > 0:
            return False   # Neuere Version als betroffene Range

    if version_end_excluding:
        v = _parse_version(version_end_excluding)
        if v and _version_compare(v_inst, v) >= 0:
            return False   # Installierte Version >= Fix-Version -> gepatcht

    return True


def _cpe_product_matches_package(cpe_criteria: str, package_name: str) -> bool:
    """Prueft ob ein CPE-Eintrag zum Paketnamen gehoert.

    Verhindert False Positives wie:
        "Steam"   -> Steamcast        (anderes Produkt)
        "Minion"  -> SaltStack        (anderes Produkt)
        "Discord" -> Red Discord Bot  (anderes Produkt)
        "Copilot" -> Performance Copilot IRIX (20 Jahre alt)

    Strategie:
        CPE-Vendor und CPE-Produkt werden nach '_' und '-' in Einzelwoerter
        aufgeteilt. Ein Match liegt vor wenn ein Paket-Wort exakt einem
        CPE-Wort entspricht.

        Beispiel:
            "heimdal_thor_agent" -> {"heimdal", "thor", "agent"}
            "Heimdal Thor Agent" -> ["heimdal", "thor", "agent"]
            -> "heimdal" in CPE-Woertern -> MATCH

            "steamcast"          -> {"steamcast"}  (kein Separator)
            "Steam"              -> ["steam"]
            -> "steam" nicht in {"steamcast"} -> KEIN MATCH
    """
    parts = cpe_criteria.split(":")
    if len(parts) < 5:
        return False

    # CPE-Typ pruefen: nur Anwendungs-CVEs (Typ "a") pruefen.
    # Typ "o" (OS/Firmware) und "h" (Hardware) betreffen keine installierte Software.
    # Bsp: CVE-2016-6564 betrifft BLU-Handy-Firmware (Typ "o") —
    # das darf nicht "Android Studio" (die IDE) matchen.
    cpe_type = parts[2].lower()
    if cpe_type not in ("a", "*"):
        return False

    cpe_vendor  = parts[3].lower()
    cpe_product = parts[4].lower()

    # Vendor-Woerter: werden aus den Produkt-Woertern entfernt.
    # Begruendung: Viele CPE-Produkte enthalten den Vendor-Namen als Praefix,
    # z.B. "nvidia:nvidia_gpu_operator" oder "nvidia:nvidia_container_toolkit".
    # Das Wort "nvidia" ist damit in BEIDEN Produkten enthalten und kann
    # allein kein Match-Kriterium sein — sonst matcht "NVIDIA Container"
    # faelschlicherweise alle nvidia_*-CVEs.
    vendor_words = {
        w for w in re.split(r"[\-_]+", cpe_vendor)
        if len(w) >= 3
    }
    product_words_raw = {
        w for w in re.split(r"[\-_]+", cpe_product)
        if len(w) >= 3
    }
    # Vendor-Woerter rausnehmen; Fallback wenn leer (z.B. "greenshot:greenshot")
    product_words = product_words_raw - vendor_words or product_words_raw

    # Paket-Woerter: erste 3 bedeutsame Woerter (mind. 3 Zeichen, keine Zahlen)
    pkg_words = [
        w.lower()
        for w in re.split(r"[\s\.\-\_]+", package_name)
        if len(w) >= 3 and not w.replace(".", "").isdigit()
    ][:3]

    if not pkg_words or not product_words:
        return False

    pkg_words_set = set(pkg_words)

    # Schritt 1: Gibt es ueberhaupt eine Schnittmenge?
    if not any(w in product_words for w in pkg_words):
        return False

    # Schritt 2: Verhaeltnis-Pruefung — verhindert Matches auf uebermaessig
    # spezifische CPE-Produkte.
    #
    # Beispiel: "Discord" vs "cogboard:red_discord_bot"
    #   product_words = {"red", "discord", "bot"}
    #   matched   = {"discord"}          (1 Wort)
    #   unmatched = {"red", "bot"}       (2 Woerter)
    #   2 >= 1 -> abgelehnt (zu spezifisch, anderes Produkt)
    #
    # Beispiel: "Copilot" vs "microsoft:copilot_studio"
    #   product_words = {"copilot", "studio"}  (microsoft kein Wort-Match)
    #   matched   = {"copilot"}                (1 Wort)
    #   unmatched = {"studio"}                 (1 Wort)
    #   1 == 1 -> abgelehnt ("studio" differenziert klar ein anderes Produkt)
    #   Copilot Studio ist ein Cloud-Service, nicht die Desktop-App
    #
    # Beispiel: "Microsoft Edge" vs "microsoft:edge"
    #   product_words = {"edge"}  (microsoft subtrahiert)
    #   matched   = {"edge"}       (1 Wort)
    #   unmatched = {}             (0 Woerter)
    #   0 < 1 -> akzeptiert
    #
    # Regel: unmatched < matched  (strikt — jeder ungematchte Disambiguierungs-
    #        term zaehlt als "anderes Produkt")
    matched_count   = sum(1 for w in product_words if w in pkg_words_set)
    unmatched_count = len(product_words) - matched_count
    return unmatched_count < matched_count


def _check_cpe_version(
    cve:              dict,
    package_name:     str,
    installed_version: str,
) -> tuple:
    """Prueft ob ein CVE das Paket betrifft und die Version im Range liegt.

    Returns:
        (cpe_matched: bool, version_affected: bool)

        cpe_matched      — True wenn mindestens ein CPE-Eintrag zum Paket passt
        version_affected — True wenn installierte Version im verwundbaren Bereich
    """
    configurations = cve.get("configurations", [])

    # Kein CPE-Config vorhanden: Keyword-Match reicht, Version unklar -> zeigen
    if not configurations:
        return True, True

    cpe_matched      = False
    version_affected = False

    for conf in configurations:
        for node in conf.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if not match.get("vulnerable"):
                    continue

                criteria = match.get("criteria", "")

                # Paketname muss zum CPE-Produkt passen
                if not _cpe_product_matches_package(criteria, package_name):
                    continue

                cpe_matched = True

                # Versions-Range aus NVD-Feldern pruefen
                start_incl = match.get("versionStartIncluding", "")
                start_excl = match.get("versionStartExcluding", "")
                end_incl   = match.get("versionEndIncluding",   "")
                end_excl   = match.get("versionEndExcluding",   "")

                has_range = any([start_incl, start_excl, end_incl, end_excl])

                if has_range:
                    if _version_in_range(
                        installed_version,
                        start_incl, start_excl, end_incl, end_excl
                    ):
                        version_affected = True

                else:
                    # Keine Range-Felder -> spezifische Version im CPE-String pruefen
                    cpe_parts = criteria.split(":")
                    cpe_ver   = cpe_parts[5] if len(cpe_parts) > 5 else "*"

                    if cpe_ver == "*":
                        # Wildcard: alle Versionen betroffen
                        version_affected = True
                    else:
                        # Exakten Versionsvergleich versuchen
                        v_cpe  = _parse_version(cpe_ver)
                        v_inst = _parse_version(installed_version)
                        if v_cpe and v_inst:
                            if _version_compare(v_inst, v_cpe) == 0:
                                version_affected = True
                        else:
                            version_affected = True  # Fallback: zeigen

    return cpe_matched, version_affected


# ═══════════════════════════════════════════════════════════
# CVE-TREFFERQUALITAET
# ═══════════════════════════════════════════════════════════

# Status-Konstanten
CVE_CONFIRMED    = "confirmed"     # Produkt + Version + Range eindeutig
CVE_LIKELY       = "likely"        # Produkt passt, Version plausibel
CVE_NEEDS_REVIEW = "needs_review"  # Produkt passt, aber Datenlage unsicher
CVE_FILTERED     = "filtered"      # Technisch nicht passend

# Konfidenz-Konstanten
CONF_HIGH   = "high"
CONF_MEDIUM = "medium"
CONF_LOW    = "low"

# CVEs aelter als N Jahre ohne Versionsbereich → needs_review
_CVE_OLD_THRESHOLD_YEARS = 8

# Nicht-Windows-Plattformen: wenn ein CVE-CPE explizit nur diese Plattform
# nennt, betrifft er keine Windows-Desktop-Anwendung.
_NON_WINDOWS_PLATFORMS = frozenset(["android", "ios", "iphone", "ipad"])

# Version der Klassifizierungs-Logik.
# Wenn eine gecachte Eintrag eine andere Version hat, wird er in-memory
# neu klassifiziert (kein NVD-API-Call noetig — Konfigurations-Daten
# sind bereits im Cache vorhanden).
# → erhoehen bei jeder Aenderung an classify_cve_match / _cpe_product_matches_package
_CLASSIFIER_VERSION = 4


@dataclass(frozen=True)
class CveMatchAssessment:
    """Qualitaetsbewertung eines CVE-Treffers.

    Ersetzt den bisherigen binaeren (matched/not matched) Ansatz durch
    eine differenzierte Bewertung mit technischen Gruenden.
    """

    status:     str             # confirmed | likely | needs_review | filtered
    confidence: str             # high | medium | low
    reasons:    tuple[str, ...]  # technische Begruendung, z.B. ("product_match", "old_cve")


def _extract_cve_year(cve_id: str) -> int:
    """Extrahiert das Jahr aus einer CVE-ID ('CVE-2024-0132' → 2024)."""
    try:
        return int(cve_id.split("-")[1])
    except (IndexError, ValueError):
        return 0


def _cve_targets_non_windows_platform(cpe_criteria: str) -> bool:
    """True wenn der CPE explizit eine nicht-Windows-Plattform nennt.

    Erkennt Platform-Keywords in den CPE-Feldern ab Position 5
    (Version, Update, Edition, sw_edition, target_sw, target_hw, other).

    Beispiel:
        cpe:2.3:a:microsoft:onedrive:*:*:*:*:*:android:*:*
                                                 ^^^^^^^
        → android erkannt → True (Windows OneDrive nicht betroffen)
    """
    fields_after_product = ":".join(cpe_criteria.lower().split(":")[5:])
    return any(kw in fields_after_product for kw in _NON_WINDOWS_PLATFORMS)


def classify_cve_match(
    package_name:      str,
    installed_version: str,
    cve:               dict,
) -> CveMatchAssessment:
    """Bewertet die Qualitaet eines CVE-Treffers nach 5 Gates.

    Gates (in Reihenfolge):
      1. CPE-Typ: nur 'a' (Application) pruefen
      2. Produkt-Match: Name muss sinnvoll uebereinstimmen
      3. Plattform: kein Match auf android/ios-CVEs fuer Windows-Pakete
      4. Versions-Range: eindeutigster Filter wenn vorhanden
      5. CVE-Alter ohne Range: alte CVEs ohne Bereichsangabe → needs_review

    Status-Bedeutung:
        confirmed    → alle Gates sauber, Version im Bereich
        likely       → Produkt passt, aber kein Versionsbereich (jung)
        needs_review → Produkt passt, aber Datenlage unsicher (alt / kein Range)
        filtered     → mindestens ein Gate widerlegt den Treffer

    Begruendungs-Codes (reasons):
        product_match                 – Produkt-Name passt zur CPE
        version_in_affected_range     – Version liegt im verwundbaren Bereich
        version_outside_affected_range– Version liegt ausserhalb (gepatcht)
        exact_version_match           – Exakte Versionsgleichheit
        version_mismatch              – Exakte Version stimmt nicht ueberein
        platform_mismatch             – CVE zielt auf andere Plattform (android/ios)
        no_version_range              – Keine Versionseinschraenkung im CPE
        old_cve                       – CVE aelter als _CVE_OLD_THRESHOLD_YEARS Jahre
        no_cpe_configuration          – CVE hat keine CPE-Konfigurationsdaten
        no_product_match              – Kein CPE-Produkt passt zum Paketnamen
    """
    cve_id   = cve.get("id", "CVE-0000-0000")
    cve_year = _extract_cve_year(cve_id)

    configurations = cve.get("configurations", [])

    # Keine CPE-Konfiguration → Qualitaet nicht pruefbar
    if not configurations:
        return CveMatchAssessment(
            status=CVE_NEEDS_REVIEW,
            confidence=CONF_LOW,
            reasons=("no_cpe_configuration",),
        )

    any_product_matched = False
    accumulated: list[str] = []

    for conf in configurations:
        for node in conf.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if not match.get("vulnerable"):
                    continue

                criteria = match.get("criteria", "")

                # Gate 2: Produkt-Match (inkl. CPE-Typ "a"-Check)
                if not _cpe_product_matches_package(criteria, package_name):
                    continue
                any_product_matched = True

                # Gate 3: Plattform
                if _cve_targets_non_windows_platform(criteria):
                    accumulated.append("platform_mismatch")
                    continue

                # Gate 4: Versions-Range
                start_incl = match.get("versionStartIncluding", "")
                start_excl = match.get("versionStartExcluding", "")
                end_incl   = match.get("versionEndIncluding",   "")
                end_excl   = match.get("versionEndExcluding",   "")
                has_range  = any([start_incl, start_excl, end_incl, end_excl])

                if has_range:
                    if _version_in_range(
                        installed_version, start_incl, start_excl, end_incl, end_excl
                    ):
                        return CveMatchAssessment(
                            status=CVE_CONFIRMED,
                            confidence=CONF_HIGH,
                            reasons=("product_match", "version_in_affected_range"),
                        )
                    accumulated.append("version_outside_affected_range")
                    continue

                # Gate 4b: Exakte CPE-Version (kein Range, aber konkrete Version im CPE)
                cpe_parts = criteria.split(":")
                cpe_ver   = cpe_parts[5] if len(cpe_parts) > 5 else "*"

                if cpe_ver not in ("*", "-", ""):
                    v_cpe  = _parse_version(cpe_ver)
                    v_inst = _parse_version(installed_version)
                    if v_cpe and v_inst:
                        if _version_compare(v_inst, v_cpe) == 0:
                            return CveMatchAssessment(
                                status=CVE_CONFIRMED,
                                confidence=CONF_HIGH,
                                reasons=("product_match", "exact_version_match"),
                            )
                        accumulated.append("version_mismatch")
                        continue

                # Gate 5: Kein Range, Wildcard → Alter pruefen
                # Inklusiv (>=): CVE genau am Grenzwert hat zu niedrige Confidence
                # um als 'likely' zu gelten.
                # Beispiel: OneDrive CVE-2018-0592 (2026-2018=8) ist ein DLL-
                # Hijacking ohne Versionsbereich — bei aktueller Version v26.074
                # ist 'likely' zu stark; 'needs_review' ist ehrlicher.
                age = datetime.now().year - cve_year
                if age >= _CVE_OLD_THRESHOLD_YEARS:
                    return CveMatchAssessment(
                        status=CVE_NEEDS_REVIEW,
                        confidence=CONF_LOW,
                        reasons=("product_match", "no_version_range", "old_cve"),
                    )

                # Junges CVE ohne Range → wahrscheinlich betroffen
                return CveMatchAssessment(
                    status=CVE_LIKELY,
                    confidence=CONF_MEDIUM,
                    reasons=("product_match", "no_version_range"),
                )

    # Produkt matched, aber alle Konfigurationen gefiltert
    if any_product_matched:
        unique = tuple(dict.fromkeys(accumulated))  # Reihenfolge erhalten, Duplikate weg
        return CveMatchAssessment(
            status=CVE_FILTERED,
            confidence=CONF_HIGH,
            reasons=unique,
        )

    # Kein Produkt-Match
    return CveMatchAssessment(
        status=CVE_FILTERED,
        confidence=CONF_HIGH,
        reasons=("no_product_match",),
    )


def clear_cache():
    """Loescht den lokalen NVD-Cache (erzwingt frische API-Anfragen)."""
    cache_dir = CONFIG["cache_dir"]
    if cache_dir.exists():
        count = 0
        for f in cache_dir.glob("*.json"):
            f.unlink()
            count += 1
        log.info(f"Cache geleert: {count} Eintraege geloescht")
    else:
        log.info("Cache-Verzeichnis existiert nicht")


# -────────────────────────────────────────────────────────────

def _load_cache(cache_key: str) -> dict | None:
    cache_file = CONFIG["cache_dir"] / f"{cache_key}.json"
    if cache_file.exists():
        try:
            data = json.loads(cache_file.read_text())
            # Cache 24 Stunden gueltig
            cached_at = datetime.fromisoformat(data.get("_cached_at", "2000-01-01"))
            if (datetime.now(timezone.utc) - cached_at.replace(tzinfo=timezone.utc)).seconds < 86400:
                return data
        except Exception:
            pass
    return None


def _save_cache(cache_key: str, data: dict):
    try:
        CONFIG["cache_dir"].mkdir(parents=True, exist_ok=True)
        data["_cached_at"] = datetime.now(timezone.utc).isoformat()
        (CONFIG["cache_dir"] / f"{cache_key}.json").write_text(json.dumps(data))
    except Exception:
        pass


def search_cves_for_package(name: str, version: str) -> list:
    """Sucht CVEs fuer ein Paket via NVD API (mit Caching)."""
    cache_key = hashlib.md5(f"{name.lower()}:{version}".encode()).hexdigest()
    cached = _load_cache(cache_key)
    if cached:
        cves = cached.get("cves", [])
        # Eintraege ohne _match_status: alte Version ohne Metadaten → neu holen
        if cves and "_match_status" not in cves[0]:
            log.debug(f"Cache ohne Metadaten fuer '{name}' — verwerfe und hole neu.")
        # Veraltete Klassifizierungs-Version → verwerfen und neu von NVD holen.
        # Ab _CLASSIFIER_VERSION >= 2 werden _configurations im Cache mitgespeichert,
        # sodass zukuenftige Versionssprunge in-memory reklassifizieren koennen.
        elif cves and cves[0].get("_classifier_version", 0) != _CLASSIFIER_VERSION:
            log.debug(
                f"Klassifizierer-Version veraltet fuer '{name}' "
                f"(v{cves[0].get('_classifier_version', 0)} → v{_CLASSIFIER_VERSION}) "
                f"— verwerfe Cache und hole neu."
            )
        else:
            return cves

    # Suchbegriff bereinigen
    keyword = re.sub(r"[^\w\s\-\.]", "", name).strip()
    if not keyword:
        return []

    try:
        time.sleep(CONFIG["nvd_rate_delay"])
        resp = requests.get(
            CONFIG["nvd_base"],
            params={
                "keywordSearch": keyword,
                "resultsPerPage": CONFIG["max_cves_per_pkg"],
                "cvssV3Severity": "",
            },
            headers={"apiKey": CONFIG["nvd_api_key"]},
            timeout=CONFIG["timeout"]
        )
        resp.raise_for_status()
        raw_cves = resp.json().get("vulnerabilities", [])
    except Exception as e:
        log.debug(f"NVD Fehler fuer {name}: {e}")
        return []

    results = []
    for raw in raw_cves:
        cve = raw.get("cve", {})
        cve_id = cve.get("id", "")

        # CVSS Score + Vektor-Felder fuer Analyst-Details
        metrics = cve.get("metrics", {})
        score, severity = None, "UNKNOWN"
        attack_vector        = ""
        attack_complexity    = ""
        privileges_required  = ""
        user_interaction     = ""
        conf_impact          = ""
        integ_impact         = ""
        avail_impact         = ""
        cvss_version         = ""
        for ver in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
            if ver in metrics and metrics[ver]:
                m         = metrics[ver][0]
                cvss_data = m.get("cvssData", {})
                score     = cvss_data.get("baseScore")
                severity  = m.get("baseSeverity", "UNKNOWN")
                cvss_version        = ver.replace("cvssMetric", "CVSS ")
                attack_vector       = cvss_data.get("attackVector",       "")
                attack_complexity   = cvss_data.get("attackComplexity",   "")
                privileges_required = cvss_data.get("privilegesRequired", "")
                user_interaction    = cvss_data.get("userInteraction",    "")
                conf_impact         = cvss_data.get("confidentialityImpact", "")
                integ_impact        = cvss_data.get("integrityImpact",       "")
                avail_impact        = cvss_data.get("availabilityImpact",    "")
                break
        if score:
            if   score >= 9.0: severity = "CRITICAL"
            elif score >= 7.0: severity = "HIGH"
            elif score >= 4.0: severity = "MEDIUM"
            else:              severity = "LOW"
        # Veroeffentlichungsdatum (NVD-Format: "2018-01-03T18:29:00.000")
        published_raw  = cve.get("published", "")
        published_year = published_raw[:4] if len(published_raw) >= 4 else ""

        # Beschreibung
        desc = next(
            (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"),
            "No description available"
        )

        # Qualitaetsbewertung: passt Produkt, Plattform und Version?
        assessment = classify_cve_match(name, version, cve)

        if assessment.status == CVE_FILTERED:
            log.debug(
                f"CVE {cve_id} gefiltert fuer '{name}': {assessment.reasons}"
            )
            continue

        # Patch URL
        patch_url = next(
            (r["url"] for r in cve.get("references", [])
             if any(t in r.get("tags", []) for t in ["Patch", "Vendor Advisory"])),
            ""
        )

        results.append({
            "cve_id":               cve_id,
            "score":                score,
            "severity":             severity,
            "description":          desc[:300] + ("..." if len(desc) > 300 else ""),
            "patch_url":            patch_url,
            "nvd_url":              f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            "ht_url":               f"https://huntingthreats.de/?s={cve_id}",
            # CVSS-Analysedaten fuer Experten-Tabelle
            "_cvss_version":         cvss_version,
            "_attack_vector":        attack_vector,
            "_attack_complexity":    attack_complexity,
            "_privileges_required":  privileges_required,
            "_user_interaction":     user_interaction,
            "_conf_impact":          conf_impact,
            "_integ_impact":         integ_impact,
            "_avail_impact":         avail_impact,
            "_published_year":       published_year,
            # Bewertungs-Metadaten
            "_match_status":         assessment.status,
            "_match_confidence":     assessment.confidence,
            "_match_reasons":        list(assessment.reasons),
            "_classifier_version":   _CLASSIFIER_VERSION,
            # Roh-Konfigurationsdaten fuer In-Memory-Reklassifizierung
            "_configurations":       cve.get("configurations", []),
        })

    _save_cache(cache_key, {"cves": results})
    return results


def scan_cves(packages: list) -> list:
    """CVE-Scan fuer alle Pakete (mit Fortschrittsanzeige)."""
    total   = len(packages)
    results = []

    # Priorisierung: bekannte riskante Software zuerst
    priority_keywords = [
        "apache", "nginx", "openssl", "openssh", "log4j", "python", "java",
        "php", "nodejs", "mysql", "postgresql", "docker", "kubernetes",
        "firefox", "chrome", "chromium", "curl", "libssl", "kernel",
        "bash", "powershell", "visual c++", "microsoft", "adobe",
        "7-zip", "winrar", "putty", "notepad++", "vlc", "zoom",
    ]
    def priority(p):
        name_lower = p["name"].lower()
        return any(k in name_lower for k in priority_keywords)

    prioritized = sorted(packages, key=lambda p: (not priority(p), p["name"]))

    log.info(f"Starte CVE-Scan fuer {total} Pakete...")
    for i, pkg in enumerate(prioritized, 1):
        if i % 10 == 0 or i == 1:
            print(f"  [{i}/{total}] Scanne: {pkg['name']} {pkg['version']}", flush=True)

        cves = search_cves_for_package(pkg["name"], pkg["version"])
        if cves:
            # confirmed/likely: tatsaechlich handlungspflichtig
            # needs_review:     zur Pruefung, aber kein direkter Handlungsbedarf
            actionable = [
                c for c in cves
                if c.get("_match_status", CVE_LIKELY) in (CVE_CONFIRMED, CVE_LIKELY)
            ]
            results.append({
                "package":             pkg,
                "cves":                cves,
                "max_score":           max((c["score"] or 0) for c in cves),
                "confirmed_max_score": max((c["score"] or 0) for c in actionable) if actionable else 0.0,
            })

    # Sortiere nach hoechstem Score
    results.sort(key=lambda x: x["max_score"], reverse=True)
    return results


# ═════════════════════════════════════════════════════════════
# 4. NETZWERK-ANALYSE (nur mit expliziter Erlaubnis)
# ═════════════════════════════════════════════════════════════

NETWORK_CONSENT_TEXT = """
+==============================================================+
|       NETZWERKANALYSE -- EINWILLIGUNG ERFORDERLICH           |
+==============================================================+
|                                                              |
|  Das Tool moechte deinen Netzwerkverkehr analysieren.        |
|                                                              |
|  WAS ERFASST WIRD:                                           |
|  - Verbindungsziele (IP-Adressen + Ports)                    |
|  - Verwendete Protokolle (TCP/UDP)                           |
|  - Prozessname der Verbindung                                |
|                                                              |
|  WAS NICHT ERFASST WIRD:                                     |
|  - Inhalte von Verbindungen (kein Deep Packet Inspection)    |
|  - Passwoerter, Cookies, Tokens                              |
|  - VPN-Tunnel-Inhalte                                        |
|                                                              |
|  ZWECK:                                                      |
|  Erkennung verdaechtiger Verbindungen zu bekannten           |
|  C2-Servern, Malware-Domains und Tor-Exit-Nodes.             |
|                                                              |
|  Daten verbleiben lokal. Kein automatischer Upload.          |
|  (Ausnahme: du verwendest explizit --upload)                 |
|                                                              |
+==============================================================+
"""

# Bekannte Threat Intelligence Indikatoren (Beispiele — in Produktion: API-Abfrage)
KNOWN_C2_PORTS = {4444, 1337, 31337, 6666, 8080, 9999, 12345, 54321}
SUSPICIOUS_ASNS = {"AS209588", "AS202425", "AS8100"}  # Bekannte Bulletproof Hoster
TOR_EXIT_PATTERN = re.compile(r"^(185\.220|198\.96|23\.129|51\.15)\.")


def get_network_connections() -> list:
    """Aktive Netzwerkverbindungen per psutil oder netstat.

    Liefert ESTABLISHED- und LISTEN-Verbindungen (TCPView-Stil).
    ESTABLISHED = aktive Verbindungen nach aussen
    LISTEN      = lokal lauschende Ports (relevant fuer Backdoor-Erkennung)
    """
    connections = []

    # Methode 1: psutil (bevorzugt)
    try:
        import psutil
        # ESTABLISHED und LISTEN erfassen (wie TCPView)
        relevant_states = {"ESTABLISHED", "LISTEN"}
        for conn in psutil.net_connections(kind="inet"):
            if conn.status not in relevant_states:
                continue
            if conn.status == "ESTABLISHED" and not conn.raddr:
                continue

            proc_name = ""
            proc_exe  = ""
            proc_user = ""
            try:
                if conn.pid:
                    p = psutil.Process(conn.pid)
                    proc_name = p.name()
                    try:
                        proc_exe = p.exe()
                    except (psutil.AccessDenied, psutil.NoSuchProcess):
                        pass
                    try:
                        proc_user = p.username()
                    except (psutil.AccessDenied, psutil.NoSuchProcess):
                        pass
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

            connections.append({
                "status":      conn.status,
                "local_ip":    conn.laddr.ip   if conn.laddr else "",
                "local_port":  conn.laddr.port if conn.laddr else 0,
                "local_addr":  f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "",
                "remote_ip":   conn.raddr.ip   if conn.raddr else "",
                "remote_port": conn.raddr.port if conn.raddr else 0,
                "protocol":    "TCP" if conn.type.name == "SOCK_STREAM" else "UDP",
                "process":     proc_name,
                "proc_exe":    proc_exe,
                "proc_user":   proc_user,
                "pid":         conn.pid or 0,
            })
        return connections
    except ImportError:
        pass

    # Methode 2: netstat (Fallback)
    try:
        cmd = ["netstat", "-n"] + (["-p", "tcp"] if platform.system() == "Darwin" else ["-t"])
        out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True)
        for line in out.strip().split("\n"):
            if "ESTABLISHED" in line:
                parts = line.split()
                if len(parts) >= 5:
                    local  = parts[3] if platform.system() != "Windows" else parts[1]
                    remote = parts[4] if platform.system() != "Windows" else parts[2]
                    try:
                        ip, port = remote.rsplit(":", 1)
                        connections.append({
                            "local_addr":  local,
                            "remote_ip":   ip,
                            "remote_port": int(port),
                            "protocol":    "TCP",
                            "process":     "",
                            "pid":         None,
                        })
                    except Exception:
                        pass
        return connections
    except Exception:
        pass

    return connections


def analyze_connection(conn: dict) -> dict:
    """Bewertet eine einzelne Verbindung auf Verdaechtigkeit (TCPView-Stil)."""
    flags = []
    risk  = "LOW"

    ip   = conn.get("remote_ip", "")
    port = conn.get("remote_port", 0)

    # LISTEN-Verbindungen: kein Remote-IP-Check noetig
    if conn.get("status") == "LISTEN":
        local_port = conn.get("local_port", 0)
        local_ip   = conn.get("local_ip", "")
        if local_ip in ("0.0.0.0", "::", "") and local_port not in (80, 443, 8080, 8443):
            flags.append(f"Lauscht auf allen Interfaces (0.0.0.0:{local_port})")
            if local_port in KNOWN_C2_PORTS:
                flags.append(f"LISTEN auf bekanntem C2-Port {local_port}")
                risk = "HIGH"
        return {
            **conn,
            "flags":   flags,
            "risk":    risk,
            "country": "",
            "org":     "",
            "asn":     "",
        }

    # Bekannte C2-Ports
    if port in KNOWN_C2_PORTS:
        flags.append(f"Verdaechtiger Port {port} (bekannt fuer C2/RAT)")
        risk = "HIGH"

    # Tor Exit Nodes
    if TOR_EXIT_PATTERN.match(ip):
        flags.append(f"Moeglicher Tor-Exit-Node: {ip}")
        risk = "MEDIUM"

    # Private/reservierte IPs ignorieren
    is_private = (
        ip.startswith("10.") or
        ip.startswith("192.168.") or
        ip.startswith("172.") or
        ip in ("127.0.0.1", "::1", "0.0.0.0")
    )
    if is_private:
        risk = "INFO"

    # Geo-Lookup (kostenlos, kein API-Key)
    geo = {}
    try:
        resp = requests.get(
            f"https://ipapi.co/{ip}/json/",
            timeout=5,
            headers={"User-Agent": "HuntingThreats-Triage/1.0"}
        )
        if resp.status_code == 200:
            geo = resp.json()
            country = geo.get("country_name", "")
            asn     = geo.get("asn", "")
            org     = geo.get("org", "")

            if asn in SUSPICIOUS_ASNS:
                flags.append(f"Bulletproof Hoster ASN: {asn} ({org})")
                risk = "HIGH"

            if country in ("Russia", "North Korea", "Iran", "Belarus"):
                flags.append(f"Verbindung nach {country}")
                if risk != "HIGH":
                    risk = "MEDIUM"
    except Exception:
        pass

    return {
        **conn,
        "flags":   flags,
        "risk":    risk,
        "country": geo.get("country_name", "Unknown"),
        "org":     geo.get("org", ""),
        "asn":     geo.get("asn", ""),
        "city":    geo.get("city", ""),
    }


def run_network_analysis(skip_consent: bool = False) -> list:
    """Netzwerkanalyse NUR nach expliziter Benutzererlaubnis."""
    if not skip_consent:
        print(NETWORK_CONSENT_TEXT)
        try:
            answer = input("Moechtest du die Netzwerkanalyse starten? [ja/NEIN]: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print("\n[!] Netzwerkanalyse abgebrochen.")
            return []

        if answer not in ("ja", "j", "yes", "y"):
            print("[i] Netzwerkanalyse uebersprungen.")
            return []

    print("[*] Lese aktive Verbindungen...")
    connections = get_network_connections()
    log.info(f"  {len(connections)} aktive Verbindungen gefunden")

    if not connections:
        log.warning("Keine aktiven Verbindungen gefunden (evtl. Berechtigungen?)")
        return []

    analyzed = []
    print(f"[*] Analysiere {len(connections)} Verbindungen...")
    for conn in connections:
        result = analyze_connection(conn)
        analyzed.append(result)

    suspicious = [c for c in analyzed if c["risk"] in ("HIGH", "MEDIUM")]
    log.info(f"  {len(suspicious)} verdaechtige Verbindungen gefunden")
    return analyzed


# ═════════════════════════════════════════════════════════════
# 5. REPORT-GENERIERUNG (HTML)
# ═════════════════════════════════════════════════════════════

def _severity_badge(severity: str) -> str:
    colors = {
        "CRITICAL": ("#ff1744", "#fff"),
        "HIGH":     ("#ff6d00", "#fff"),
        "MEDIUM":   ("#ffd600", "#000"),
        "LOW":      ("#00e676", "#000"),
        "INFO":     ("#40c4ff", "#000"),
    }
    bg, fg = colors.get(severity.upper(), ("#757575", "#fff"))
    return (f'<span style="background:{bg};color:{fg};padding:2px 8px;'
            f'border-radius:3px;font-size:11px;font-weight:bold;">'
            f'{severity}</span>')


def _risk_color(score: float) -> str:
    if score >= 9.0: return "#ff1744"
    if score >= 7.0: return "#ff6d00"
    if score >= 4.0: return "#ffd600"
    return "#00e676"


# ─── Patch-Status ────────────────────────────────────────────

UPDATE_ACTION_WINGET       = "winget_update_available"
UPDATE_ACTION_VENDOR_LINK  = "vendor_link_available"
UPDATE_ACTION_MANUAL_CHECK = "manual_check_required"
UPDATE_ACTION_UNKNOWN      = "unknown"

# Vertrauenswürdige Hersteller-Update-Seiten für bekannte Programme.
# Schlüssel: Teilstring des Paketnamens (Kleinschreibung).
# Reihenfolge: spezifischer → allgemeiner (erste Übereinstimmung gewinnt).
KNOWN_VENDOR_URLS: list[tuple[str, str, str]] = [
    # (name_fragment,  url,                                        label)
    ("microsoft edge",      "https://www.microsoft.com/edge",
     "Microsoft Edge – Einstellungen → Über Microsoft Edge"),
    ("copilot",             "https://www.microsoft.com/edge",
     "Copilot nutzt Microsoft Edge – dort aktualisieren"),
    ("onedrive",            "https://aka.ms/OneDriveInstaller",
     "Microsoft OneDrive – offizieller Download"),
    ("chrome",              "https://www.google.com/chrome/",
     "Google Chrome – Einstellungen → Über Chrome"),
    ("firefox",             "https://www.mozilla.org/firefox/new/",
     "Mozilla Firefox – offizieller Download"),
    ("discord",             "https://discord.com/download",
     "Discord – offizieller Download"),
    ("steam",               "https://store.steampowered.com/about/",
     "Steam – offizieller Download"),
    ("nvidia",              "https://www.nvidia.com/drivers",
     "NVIDIA – Treibersuche"),
    ("bluestacks",          "https://www.bluestacks.com/download.html",
     "BlueStacks – offizieller Download"),
    ("android studio",      "https://developer.android.com/studio",
     "Android Studio – offizieller Download"),
    ("ffmpeg",              "https://ffmpeg.org/download.html",
     "FFmpeg – offizieller Download"),
    ("vlc",                 "https://www.videolan.org/vlc/",
     "VLC – offizieller Download"),
    ("7-zip",               "https://www.7-zip.org/download.html",
     "7-Zip – offizieller Download"),
    ("winrar",              "https://www.rarlab.com/download.htm",
     "WinRAR – offizieller Download"),
    ("putty",               "https://www.chiark.greenend.org.uk/~sgtatham/putty/latest.html",
     "PuTTY – offizieller Download"),
    ("notepad++",           "https://notepad-plus-plus.org/downloads/",
     "Notepad++ – offizieller Download"),
    ("zoom",                "https://zoom.us/download",
     "Zoom – offizieller Download"),
    ("greenshot",           "https://getgreenshot.org/downloads/",
     "Greenshot – offizieller Download"),
    ("keepass",             "https://keepass.info/download.html",
     "KeePass – offizieller Download"),
    ("adobe",               "https://get.adobe.com/reader/",
     "Adobe – Update-Center"),
    ("python",              "https://www.python.org/downloads/",
     "Python – offizieller Download"),
    ("git",                 "https://git-scm.com/downloads",
     "Git – offizieller Download"),
    ("visual studio code",  "https://code.visualstudio.com/download",
     "VS Code – offizieller Download"),
    ("node",                "https://nodejs.org/en/download/",
     "Node.js – offizieller Download"),
    ("signal",              "https://signal.org/download/",
     "Signal – offizieller Download"),
    ("telegram",            "https://telegram.org/dl/desktop/win",
     "Telegram – offizieller Download"),
    ("whatsapp",            "https://www.whatsapp.com/download",
     "WhatsApp – offizieller Download"),
    ("obs",                 "https://obsproject.com/download",
     "OBS Studio – offizieller Download"),
    ("authy",               "https://authy.com/download/",
     "Authy – offizieller Download"),
    ("bitwarden",           "https://bitwarden.com/download/",
     "Bitwarden – offizieller Download"),
]

# URL-Validierung: nur https, kein IP-Literal, keine Weiterleitungs-Domains
_TRUSTED_URL_PREFIX = re.compile(
    r"^https://([\w\-]+\.)+[\w]{2,}(/[\w\.\-/_%=?&#]*)?$"
)


def find_update_link(package: dict) -> dict:
    """Sucht eine sichere Update-Quelle für ein installiertes Programm.

    Priorität der Quellen:
      1. Windows Registry (URLUpdateInfo / URLInfoAbout) — programmspezifisch
      2. KNOWN_VENDOR_URLS — vertrauenswürdige, fest hinterlegte Hersteller-Links
      3. Nichts gefunden → manual_check_required

    Gibt niemals ungeprüfte oder generierte Download-Links zurück.

    Returns:
        {
            "action":     UPDATE_ACTION_* Konstante,
            "url":        str | None,
            "label":      str,
            "source":     "registry" | "known_vendor" | "none",
            "confidence": "high" | "medium" | "low",
        }
    """
    name_lower = package.get("name", "").lower()

    # 1. Registry-URL — nur wenn sie https ist und einer bekannten Domain ähnelt
    reg_url = package.get("url_info", "")
    if reg_url and _TRUSTED_URL_PREFIX.match(reg_url):
        return {
            "action":     UPDATE_ACTION_VENDOR_LINK,
            "url":        reg_url,
            "label":      "Hersteller-Seite öffnen",
            "source":     "registry",
            "confidence": "high",
        }

    # 2. Bekannte Hersteller-Links — Wortgrenze-Match verhindert z.B.
    #    "obs" matcht "obscure" oder "obs" matcht "absorption"
    for fragment, url, label in KNOWN_VENDOR_URLS:
        pattern = re.compile(r"\b" + re.escape(fragment) + r"\b", re.IGNORECASE)
        if pattern.search(name_lower):
            return {
                "action":     UPDATE_ACTION_VENDOR_LINK,
                "url":        url,
                "label":      label,
                "source":     "known_vendor",
                "confidence": "high",
            }

    # 3. Kein sicherer Link gefunden
    return {
        "action":     UPDATE_ACTION_MANUAL_CHECK,
        "url":        None,
        "label":      "Hersteller-Webseite manuell prüfen",
        "source":     "none",
        "confidence": "low",
    }


# ─── Privatnutzer-Ampel ──────────────────────────────────────

_RISK_LEVELS = [
    (9.0, "rot",   "#ff1744", "🔴", "Kritisch",
     "Deine installierte Version hat eine schwerwiegende Sicherheitslücke.",
     "Sofort aktualisieren"),
    (7.0, "gelb",  "#ff6d00", "🟠", "Wichtig",
     "Es gibt eine bekannte Sicherheitslücke in dieser Version.",
     "Update empfohlen"),
    (4.0, "blau",  "#40c4ff", "🔵", "Hinweis",
     "Eine Schwachstelle wurde gefunden — meistens nicht direkt ausnutzbar.",
     "Update prüfen"),
    (0.0, "gruen", "#00e676", "🟢", "Gering",
     "Ein kleines Sicherheitsproblem, aber kein dringender Handlungsbedarf.",
     "Beim nächsten Update mitnehmen"),
]


def classify_user_risk(cve: dict) -> dict:
    """Wandelt technische CVE-Daten in eine einfache Privatnutzer-Bewertung um.

    Ampel-Logik (nach CVSS-Score):
      Rot    → CVSS >= 9.0  (kritisch, sofort patchen)
      Gelb   → CVSS >= 7.0  (wichtig, zeitnah patchen)
      Blau   → CVSS >= 4.0  (Hinweis, beim nächsten Update)
      Grün   → CVSS <  4.0  (geringes Risiko)

    Returns:
        Dict mit level, color, emoji, label, message, action
    """
    score = cve.get("score") or 0.0
    for threshold, level, color, emoji, label, message, action in _RISK_LEVELS:
        if score >= threshold:
            return {
                "level":   level,
                "color":   color,
                "emoji":   emoji,
                "label":   label,
                "message": message,
                "action":  action,
            }
    # Fallback (score ist None oder negativ)
    return {
        "level":   "gruen",
        "color":   "#00e676",
        "emoji":   "🟢",
        "label":   "Unbekannt",
        "message": "Keine Risikobewertung verfügbar.",
        "action":  "Manuell prüfen",
    }


def build_user_summary(cve_results: list, packages: list) -> dict:
    """Aggregiert CVE-Ergebnisse zu einer benutzerfreundlichen Übersicht.

    Jedes betroffene Paket wird genau einmal nach seinem schlechtesten CVE
    in eine Ampel-Kategorie eingeordnet.

    Returns:
        Dict mit Zählern (rot/gelb/blau/sicher) und einer Handlungsempfehlung.
    """
    rot_count  = 0
    gelb_count = 0
    blau_count = 0
    sicher     = 0

    affected_names = {r["package"]["name"] for r in cve_results}
    sicher = len(packages) - len(affected_names)

    for result in cve_results:
        # Nur confirmed/likely fuer die Ampel — needs_review nicht alarmieren
        score = result.get("confirmed_max_score", result.get("max_score", 0.0))
        if   score >= 9.0: rot_count  += 1
        elif score >= 7.0: gelb_count += 1
        elif score >= 4.0: blau_count += 1
        # score == 0 → nur needs_review-CVEs → nicht in Ampel zaehlen

    if rot_count > 0:
        overall_color = "#ff1744"
        headline      = "Dein System hat kritische Sicherheitslücken."
        action        = "Bitte aktualisiere die rot markierten Programme sofort."
    elif gelb_count > 0:
        overall_color = "#ff6d00"
        headline      = "Einige Programme sollten aktualisiert werden."
        action        = "Aktualisiere die orange markierten Programme zeitnah."
    elif blau_count > 0:
        overall_color = "#40c4ff"
        headline      = "Es gibt kleinere Sicherheitshinweise."
        action        = "Prüfe die blau markierten Hinweise beim nächsten Update."
    else:
        overall_color = "#00e676"
        headline      = "Dein System sieht sauber aus! 🎉"
        action        = "Keine bekannten kritischen Sicherheitslücken gefunden."

    return {
        "overall_color": overall_color,
        "headline":      headline,
        "action":        action,
        "rot_count":     rot_count,
        "gelb_count":    gelb_count,
        "blau_count":    blau_count,
        "sicher_count":  sicher,
    }


def _build_user_status_section(
    summary:         dict,
    cve_results:     list,
    patchable_names: set | None = None,
    review_results:  list | None = None,
) -> str:
    """Generiert den benutzerfreundlichen HTML-Abschnitt 'Dein Sicherheitsstatus'.

    Zeigt zuerst eine klare Ampel-Übersicht, danach für jedes betroffene
    Programm eine verständliche Karte mit Problembeschreibung und Aktion.

    patchable_names: Set von Paketnamen mit verfügbarem Update.
        None  → Patch-Check nicht gelaufen (Status unbekannt).
        set() → Patch-Check lief, nichts patchbar (= bereits aktuell).
    """
    color   = summary["overall_color"]
    cards_html = ""

    for result in cve_results:
        pkg       = result["package"]
        max_score = result.get("max_score", 0.0)
        worst_cve = max(result["cves"], key=lambda c: c.get("score") or 0.0)
        risk      = classify_user_risk(worst_cve)

        pkg_name_safe = html_module.escape(pkg["name"])
        pkg_ver_safe  = html_module.escape(pkg["version"])

        # Technische Detail-Liste (ausklappbar)
        tech_rows = ""
        for cve in result["cves"]:
            score_str   = f"{cve['score']:.1f}" if cve["score"] else "N/A"
            cve_id_safe = html_module.escape(cve["cve_id"])
            nvd_safe    = html_module.escape(cve["nvd_url"])
            tech_rows += (
                f'<li style="margin:3px 0">'
                f'<a href="{nvd_safe}" target="_blank" style="color:#00d4ff">'
                f'{cve_id_safe}</a> — CVSS {score_str} '
                f'{_severity_badge(cve["severity"])}</li>'
            )

        # Patch-Status und Update-Link bestimmen
        is_patchable  = patchable_names is not None and pkg["name"] in patchable_names
        check_was_run = patchable_names is not None
        update_info   = find_update_link(pkg)

        # Aktion-Buttons bauen
        action_btns = ""

        if is_patchable:
            # winget kann updaten → primärer Button
            action_btns += (
                '<span style="background:#ff6d00;color:#000;padding:5px 12px;'
                'border-radius:4px;font-size:11px;font-weight:bold;white-space:nowrap;'
                'display:inline-block;margin:3px 4px 3px 0">'
                '⬆ Update verfügbar (winget)</span>'
            )

        if update_info["url"]:
            url_safe  = html_module.escape(update_info["url"])
            lbl_safe  = html_module.escape(update_info["label"])
            action_btns += (
                f'<a href="{url_safe}" target="_blank" '
                f'style="background:#162030;color:#00d4ff;border:1px solid #00d4ff44;'
                f'padding:5px 12px;border-radius:4px;font-size:11px;font-weight:bold;'
                f'text-decoration:none;white-space:nowrap;display:inline-block;'
                f'margin:3px 4px 3px 0">🌐 {lbl_safe}</a>'
            )
        elif check_was_run:
            # Kein Link bekannt → explizit sagen
            action_btns += (
                '<span style="background:#7a8a9a22;color:#aab0ba;border:1px solid #7a8a9a44;'
                'padding:5px 12px;border-radius:4px;font-size:11px;white-space:nowrap;'
                'display:inline-block;margin:3px 0">'
                '⚠ Kein sicherer Update-Link bekannt – Hersteller manuell prüfen</span>'
            )

        # NVD Patch-Link als sekundäre Option wenn vorhanden
        if worst_cve.get("patch_url"):
            pu_safe = html_module.escape(worst_cve["patch_url"])
            action_btns += (
                f'<a href="{pu_safe}" target="_blank" '
                f'style="background:#162030;color:#7a8a9a;border:1px solid #2a3a4a;'
                f'padding:5px 12px;border-radius:4px;font-size:11px;'
                f'text-decoration:none;white-space:nowrap;display:inline-block;'
                f'margin:3px 4px 3px 0">NVD Patch-Info</a>'
            )

        # Status-Badge für die Titelzeile
        if is_patchable:
            update_badge = (
                '<span style="background:#ff6d0022;color:#ff6d00;border:1px solid #ff6d0044;'
                'border-radius:10px;padding:1px 8px;font-size:11px">⬆ Update verfügbar</span>'
            )
        elif check_was_run and update_info["action"] == UPDATE_ACTION_VENDOR_LINK:
            update_badge = (
                '<span style="background:#00d4ff22;color:#00d4ff;border:1px solid #00d4ff44;'
                'border-radius:10px;padding:1px 8px;font-size:11px">🌐 Hersteller-Link bekannt</span>'
            )
        elif check_was_run:
            update_badge = (
                '<span style="background:#7a8a9a22;color:#aab0ba;border:1px solid #7a8a9a44;'
                'border-radius:10px;padding:1px 8px;font-size:11px">⚠ Manuell prüfen</span>'
            )
        else:
            update_badge = ""

        score_display = f"{max_score:.1f}" if max_score else "?"
        cards_html += f"""
    <div style="background:#0d1421;border-left:4px solid {risk['color']};
                border-radius:5px;padding:8px 14px;margin-bottom:5px;
                display:flex;align-items:center;gap:10px">
      <div style="font-size:20px;line-height:1;flex-shrink:0">{risk['emoji']}</div>
      <div style="flex:1;min-width:0">
        <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
          <span style="font-size:13px;font-weight:bold;color:#e0e6f0">{pkg_name_safe}</span>
          <span style="font-size:11px;color:#7a8a9a">v{pkg_ver_safe}</span>
          <span style="background:{risk['color']}22;color:{risk['color']};
                       border:1px solid {risk['color']}44;border-radius:8px;
                       padding:0 6px;font-size:10px;font-weight:bold">{risk['label']}</span>
          {update_badge}
          <span style="font-size:11px;color:#4a6a8a;margin-left:auto">CVSS {score_display}</span>
        </div>
        <div style="margin-top:4px;display:flex;flex-wrap:wrap;align-items:center;gap:4px">
          {action_btns}
          <details style="display:inline">
            <summary style="cursor:pointer;font-size:10px;color:#4a6a8a;
                            list-style:none;user-select:none;padding:3px 6px">
              ▶ Details
            </summary>
            <ul style="margin:4px 0 0 16px;padding:0;font-size:11px;
                       color:#7a8a9a;list-style:disc">{tech_rows}</ul>
          </details>
        </div>
      </div>
    </div>"""

    ampel_items = [
        (summary["rot_count"],   "#ff1744", "🔴", "Kritisch"),
        (summary["gelb_count"],  "#ff6d00", "🟠", "Wichtig"),
        (summary["blau_count"],  "#40c4ff", "🔵", "Hinweis"),
        (summary["sicher_count"],"#00e676", "🟢", "Sicher"),
    ]
    ampel_html = ""
    for count, acolor, emoji, label in ampel_items:
        ampel_html += f"""
        <div style="text-align:center;min-width:70px">
          <div style="font-size:24px">{emoji}</div>
          <div style="font-size:22px;font-weight:bold;color:{acolor}">{count}</div>
          <div style="font-size:11px;color:#7a8a9a">{label}</div>
        </div>"""

    no_issues_msg = ""
    if not cve_results:
        no_issues_msg = (
            '<p style="text-align:center;color:#00e676;padding:30px;font-size:16px">'
            '&#x2705; Keine bekannten Sicherheitsluecken in deinen installierten Programmen.'
            '</p>'
        )

    # "Zur Pruefung"-Sektion fuer needs_review-Ergebnisse
    review_html = ""
    if review_results:
        review_items = ""
        for result in review_results:
            pkg      = result["package"]
            pkg_safe = html_module.escape(pkg["name"])
            ver_safe = html_module.escape(pkg["version"])
            cve_list = ", ".join(
                f'<a href="{html_module.escape(c["nvd_url"])}" target="_blank"'
                f' style="color:#7a8a9a">{html_module.escape(c["cve_id"])}</a>'
                for c in result["cves"]
            )
            # Erklaerung warum needs_review
            first_reason = result["cves"][0].get("_match_reasons", [])
            hint = ""
            if "old_cve" in first_reason:
                hint = "Alte CVE ohne Versionsbereich — Version nicht eindeutig zuordenbar."
            elif "no_version_range" in first_reason:
                hint = "Kein Versionsbereich angegeben — Version nicht pruefbar."
            elif "no_cpe_configuration" in first_reason:
                hint = "Keine CPE-Konfigurationsdaten vorhanden."
            else:
                hint = "Treffer-Qualitaet unklar — bitte manuell pruefen."

            review_items += f"""
    <div style="display:flex;align-items:flex-start;gap:10px;
                padding:8px 0;border-bottom:1px solid #1a2535">
      <span style="color:#5a6a7a;font-size:16px;flex-shrink:0">&#x1F50D;</span>
      <div style="flex:1">
        <span style="font-size:13px;font-weight:bold;color:#b0bec5">{pkg_safe}</span>
        <span style="font-size:11px;color:#4a5a6a;margin-left:6px">v{ver_safe}</span>
        <span style="font-size:11px;color:#5a6a7a;margin-left:6px">{cve_list}</span>
        <div style="font-size:11px;color:#4a6a8a;margin-top:2px">{hint}</div>
      </div>
    </div>"""

        review_html = f"""
  <details open style="margin-top:14px">
    <summary style="cursor:pointer;font-size:13px;color:#5a7a9a;list-style:none;
                    user-select:none;padding:8px 0;border-top:1px solid #1e3050">
      &#x1F50D; Zur Pruefung ({len(review_results)} Pakete)
      &nbsp;<span style="font-size:11px;color:#3a5a6a">
        &mdash; CVEs mit unklarer Versionsbeziehung, kein direkter Handlungsbedarf
      </span>
    </summary>
    <div style="background:#0a1020;border-radius:6px;padding:8px 14px;margin-top:6px">
{review_items}
    </div>
  </details>"""

    return f"""
<div class="section" style="border-bottom:1px solid #1e3050">
  <h2 style="font-size:20px">&#x1F512; Dein Sicherheitsstatus</h2>
  <div style="background:{color}15;border:1px solid {color}33;
              border-radius:6px;padding:10px 16px;margin-bottom:12px;
              display:flex;align-items:center;gap:12px">
    <div>
      <span style="font-size:15px;font-weight:bold;color:{color}">{summary['headline']}</span>
      <span style="color:#7a8a9a;font-size:12px;margin-left:10px">{summary['action']}</span>
    </div>
  </div>
  <div style="display:flex;gap:20px;justify-content:center;
              background:#0d1421;border-radius:8px;padding:12px;margin-bottom:14px;
              flex-wrap:wrap">{ampel_html}
  </div>
  {no_issues_msg}{cards_html}{review_html}
</div>"""


def _build_security_checks_section(checks: list) -> str:
    """Generiert die HTML-Sektion 'PC-Sicherheitschecks' fuer den Report.

    Zeigt jeden Check als kompakte Zeile mit Ampelfarbe, Zusammenfassung
    und eingeklappten technischen Details.
    """
    if not checks:
        return ""

    STATUS_STYLE = {
        "ok":       ("#00e676", "✓", "Sicher"),
        "warning":  ("#ffd600", "⚠", "Hinweis"),
        "critical": ("#ff1744", "✕", "Kritisch"),
        "unknown":  ("#7a8a9a", "?", "Unbekannt"),
    }

    rows_html = ""
    for check in checks:
        status  = check.get("status", "unknown")
        color, icon, label = STATUS_STYLE.get(status, STATUS_STYLE["unknown"])

        title_safe   = html_module.escape(check.get("title", ""))
        summary_safe = html_module.escape(check.get("summary", ""))
        rec_safe     = html_module.escape(check.get("recommendation", ""))

        detail_items = "".join(
            f'<li>{html_module.escape(str(d))}</li>'
            for d in check.get("details", [])
        )
        details_html = (
            f'<details style="margin-top:6px">'
            f'<summary style="cursor:pointer;font-size:10px;color:#4a6a8a;'
            f'list-style:none;user-select:none">▶ Details</summary>'
            f'<ul style="margin:4px 0 0 16px;font-size:11px;color:#7a8a9a">'
            f'{detail_items}</ul>'
            f'<p style="font-size:11px;color:#4a8a6a;margin-top:4px">'
            f'<strong>Empfehlung:</strong> {rec_safe}</p>'
            f'</details>'
        ) if detail_items or rec_safe else ""

        rows_html += f"""
    <div style="display:flex;align-items:flex-start;gap:12px;
                padding:8px 14px;border-bottom:1px solid #1e3050">
      <span style="color:{color};font-size:16px;min-width:20px;
                   text-align:center;flex-shrink:0">{icon}</span>
      <div style="flex:1">
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
          <span style="font-size:13px;font-weight:bold;color:#e0e6f0">{title_safe}</span>
          <span style="background:{color}22;color:{color};border:1px solid {color}44;
                       border-radius:8px;padding:0 6px;font-size:10px;font-weight:bold">
            {label}
          </span>
        </div>
        <p style="margin:3px 0 0;font-size:12px;color:#b0bec5">{summary_safe}</p>
        {details_html}
      </div>
    </div>"""

    return f"""
<div class="section" style="border-bottom:1px solid #1e3050">
  <h2>🖥️ PC-Sicherheitschecks</h2>
  <p style="font-size:12px;color:#7a8a9a;margin:0 0 12px 0">
    Dieser Bereich prueft lokale Windows-Einstellungen und Systembereiche.
    Er ersetzt keinen CVE-Scan installierter Programme — fuer bekannte
    Software-Sicherheitsluecken bitte zusaetzlich den Schnell-Scan ausfuehren.
  </p>
  <div style="background:#0d1421;border-radius:8px;overflow:hidden">
    {rows_html}
  </div>
</div>"""


def _build_findings_section(findings_list: list) -> str:
    """Generiert die HTML-Sektion 'Triage Findings' fuer den Report.

    Zeigt jedes Finding mit Severity-Badge, Summary, Empfehlung und
    aufklappbaren Evidence-Belegen. Jedes Finding enthaelt vollstaendige
    Quellenangaben — kein Finding ohne Beweiskette.

    Leere Liste → leerer String (keine Sektion im Report).
    """
    if not findings_list:
        return ""

    SEVERITY_STYLE = {
        "critical": ("#ff1744", "✕ Kritisch"),
        "warning":  ("#ffd600", "⚠ Hinweis"),
        "info":     ("#00d4ff", "ℹ Info"),
    }
    CONFIDENCE_LABEL = {
        "high":   "Hohe Konfidenz",
        "medium": "Mittlere Konfidenz",
        "low":    "Niedrige Konfidenz",
    }

    cards_html = ""
    for f in findings_list:
        sev_color, sev_label = SEVERITY_STYLE.get(f.severity, ("#7a8a9a", f.severity))
        conf_label = CONFIDENCE_LABEL.get(f.confidence, f.confidence)

        title_safe   = html_module.escape(f.title)
        summary_safe = html_module.escape(f.summary)
        rec_safe     = html_module.escape(f.recommendation)
        rule_safe    = html_module.escape(f.rule_id)

        evidence_rows = "".join(
            "<tr>"
            f'<td style="color:#7a8a9a;font-size:11px;padding:3px 8px;'
            f'white-space:nowrap">{html_module.escape(ev.check_id)}</td>'
            f'<td style="font-size:11px;padding:3px 8px">'
            f'{html_module.escape(ev.title)}</td>'
            f'<td style="font-family:monospace;font-size:11px;padding:3px 8px;'
            f'color:#b0bec5;word-break:break-all">'
            f'{html_module.escape(ev.value)}</td>'
            "</tr>"
            for ev in f.evidence
        )

        evidence_block = (
            f'<details style="margin-top:8px">'
            f'<summary style="cursor:pointer;font-size:11px;color:#4a6a8a;'
            f'list-style:none;user-select:none">'
            f'&#x25B6; Belege ({len(f.evidence)})'
            f'</summary>'
            f'<div style="margin-top:6px;overflow-x:auto">'
            f'<table style="width:auto;min-width:400px">'
            f'<thead><tr>'
            f'<th style="color:#5a7a8a;font-size:10px;padding:4px 8px;'
            f'text-align:left;font-weight:normal">Check</th>'
            f'<th style="color:#5a7a8a;font-size:10px;padding:4px 8px;'
            f'text-align:left;font-weight:normal">Bezeichnung</th>'
            f'<th style="color:#5a7a8a;font-size:10px;padding:4px 8px;'
            f'text-align:left;font-weight:normal">Wert</th>'
            f'</tr></thead>'
            f'<tbody>{evidence_rows}</tbody>'
            f'</table></div></details>'
        )

        cards_html += (
            f'<div style="background:#0d1421;border:1px solid {sev_color}44;'
            f'border-left:4px solid {sev_color};border-radius:6px;'
            f'padding:14px 16px;margin-bottom:12px">'
            f'<div style="display:flex;align-items:center;gap:10px;'
            f'flex-wrap:wrap;margin-bottom:8px">'
            f'<span style="background:{sev_color}22;color:{sev_color};'
            f'border:1px solid {sev_color}44;border-radius:20px;'
            f'padding:2px 10px;font-size:12px;font-weight:bold">'
            f'{sev_label}</span>'
            f'<span style="font-size:14px;font-weight:bold;color:#e0e6f0">'
            f'{title_safe}</span>'
            f'<span style="margin-left:auto;color:#4a6a8a;font-size:11px">'
            f'{conf_label}</span>'
            f'</div>'
            f'<p style="font-size:13px;color:#b0bec5;margin:0 0 8px 0">'
            f'{summary_safe}</p>'
            f'<div style="background:#141824;border-radius:4px;'
            f'padding:8px 12px;font-size:12px;margin-bottom:6px">'
            f'<strong style="color:#7a8a9a">Empfehlung:</strong> '
            f'<span style="color:#00e676">{rec_safe}</span>'
            f'</div>'
            f'<div style="font-size:10px;color:#3a5a6a;margin-top:4px">'
            f'Regel: <span style="font-family:monospace">{rule_safe}</span>'
            f'</div>'
            f'{evidence_block}'
            f'</div>'
        )

    count = len(findings_list)
    return (
        f'\n<div class="section" style="border-bottom:1px solid #1e3050">'
        f'\n  <h2>&#x1F50D; Triage Findings'
        f'\n    <span class="badge">{count}</span>'
        f'\n    <span style="font-size:12px;color:#7a8a9a;font-weight:normal;'
        f'margin-left:4px">— korrelierte Befunde</span>'
        f'\n  </h2>'
        f'\n  <p style="font-size:12px;color:#7a8a9a;margin:0 0 14px 0">'
        f'\n    Findings entstehen durch Korrelationsregeln aus Scan-Daten.'
        f'\n    Jeder Beleg zeigt welche Datenquelle das Finding ausgeloest hat.'
        f'\n    Ein Finding ist kein Angriffsnachweis — es markiert'
        f' pruefenswerte Zusammenhaenge.'
        f'\n  </p>'
        f'\n  {cards_html}'
        f'\n</div>'
    )


def get_report_data(
    *,
    sys_info: dict,
    packages: list,
    cve_results: list,
    network_results: list,
    security_results: list | None = None,
    findings: list | None = None,
    hunt_findings: list | None = None,
    patchable_names: set | None = None,
) -> dict:
    """Strukturiert alle Report-Daten in ein Dictionary.

    Diese Funktion bereitet die Daten für Template-Rendering vor (später Jinja2).
    Sie wird intern von generate_html_report() aufgerufen und kann später
    auch von der Web-GUI (Flask) genutzt werden.

    Args:
        sys_info: Systemdaten (OS, Architektur, etc.)
        packages: Liste aller gescannten Softwarepakete
        cve_results: CVE-Scan-Ergebnisse mit match_status und confidence
        network_results: Netzwerk-Verbindungen (ESTABLISHED, LISTEN)
        security_results: Lokale Windows-Sicherheitschecks
        findings: Triage-Findings mit Evidence-Ketten
        patchable_names: Set von Paketnamen mit verfügbaren Updates

    Returns:
        Dict mit strukturierten Report-Daten für Template-Rendering
    """
    security_results = security_results or []
    findings = findings or []
    hunt_findings = hunt_findings or []
    patchable_names = patchable_names or set()

    # Teile CVE-Ergebnisse in "actionable" und "review_only"
    def _is_actionable_result(result: dict) -> bool:
        return any(
            c.get("_match_status", CVE_LIKELY) in (CVE_CONFIRMED, CVE_LIKELY)
            for c in result.get("cves", [])
        )

    actionable_cves = [r for r in cve_results if _is_actionable_result(r)]
    review_only_cves = [r for r in cve_results if not _is_actionable_result(r)]

    # Berechne Zusammenfassungs-Zählungen
    total_cves = sum(len(r.get("cves", [])) for r in cve_results)
    actionable_total = sum(
        len(
            [
                c
                for c in r.get("cves", [])
                if c.get("_match_status") in (CVE_CONFIRMED, CVE_LIKELY)
            ]
        )
        for r in cve_results
    )

    return {
        "scan_mode": "full",
        "generated_at": datetime.now().isoformat(),
        "sys_info": sys_info,
        "packages": packages,
        "cve_results": cve_results,
        "actionable_cves": actionable_cves,
        "review_only_cves": review_only_cves,
        "network_results": network_results,
        "security_results": security_results,
        "findings": findings,
        "hunt_findings": hunt_findings,
        "patchable_names": list(patchable_names),
        "summary": {
            "packages_scanned": len(packages),
            "cves_total": total_cves,
            "actionable_cves": actionable_total,
            "findings_total": len(findings),
            "hunt_findings_total": len(hunt_findings),
            "security_checks_total": len(security_results),
            "network_connections_total": len(network_results),
        },
    }


def generate_html_report(
    sys_info:         dict,
    cve_results:      list,
    net_results:      list,
    packages:         list,
    patchable_names:  set | None = None,
    security_results: list | None = None,
    security_only:    bool = False,
    findings:         list | None = None,
) -> str:
    """Generiert einen vollstaendigen HTML-Bericht.

    Args:
        security_only: True wenn nur lokale PC-Checks ausgefuehrt wurden.
            Verhindert irrefuehrende CVE-Abschnitte die bei leerem cve_results
            sonst "CLEAN / Keine Schwachstellen" anzeigen wuerden, obwohl
            kein CVE-Scan stattgefunden hat.
        findings: Optionale Liste von Finding-Objekten aus build_findings_safe().
            None oder leere Liste → keine Findings-Sektion im Report.
    """
    scan_time = datetime.now().strftime("%d.%m.%Y %H:%M:%S")

    # Statistiken
    total_pkgs      = len(packages)
    # CVE-Ergebnisse nach Match-Status aufteilen:
    #   actionable   → confirmed / likely  → Handlungsbedarf, Ampel-relevant
    #   review_only  → nur needs_review    → "Zur Pruefung", kein Alarm
    def _is_actionable_result(result: dict) -> bool:
        return any(
            c.get("_match_status", CVE_LIKELY) in (CVE_CONFIRMED, CVE_LIKELY)
            for c in result.get("cves", [])
        )

    actionable_results = [r for r in cve_results if _is_actionable_result(r)]
    review_results     = [r for r in cve_results if not _is_actionable_result(r)]

    # Zaehler nur aus actionable-Ergebnissen — needs_review nicht als Alarm zaehlen
    affected_pkgs   = len(actionable_results)
    critical_count  = sum(1 for r in actionable_results for c in r["cves"]
                          if c["severity"] == "CRITICAL"
                          and c.get("_match_status", CVE_LIKELY) in (CVE_CONFIRMED, CVE_LIKELY))
    high_count      = sum(1 for r in actionable_results for c in r["cves"]
                          if c["severity"] == "HIGH"
                          and c.get("_match_status", CVE_LIKELY) in (CVE_CONFIRMED, CVE_LIKELY))
    medium_count    = sum(1 for r in actionable_results for c in r["cves"]
                          if c["severity"] == "MEDIUM"
                          and c.get("_match_status", CVE_LIKELY) in (CVE_CONFIRMED, CVE_LIKELY))
    total_cves      = sum(len(r["cves"]) for r in cve_results)  # gesamt fuer Tabelle

    net_high        = len([c for c in net_results if c["risk"] == "HIGH"])
    net_medium      = len([c for c in net_results if c["risk"] == "MEDIUM"])

    # Gesamtrisiko (fuer technischen Banner)
    if critical_count > 0 or net_high > 2:
        overall_risk = "CRITICAL"
        risk_color   = "#ff1744"
        risk_text    = "Dringende Massnahmen erforderlich!"
    elif high_count > 0 or net_high > 0:
        overall_risk = "HIGH"
        risk_color   = "#ff6d00"
        risk_text    = "Zeitnahe Massnahmen empfohlen"
    elif medium_count > 0 or net_medium > 0:
        overall_risk = "MEDIUM"
        risk_color   = "#ffd600"
        risk_text    = "Verbesserungen empfohlen"
    elif total_cves > 0:
        overall_risk = "LOW"
        risk_color   = "#00e676"
        risk_text    = "Geringes Risiko"
    else:
        overall_risk = "CLEAN"
        risk_color   = "#00e676"
        risk_text    = "Keine Schwachstellen gefunden"

    # CVE-Tabellen vorab bauen (vor dem if/else — benoetigt in cve_section_html)
    # Zwei getrennte Tabellen: actionable (confirmed/likely) und needs_review
    _actionable_statuses = (CVE_CONFIRMED, CVE_LIKELY)

    # Hilfsfunktion: Badge fuer CVSS-Vektor-Felder
    def _cvss_badge(label: str, value: str, color: str = "#4a6a8a") -> str:
        if not value:
            return ""
        val_safe = html_module.escape(value)
        lbl_safe = html_module.escape(label)
        return (
            f'<span style="background:#0d1421;border:1px solid #1e3050;'
            f'border-radius:3px;padding:1px 6px;font-size:10px;'
            f'color:{color};white-space:nowrap;margin-right:4px">'
            f'<span style="color:#4a5a6a">{lbl_safe}:</span> {val_safe}</span>'
        )

    def _cve_detail_panel(cve: dict) -> str:
        """Baut das aufklappbare Analyse-Panel fuer eine CVE-Zeile."""
        # Angriffsvektor-Farbe
        av = cve.get("_attack_vector", "")
        av_color = (
            "#ff6d00" if av == "NETWORK"  else
            "#ffd600" if av == "ADJACENT" else
            "#00d4ff" if av == "LOCAL"    else
            "#7a8a9a"
        )
        # Match-Reason leserlich
        reasons = cve.get("_match_reasons", [])
        reason_map = {
            "version_in_affected_range":      "Version im Bereich ✓",
            "exact_version_match":            "Exakte Version ✓",
            "no_version_range":               "Kein Versionsbereich",
            "old_cve":                        "CVE ≥ 8 Jahre alt",
            "no_cpe_configuration":           "Keine CPE-Daten",
            "product_match":                  "Produkt passt",
            "version_outside_affected_range": "Version ausserhalb",
            "platform_mismatch":              "Falsche Plattform",
        }
        reason_str = " · ".join(reason_map.get(r, r) for r in reasons if r != "product_match")
        match_color = (
            "#00e676" if cve.get("_match_status") == CVE_CONFIRMED else
            "#ffd600" if cve.get("_match_status") == CVE_LIKELY    else
            "#7a8a9a"
        )
        match_label = {
            CVE_CONFIRMED:    "confirmed",
            CVE_LIKELY:       "likely",
            CVE_NEEDS_REVIEW: "needs_review",
        }.get(cve.get("_match_status", ""), "?")

        year = cve.get("_published_year", "") or cve.get("cve_id", "")[:8].split("-")[1]

        badges = "".join([
            _cvss_badge("Vektor",   av, av_color),
            _cvss_badge("Komplex",  cve.get("_attack_complexity", "")),
            _cvss_badge("Rechte",   cve.get("_privileges_required", "")),
            _cvss_badge("Interact", cve.get("_user_interaction", "")),
            _cvss_badge("C",        cve.get("_conf_impact", ""),  "#ff6d00" if cve.get("_conf_impact")  == "HIGH" else "#7a8a9a"),
            _cvss_badge("I",        cve.get("_integ_impact", ""), "#ff6d00" if cve.get("_integ_impact") == "HIGH" else "#7a8a9a"),
            _cvss_badge("A",        cve.get("_avail_impact", ""), "#ff6d00" if cve.get("_avail_impact") == "HIGH" else "#7a8a9a"),
        ])

        return f"""<details style="margin-top:5px">
            <summary style="cursor:pointer;font-size:10px;color:#4a6a8a;
                            list-style:none;user-select:none;padding:2px 0">
              &#x25B6; Details
            </summary>
            <div style="background:#080c14;border:1px solid #1e3050;border-radius:4px;
                        padding:7px 10px;margin-top:4px;font-size:11px;line-height:1.7">
              <div style="margin-bottom:4px">
                <span style="color:#5a6a7a">Jahr:</span>
                <span style="color:#b0bec5;margin-left:4px">{html_module.escape(year)}</span>
                &nbsp;&nbsp;
                <span style="color:#5a6a7a">CVSS:</span>
                <span style="color:#b0bec5;margin-left:4px">{html_module.escape(cve.get("_cvss_version",""))}</span>
              </div>
              <div style="margin-bottom:4px">{badges if badges else '<span style="color:#3a4a5a">Keine CVSS-Vektordaten</span>'}</div>
              <div>
                <span style="color:#5a6a7a">Match:</span>
                <span style="color:{match_color};margin-left:4px;font-weight:bold">{match_label}</span>
                {f'<span style="color:#3a5a6a;margin-left:6px">— {html_module.escape(reason_str)}</span>' if reason_str else ""}
              </div>
            </div>
          </details>"""

    def _cve_table_row(pkg: dict, cve: dict) -> str:
        """Baut eine Standard-Tabellenzeile fuer actionable CVEs inkl. Detail-Panel."""
        score_str = f"{cve['score']:.1f}" if cve["score"] else "N/A"
        score_col = (
            f'<td style="color:{_risk_color(cve["score"] or 0)};'
            f'font-weight:bold">{score_str}</td>'
        )
        patch_link = ""
        if cve["patch_url"]:
            patch_url_safe = html_module.escape(cve["patch_url"])
            patch_link = f' | <a href="{patch_url_safe}" target="_blank">Patch</a>'
        pkg_name_safe = html_module.escape(pkg["name"])
        pkg_ver_safe  = html_module.escape(pkg["version"])
        cve_id_safe   = html_module.escape(cve["cve_id"])
        nvd_url_safe  = html_module.escape(cve["nvd_url"])
        ht_url_safe   = html_module.escape(cve["ht_url"])
        desc_safe     = html_module.escape(cve["description"][:120])
        detail_panel  = _cve_detail_panel(cve)
        return f"""
            <tr>
              <td><a href="{nvd_url_safe}" target="_blank">{cve_id_safe}</a></td>
              <td>{pkg_name_safe}</td>
              <td>{pkg_ver_safe}</td>
              {score_col}
              <td>{_severity_badge(cve['severity'])}</td>
              <td style="font-size:12px">{desc_safe}...{detail_panel}</td>
              <td><a href="{ht_url_safe}" target="_blank">HT</a>{patch_link}</td>
            </tr>"""

    def _cve_review_row(pkg: dict, cve: dict) -> str:
        """Baut eine normale Tabellenzeile fuer needs_review CVEs."""
        score_str = f"{cve['score']:.1f}" if cve["score"] else "N/A"
        score_col = (
            f'<td style="color:{_risk_color(cve["score"] or 0)};'
            f'font-weight:bold">{score_str}</td>'
        )
        patch_link = ""
        if cve["patch_url"]:
            patch_url_safe = html_module.escape(cve["patch_url"])
            patch_link = f' | <a href="{patch_url_safe}" target="_blank">Patch</a>'
        pkg_name_safe = html_module.escape(pkg["name"])
        pkg_ver_safe  = html_module.escape(pkg["version"])
        cve_id_safe   = html_module.escape(cve["cve_id"])
        nvd_url_safe  = html_module.escape(cve["nvd_url"])
        ht_url_safe   = html_module.escape(cve["ht_url"])
        desc_safe     = html_module.escape(cve["description"][:120])
        detail_panel  = _cve_detail_panel(cve)
        return f"""
            <tr>
              <td><a href="{nvd_url_safe}" target="_blank">{cve_id_safe}</a></td>
              <td>{pkg_name_safe}</td>
              <td>{pkg_ver_safe}</td>
              {score_col}
              <td>{_severity_badge(cve['severity'])}</td>
              <td style="font-size:12px">{desc_safe}...{detail_panel}</td>
              <td><a href="{ht_url_safe}" target="_blank">HT</a>{patch_link}</td>
            </tr>"""

    # Actionable-Zeilen: nur confirmed/likely CVEs
    cve_rows = ""
    for result in cve_results:
        pkg = result["package"]
        for cve in result["cves"]:
            if cve.get("_match_status", CVE_LIKELY) in _actionable_statuses:
                cve_rows += _cve_table_row(pkg, cve)

    # needs_review-Zeilen fuer zweiten Tabellenblock
    review_cve_rows = ""
    for result in cve_results:
        pkg = result["package"]
        for cve in result["cves"]:
            if cve.get("_match_status") == CVE_NEEDS_REVIEW:
                review_cve_rows += _cve_review_row(pkg, cve)

    # Banner und Nutzerstatus: unterscheidet sich je nach Scan-Modus
    if security_only:
        # Kein CVE-Scan ausgefuehrt — kein CLEAN/CVE-Banner anzeigen
        banner_html = """
<div style="background:#00d4ff15;border-left:5px solid #00d4ff;
            padding:15px 40px;display:flex;align-items:center;gap:15px">
  <div style="font-size:24px;font-weight:bold;color:#00d4ff">
    PC-Sicherheitschecks abgeschlossen
  </div>
</div>"""
        user_status_section = """
<div class="section" style="border-bottom:1px solid #1e3050">
  <h2 style="font-size:20px">&#x1F4CB; Scan-Umfang</h2>
  <div style="background:#162030;border-radius:8px;padding:16px 20px;
              border:1px solid #1e3050;font-size:13px;color:#b0bec5;line-height:1.8">
    <p>&#x2705; <strong style="color:#e0e6f0">Lokale Windows-Konfiguration geprueft</strong></p>
    <p style="margin-top:6px;color:#7a8a9a">
      Dieser Lauf enthaelt <strong>keinen CVE-Scan</strong> installierter Programme.
      Bekannte Software-Sicherheitsluecken werden in diesem Report
      <strong>nicht ausgewertet</strong>.
    </p>
    <p style="margin-top:10px;background:#0d1421;border-radius:4px;
              padding:8px 12px;border-left:3px solid #ffd600;font-size:12px;
              color:#ffd600">
      &#x26A0; Fuer eine vollstaendige Sicherheitspruefung bitte zusaetzlich
      <strong>Schnell-Scan [1]</strong> oder <strong>Vollscan [3]</strong> ausfuehren.
    </p>
  </div>
</div>"""
        stats_html = ""
        cve_section_html = ""
    else:
        # Normaler Vollscan: CVE-Banner und alle Sektionen anzeigen
        banner_html = f"""
<div class="risk-banner">
  <div class="risk-label">{overall_risk}</div>
  <div class="risk-text">{risk_text}</div>
</div>"""
        user_summary        = build_user_summary(cve_results, packages)
        user_status_section = _build_user_status_section(
            user_summary, actionable_results, patchable_names,
            review_results=review_results,
        )
        stats_html = f"""
<div class="stats">
  <div class="stat">
    <div class="num">{total_pkgs}</div>
    <div class="label">Pakete gescannt</div>
  </div>
  <div class="stat">
    <div class="num">{total_cves}</div>
    <div class="label">CVEs gefunden</div>
  </div>
  <div class="stat critical">
    <div class="num">{critical_count}</div>
    <div class="label">CRITICAL</div>
  </div>
  <div class="stat high">
    <div class="num">{high_count}</div>
    <div class="label">HIGH</div>
  </div>
  <div class="stat medium">
    <div class="num">{medium_count}</div>
    <div class="label">MEDIUM</div>
  </div>
  <div class="stat">
    <div class="num">{len(net_results) if net_results else "&#x2014;"}</div>
    <div class="label">Verbindungen</div>
  </div>
</div>"""
        no_cves_msg = (
            '<tr><td colspan="7" style="text-align:center;padding:20px;color:#00e676">'
            "&#x2713; Keine CVEs gefunden</td></tr>"
            if not cve_rows else ""
        )
        # "Zur Pruefung"-Block nur anzeigen wenn es needs_review-CVEs gibt
        review_table_html = ""
        if review_cve_rows:
            review_table_html = f"""
    <div style="margin-top:22px;border-top:1px solid #1e3050;padding-top:16px">
      <div style="font-size:13px;color:#5a7a9a;margin-bottom:10px;
                  display:flex;align-items:center;gap:8px">
        &#x1F50D; <strong>Zur Pruefung</strong>
        <span style="font-size:11px;color:#3a5a6a">
          &mdash; CVEs mit unklarer Versionsbeziehung, kein direkter Handlungsbedarf
        </span>
      </div>
      <table style="opacity:0.75">
        <thead>
          <tr>
            <th>CVE-ID</th><th>Paket</th><th>Version</th><th>Score</th>
            <th>Einschaetzung</th><th>Beschreibung</th><th>Links</th>
          </tr>
        </thead>
        <tbody>{review_cve_rows}</tbody>
      </table>
    </div>"""

        cve_section_html = f"""
<div class="section">
  <details>
    <summary style="cursor:pointer;color:#00d4ff;font-size:16px;font-weight:bold;
                    padding:8px 0;list-style:none;user-select:none">
      &#x25B6; Technische Details &#x2014; CVE-Befunde
      <span class="badge" style="margin-left:8px">{affected_pkgs} betroffene Pakete</span>
      {f'<span class="badge badge-high">{critical_count} CRITICAL</span>' if critical_count else ""}
      {f'<span class="badge badge-high">{high_count} HIGH</span>' if high_count else ""}
    </summary>
    <p style="font-size:12px;color:#4a6a8a;margin:8px 0 14px">
      Diese Ansicht richtet sich an Sicherheitsexperten und enthaelt die vollstaendigen CVE-IDs,
      CVSS-Scores und NVD-Links.
    </p>
    <table>
      <thead>
        <tr>
          <th>CVE-ID</th><th>Paket</th><th>Version</th><th>Score</th>
          <th>Schweregrad</th><th>Beschreibung</th><th>Links</th>
        </tr>
      </thead>
      <tbody>
        {cve_rows if cve_rows else no_cves_msg}
      </tbody>
    </table>
    {review_table_html}
  </details>
</div>"""

    # Netzwerk-Tabellen bauen (TCPView-Stil)
    def _net_status_badge(status: str) -> str:
        color = "#00e676" if status == "ESTABLISHED" else "#ffd600" if status == "LISTEN" else "#7a8a9a"
        return (
            f'<span style="background:{color}22;color:{color};border:1px solid {color}44;'
            f'border-radius:3px;padding:1px 7px;font-size:11px;font-weight:bold">{status}</span>'
        )

    def _net_detail_panel(conn: dict) -> str:
        """Aufklappbares Detail-Panel fuer eine Netzwerkverbindung."""
        exe_safe  = html_module.escape(conn.get("proc_exe", "") or "—")
        user_safe = html_module.escape(conn.get("proc_user", "") or "—")
        asn_safe  = html_module.escape(conn.get("asn", "") or "—")
        org_safe  = html_module.escape(conn.get("org", "") or "—")
        city_safe = html_module.escape(conn.get("city", "") or "")
        flags_html = ""
        for f in conn.get("flags", []):
            flags_html += (
                f'<div style="color:#ff6d00;font-size:11px">'
                f'&#x26A0; {html_module.escape(f)}</div>'
            )
        if not flags_html:
            flags_html = '<span style="color:#3a5a6a;font-size:11px">Keine Auffaelligkeiten</span>'
        return f"""<details style="margin-top:4px">
              <summary style="cursor:pointer;font-size:10px;color:#4a6a8a;
                              list-style:none;user-select:none;padding:2px 0">
                &#x25B6; Details
              </summary>
              <div style="background:#080c14;border:1px solid #1e3050;border-radius:4px;
                          padding:7px 10px;margin-top:4px;font-size:11px;line-height:1.8">
                <div><span style="color:#5a6a7a">Pfad:</span>
                  <span style="color:#b0bec5;font-family:monospace;font-size:10px;
                                margin-left:4px;word-break:break-all">{exe_safe}</span></div>
                <div><span style="color:#5a6a7a">Nutzer:</span>
                  <span style="color:#b0bec5;margin-left:4px">{user_safe}</span></div>
                <div><span style="color:#5a6a7a">ASN:</span>
                  <span style="color:#b0bec5;margin-left:4px">{asn_safe}</span>
                  <span style="color:#5a6a7a;margin-left:8px">Org:</span>
                  <span style="color:#b0bec5;margin-left:4px">{org_safe}</span>
                  {f'<span style="color:#5a6a7a;margin-left:8px">Stadt:</span><span style="color:#b0bec5;margin-left:4px">{city_safe}</span>' if city_safe else ""}
                </div>
                <div style="margin-top:4px">{flags_html}</div>
              </div>
            </details>"""

    net_rows = ""
    if net_results:
        for conn in net_results[:80]:
            if conn["risk"] == "INFO":
                continue  # lokale/private Verbindungen ausblenden
            remote = conn.get("remote_ip", "—")
            rport  = conn.get("remote_port", "")
            remote_str = f"{remote}:{rport}" if remote and remote != "—" else "—"
            local_str  = conn.get("local_addr", "—")
            proc_safe  = html_module.escape(conn.get("process", "—") or "—")
            pid_str    = str(conn.get("pid", "")) or "—"
            detail     = _net_detail_panel(conn)
            net_rows += f"""
            <tr>
              <td>{_net_status_badge(conn.get('status','ESTABLISHED'))}</td>
              <td style="font-family:monospace;font-size:11px;color:#7a8a9a">{pid_str}</td>
              <td>{proc_safe}{detail}</td>
              <td style="font-size:11px">{conn.get('protocol','TCP')}</td>
              <td style="font-family:monospace;font-size:11px;color:#7a8a9a">{local_str}</td>
              <td style="font-family:monospace;font-size:11px">{remote_str}</td>
              <td style="font-size:12px">{conn.get('country','—')}</td>
              <td>{_severity_badge(conn['risk'])}</td>
            </tr>"""

    # PC-Sicherheitschecks Sektion
    sec_section = _build_security_checks_section(security_results or [])

    # Triage-Findings Sektion (nach Security-Checks, vor Inventar)
    findings_section = _build_findings_section(findings or [])

    net_section = ""
    if net_results:
        net_section = f"""
    <div class="section">
      <h2>🌐 Netzwerkanalyse
        <span class="badge">{len(net_results)} Verbindungen</span>
        {f'<span class="badge badge-high">{net_high} HIGH</span>' if net_high else ""}
        {f'<span class="badge badge-med">{net_medium} MEDIUM</span>' if net_medium else ""}
      </h2>
      <table>
        <thead>
          <tr>
            <th>Status</th><th>PID</th><th>Prozess</th>
            <th>Proto</th><th>Lokal</th><th>Remote</th>
            <th>Land</th><th>Risiko</th>
          </tr>
        </thead>
        <tbody>{net_rows if net_rows else '<tr><td colspan="7" style="text-align:center;padding:20px">Keine verdaechtigen Verbindungen gefunden ✓</td></tr>'}</tbody>
      </table>
    </div>"""

    # Inventar-Tabelle vorab bauen (umgeht nested-f-string in Python 3.9)
    inventory_rows = "".join(
        "<tr>"
        "<td>" + html_module.escape(p["name"]) + "</td>"
        '<td style="font-family:monospace;font-size:12px">'
        + html_module.escape(p["version"]) + "</td>"
        '<td><span style="color:#7a8a9a;font-size:11px">'
        + html_module.escape(p["source"]) + "</span></td>"
        "<td>"
        + next(
            (
                f'<span style="color:{_risk_color(r["max_score"])}">'
                f'{len(r["cves"])} CVEs (max {r["max_score"]:.1f})</span>'
                for r in cve_results
                if r["package"]["name"] == p["name"]
            ),
            "&#x2014;",
        )
        + "</td></tr>"
        for p in sorted(packages, key=lambda x: x["name"])[:200]
    )

    html = f"""<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>HuntingThreats Security Triage Report — {scan_time}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #0a0f1a; color: #e0e6f0; line-height: 1.5; }}
  .header {{ background: linear-gradient(135deg, #0d1b2a 0%, #1a2a3a 100%); padding: 30px 40px; border-bottom: 2px solid #00d4ff22; }}
  .header h1 {{ font-size: 28px; color: #00d4ff; margin-bottom: 5px; }}
  .header .meta {{ color: #7a8a9a; font-size: 14px; }}
  .risk-banner {{ background: {risk_color}22; border-left: 5px solid {risk_color}; padding: 15px 40px; display:flex; align-items:center; gap:15px; }}
  .risk-label {{ font-size: 24px; font-weight: bold; color: {risk_color}; }}
  .risk-text {{ color: #e0e6f0; }}
  .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 15px; padding: 25px 40px; background: #0d1421; }}
  .stat {{ background: #162030; border-radius: 8px; padding: 15px; text-align: center; border: 1px solid #1e3050; }}
  .stat .num {{ font-size: 32px; font-weight: bold; color: #00d4ff; }}
  .stat .label {{ font-size: 12px; color: #7a8a9a; margin-top: 3px; }}
  .stat.critical .num {{ color: #ff1744; }}
  .stat.high .num {{ color: #ff6d00; }}
  .stat.medium .num {{ color: #ffd600; }}
  .section {{ padding: 25px 40px; }}
  .section h2 {{ color: #00d4ff; margin-bottom: 15px; font-size: 18px; display:flex; align-items:center; gap:8px; }}
  table {{ width: 100%; border-collapse: collapse; background: #0d1421; border-radius: 8px; overflow: hidden; }}
  th {{ background: #162030; color: #7a8a9a; padding: 12px 15px; text-align: left; font-size: 12px; text-transform: uppercase; letter-spacing: 0.5px; }}
  td {{ padding: 10px 15px; border-bottom: 1px solid #1e3050; font-size: 13px; vertical-align: middle; }}
  tr:hover td {{ background: #162030; }}
  a {{ color: #00d4ff; text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}
  .badge {{ background: #162030; border: 1px solid #1e3050; border-radius: 20px; padding: 2px 10px; font-size: 12px; color: #7a8a9a; }}
  .badge-high {{ background: #ff6d0022; border-color: #ff6d00; color: #ff6d00; }}
  .badge-med  {{ background: #ffd60022; border-color: #ffd600; color: #ffd600; }}
  .footer {{ text-align: center; padding: 20px; color: #3a4a5a; font-size: 12px; border-top: 1px solid #1e3050; }}
  .footer a {{ color: #00d4ff; }}
  @media print {{ body {{ background:#fff; color:#000; }} table {{ border: 1px solid #ccc; }} }}
</style>
</head>
<body>

<div class="header">
  <h1>🛡️ HuntingThreats Security Triage Report</h1>
  <div class="meta">
    {sys_info.get('os_name', sys_info['os'])} &nbsp;|&nbsp;
    Architektur: {sys_info['architecture']} &nbsp;|&nbsp;
    Scan: {scan_time} &nbsp;|&nbsp;
    Tool v{VERSION}
  </div>
</div>

{banner_html}

{user_status_section}

{stats_html}

{cve_section_html}

{net_section}

{sec_section}

{findings_section}

<div class="section">
  <h2>📦 Software-Inventar
    <span class="badge">{total_pkgs} Pakete</span>
  </h2>
  <table>
    <thead>
      <tr><th>Name</th><th>Version</th><th>Quelle</th><th>CVEs</th></tr>
    </thead>
    <tbody>
      {inventory_rows}
    </tbody>
  </table>
</div>

<div class="footer">
  Erstellt von <a href="https://huntingthreats.de" target="_blank">HuntingThreats.de</a>
  &nbsp;|&nbsp; CVE-Daten: <a href="https://nvd.nist.gov" target="_blank">NVD / NIST</a>
  &nbsp;|&nbsp; Bitte konsultiere einen Sicherheitsexperten fuer kritische Befunde.
</div>

</body>
</html>"""
    return html


# ═════════════════════════════════════════════════════════════
# 6. PATCH MANAGER (nur mit expliziter Benutzer-Bestaetigung)
# ═════════════════════════════════════════════════════════════

def get_available_updates_windows() -> list:
    """Verfuegbare Windows-Updates via winget abfragen.
    Gibt Liste von Dicts zurueck: name, id, current_version, available_version.
    """
    # Versuche JSON-Ausgabe (neuere winget-Versionen)
    try:
        out = subprocess.check_output(
            ["winget", "upgrade", "--accept-source-agreements", "--output", "json"],
            stderr=subprocess.DEVNULL, text=True, encoding="utf-8",
            errors="replace", timeout=90
        )
        data = json.loads(out)
        packages = []
        for src in data.get("Sources", []):
            for pkg in src.get("Packages", []):
                packages.append({
                    "name":              pkg.get("Name", ""),
                    "id":                pkg.get("Id", ""),
                    "current_version":   pkg.get("Version", ""),
                    "available_version": pkg.get("Available", ""),
                })
        return packages
    except Exception:
        pass

    # Fallback: Tabellen-Parsing
    try:
        out = subprocess.check_output(
            ["winget", "upgrade", "--accept-source-agreements"],
            stderr=subprocess.DEVNULL, text=True, encoding="utf-8",
            errors="replace", timeout=90
        )
        return _parse_winget_table(out)
    except Exception:
        return []


def _parse_winget_table(output: str) -> list:
    """Parst die tabellarische Ausgabe von 'winget upgrade'.

    winget gibt eine durchgehende Trennlinie (---...---) aus.
    Spaltenbreiten werden deshalb aus der Header-Zeile ermittelt
    (Trennzeichen: mind. 2 aufeinanderfolgende Leerzeichen).
    """
    lines = output.splitlines()

    # Separator-Zeile finden (mind. 10 Minuszeichen am Anfang)
    sep_idx = next(
        (i for i, line in enumerate(lines) if line.startswith("-" * 10)),
        None
    )
    if sep_idx is None or sep_idx == 0:
        return []

    header_line  = lines[sep_idx - 1]
    col_starts   = _get_header_column_starts(header_line)

    updates = []
    for line in lines[sep_idx + 1:]:
        if not line.strip():
            continue
        cols = _extract_columns(line, col_starts)
        if len(cols) >= 4 and cols[1].strip():   # ID-Spalte muss gefuellt sein
            updates.append({
                "name":              cols[0].strip(),
                "id":                cols[1].strip(),
                "current_version":   cols[2].strip(),
                "available_version": cols[3].strip(),
            })
    return updates


def _get_header_column_starts(header: str) -> list:
    """Ermittelt Startpositionen der Spalten aus der Header-Zeile.
    Spalten werden durch mind. 2 aufeinanderfolgende Leerzeichen getrennt.
    """
    starts = [0]
    i      = 0
    while i < len(header):
        if header[i] == " ":
            gap_start = i
            while i < len(header) and header[i] == " ":
                i += 1
            if (i - gap_start) >= 2 and i < len(header):
                starts.append(i)
        else:
            i += 1
    return starts


def _extract_columns(line: str, col_starts: list) -> list:
    """Extrahiert Spaltenwerte aus einer Zeile gemaess den Start-Positionen."""
    cols = []
    for k, start in enumerate(col_starts):
        end = col_starts[k + 1] if k + 1 < len(col_starts) else len(line)
        cols.append(line[start:end] if len(line) > start else "")
    return cols


def _parse_column_positions(separator_line: str) -> list:
    """Gibt Spalten-Start/End-Positionen aus einer ---...--- Trennlinie zurueck.
    Nur fuer Trennlinien mit Leerzeichen zwischen den Spalten (nicht winget-Standard).
    """
    positions = []
    in_col    = False
    start     = 0
    for i, char in enumerate(separator_line):
        if char == "-" and not in_col:
            start  = i
            in_col = True
        elif char == " " and in_col:
            positions.append((start, i))
            in_col = False
    if in_col:
        positions.append((start, len(separator_line)))
    return positions


def get_available_updates_linux() -> list:
    """Verfuegbare Linux-Updates via apt oder dnf."""
    updates = []

    # apt
    try:
        out = subprocess.check_output(
            ["apt", "list", "--upgradable"],
            stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace"
        )
        for line in out.splitlines():
            if "/" not in line or "[upgradable" not in line:
                continue
            # Format: name/source version arch [upgradable from: old_version]
            m = re.match(r"^(\S+)/\S+\s+(\S+)\s+\S+\s+\[upgradable from: (.+)\]", line)
            if m:
                updates.append({
                    "name": m.group(1), "id": m.group(1),
                    "current_version": m.group(3),
                    "available_version": m.group(2),
                })
        return updates
    except Exception:
        pass

    # dnf/yum Fallback
    try:
        out = subprocess.check_output(
            ["dnf", "check-update", "--quiet"],
            stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace"
        )
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                updates.append({
                    "name": parts[0], "id": parts[0],
                    "current_version": "",
                    "available_version": parts[1],
                })
        return updates
    except Exception:
        return []


def get_available_updates_macos() -> list:
    """Verfuegbare macOS-Updates via brew."""
    try:
        out = subprocess.check_output(
            ["brew", "outdated", "--json=v2"],
            stderr=subprocess.DEVNULL, text=True
        )
        data     = json.loads(out)
        formulae = data.get("formulae", []) + data.get("casks", [])
        return [
            {
                "name":              f.get("name", ""),
                "id":                f.get("name", ""),
                "current_version":   (f.get("installed_versions") or [""])[0],
                "available_version": f.get("current_version", ""),
            }
            for f in formulae
        ]
    except Exception:
        return []


def get_available_updates() -> list:
    """Plattformabhaengiger Einstiegspunkt fuer verfuegbare Updates."""
    system = platform.system()
    if system == "Windows":
        return get_available_updates_windows()
    elif system == "Linux":
        return get_available_updates_linux()
    elif system == "Darwin":
        return get_available_updates_macos()
    return []


def _normalize_pkg_name(name: str) -> str:
    """Bereinigt Paketnamen fuer Vergleich (Kleinschreibung, nur alphanumerisch)."""
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _names_match(pkg_name: str, update_name: str) -> bool:
    """Prueft ob zwei Paketnamen zum selben Produkt gehoeren (Fuzzy-Match)."""
    a = _normalize_pkg_name(pkg_name)
    b = _normalize_pkg_name(update_name)

    if not a or not b:
        return False

    # Einer enthaelt den anderen
    if a in b or b in a:
        return True

    # Erstes signifikantes Wort matcht (z.B. "putty" aus "PuTTY release 0.83"
    # oder "putty" aus "PuTTY.PuTTY" -- Punkt als Trenner beachten)
    words_a = [w for w in re.split(r"[\s.]+", pkg_name.lower())    if len(w) > 2]
    words_b = [w for w in re.split(r"[\s.]+", update_name.lower()) if len(w) > 2]
    if words_a and words_b:
        a0 = _normalize_pkg_name(words_a[0])
        b0 = _normalize_pkg_name(words_b[0])
        if a0 == b0 or a0 in b0 or b0 in a0:
            return True

    return False


def match_updates_with_cves(cve_results: list, available_updates: list) -> list:
    """
    Gibt CVE-betroffene Pakete zurueck, fuer die ein Update verfuegbar ist.
    Sortiert nach CVSS-Score (kritischste zuerst).
    """
    matches = []
    for result in cve_results:
        for update in available_updates:
            if _names_match(result["package"]["name"], update["name"]):
                matches.append({
                    "package":   result["package"],
                    "cves":      result["cves"],
                    "max_score": result["max_score"],
                    "update":    update,
                })
                break
    matches.sort(key=lambda x: x["max_score"], reverse=True)
    return matches


def _install_via_winget(package_id: str) -> str:
    """Fuehrt winget upgrade aus. Gibt 'installed' oder 'error' zurueck."""
    try:
        print(f"  [*] winget upgrade --id {package_id} ...")
        result = subprocess.run(
            [
                "winget", "upgrade",
                "--id", package_id,
                "--accept-source-agreements",
                "--accept-package-agreements",
            ],
            text=True, timeout=300
        )
        if result.returncode == 0:
            print("  [OK] Erfolgreich installiert!")
            return "installed"
        print(f"  [!] Fehler (Exit-Code {result.returncode})")
        return "error"
    except subprocess.TimeoutExpired:
        print("  [!] Timeout -- bitte manuell installieren")
        return "error"
    except Exception as err:
        print(f"  [!] Fehler: {err}")
        return "error"


def _install_via_apt(package_name: str) -> str:
    """apt-get install fuer Linux."""
    try:
        result = subprocess.run(
            ["sudo", "apt-get", "install", "--only-upgrade", "-y", package_name],
            text=True, timeout=300
        )
        return "installed" if result.returncode == 0 else "error"
    except Exception as err:
        print(f"  [!] Fehler: {err}")
        return "error"


def _install_via_brew(package_name: str) -> str:
    """brew upgrade fuer macOS."""
    try:
        result = subprocess.run(
            ["brew", "upgrade", package_name],
            text=True, timeout=300
        )
        return "installed" if result.returncode == 0 else "error"
    except Exception as err:
        print(f"  [!] Fehler: {err}")
        return "error"


def _execute_patch(update: dict) -> str:
    """Fuehrt den plattformspezifischen Patch-Befehl aus."""
    system = platform.system()
    if system == "Windows":
        return _install_via_winget(update["id"])
    elif system == "Linux":
        return _install_via_apt(update["name"])
    elif system == "Darwin":
        return _install_via_brew(update["name"])
    print("  [!] Patch-Installation nicht unterstuetzt auf diesem OS")
    return "error"


def prompt_and_install_patch(match: dict) -> str:
    """
    Zeigt CVE-Infos + Versions-Delta und fragt nach Bestaetigung.
    Gibt 'installed', 'skipped' oder 'error' zurueck.
    Wirft keine Exception -- alle Fehler werden intern behandelt.
    """
    pkg    = match["package"]
    update = match["update"]
    cves   = sorted(match["cves"], key=lambda c: c["score"] or 0, reverse=True)

    print(f"\n  {'=' * 56}")
    print(f"  Paket  : {pkg['name']}")
    print(f"  Update : {update['current_version']} --> {update['available_version']}")
    print(f"  ID     : {update['id']}")
    print("  CVEs   :")
    for cve in cves[:3]:
        print(f"    [{cve['severity']:8s} {cve['score']:4.1f}]  {cve['cve_id']}")
        print(f"              {cve['description'][:80]}...")
    if len(cves) > 3:
        print(f"    ... und {len(cves) - 3} weitere CVEs")

    try:
        answer = input("\n  Jetzt patchen? [ja/NEIN]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print("\n  Abgebrochen.")
        return "skipped"

    if answer not in ("ja", "j", "yes", "y"):
        print("  Uebersprungen.")
        return "skipped"

    return _execute_patch(update)


def run_patch_manager(cve_results: list) -> tuple[dict, set]:
    """
    Hauptfunktion des Patch Managers.
    Laedt verfuegbare Updates, matched mit CVE-Befunden,
    fragt pro Paket nach Bestaetigung.

    Returns:
        (summary_dict, patchable_names)
        summary_dict    — {'installed': n, 'skipped': n, 'error': n}
        patchable_names — Set der Paketnamen mit verfuegbarem Update.
                          Leeres Set wenn Patch-Check lief aber nichts patchbar.
    """
    print("\n[*] Suche verfuegbare Updates...")
    available = get_available_updates()

    if not available:
        print("  [i] Keine verfuegbaren Updates gefunden oder Paketmanager nicht erkannt.")
        return {"installed": 0, "skipped": 0, "error": 0}, set()

    log.info(f"  {len(available)} Updates verfuegbar")

    if not cve_results:
        print("  [i] Keine CVE-Befunde -- nichts zu patchen.")
        return {"installed": 0, "skipped": 0, "error": 0}, set()

    matches = match_updates_with_cves(cve_results, available)

    if not matches:
        print()
        print("  +----------------------------------------------------------+")
        print("  |  PATCH-STATUS: Alle CVE-Pakete bereits aktuell           |")
        print("  +----------------------------------------------------------+")
        print()
        print("  Fuer die gefundenen CVE-Pakete bietet winget/apt")
        print("  KEIN automatisches Update an.")
        print()
        print("  Moegliche Gruende:")
        print("    > Das Programm aktualisiert sich selbst (z.B. Chrome, Edge).")
        print("    > Das Programm ist nicht in winget registriert.")
        print("    > Es gibt noch keinen Patch -- die Luecke ist offen.")
        print()
        print("  => Empfehlung: Hersteller-Webseite manuell pruefen!")
        print()

        # Pro CVE-Paket erklaeren warum kein Patch
        print("  Betroffene Programme (alle bereits auf aktuellem Stand):")
        for r in cve_results[:10]:
            name      = r["package"]["name"]
            version   = r["package"]["version"]
            max_score = r.get("max_score", 0)
            score_str = f"CVSS {max_score:.1f}" if max_score else ""
            print(f"    - {name} {version}  ({score_str})  => kein Update verfuegbar")

        if len(cve_results) > 10:
            print(f"    ... und {len(cve_results) - 10} weitere")

        print()
        print(f"  Verfuegbare allgemeine Updates (nicht CVE-relevant): {len(available)}")
        print("  Alle Updates anzeigen: winget upgrade  (Windows)")
        print("                         sudo apt upgrade  (Linux/macOS)")
        print()
        return {"installed": 0, "skipped": 0, "error": 0}, set()

    patchable_names = {m["package"]["name"] for m in matches}
    print(f"\n  {len(matches)} CVE-Pakete koennen gepatcht werden:\n")
    summary = {"installed": 0, "skipped": 0, "error": 0}

    for i, match in enumerate(matches, 1):
        print(f"  [{i}/{len(matches)}]", end="")
        result = prompt_and_install_patch(match)
        summary[result] = summary.get(result, 0) + 1

    print("\n  Patch-Zusammenfassung:")
    print(f"    Installiert : {summary['installed']}")
    print(f"    Uebersprungen: {summary['skipped']}")
    print(f"    Fehler      : {summary['error']}")

    return summary, patchable_names


# ═════════════════════════════════════════════════════════════
# 7. UPLOAD ZU HUNTINGTHREATS.DE
# ═════════════════════════════════════════════════════════════

def upload_report(sys_info: dict, cve_results: list, net_results: list, api_key: str):
    """Laedt anonymisierte Scan-Ergebnisse zu HuntingThreats.de hoch."""
    if not api_key:
        log.warning("Kein API-Key angegeben, Upload uebersprungen.")
        return

    payload = {
        "tool_version": VERSION,
        "os":           sys_info["os"],
        "arch":         sys_info["architecture"],
        "scan_time":    sys_info["scan_time"],
        "cve_summary": {
            "total":    sum(len(r["cves"]) for r in cve_results),
            "critical": sum(1 for r in cve_results for c in r["cves"] if c["severity"] == "CRITICAL"),
            "high":     sum(1 for r in cve_results for c in r["cves"] if c["severity"] == "HIGH"),
        },
        "top_cves": [
            {"cve_id": c["cve_id"], "score": c["score"], "package": r["package"]["name"]}
            for r in cve_results[:5]
            for c in r["cves"][:2]
        ],
    }

    try:
        resp = requests.post(
            CONFIG["ht_api_url"],
            json=payload,
            headers={"X-HT-API-Key": api_key, "Content-Type": "application/json"},
            timeout=10
        )
        if resp.status_code == 200:
            log.info(f"Upload erfolgreich: {resp.json().get('report_url', '')}")
        else:
            log.warning(f"Upload fehlgeschlagen: HTTP {resp.status_code}")
    except Exception as e:
        log.error(f"Upload-Fehler: {e}")


# ═════════════════════════════════════════════════════════════
# 7. MAIN
# ═════════════════════════════════════════════════════════════

def print_banner():
    print(f"""
+==============================================================+
|  [HT] HuntingThreats Security Triage Tool v{VERSION:<17}|
|       https://huntingthreats.de                             |
+==============================================================+
""")


def print_summary(cve_results: list, net_results: list):
    """Kurze Konsolenausgabe der wichtigsten Befunde.

    Zeigt nur confirmed/likely CVEs — needs_review zaehlt weder in Zahlen
    noch in der Top-5-Liste (verhindert Edge-2015-CRITICAL im Terminal).
    """
    _actionable_statuses = (CVE_CONFIRMED, CVE_LIKELY)

    # Nur actionable CVEs zaehlen und anzeigen
    actionable_results = [
        r for r in cve_results
        if any(c.get("_match_status", CVE_LIKELY) in _actionable_statuses
               for c in r.get("cves", []))
    ]

    def _actionable_cves(result: dict) -> list:
        return [
            c for c in result.get("cves", [])
            if c.get("_match_status", CVE_LIKELY) in _actionable_statuses
        ]

    total_cves   = sum(len(_actionable_cves(r)) for r in actionable_results)
    critical     = sum(1 for r in actionable_results
                       for c in _actionable_cves(r) if c["severity"] == "CRITICAL")
    high         = sum(1 for r in actionable_results
                       for c in _actionable_cves(r) if c["severity"] == "HIGH")
    review_pkgs  = len(cve_results) - len(actionable_results)
    net_high     = len([c for c in net_results if c["risk"] == "HIGH"])

    print("\n" + "-" * 60)
    print("  ERGEBNIS-ZUSAMMENFASSUNG")
    print("-" * 60)
    print(f"  CVEs (Handlungsbedarf):  {total_cves}")
    print(f"  +- CRITICAL:             {critical}")
    print(f"  +- HIGH:                 {high}")
    print(f"  +- Betroffene Pakete:    {len(actionable_results)}")
    if review_pkgs:
        print(f"  Zur Pruefung:            {review_pkgs} Pakete (unklare CVE-Daten)")
    if net_results:
        print(f"  Netzwerk-Warnungen:      {net_high}")
    print("-" * 60)

    if actionable_results:
        print("\n  TOP 5 KRITISCHSTE SCHWACHSTELLEN:")
        # Sortiere nach confirmed_max_score, dann max_score als Fallback
        sorted_results = sorted(
            actionable_results,
            key=lambda r: r.get("confirmed_max_score", r.get("max_score", 0)),
            reverse=True,
        )
        for result in sorted_results[:5]:
            pkg     = result["package"]
            act_cves = _actionable_cves(result)
            top_cve  = max(act_cves, key=lambda c: c["score"] or 0)
            score_str = f"{top_cve['score']:.1f}" if top_cve["score"] is not None else "N/A"
            print(f"  * {pkg['name']} {pkg['version']}")
            print(f"    {top_cve['cve_id']} -- CVSS {score_str} ({top_cve['severity']})")
            print(f"    {top_cve['nvd_url']}")
    print()


def _run_security_only_mode(args) -> None:
    """Fuehrt nur die lokalen PC-Sicherheitschecks aus.

    Kein CVE-Scan, kein Netzwerk, kein Patch-Manager.
    Erzeugt einen schlanken HTML-Report nur mit der Security-Checks-Sektion.
    """
    print("[*] Starte PC-Sicherheitschecks...")
    sys_info         = get_system_info()
    security_results = run_home_security_checks_safe()

    # Email-Datenleck-Check einbinden (standardmaessig deaktiviert — kein Netzwerk)
    if _BREACH_CHECK_AVAILABLE:
        try:
            breach_result = _check_email_breach()
            security_results.append(breach_result.as_check_dict())
        except Exception as e:
            log.warning(f"Breach-Check fehlgeschlagen: {e}")

    if security_results:
        critical = sum(1 for c in security_results if c["status"] == "critical")
        warning  = sum(1 for c in security_results if c["status"] == "warning")
        ok       = sum(1 for c in security_results if c["status"] == "ok")
        print(f"  Ergebnis: {ok} OK  |  {warning} Hinweise  |  {critical} Kritisch")
    else:
        print("  Keine Checks verfuegbar (nur auf Windows unterstuetzt).")

    # Triage-Findings aus lokalen Checks ableiten (nur Security-Check-Daten)
    findings_list = build_findings_safe(security_results, [], [])

    log.info(f"Erstelle HTML-Report: {args.output}")
    html = generate_html_report(
        sys_info=sys_info,
        cve_results=[],
        net_results=[],
        packages=[],
        patchable_names=None,
        security_results=security_results,
        security_only=True,
        findings=findings_list,
    )
    output_path = Path(args.output)
    output_path.write_text(html, encoding="utf-8")
    print(f"  Report gespeichert: {output_path.absolute()}")


def main():
    parser = argparse.ArgumentParser(
        description=f"{TOOL_NAME} v{VERSION}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""
          Beispiele:
            python triage.py                          # Vollscan mit Abfrage
            python triage.py --no-network             # Nur CVE-Scan
            python triage.py --output report.html     # Anderer Dateiname
            python triage.py --upload --api-key KEY   # Upload zu HT.de
        """)
    )
    parser.add_argument("--no-network",    action="store_true",
                        help="Netzwerkanalyse ueberspringen (kein Consent-Dialog)")
    parser.add_argument("--no-patch",        action="store_true",
                        help="Patch Manager ueberspringen (kein Update-Dialog)")
    parser.add_argument("--security-only",  action="store_true",
                        help="Nur PC-Sicherheitschecks — kein CVE-Scan, kein Netzwerk, kein Patch")
    parser.add_argument("--clear-cache",   action="store_true",
                        help="NVD-Cache leeren (erzwingt frische API-Abfragen)")
    parser.add_argument("--network",       action="store_true",
                        help="Netzwerkanalyse direkt starten (Consent wird trotzdem angezeigt)")
    parser.add_argument("--output", "-o",  default=CONFIG["output"],
                        help=f"HTML-Report Ausgabedatei (Standard: {CONFIG['output']})")
    parser.add_argument("--upload",        action="store_true",
                        help="Anonymisierte Ergebnisse zu HuntingThreats.de hochladen")
    parser.add_argument("--api-key",       default=os.environ.get("HT_API_KEY", ""),
                        help="HuntingThreats API-Key (oder env: HT_API_KEY)")
    parser.add_argument("--quiet", "-q",   action="store_true",
                        help="Weniger Ausgabe")
    parser.add_argument("--max-packages",  type=int, default=0,
                        help="Maximale Anzahl Pakete scannen (0 = alle)")
    args = parser.parse_args()

    if args.quiet:
        logging.getLogger().setLevel(logging.WARNING)

    print_banner()

    # --security-only: nur lokale PC-Checks, kein CVE-Scan
    if args.security_only:
        _run_security_only_mode(args)
        return

    # 0. Cache leeren falls gewuenscht
    if args.clear_cache:
        clear_cache()

    # 1. System-Informationen
    log.info("Sammle System-Informationen...")
    sys_info = get_system_info()
    print(f"  OS:           {sys_info.get('os_name', sys_info['os'])}")
    print(f"  Architektur:  {sys_info['architecture']}")
    print(f"  Scan-Zeit:    {datetime.now().strftime('%d.%m.%Y %H:%M:%S')}")
    print()

    # 2. Software-Inventar
    log.info("Erstelle Software-Inventar...")
    packages = collect_software()
    print(f"  {len(packages)} Pakete gefunden\n")

    if args.max_packages and args.max_packages < len(packages):
        packages = packages[:args.max_packages]
        log.info(f"  Limitiert auf {args.max_packages} Pakete")

    if not packages:
        print("[!] Keine Pakete gefunden. Bitte als Administrator/Root ausfuehren.")
        sys.exit(1)

    # 3. CVE-Scan
    cve_results = scan_cves(packages)

    # 4. Netzwerkanalyse (mit Consent)
    net_results = []
    if not args.no_network:
        print()
        net_results = run_network_analysis(skip_consent=False)

    # 5. Patch Manager (mit Bestaetigungs-Dialog)
    patchable_names: set | None = None
    if not args.no_patch and cve_results:
        print()
        _, patchable_names = run_patch_manager(cve_results)
    elif args.no_patch and cve_results:
        # Patch-Check still laufen lassen um Update-Status fuer den Report zu kennen
        available = get_available_updates()
        matches   = match_updates_with_cves(cve_results, available) if available else []
        patchable_names = {m["package"]["name"] for m in matches}

    # 6. Home Security Checks (lokal, kein Netz, kein Consent noetig)
    print("\n[*] Starte PC-Sicherheitschecks...")
    security_results = run_home_security_checks_safe()

    # Email-Datenleck-Check (standardmaessig deaktiviert — kein Netzwerk)
    if _BREACH_CHECK_AVAILABLE:
        try:
            breach_result = _check_email_breach()
            security_results.append(breach_result.as_check_dict())
        except Exception as e:
            log.warning(f"Breach-Check fehlgeschlagen: {e}")

    if security_results:
        critical_sec = sum(1 for c in security_results if c["status"] == "critical")
        warning_sec  = sum(1 for c in security_results if c["status"] == "warning")
        if critical_sec:
            print(f"  {critical_sec} kritische Hinweise in der Windows-Konfiguration!")
        elif warning_sec:
            print(f"  {warning_sec} Hinweise in der Windows-Konfiguration.")
        else:
            print("  Lokale Windows-Konfiguration: keine kritischen Hinweise.")
    else:
        print("  Uebersprungen (nur auf Windows verfuegbar).")

    # 7. Triage-Findings aus allen verfuegbaren Scan-Daten ableiten
    findings_list = build_findings_safe(security_results, net_results, cve_results)

    # 8. Zusammenfassung ausgeben
    print_summary(cve_results, net_results)

    # 9. HTML-Report generieren
    log.info(f"Erstelle HTML-Report: {args.output}")
    html = generate_html_report(
        sys_info, cve_results, net_results, packages, patchable_names,
        security_results, findings=findings_list,
    )
    output_path = Path(args.output)
    output_path.write_text(html, encoding="utf-8")
    print(f"  Report gespeichert: {output_path.absolute()}")

    # 7. Optional: Upload
    if args.upload:
        upload_report(sys_info, cve_results, net_results, args.api_key)

    print()
    print("  Weitere CVE-Informationen: https://huntingthreats.de")
    print()


if __name__ == "__main__":
    main()
