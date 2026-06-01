#!/usr/bin/env python3
"""
HuntingThreats Security Triage — Home Security Checks
======================================================
Lokale Windows-Sicherheitsprüfungen ohne externe API-Calls.

Jeder Check gibt immer das gleiche Format zurück:
    {
        "id":             str,   # eindeutiger Bezeichner
        "title":          str,   # Anzeigename für den Nutzer
        "status":         str,   # "ok" | "warning" | "critical" | "unknown"
        "summary":        str,   # ein Satz für Privatnutzer
        "details":        list,  # technische Details (eingeklappter Bereich)
        "recommendation": str,   # was der Nutzer tun soll
    }

Verwendung:
    from security_checks import run_home_security_checks
    results = run_home_security_checks()
"""

import json
import os
import platform
import subprocess
from datetime import datetime, timezone
from pathlib import Path

# ═══════════════════════════════════════════════════════════
# INTERNE HILFSFUNKTIONEN
# ═══════════════════════════════════════════════════════════

def _is_windows() -> bool:
    return platform.system() == "Windows"


def _run_powershell(command: str, timeout: int = 20) -> tuple[str, bool]:
    """Führt einen read-only PowerShell-Befehl aus.

    PowerShell-Befehle in diesem Modul sind ausschließlich lesend.
    Keine Systemänderungen ohne ausdrückliche Nutzerbestätigung.

    Returns:
        (stdout.strip(), success)
    """
    if not _is_windows():
        return "", False
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
        return result.stdout.strip(), result.returncode == 0
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return "", False


def _read_registry(hive, path: str, name: str):
    """Liest einen einzelnen Registry-Wert. Gibt None bei Fehler zurück."""
    if not _is_windows():
        return None
    try:
        import winreg
        with winreg.OpenKey(hive, path) as key:
            value, _ = winreg.QueryValueEx(key, name)
            return value
    except Exception:
        return None


def _make_check(
    id: str,
    title: str,
    status: str,
    summary: str,
    details: list,
    recommendation: str,
) -> dict:
    """Erstellt ein standardisiertes Check-Ergebnis."""
    return {
        "id":             id,
        "title":          title,
        "status":         status,   # ok | warning | critical | unknown
        "summary":        summary,
        "details":        details,
        "recommendation": recommendation,
    }


def _unknown(id: str, title: str, reason: str = "Nicht auslesbar.") -> dict:
    """Shortcut für unbekannten Status (fehlende Rechte, nicht Windows, etc.)."""
    return _make_check(
        id=id,
        title=title,
        status="unknown",
        summary=reason,
        details=[],
        recommendation="Bitte manuell prüfen oder als Administrator starten.",
    )


# ═══════════════════════════════════════════════════════════
# CHECK 1: WINDOWS UPDATE STATUS
# ═══════════════════════════════════════════════════════════

def check_windows_update_status() -> dict:
    """Prüft wann zuletzt ein Windows-Update installiert wurde.

    Bewertung:
        ok       → ≤ 14 Tage
        warning  → 15–30 Tage
        critical → > 30 Tage
        unknown  → nicht auslesbar
    """
    ID    = "windows_update"
    TITLE = "Windows Update"

    if not _is_windows():
        return _unknown(ID, TITLE, "Nur auf Windows verfügbar.")

    out, ok = _run_powershell(
        "try { "
        "$latest = Get-HotFix | Sort-Object InstalledOn -Descending | "
        "Select-Object -First 1; "
        "$latest.InstalledOn.ToString('yyyy-MM-dd') "
        "} catch { '' }"
    )

    if not ok or not out.strip():
        return _unknown(ID, TITLE, "Windows-Update-Verlauf konnte nicht ausgelesen werden.")

    date_str = out.strip()
    try:
        last_dt  = datetime.strptime(date_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        days_ago = (datetime.now(timezone.utc) - last_dt).days
    except ValueError:
        return _unknown(ID, TITLE, f"Unbekanntes Datumsformat: {date_str}")

    details = [
        f"Letztes Update installiert am: {date_str}",
        f"Vor {days_ago} Tagen",
    ]

    if days_ago <= 14:
        return _make_check(
            id=ID, title=TITLE, status="ok",
            summary=f"Windows ist aktuell — letztes Update vor {days_ago} Tagen.",
            details=details,
            recommendation="Keine Aktion erforderlich.",
        )
    if days_ago <= 30:
        return _make_check(
            id=ID, title=TITLE, status="warning",
            summary=f"Letztes Update vor {days_ago} Tagen — Update empfohlen.",
            details=details,
            recommendation=(
                "Öffne Windows Update: Start → Einstellungen → "
                "Windows Update → Nach Updates suchen."
            ),
        )
    return _make_check(
        id=ID, title=TITLE, status="critical",
        summary=f"Letztes Update vor {days_ago} Tagen — dringend updaten!",
        details=details,
        recommendation=(
            "Öffne sofort Windows Update: Start → Einstellungen → "
            "Windows Update → Updates installieren."
        ),
    )


# ═══════════════════════════════════════════════════════════
# CHECK 2: ANTIVIRUS STATUS
# ═══════════════════════════════════════════════════════════

def check_antivirus_status() -> dict:
    """Prüft ob ein Virenschutz aktiv und aktuell ist.

    Prüfreihenfolge:
        1. SecurityCenter2 (alle AV-Produkte)
        2. Windows Defender direkt (Get-MpComputerStatus)

    Bewertung:
        ok       → AV aktiv, Echtzeitschutz an, Signatur aktuell
        warning  → Signatur älter als 7 Tage oder Echtzeitschutz aus
        critical → Kein AV gefunden oder komplett deaktiviert
        unknown  → nicht auslesbar
    """
    ID    = "antivirus"
    TITLE = "Virenschutz"

    if not _is_windows():
        return _unknown(ID, TITLE, "Nur auf Windows verfügbar.")

    # Versuch 1: SecurityCenter2
    sc_out, sc_ok = _run_powershell(
        "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct "
        "| Select-Object displayName, productState | ConvertTo-Json -Compress"
    )

    if sc_ok and sc_out:
        try:
            data = json.loads(sc_out)
            if isinstance(data, dict):
                data = [data]
            active = [
                av["displayName"]
                for av in data
                if isinstance(av.get("productState"), int)
                and ((av["productState"] >> 12) & 0xF) in (1, 2, 3)
            ]
            if active:
                return _make_check(
                    id=ID, title=TITLE, status="ok",
                    summary=f"Virenschutz aktiv: {', '.join(active)}",
                    details=[f"Aktiv: {n}" for n in active],
                    recommendation="Keine Aktion erforderlich.",
                )
        except (json.JSONDecodeError, KeyError, TypeError):
            pass

    # Versuch 2: Windows Defender direkt
    return _check_defender_fallback(ID, TITLE)


def _check_defender_fallback(id: str, title: str) -> dict:
    """Fallback: Windows Defender Status via Get-MpComputerStatus."""
    out, ok = _run_powershell(
        "try { $s = Get-MpComputerStatus; "
        "Write-Output ($s.AntivirusEnabled.ToString() + '|' + "
        "$s.RealTimeProtectionEnabled.ToString() + '|' + "
        "$s.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd')) "
        "} catch { 'error' }"
    )

    if not ok or not out or out == "error":
        return _unknown(id, title, "Virenschutz-Status konnte nicht ausgelesen werden.")

    parts = out.split("|")
    if len(parts) != 3:
        return _unknown(id, title)

    av_enabled  = parts[0].strip().lower() == "true"
    rtp_enabled = parts[1].strip().lower() == "true"
    sig_date    = parts[2].strip()

    details = [
        f"Windows Defender aktiv: {'Ja' if av_enabled else 'Nein'}",
        f"Echtzeitschutz: {'Aktiv' if rtp_enabled else 'Deaktiviert'}",
        f"Signaturen zuletzt aktualisiert: {sig_date}",
    ]

    if not av_enabled:
        return _make_check(
            id=id, title=title, status="critical",
            summary="Windows Defender ist deaktiviert!",
            details=details,
            recommendation=(
                "Aktiviere Windows Defender: Start → Einstellungen → "
                "Windows-Sicherheit → Viren- & Bedrohungsschutz."
            ),
        )

    if not rtp_enabled:
        return _make_check(
            id=id, title=title, status="warning",
            summary="Echtzeitschutz ist deaktiviert.",
            details=details,
            recommendation=(
                "Aktiviere den Echtzeitschutz in der Windows-Sicherheit."
            ),
        )

    # Signatur-Alter prüfen
    sig_old = False
    try:
        sig_dt  = datetime.strptime(sig_date, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        sig_old = (datetime.now(timezone.utc) - sig_dt).days > 7
    except ValueError:
        pass

    if sig_old:
        return _make_check(
            id=id, title=title, status="warning",
            summary="Virenschutz aktiv, aber Signaturen möglicherweise veraltet.",
            details=details,
            recommendation="Aktualisiere die Virenschutz-Signaturen manuell.",
        )

    return _make_check(
        id=id, title=title, status="ok",
        summary="Windows Defender ist aktiv und aktuell.",
        details=details,
        recommendation="Keine Aktion erforderlich.",
    )


# ═══════════════════════════════════════════════════════════
# CHECK 3: SMBv1 / RDP
# ═══════════════════════════════════════════════════════════

def check_smb_rdp_status() -> dict:
    """Prüft ob SMBv1 (bekannte Schwachstelle) oder RDP (Remotezugriff) aktiv ist.

    Bewertung:
        ok       → SMBv1 aus, RDP aus
        warning  → RDP aktiv (aber SMBv1 aus)
        critical → SMBv1 aktiv
        unknown  → nicht auslesbar
    """
    ID    = "smb_rdp"
    TITLE = "Gefährliche Windows-Freigaben"

    if not _is_windows():
        return _unknown(ID, TITLE, "Nur auf Windows verfügbar.")

    import winreg

    issues   = []
    details  = []
    status   = "ok"

    # ── SMBv1 prüfen ──────────────────────────────────────
    smb1_out, smb1_ok = _run_powershell(
        "try { "
        "(Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol).State "
        "} catch { 'unknown' }"
    )

    if smb1_ok and smb1_out.lower() not in ("", "unknown"):
        smb1_active = smb1_out.strip().lower() == "enabled"
        details.append(
            f"SMBv1: {'Aktiv — unsicher!' if smb1_active else 'Deaktiviert — sicher'}"
        )
        if smb1_active:
            issues.append("SMBv1 aktiv (WannaCry / EternalBlue-Schwachstelle)")
            status = "critical"
    else:
        # Registry-Fallback
        smb1_val = _read_registry(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
            "SMB1",
        )
        if smb1_val is not None:
            smb1_active = bool(smb1_val)
            details.append(
                f"SMBv1 (Registry): {'Aktiv' if smb1_active else 'Deaktiviert'}"
            )
            if smb1_active:
                issues.append("SMBv1 aktiv")
                status = "critical"
        else:
            details.append("SMBv1: Status unbekannt")

    # ── RDP prüfen ────────────────────────────────────────
    rdp_val = _read_registry(
        winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Terminal Server",
        "fDenyTSConnections",
    )

    if rdp_val is not None:
        # fDenyTSConnections: 0 = RDP aktiv, 1 = RDP deaktiviert
        rdp_active = rdp_val == 0
        details.append(
            f"Remote Desktop (RDP): {'Aktiv' if rdp_active else 'Deaktiviert'}"
        )
        if rdp_active:
            issues.append("Remote Desktop (RDP) ist aktiv")
            if status == "ok":
                status = "warning"
    else:
        details.append("RDP: Status unbekannt")

    if not issues:
        return _make_check(
            id=ID, title=TITLE, status="ok",
            summary="SMBv1 deaktiviert, RDP deaktiviert — alles in Ordnung.",
            details=details,
            recommendation="Keine Aktion erforderlich.",
        )

    summary = " | ".join(issues)
    if "SMBv1" in summary:
        rec = (
            "Deaktiviere SMBv1 mit PowerShell (als Administrator): "
            "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol"
        )
    else:
        rec = (
            "Falls du RDP nicht benötigst: Start → Einstellungen → "
            "System → Remotedesktop → Deaktivieren."
        )

    return _make_check(
        id=ID, title=TITLE, status=status,
        summary=summary, details=details, recommendation=rec,
    )


# ═══════════════════════════════════════════════════════════
# CHECK 4: HOSTS-DATEI
# ═══════════════════════════════════════════════════════════

_HOSTS_PATH = Path(r"C:\Windows\System32\drivers\etc\hosts")

# Standard-Loopback-Einträge die auf jedem Windows/Linux-System vorkommen.
# Diese werden beim Parsen übersprungen — sie sind kein Hinweis auf Manipulation.
_LOOPBACK_IPS     = frozenset(["127.0.0.1", "::1"])
_LOOPBACK_DOMAINS = frozenset(["localhost", "localhost.localdomain"])

# Domains die in der Hosts-Datei nichts zu suchen haben.
# Einträge für diese Domains können auf DNS-Hijacking hinweisen.
_SUSPICIOUS_DOMAINS = frozenset([
    "microsoft.com", "windowsupdate.com", "update.microsoft.com",
    "google.com", "google.de",
    "paypal.com", "paypal.de",
    "amazon.com", "amazon.de",
    "bankofamerica", "sparkasse", "dkb.de", "ing.de", "commerzbank",
    "kaspersky", "norton", "avast", "malwarebytes", "bitdefender",
    "virustotal.com", "nvd.nist.gov",
])


def _is_suspicious_domain(domain: str) -> bool:
    domain_lower = domain.lower()
    return any(s in domain_lower for s in _SUSPICIOUS_DOMAINS)


def check_hosts_file(hosts_path: Path | None = None) -> dict:
    """Prüft die Hosts-Datei auf verdächtige DNS-Hijacking-Einträge.

    Bewertung:
        ok       → nur Standard-Kommentare / leer
        warning  → benutzerdefinierte Einträge vorhanden (aber nicht verdächtig)
        critical → bekannte Sicherheits- oder Banking-Domains umgeleitet
        unknown  → keine Leseberechtigung
    """
    ID    = "hosts_file"
    TITLE = "Hosts-Datei"

    path = hosts_path or _HOSTS_PATH

    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except PermissionError:
        return _unknown(ID, TITLE, "Keine Leseberechtigung für die Hosts-Datei.")
    except FileNotFoundError:
        return _unknown(ID, TITLE, "Hosts-Datei nicht gefunden.")
    except OSError as e:
        return _unknown(ID, TITLE, f"Hosts-Datei konnte nicht gelesen werden: {e}")

    suspicious_entries = []
    custom_entries     = []

    for line in content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        parts = stripped.split()
        if len(parts) < 2:
            continue

        ip      = parts[0]
        domains = parts[1:]

        for domain in domains:
            # Standard-Loopback-Einträge (127.0.0.1/::1 localhost) überspringen —
            # sie kommen auf jedem Windows-PC vor und sind kein Hinweis auf Manipulation.
            if ip in _LOOPBACK_IPS and domain.lower() in _LOOPBACK_DOMAINS:
                continue
            if _is_suspicious_domain(domain):
                suspicious_entries.append(f"{ip}  →  {domain}")
            else:
                custom_entries.append(f"{ip}  →  {domain}")

    if suspicious_entries:
        return _make_check(
            id=ID, title=TITLE, status="critical",
            summary=f"{len(suspicious_entries)} verdächtige Hosts-Einträge gefunden!",
            details=suspicious_entries + custom_entries[:5],
            recommendation=(
                "Öffne die Hosts-Datei mit einem Texteditor (als Administrator) "
                "und entferne die verdächtigen Einträge. "
                "Pfad: C:\\Windows\\System32\\drivers\\etc\\hosts"
            ),
        )

    if custom_entries:
        return _make_check(
            id=ID, title=TITLE, status="warning",
            summary=f"{len(custom_entries)} benutzerdefinierte Einträge gefunden.",
            details=custom_entries[:10],
            recommendation=(
                "Prüfe ob diese Einträge von dir oder einer Software gesetzt wurden."
            ),
        )

    return _make_check(
        id=ID, title=TITLE, status="ok",
        summary="Hosts-Datei enthält keine verdächtigen Einträge.",
        details=[],
        recommendation="Keine Aktion erforderlich.",
    )


# ═══════════════════════════════════════════════════════════
# CHECK 5: AUTOSTART-SCANNER
# ═══════════════════════════════════════════════════════════

# Bekannte Hersteller / Programme die legitim im Autostart erscheinen.
# Einträge die keinem Muster entsprechen werden als "unbekannt" markiert —
# NICHT als Malware. Der Nutzer prüft selbst.
_KNOWN_AUTOSTART_VENDORS: frozenset[str] = frozenset([
    # Microsoft / Windows
    "microsoft", "windows", "onedrive", "teams", "office", "msoobe",
    "security health", "securityhealth", "ctfmon", "sihost", "taskhostw",
    # Browser
    "chrome", "google", "firefox", "mozilla", "edge", "opera", "brave",
    # Kommunikation
    "discord", "zoom", "slack", "skype", "telegram", "signal", "whatsapp",
    # Gaming / Plattformen
    "steam", "epic", "gog", "origin", "ea app", "battle.net", "ubisoft",
    # Grafik / Treiber
    "nvidia", "geforce", "amd", "radeon", "intel", "realtek", "display",
    # Peripherie
    "logitech", "corsair", "razer", "steelseries", "asus", "dell", "hp",
    "lenovo", "acer", "brother", "epson", "canon", "synology",
    # Sicherheit / AV
    "avast", "avg", "kaspersky", "bitdefender", "malwarebytes", "norton",
    "mcafee", "eset", "sophos", "defender", "windows security",
    # Cloud / Backup
    "dropbox", "box", "icloud", "googledrive", "onedrive", "backblaze",
    # Entwicklung
    "docker", "git", "python", "java", "node", "nvm",
    # Medien / Sonstiges
    "spotify", "vlc", "adobe", "acrobat", "itunes", "apple",
    "greenshot", "everything", "keypirinha",
])


def _clean_autostart_path(raw: str) -> str:
    """Entfernt Anführungszeichen/Whitespace und expandiert Umgebungsvariablen.

    Registry-Pfade wie ``%windir%\\system32\\foo.exe`` werden zu
    ``C:\\Windows\\system32\\foo.exe`` aufgelöst, damit der Keyword-Abgleich
    gegen bekannte Hersteller korrekt greift.
    """
    cleaned = raw.strip().strip('"').strip("'").strip()
    return os.path.expandvars(cleaned)


def _is_known_autostart(entry: dict) -> bool:
    """Prüft ob ein Autostart-Eintrag einem bekannten Hersteller/Programm entspricht."""
    name_lower = entry.get("name", "").lower()
    path_lower = _clean_autostart_path(entry.get("path", "")).lower()
    return any(
        vendor in name_lower or vendor in path_lower
        for vendor in _KNOWN_AUTOSTART_VENDORS
    )


def _collect_autostart_registry() -> list[dict]:
    """Liest Autostart-Einträge aus den Registry Run-Keys."""
    if not _is_windows():
        return []

    entries = []
    try:
        import winreg
        run_keys = [
            (winreg.HKEY_CURRENT_USER,
             r"Software\Microsoft\Windows\CurrentVersion\Run",
             "HKCU"),
            (winreg.HKEY_LOCAL_MACHINE,
             r"Software\Microsoft\Windows\CurrentVersion\Run",
             "HKLM"),
            (winreg.HKEY_LOCAL_MACHINE,
             r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
             "HKLM (32-bit)"),
        ]
        for hive, path, label in run_keys:
            try:
                with winreg.OpenKey(hive, path) as key:
                    i = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(key, i)
                            if name:  # leere Namen überspringen
                                entries.append({
                                    "name":   name,
                                    "path":   str(value),
                                    "source": f"Registry {label}",
                                })
                            i += 1
                        except OSError:
                            break
            except OSError:
                pass  # Key nicht vorhanden — normal
    except ImportError:
        pass

    return entries


def _collect_autostart_folders() -> list[dict]:
    """Liest Autostart-Einträge aus den Startup-Ordnern."""
    entries = []
    startup_dirs = [
        Path(os.environ.get("APPDATA", ""))
        / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
        Path("C:/ProgramData/Microsoft/Windows/Start Menu/Programs/Startup"),
    ]

    for folder in startup_dirs:
        try:
            if not folder.exists():
                continue
            for item in folder.iterdir():
                # desktop.ini und versteckte Systemdateien ignorieren
                if item.name.lower() == "desktop.ini":
                    continue
                if item.suffix.lower() in (".lnk", ".exe", ".bat", ".cmd",
                                            ".vbs", ".ps1", ".pif"):
                    entries.append({
                        "name":   item.stem,
                        "path":   str(item),
                        "source": "Startup-Ordner",
                    })
        except (PermissionError, OSError):
            pass

    return entries


def check_autostart_entries() -> dict:
    """Listet Autostart-Programme und markiert unbekannte Einträge.

    Prüft:
      - Registry HKCU/HKLM Run-Keys
      - Startup-Ordner (Benutzer + Alle Benutzer)

    Bewertung:
        ok      → alle Einträge bekannten Herstellern zugeordnet
        warning → mindestens ein unbekannter Eintrag gefunden
        unknown → Registry nicht auslesbar (kein Windows / Rechtefehler)

    WICHTIG: "Unbekannt" bedeutet nicht "Malware" — nur "bitte prüfen".
    """
    ID    = "autostart"
    TITLE = "Autostart-Programme"

    if not _is_windows():
        return _unknown(ID, TITLE, "Nur auf Windows verfügbar.")

    try:
        entries = _collect_autostart_registry() + _collect_autostart_folders()
    except Exception as e:
        return _unknown(ID, TITLE, f"Autostart-Einträge konnten nicht ausgelesen werden: {e}")

    if not entries:
        return _make_check(
            id=ID, title=TITLE, status="ok",
            summary="Keine Autostart-Einträge gefunden.",
            details=[],
            recommendation="Keine Aktion erforderlich.",
        )

    unknown = [e for e in entries if not _is_known_autostart(e)]
    known   = [e for e in entries if     _is_known_autostart(e)]

    # Details: unbekannte zuerst, dann bekannte (max. 30 insgesamt)
    detail_lines = (
        [f"⚠ {e['name']}  |  {_clean_autostart_path(e['path'])}  [{e['source']}]"
         for e in unknown]
        + [f"✓ {e['name']}  [{e['source']}]" for e in known]
    )[:30]

    if unknown:
        return _make_check(
            id=ID, title=TITLE, status="warning",
            summary=(
                f"{len(unknown)} unbekannte Autostart-Einträge gefunden "
                f"({len(entries)} gesamt)."
            ),
            details=detail_lines,
            recommendation=(
                "Prüfe ob alle markierten Programme bekannt und gewünscht sind. "
                "Unbekannte Einträge können über msconfig.exe oder den "
                "Task-Manager (Autostart-Tab) deaktiviert werden."
            ),
        )

    return _make_check(
        id=ID, title=TITLE, status="ok",
        summary=f"{len(entries)} Autostart-Programme — alle bekannt.",
        details=detail_lines[:15],
        recommendation="Keine Aktion erforderlich.",
    )


# ═══════════════════════════════════════════════════════════
# CHECK 6: BROWSER-EXTENSIONS
# ═══════════════════════════════════════════════════════════

def _read_json_safe(path: Path) -> dict | None:
    """Liest eine JSON-Datei. Gibt None bei Fehler zurück."""
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return None


def _collect_chromium_extensions(profile_base: Path, browser_name: str) -> list[dict]:
    """Liest installierte Erweiterungen aus einem Chromium-basierten Browser.

    Pfad-Schema:
        <profile_base>/<Profile>/Extensions/<ext_id>/<version>/manifest.json
    """
    found: list[dict] = []
    seen_ids: set[str] = set()

    if not profile_base.exists():
        return found

    try:
        for item in profile_base.iterdir():
            if not item.is_dir():
                continue
            if item.name not in ("Default",) and not item.name.startswith("Profile"):
                continue
            ext_root = item / "Extensions"
            if not ext_root.exists():
                continue
            for ext_id_dir in ext_root.iterdir():
                if not ext_id_dir.is_dir() or ext_id_dir.name in seen_ids:
                    continue
                # neueste Versions-Unterordner wählen
                version_dirs = [v for v in ext_id_dir.iterdir() if v.is_dir()]
                if not version_dirs:
                    continue
                latest = max(version_dirs, key=lambda v: v.name)
                manifest = _read_json_safe(latest / "manifest.json")
                if not manifest:
                    continue
                name = manifest.get("name", ext_id_dir.name)
                if name.startswith("__MSG_"):
                    name = ext_id_dir.name   # Lokalisierungs-Platzhalter überspringen
                seen_ids.add(ext_id_dir.name)
                found.append({
                    "name":    str(name)[:80],
                    "id":      ext_id_dir.name,
                    "browser": browser_name,
                })
    except (PermissionError, OSError):
        pass

    return found


def _collect_firefox_extensions(profiles_base: Path) -> list[dict]:
    """Liest installierte Erweiterungen aus Firefox-Profilen (extensions.json)."""
    found: list[dict] = []
    seen_ids: set[str] = set()

    if not profiles_base.exists():
        return found

    try:
        for profile_dir in profiles_base.iterdir():
            if not profile_dir.is_dir():
                continue
            data = _read_json_safe(profile_dir / "extensions.json")
            if not data:
                continue
            for addon in data.get("addons", []):
                if addon.get("type") != "extension":
                    continue
                ext_id = addon.get("id", "")
                if ext_id in seen_ids:
                    continue
                name = (addon.get("defaultLocale", {}).get("name")
                        or addon.get("name")
                        or ext_id)
                seen_ids.add(ext_id)
                found.append({
                    "name":    str(name)[:80],
                    "id":      ext_id,
                    "browser": "Firefox",
                })
    except (PermissionError, OSError):
        pass

    return found


def _get_browser_dirs() -> dict[str, Path]:
    """Gibt die Standard-Profilpfade aller unterstützten Browser zurück.

    Als separate Funktion damit Tests sie einfach mocken können.
    """
    local   = Path(os.environ.get("LOCALAPPDATA", ""))
    roaming = Path(os.environ.get("APPDATA", ""))
    return {
        "Chrome":  local   / "Google"           / "Chrome"         / "User Data",
        "Edge":    local   / "Microsoft"         / "Edge"           / "User Data",
        "Brave":   local   / "BraveSoftware"     / "Brave-Browser"  / "User Data",
        "Firefox": roaming / "Mozilla"           / "Firefox"        / "Profiles",
    }


def check_browser_extensions(
    browser_dirs: dict[str, Path] | None = None,
) -> dict:
    """Inventarisiert installierte Browser-Erweiterungen.

    Phase 1 — nur auflisten, keine Reputationsbewertung.
    Unbekannte Erweiterungen werden NICHT als Malware markiert.

    Unterstützte Browser: Chrome, Edge, Brave, Firefox

    Bewertung:
        ok      → keine Erweiterungen gefunden
        warning → Erweiterungen gefunden (bitte prüfen)
        unknown → Profile nicht auslesbar

    Args:
        browser_dirs: optionale Pfad-Überschreibung (primär für Tests).
    """
    ID    = "browser_extensions"
    TITLE = "Browser-Erweiterungen"

    dirs = browser_dirs or _get_browser_dirs()
    extensions: list[dict] = []
    any_browser_found = False

    for browser_name, base_path in dirs.items():
        try:
            if browser_name == "Firefox":
                exts = _collect_firefox_extensions(base_path)
            else:
                exts = _collect_chromium_extensions(base_path, browser_name)

            if base_path.exists():
                any_browser_found = True

            extensions.extend(exts)
        except Exception:
            pass   # Einzelner Browser darf den Check nicht abbrechen

    if not any_browser_found and not extensions:
        return _unknown(
            ID, TITLE,
            "Keine Browser-Profile gefunden oder nicht auslesbar."
        )

    if not extensions:
        return _make_check(
            id=ID, title=TITLE, status="ok",
            summary="Keine installierten Browser-Erweiterungen gefunden.",
            details=[],
            recommendation="Keine Aktion erforderlich.",
        )

    # Details: sortiert nach Browser, max. 30 Einträge
    detail_lines = [
        f"{e['browser']}: {e['name']}  [{e['id'][:30]}]"
        for e in sorted(extensions, key=lambda x: x["browser"])
    ][:30]

    total = len(extensions)
    browser_names = sorted({e["browser"] for e in extensions})

    return _make_check(
        id=ID, title=TITLE, status="warning",
        summary=(
            f"{total} Browser-Erweiterung{'en' if total != 1 else ''} gefunden "
            f"({', '.join(browser_names)})."
        ),
        details=detail_lines,
        recommendation=(
            "Browser-Erweiterungen können weitreichende Berechtigungen haben. "
            "Bitte prüfe unbekannte oder nicht mehr genutzte Erweiterungen "
            "direkt im Browser unter Erweiterungen / Add-ons verwalten."
        ),
    )


# ═══════════════════════════════════════════════════════════
# CHECK 7: SCHEDULED TASKS
# ═══════════════════════════════════════════════════════════

# Interpreter-Executables die in Nicht-Standard-Tasks als prüfwürdig gelten.
# Wichtig: nur in Kombination mit nicht-Microsoft-Pfad bewerten.
_SUSPICIOUS_TASK_EXECUTABLES = frozenset({
    "powershell.exe", "cmd.exe", "wscript.exe", "mshta.exe",
    "cscript.exe", "rundll32.exe", "regsvr32.exe",
})

# Pfadsegmente die auf nutzerschreibbare Verzeichnisse hinweisen.
_USER_PATH_SEGMENTS = (
    "\\appdata\\", "\\temp\\", "\\downloads\\", "\\desktop\\",
)

# Execute-Pfade die als sicher gelten: Vendor-Software aus Program Files.
# Ein fehlender Author-Eintrag ist bei diesen Pfaden normales Vendor-Verhalten
# und kein Hinweis auf Manipulation (S2-FP: Adobe, NVIDIA etc.).
_SAFE_EXECUTE_PATHS = (
    "\\program files\\",
    "\\program files (x86)\\",
)

# PowerShell-Befehl: alle Tasks lesen, Kernfelder selektieren, als JSON ausgeben.
# @() erzwingt Array auch bei einzelnem Ergebnis.
_PS_GET_TASKS = (
    "try { "
    "$t = @(Get-ScheduledTask | Select-Object TaskName, TaskPath, "
    "@{N='State';E={[string]$_.State}}, "
    "@{N='Author';E={[string]$_.Principal.UserId}}, "
    "@{N='Execute';E={if($_.Actions -and $_.Actions[0].Execute)"
    "{[string]$_.Actions[0].Execute}else{''}}}, "
    "@{N='Arguments';E={if($_.Actions -and $_.Actions[0].Arguments)"
    "{[string]$_.Actions[0].Arguments}else{''}}}); "
    "$t | ConvertTo-Json -Compress "
    "} catch { '[]' }"
)


def _parse_scheduled_tasks(json_str: str) -> list[dict]:
    """Parst JSON-Ausgabe von Get-ScheduledTask in eine Liste von Task-Dicts.

    Behandelt: leerer String, Array, Einzel-Objekt (PS gibt {} bei 1 Task).
    Fehlende Felder werden mit Leerstring aufgefüllt.
    """
    if not json_str or not json_str.strip():
        return []
    try:
        data = json.loads(json_str)
    except (ValueError, json.JSONDecodeError):
        return []
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return []

    tasks = []
    for item in data:
        if not isinstance(item, dict):
            continue
        tasks.append({
            "TaskName":  str(item.get("TaskName")  or ""),
            "TaskPath":  str(item.get("TaskPath")   or ""),
            "State":     str(item.get("State")      or ""),
            "Author":    str(item.get("Author")     or ""),
            "Execute":   str(item.get("Execute")    or ""),
            "Arguments": str(item.get("Arguments")  or ""),
        })
    return tasks


def _is_standard_task(task: dict) -> bool:
    """True für Microsoft/Windows-Standardtasks (TaskPath-basiert)."""
    path = task.get("TaskPath", "").lower()
    return path.startswith("\\microsoft\\") or path.startswith("\\windows\\")


def _task_exe_name(task: dict) -> str:
    """Basename (lowercase) des Execute-Feldes."""
    exe = task.get("Execute", "")
    return os.path.basename(exe).lower() if exe else ""


def _is_suspicious_task(task: dict) -> bool:
    """True wenn der Task prüfwürdige Merkmale hat.

    Kriterien (OR-Verknüpfung):
      1. Execute enthält nutzerschreibbare Pfadsegmente (immer, egal ob Microsoft-Task)
      2. Nicht-Standard-Task + Execute nutzt verdächtigen Interpreter
      3. Nicht-Standard-Task + kein Author + Execute NICHT in Program Files

    WICHTIG: Microsoft/Windows-Standardtasks werden bei Punkt 2+3 ausgenommen.
    Vendor-Software aus Program Files / Program Files (x86) wird bei Punkt 3 ausgenommen
    — fehlender Author ist bei diesen Pfaden normales Verhalten (S2-FP).
    Keine Malware-Claims — nur prüfwürdig.
    """
    execute_lower = task.get("Execute", "").lower().strip('"')
    author        = task.get("Author",  "").strip()
    standard      = _is_standard_task(task)
    exe_name      = _task_exe_name(task)

    # 1. Nutzerpfade in Execute (immer suspekt — auch in "Microsoft"-Tasks)
    if execute_lower and any(seg in execute_lower for seg in _USER_PATH_SEGMENTS):
        return True

    # 2+3 nur für Nicht-Standard-Tasks prüfen
    if not standard:
        if exe_name in _SUSPICIOUS_TASK_EXECUTABLES:
            return True
        # Kein Author — aber nicht wenn Execute aus sicherem Vendor-Pfad (S2-FP)
        if not author:
            in_safe_path = any(seg in execute_lower for seg in _SAFE_EXECUTE_PATHS)
            if not in_safe_path:
                return True

    return False


def check_scheduled_tasks() -> dict:
    """Listet geplante Windows-Tasks und markiert prüfwürdige Einträge.

    Prüft:
      - Tasks mit Executables aus Nutzer-/Temp-Pfaden
      - Tasks mit verdächtigen Interpretern (powershell, wscript, mshta, ...)
        — nur bei Nicht-Standard-Tasks (Microsoft/Windows Tasks ausgenommen)
      - Tasks ohne Author — nur bei Nicht-Standard-Tasks

    Bewertung:
        ok      → keine prüfwürdigen Tasks gefunden
        warning → mindestens ein prüfwürdiger Task
        unknown → Tasks konnten nicht ausgelesen werden

    WICHTIG: "Prüfwürdig" bedeutet nicht "Malware" — nur "bitte prüfen".
    Microsoft/Windows-Standardtasks werden nicht als warning gemeldet.
    """
    ID    = "scheduled_tasks"
    TITLE = "Geplante Aufgaben"

    if not _is_windows():
        return _unknown(ID, TITLE, "Nur auf Windows verfügbar.")

    out, ok = _run_powershell(_PS_GET_TASKS, timeout=30)

    if not ok or not out.strip():
        return _unknown(ID, TITLE,
                        "Geplante Tasks konnten nicht ausgelesen werden.")

    tasks = _parse_scheduled_tasks(out)

    if not tasks:
        return _unknown(ID, TITLE,
                        "Keine Tasks gefunden oder Ausgabe nicht lesbar.")

    suspicious = [t for t in tasks if _is_suspicious_task(t)]

    if not suspicious:
        return _make_check(
            id=ID, title=TITLE, status="ok",
            summary=f"{len(tasks)} geplante Task(s) geprüft — keine prüfwürdigen Einträge.",
            details=[
                f"✓ {t['TaskName']}  [{t['TaskPath']}]"
                for t in tasks
                if not _is_standard_task(t)
            ][:30],
            recommendation="Keine Aktion erforderlich.",
        )

    detail_lines: list[str] = []
    for t in suspicious:
        reason = []
        exe_lower = t["Execute"].lower()
        exe_name  = _task_exe_name(t)
        if any(seg in exe_lower for seg in _USER_PATH_SEGMENTS):
            reason.append("Nutzerpfad")
        if not _is_standard_task(t) and exe_name in _SUSPICIOUS_TASK_EXECUTABLES:
            reason.append(f"Interpreter: {exe_name}")
        if not _is_standard_task(t) and not t["Author"].strip():
            reason.append("kein Author")
        reason_str = ", ".join(reason) if reason else "prüfwürdig"
        detail_lines.append(
            f"⚠ {t['TaskName']}  |  {t['Execute']}  "
            f"[{t['TaskPath']}]  ({reason_str})"
        )

    detail_lines = detail_lines[:30]

    return _make_check(
        id=ID, title=TITLE, status="warning",
        summary=(
            f"{len(suspicious)} prüfwürdige Task(s) gefunden "
            f"({len(tasks)} gesamt)."
        ),
        details=detail_lines,
        recommendation=(
            "Prüfe ob alle markierten Tasks bekannt und gewünscht sind. "
            "Geplante Tasks können im Task-Scheduler (taskschd.msc) "
            "oder via PowerShell (Disable-ScheduledTask) überprüft werden. "
            "Unbekannte Tasks aus Temp- oder AppData-Pfaden sind prüfwürdig — "
            "nicht automatisch gefährlich."
        ),
    )


# ═══════════════════════════════════════════════════════════
# CHECK 8: WINDOWS SERVICES (SVC-1)
# ═══════════════════════════════════════════════════════════

# Shell-Interpreter die als Service-Executable prüfwürdig sind.
# Legitime Dienste nutzen keine Script-Hosts als BinaryPath.
_SUSPICIOUS_SERVICE_INTERPRETERS: tuple[str, ...] = (
    "powershell",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
)

# PowerShell-Befehl: alle Dienste lesen, Kernfelder selektieren, als JSON ausgeben.
# @() erzwingt Array-Ausgabe auch bei einzelnem Ergebnis.
_PS_GET_SERVICES = (
    "try { "
    "$s = @(Get-CimInstance Win32_Service | "
    "Select-Object Name, DisplayName, PathName, StartMode, State, StartName); "
    "$s | ConvertTo-Json -Compress -Depth 2 "
    "} catch { Write-Output '[]' }"
)


def _parse_windows_services(json_str: str) -> list[dict]:
    """Parst JSON-Ausgabe von Get-CimInstance Win32_Service in eine Liste von Service-Dicts.

    Behandelt: leerer String, Array, Einzel-Objekt (PS gibt {} bei 1 Dienst).
    Fehlende Felder werden mit Leerstring aufgefüllt.
    """
    if not json_str or not json_str.strip():
        return []
    try:
        data = json.loads(json_str)
    except (ValueError, json.JSONDecodeError):
        return []
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return []

    services = []
    for item in data:
        if not isinstance(item, dict):
            continue
        services.append({
            "Name":        str(item.get("Name")        or ""),
            "DisplayName": str(item.get("DisplayName") or ""),
            "PathName":    str(item.get("PathName")    or ""),
            "StartMode":   str(item.get("StartMode")   or ""),
            "State":       str(item.get("State")       or ""),
            "StartName":   str(item.get("StartName")   or ""),
        })
    return services


def _clean_service_path(raw: str) -> str:
    """Bereinigt einen rohen Service-BinaryPath.

    Entfernt führende/abschließende Anführungszeichen und gibt den
    Pfad in Kleinbuchstaben zurück — für Vergleiche.

    IOSP: reine Transformation, kein Seiteneffekt.
    """
    return raw.strip().strip('"').lower()


def _is_suspicious_service(service: dict) -> bool:
    """True wenn ein Windows-Dienst prüfwürdige Merkmale hat.

    Kriterien (OR-Verknüpfung):
      1. PathName enthält nutzerschreibbare Pfadsegmente (AppData, Temp, ...)
      2. PathName enthält einen Shell-Interpreter (powershell, wscript, mshta, ...)

    Kein Malware-Claim — nur 'prüfwürdig'.
    Leerer PathName → nicht prüfwürdig (nicht beurteilbar).

    IOSP: Boole-Entscheidung, kein Seiteneffekt.
    """
    path_lower = _clean_service_path(service.get("PathName", ""))
    if not path_lower:
        return False

    if any(seg in path_lower for seg in _USER_PATH_SEGMENTS):
        return True

    return any(interp in path_lower for interp in _SUSPICIOUS_SERVICE_INTERPRETERS)


def _get_service_reasons(service: dict) -> list[str]:
    """Sammelt Verdachtsgründe für einen prüfwürdigen Dienst.

    IOSP: reine Klassifikation, kein Seiteneffekt.

    Returns:
        Liste von Gründen (nie leer wenn _is_suspicious_service True zurückgibt).
    """
    path_lower = _clean_service_path(service.get("PathName", ""))
    reasons: list[str] = []

    if any(seg in path_lower for seg in _USER_PATH_SEGMENTS):
        reasons.append("Nutzerpfad")

    matched_interp = next(
        (i for i in _SUSPICIOUS_SERVICE_INTERPRETERS if i in path_lower), None
    )
    if matched_interp:
        reasons.append(f"Interpreter: {matched_interp}")

    return reasons or ["prüfwürdig"]


def check_windows_services() -> dict:
    """Listet Windows-Dienste und markiert prüfwürdige BinaryPaths.

    Prüft:
      - Dienste mit BinaryPath aus Nutzer-/Temp-Pfaden
      - Dienste die Shell-Interpreter als BinaryPath nutzen

    Bewertung:
        ok      → keine prüfwürdigen Dienste gefunden
        warning → mindestens ein prüfwürdiger Dienst
        unknown → Dienste konnten nicht ausgelesen werden

    WICHTIG: 'Prüfwürdig' bedeutet nicht 'Malware' — nur 'bitte prüfen'.
    PowerShell-Befehl ist ausschließlich lesend (Get-CimInstance — keine Änderungen).
    """
    ID    = "windows_services"
    TITLE = "Windows-Dienste"

    if not _is_windows():
        return _unknown(ID, TITLE, "Nur auf Windows verfügbar.")

    out, ok = _run_powershell(_PS_GET_SERVICES, timeout=30)

    if not ok or not out.strip():
        return _unknown(ID, TITLE,
                        "Windows-Dienste konnten nicht ausgelesen werden.")

    services = _parse_windows_services(out)

    if not services:
        return _unknown(ID, TITLE,
                        "Keine Dienste gefunden oder Ausgabe nicht lesbar.")

    suspicious = [s for s in services if _is_suspicious_service(s)]

    if not suspicious:
        return _make_check(
            id=ID, title=TITLE, status="ok",
            summary=f"{len(services)} Dienst(e) geprüft — keine prüfwürdigen BinaryPaths.",
            details=[],
            recommendation="Keine Aktion erforderlich.",
        )

    detail_lines: list[str] = []
    for svc in suspicious:
        reasons    = _get_service_reasons(svc)
        reason_str = ", ".join(reasons)
        detail_lines.append(
            f"⚠ {svc['Name']}  |  {svc['PathName']}  "
            f"[{svc['StartMode']}|{svc['StartName']}]  ({reason_str})"
        )

    detail_lines = detail_lines[:30]

    return _make_check(
        id=ID, title=TITLE, status="warning",
        summary=(
            f"{len(suspicious)} prüfwürdige(r) Dienst(e) gefunden "
            f"({len(services)} gesamt)."
        ),
        details=detail_lines,
        recommendation=(
            "Prüfe ob alle markierten Dienste bekannt und gewünscht sind. "
            "Dienste können in der Dienste-Verwaltung (services.msc) "
            "oder via PowerShell (Get-Service) eingesehen werden. "
            "Dienste mit BinaryPath aus AppData- oder Temp-Pfaden sind prüfwürdig — "
            "nicht automatisch gefährlich."
        ),
    )


# ═══════════════════════════════════════════════════════════
# ORCHESTRATOR
# ═══════════════════════════════════════════════════════════

def run_home_security_checks() -> list[dict]:
    """Führt alle Home Security Checks aus.

    Reihenfolge: Windows Update → Antivirus → SMBv1/RDP → Hosts-Datei
                 → Autostart → Browser-Extensions → Geplante Aufgaben
                 → Windows-Dienste (SVC-1)
    Jeder Check ist unabhängig — ein Fehler stoppt nicht die anderen.

    Returns:
        Liste von Check-Ergebnis-Dicts (immer 8 Einträge).
    """
    checks = [
        check_windows_update_status,
        check_antivirus_status,
        check_smb_rdp_status,
        check_hosts_file,
        check_autostart_entries,
        check_browser_extensions,
        check_scheduled_tasks,   # S1
        check_windows_services,  # SVC-1
    ]
    results = []
    for check_fn in checks:
        try:
            results.append(check_fn())
        except Exception as e:
            # Einzelner Check darf das Tool nie zum Absturz bringen
            fn_name = getattr(check_fn, "__name__", "unknown_check")
            results.append(_unknown(
                id=fn_name,
                title=fn_name,
                reason=f"Unerwarteter Fehler: {e}",
            ))
    return results
