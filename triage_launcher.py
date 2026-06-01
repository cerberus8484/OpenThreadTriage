#!/usr/bin/env python3
"""
HuntingThreats Security Triage — Interaktiver Launcher
Doppelklick auf 'Triage starten.bat' -> dieser Launcher oeffnet sich.
"""

import os
import subprocess
import sys
import webbrowser
from datetime import datetime
from pathlib import Path

# ─────────────────────────────────────────────────────────────
# ANSI-FARBEN (Windows 10+ unterstuetzt VT100)
# ─────────────────────────────────────────────────────────────

def _enable_ansi_windows():
    """Aktiviert ANSI-Escape-Codes in der Windows-Konsole."""
    if sys.platform == "win32":
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
        except Exception:
            pass
        os.system("")   # Fallback-Trick fuer aeltere Windows-Versionen

_enable_ansi_windows()

# UTF-8 stdout erzwingen (verhindert UnicodeEncodeError bei Umlauten)
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except AttributeError:
        pass   # Python < 3.7 Fallback

C  = "\033[96m"    # Cyan     -- Ueberschriften
G  = "\033[92m"    # Gruen    — OK / Erfolg
Y  = "\033[93m"    # Gelb     — Warnungen / Medium
R  = "\033[91m"    # Rot      — Kritisch / Fehler
B  = "\033[94m"    # Blau     — Info
W  = "\033[97m"    # Weiss    — Text
D  = "\033[90m"    # Grau     — Dimmer Text
BO = "\033[1m"     # Bold
RE = "\033[0m"     # Reset

# ─────────────────────────────────────────────────────────────
# KONSTANTEN
# ─────────────────────────────────────────────────────────────

VERSION      = "1.0.0"
WIDTH        = 64
SCRIPT_DIR   = Path(__file__).parent
TRIAGE_PY    = SCRIPT_DIR / "triage.py"
WEB_APP_PY   = SCRIPT_DIR / "web_app.py"
REPORT_FILE  = SCRIPT_DIR / "triage_report.html"
WEB_GUI_URL  = "http://127.0.0.1:5000"

# ─────────────────────────────────────────────────────────────
# UI-HELFER
# ─────────────────────────────────────────────────────────────

def _line(char: str = "-", color: str = D) -> str:
    return f"{color}{char * WIDTH}{RE}"


def _box_line(content: str = "", color: str = C, fill: str = " ") -> str:
    inner  = WIDTH - 4
    padded = content.ljust(inner)[:inner]
    return f"{color}| {RE}{W}{padded}{RE}{color} |{RE}"


def _box_top(color: str = C) -> str:
    return f"{color}+{'-' * (WIDTH - 2)}+{RE}"


def _box_bot(color: str = C) -> str:
    return f"{color}+{'-' * (WIDTH - 2)}+{RE}"


def _center(text: str, width: int = WIDTH - 4) -> str:
    return text.center(width)


def _badge(label: str, color: str = C) -> str:
    return f"{color}[{label}]{RE}"


def clear():
    os.system("cls" if sys.platform == "win32" else "clear")


# ─────────────────────────────────────────────────────────────
# BANNER
# ─────────────────────────────────────────────────────────────

def print_banner():
    print()
    print(_box_top())
    print(_box_line())
    print(_box_line(_center(f"HuntingThreats Security Triage  v{VERSION}")))
    print(_box_line(_center("https://huntingthreats.de")))
    print(_box_line())
    print(_box_bot())
    print()


# ─────────────────────────────────────────────────────────────
# HOW-TO GUIDE
# ─────────────────────────────────────────────────────────────

def print_howto():
    print(f"{C}{BO}  WIE ES FUNKTIONIERT{RE}")
    print(_line())
    lines = [
        ("1.", "Software-Inventar",
         "Liest alle installierten Programme aus (Registry/dpkg/brew)"),
        ("2.", "CVE-Abgleich",
         "Prüft gegen die NVD/NIST Schwachstellendatenbank"),
        ("3.", "Netzwerkanalyse",
         f"{Y}Nur mit DEINER Erlaubnis{RE}{D} — wird immer vorher gefragt"),
        ("4.", "Patch Manager",
         f"{G}Bietet Updates an{RE}{D} — jedes Update einzeln bestätigen"),
        ("5.", "HTML-Report",
         "Wird lokal gespeichert, kein automatischer Upload"),
    ]
    for num, title, desc in lines:
        print(f"  {D}{num}{RE}  {W}{BO}{title:<20}{RE}  {D}{desc}{RE}")
    print()
    print(f"  {D}Deine Daten bleiben auf deinem Geraet. Kein Konto noetig.{RE}")
    print(_line())
    print()


# ─────────────────────────────────────────────────────────────
# HAUPTMENUE
# ─────────────────────────────────────────────────────────────

MENU_ITEMS = [
    ("1", "Schnell-Scan",
     "Nur CVEs, kein Netzwerk  (empfohlen zum Start)",
     G, ["--no-network", "--no-patch"]),
    ("2", "CVE + Patchen",
     "Scan und passende Updates direkt installieren",
     C, ["--no-network"]),
    ("3", "Vollständiger Scan",
     "CVEs + Netzwerkanalyse + Patchen  (Consent-Dialoge)",
     Y, []),
    ("4", "PC-Sicherheitscheck",
     "Lokale Windows-Konfiguration — kein CVE-Scan der installierten Software",
     B, ["--security-only", "--no-network", "--no-patch"]),
    ("5", "Nur Patch-Check",
     "Verfuegbare Updates fuer CVE-Pakete anzeigen",
     B, ["--no-network", "--no-patch"]),
    ("6", "Letzten Report öffnen",
     "HTML-Report im Browser anzeigen",
     W, None),
    ("7", "Web-GUI starten",
     f"Dashboard im Browser  ({WEB_GUI_URL})",
     C, None),
    ("0", "Beenden", "", D, None),
]


def print_menu(last_report: str = ""):
    print(f"{C}{BO}  SCAN-OPTIONEN{RE}")
    print()
    for key, title, desc, color, _ in MENU_ITEMS:
        if key == "0":
            print(f"  {D}[0]  Beenden{RE}")
            continue
        tag = f"{color}{BO}[{key}]{RE}"
        print(f"  {tag}  {W}{BO}{title:<22}{RE}  {D}{desc}{RE}")
    print()
    if last_report:
        print(f"  {D}Letzter Report: {last_report}{RE}")
        print()


# ─────────────────────────────────────────────────────────────
# REPORT OEFFNEN
# ─────────────────────────────────────────────────────────────

def open_last_report():
    if REPORT_FILE.exists():
        mtime = datetime.fromtimestamp(REPORT_FILE.stat().st_mtime)
        print(f"\n  {G}Oeffne Report vom {mtime.strftime('%d.%m.%Y %H:%M')}...{RE}")
        webbrowser.open(REPORT_FILE.as_uri())
        _pause()
    else:
        print(f"\n  {Y}Noch kein Report vorhanden. Bitte erst einen Scan starten.{RE}")
        _pause()


# ─────────────────────────────────────────────────────────────
# WEB-GUI
# ─────────────────────────────────────────────────────────────

def start_web_gui():
    """Startet die Flask Web-GUI und oeffnet den Browser automatisch.

    Startet web_app.py als separaten Prozess, oeffnet den Browser nach
    kurzem Delay und wartet bis der Nutzer Strg+C drueckt.
    Keine Scan-Logik, keine Patch-Installation ueber Web-GUI.
    """
    import time

    if not WEB_APP_PY.exists():
        print(f"\n  {R}web_app.py nicht gefunden: {WEB_APP_PY}{RE}")
        _pause()
        return

    print()
    print(_line("=", C))
    print(f"\n  {C}{BO}Web-GUI wird gestartet...{RE}")
    print(f"\n  {W}URL:  {B}{WEB_GUI_URL}{RE}")
    print(f"  {D}Browser oeffnet automatisch in Kuerze.{RE}")
    print(f"  {Y}Zum Beenden: Strg+C druecken.{RE}\n")
    print(_line("=", C))
    print()

    proc = subprocess.Popen(
        [sys.executable, str(WEB_APP_PY)],
        cwd=str(SCRIPT_DIR),
    )

    time.sleep(1.5)
    webbrowser.open(WEB_GUI_URL)

    try:
        proc.wait()
    except KeyboardInterrupt:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        print(f"\n  {G}Web-GUI gestoppt.{RE}")

    _pause()


# ─────────────────────────────────────────────────────────────
# SCAN AUSFUEHREN
# ─────────────────────────────────────────────────────────────

def run_scan(extra_args: list, open_after: bool = True):
    print()
    print(_line("=", C))
    print(f"{C}  Starte Scan...{RE}")
    print(_line("=", C))
    print()

    cmd = [sys.executable, str(TRIAGE_PY)] + extra_args
    try:
        result = subprocess.run(cmd, cwd=str(SCRIPT_DIR))
    except KeyboardInterrupt:
        print(f"\n  {Y}Scan abgebrochen.{RE}")
        _pause()
        return

    print()
    print(_line("=", C))

    if result.returncode == 0 and open_after:
        if REPORT_FILE.exists():
            answer = _ask(
                f"  {G}Scan abgeschlossen!{RE}  Report jetzt im Browser oeffnen? [ja/NEIN]: "
            )
            if answer in ("ja", "j", "yes", "y"):
                webbrowser.open(REPORT_FILE.as_uri())
    elif result.returncode != 0:
        print(f"  {R}Scan mit Fehler beendet (Exit {result.returncode}).{RE}")

    _pause()


# ─────────────────────────────────────────────────────────────
# ONLY-PATCH (kein eigener scan, Patch Manager direkt)
# ─────────────────────────────────────────────────────────────

def run_patch_only():
    """
    Fuehrt einen Schnell-Scan durch, zeigt aber NUR den Patch Manager.
    Verwendet max-packages Limit damit es schnell geht.
    """
    print()
    print(f"  {Y}Hinweis: Fuer den Patch-Check wird ein kurzer CVE-Scan benoetigt.{RE}")
    print(f"  {D}(Die Top-Pakete werden gegen die NVD geprueft){RE}")
    print()
    run_scan(["--no-network", "--max-packages", "50"], open_after=True)


# ─────────────────────────────────────────────────────────────
# INPUT-HELFER
# ─────────────────────────────────────────────────────────────

def _ask(prompt: str) -> str:
    try:
        return input(prompt).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return ""


def _pause():
    try:
        input(f"\n  {D}[Enter] Zurueck zum Menue...{RE}")
    except (EOFError, KeyboardInterrupt):
        pass


# ─────────────────────────────────────────────────────────────
# DEPENDENCIES PRUEFEN
# ─────────────────────────────────────────────────────────────

def check_dependencies() -> bool:
    missing = []
    for pkg in ("requests",):
        try:
            __import__(pkg)
        except ImportError:
            missing.append(pkg)

    if not missing:
        return True

    print(f"\n  {R}Fehlende Abhaengigkeiten: {', '.join(missing)}{RE}")
    print(f"  {Y}Installiere jetzt automatisch...{RE}\n")
    result = subprocess.run(
        [sys.executable, "-m", "pip", "install"] + missing,
        capture_output=False
    )
    if result.returncode == 0:
        print(f"\n  {G}Installation erfolgreich!{RE}")
        return True
    else:
        print(f"\n  {R}Installation fehlgeschlagen.{RE}")
        print(f"  Bitte manuell ausfuehren: pip install {' '.join(missing)}")
        _pause()
        return False


# ─────────────────────────────────────────────────────────────
# HAUPTSCHLEIFE
# ─────────────────────────────────────────────────────────────

def main():
    if not check_dependencies():
        return

    while True:
        clear()
        print_banner()
        print_howto()

        # Report-Zeitstempel fuer Info-Zeile
        last_report_info = ""
        if REPORT_FILE.exists():
            mtime = datetime.fromtimestamp(REPORT_FILE.stat().st_mtime)
            last_report_info = mtime.strftime("%d.%m.%Y %H:%M")

        print_menu(last_report_info)

        choice = _ask(f"  {C}Deine Wahl [{', '.join(i[0] for i in MENU_ITEMS)}]: {RE}")

        if choice == "0":
            clear()
            print(f"\n  {G}Auf Wiedersehen!{RE}\n")
            break

        elif choice == "1":
            run_scan(["--no-network", "--no-patch"])

        elif choice == "2":
            run_scan(["--no-network"])

        elif choice == "3":
            run_scan([])

        elif choice == "4":
            run_scan(["--security-only", "--no-network", "--no-patch"])

        elif choice == "5":
            run_patch_only()

        elif choice == "6":
            clear()
            print_banner()
            open_last_report()

        elif choice == "7":
            clear()
            print_banner()
            start_web_gui()

        else:
            print(f"\n  {Y}Ungueltige Eingabe. Bitte 0-7 waehlen.{RE}")
            _pause()


if __name__ == "__main__":
    main()
