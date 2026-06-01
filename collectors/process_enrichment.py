"""Hunt Engine — Prozess-Anreicherung fuer Netzwerkverbindungen.

Sammelt erweiterten Prozesskontext (Signatur, Hash, Elternprozess,
Pfad-Klassifikation) fuer jeden eindeutigen PID aus einer Liste
von Netzwerkverbindungen.

Architekturprinzip: Anreicherung ist fehlertolerant — bei Zugriffs-
fehlern oder fehlenden Prozessen werden Standardwerte zurueckgegeben.
Kein Crash, keine Exception nach aussen.
"""

from __future__ import annotations

import hashlib
import logging
import os
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone

log = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────
# Bekannte Systempfade (Windows)
# ─────────────────────────────────────────────────────────────

_SYSTEM_PATH_PREFIXES: tuple[str, ...] = (
    os.environ.get("PROGRAMFILES", r"C:\Program Files"),
    os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"),
    os.environ.get("SYSTEMROOT", r"C:\Windows"),
)

_USER_PATH_FRAGMENTS: tuple[str, ...] = (
    "\\AppData\\",
    "\\Downloads\\",
    "\\Temp\\",
    "\\tmp\\",
)


# ─────────────────────────────────────────────────────────────
# ProcessContext Datenklasse
# ─────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class ProcessContext:
    """Erweiterter Prozesskontext fuer eine Netzwerkverbindung.

    Enthaelt Identifikation, Signaturstatus, Elternprozess-Infos
    und Pfad-Klassifikation. Alle Felder haben sichere Standardwerte.

    pid:            Prozess-ID
    name:           Prozessname (z.B. 'chrome.exe')
    exe_path:       Vollstaendiger Pfad zur ausfuehrbaren Datei
    sha256:         SHA-256 Hash der ausfuehrbaren Datei
    is_signed:      True wenn Authenticode-Signatur gueltig
    signer:         Name des Signaturgebers (Zertifikatsinhaber)
    command_line:   Vollstaendige Kommandozeile
    parent_pid:     PID des Elternprozesses
    parent_name:    Name des Elternprozesses
    parent_exe_path: Pfad zur ausfuehrbaren Datei des Elternprozesses
    user:           Benutzername unter dem der Prozess laeuft
    start_time:     Startzeitpunkt als ISO-8601-String
    is_system_path: True wenn exe_path in Program Files / System32 / Windows
    is_user_path:   True wenn exe_path in AppData / Downloads / Temp
    connection_info: Verbindungsinfo-String aus der Original-Netzwerkverbindung
    io_read_bytes:  Gelesene Bytes (I/O Counter) des Prozesses
    io_write_bytes: Geschriebene Bytes (I/O Counter) des Prozesses
    """

    pid:             int
    name:            str
    exe_path:        str
    sha256:          str
    is_signed:       bool
    signer:          str
    command_line:    str
    parent_pid:      int
    parent_name:     str
    parent_exe_path: str
    user:            str
    start_time:      str
    is_system_path:  bool
    is_user_path:    bool
    connection_info: str
    io_read_bytes:   int = 0
    io_write_bytes:  int = 0


# ─────────────────────────────────────────────────────────────
# Hilfsfunktionen
# ─────────────────────────────────────────────────────────────

def _hash_file(path: str) -> str:
    """Berechnet SHA-256 Hash einer Datei.

    Returns:
        Hex-String des Hashes, oder leerer String bei Fehler
        (Datei nicht gefunden, Zugriff verweigert, etc.).
    """
    if not path:
        return ""
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()
    except (OSError, PermissionError):
        log.debug("Hash-Berechnung fehlgeschlagen fuer '%s'", path)
        return ""


def _check_signature(path: str) -> tuple[bool, str]:
    """Prueft Authenticode-Signatur via PowerShell (nur Windows).

    Returns:
        Tuple (is_signed, signer_name). Bei Fehler (False, '').
    """
    if not path:
        return False, ""
    try:
        cmd = (
            f'(Get-AuthenticodeSignature -LiteralPath "{path}").Status + '
            f'"|" + (Get-AuthenticodeSignature -LiteralPath "{path}").SignerCertificate.Subject'
        )
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        if result.returncode != 0:
            return False, ""

        output = result.stdout.strip()
        if "|" not in output:
            return False, ""

        status_str, subject = output.split("|", 1)
        is_valid = status_str.strip().lower() == "valid"

        # CN aus Subject extrahieren: "CN=Microsoft Corporation, O=..."
        signer = ""
        for part in subject.split(","):
            part = part.strip()
            if part.upper().startswith("CN="):
                signer = part[3:].strip()
                break
        if not signer:
            signer = subject.strip()

        return is_valid, signer
    except (subprocess.TimeoutExpired, OSError, ValueError):
        log.debug("Signaturpruefung fehlgeschlagen fuer '%s'", path)
        return False, ""


def _classify_path(path: str) -> tuple[bool, bool]:
    """Klassifiziert einen Dateipfad als System- oder Benutzerpfad.

    Returns:
        Tuple (is_system_path, is_user_path).
    """
    if not path:
        return False, False

    path_upper = path.upper()

    is_system = any(
        path_upper.startswith(prefix.upper())
        for prefix in _SYSTEM_PATH_PREFIXES
    )

    is_user = any(
        fragment.upper() in path_upper
        for fragment in _USER_PATH_FRAGMENTS
    )

    return is_system, is_user


def _format_connection_info(conn: dict) -> str:
    """Formatiert Verbindungsinfo aus dem Original-Netzwerk-Dict.

    Format: 'STATUS local_addr -> remote_ip:remote_port'
    """
    status = conn.get("status", "")
    local_addr = conn.get("local_addr", "")
    remote_ip = conn.get("remote_ip", "")
    remote_port = conn.get("remote_port", 0)

    if remote_ip:
        return f"{status} {local_addr} -> {remote_ip}:{remote_port}"
    return f"{status} {local_addr}"


# ─────────────────────────────────────────────────────────────
# Hauptfunktion
# ─────────────────────────────────────────────────────────────

def enrich_network_processes(connections: list[dict]) -> list[ProcessContext]:
    """Reichert Netzwerkverbindungen mit Prozesskontext an.

    Fuer jeden eindeutigen PID in der Verbindungsliste wird ein
    ProcessContext-Objekt erstellt. psutil liefert Prozessdetails,
    hashlib den Datei-Hash, PowerShell den Signaturstatus.

    Args:
        connections: Liste von Verbindungs-Dicts aus get_network_connections()
            bzw. run_network_analysis(). Erwartet Keys: 'pid', 'process',
            'proc_exe', 'status', 'local_addr', 'remote_ip', 'remote_port'.

    Returns:
        Liste von ProcessContext-Objekten, eins pro eindeutigem PID.
        Leere Liste wenn keine Verbindungen oder psutil nicht verfuegbar.
    """
    if not connections:
        return []

    try:
        import psutil
    except ImportError:
        log.warning("psutil nicht verfuegbar — Prozessanreicherung uebersprungen")
        return []

    seen_pids: dict[int, ProcessContext] = {}
    results: list[ProcessContext] = []

    for conn in connections:
        pid = conn.get("pid")
        if pid is None or pid == 0:
            continue
        if pid in seen_pids:
            continue

        # Prozess-Grunddaten
        proc_name = ""
        exe_path = ""
        command_line = ""
        user = ""
        start_time = ""
        parent_pid = 0
        parent_name = ""
        parent_exe_path = ""

        try:
            proc = psutil.Process(pid)
            proc_name = proc.name() or ""
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            proc = None

        if proc is not None:
            try:
                exe_path = proc.exe() or ""
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

            try:
                cmdline_parts = proc.cmdline()
                command_line = " ".join(cmdline_parts) if cmdline_parts else ""
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

            try:
                user = proc.username() or ""
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

            try:
                create_time = proc.create_time()
                start_time = datetime.fromtimestamp(
                    create_time, tz=timezone.utc,
                ).isoformat()
            except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                pass

            # Elternprozess
            try:
                parent = proc.parent()
                if parent is not None:
                    parent_pid = parent.pid
                    try:
                        parent_name = parent.name() or ""
                    except (psutil.AccessDenied, psutil.NoSuchProcess):
                        pass
                    try:
                        parent_exe_path = parent.exe() or ""
                    except (psutil.AccessDenied, psutil.NoSuchProcess):
                        pass
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

        # I/O Counter (Bytes gelesen/geschrieben)
        io_read_bytes = 0
        io_write_bytes = 0
        if proc is not None:
            try:
                io = proc.io_counters()
                io_read_bytes = io.read_bytes
                io_write_bytes = io.write_bytes
            except (psutil.AccessDenied, psutil.NoSuchProcess, AttributeError):
                pass

        # Fallback: Prozessname aus Verbindungs-Dict
        if not proc_name:
            proc_name = conn.get("process", "") or ""
        if not exe_path:
            exe_path = conn.get("proc_exe", "") or ""

        # Datei-Hash
        sha256 = _hash_file(exe_path)

        # Authenticode-Signatur
        is_signed, signer = _check_signature(exe_path)

        # Pfad-Klassifikation
        is_system, is_user = _classify_path(exe_path)

        # Verbindungsinfo
        connection_info = _format_connection_info(conn)

        ctx = ProcessContext(
            pid=pid,
            name=proc_name,
            exe_path=exe_path,
            sha256=sha256,
            is_signed=is_signed,
            signer=signer,
            command_line=command_line,
            parent_pid=parent_pid,
            parent_name=parent_name,
            parent_exe_path=parent_exe_path,
            user=user,
            start_time=start_time,
            is_system_path=is_system,
            is_user_path=is_user,
            connection_info=connection_info,
            io_read_bytes=io_read_bytes,
            io_write_bytes=io_write_bytes,
        )

        seen_pids[pid] = ctx
        results.append(ctx)

    return results
