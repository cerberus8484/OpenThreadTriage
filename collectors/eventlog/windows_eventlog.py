"""Windows Event Log Collector — liest sicherheitsrelevante Ereignisse.

Liest Security- und System-Log via PowerShell Get-WinEvent und wandelt
interessante Ereignisse in CollectedArtifacts um.

Supported Event-IDs:
  Security: 4625 (failed logon), 4648 (explicit creds), 4672 (special privs),
            4720/4722/4725/4726/4732/4733 (account changes),
            4698/4699/4702/4697 (scheduled tasks / services),
            4688 (process created), 1102 (log cleared)
  System:   7045 (new service), 104 (log cleared)

Privacy:
  Alle Daten lokal. Kein Netzwerkzugriff, kein Upload.
  PowerShell-Befehle sind read-only.
"""

from __future__ import annotations

import json
import logging
import platform
import re
import subprocess
from datetime import datetime, timezone

from collectors.base_collector import BaseCollector, CollectedArtifact

log = logging.getLogger(__name__)

# EventID → (log_name, category, human_description)
WATCH_EVENT_IDS: dict[int, tuple[str, str, str]] = {
    # --- Authentifizierung ---
    4625: ("Security", "auth_failure",      "Fehlgeschlagene Anmeldung"),
    4648: ("Security", "auth_explicit",     "Anmeldung mit expliziten Credentials"),
    4672: ("Security", "privilege",         "Sonderrechte zugewiesen"),
    4776: ("Security", "auth_ntlm",         "NTLM-Authentifizierungsversuch"),
    # --- Konto-Änderungen ---
    4720: ("Security", "account_change",    "Benutzerkonto erstellt"),
    4722: ("Security", "account_change",    "Benutzerkonto aktiviert"),
    4725: ("Security", "account_change",    "Benutzerkonto deaktiviert"),
    4726: ("Security", "account_change",    "Benutzerkonto gelöscht"),
    4732: ("Security", "account_change",    "Mitglied zu Sicherheitsgruppe hinzugefügt"),
    4733: ("Security", "account_change",    "Mitglied aus Sicherheitsgruppe entfernt"),
    # --- Persistenz (Scheduled Tasks / Services) ---
    4698: ("Security", "persistence",       "Geplante Aufgabe erstellt"),
    4699: ("Security", "persistence",       "Geplante Aufgabe gelöscht"),
    4702: ("Security", "persistence",       "Geplante Aufgabe geändert"),
    4697: ("Security", "persistence",       "Dienst installiert (Security Log)"),
    7045: ("System",   "persistence",       "Neuer Dienst installiert (System Log)"),
    # --- Prozess ---
    4688: ("Security", "process",           "Prozess erstellt"),
    # --- Anti-Forensik ---
    1102: ("Security", "anti_forensics",    "Sicherheitsprotokoll gelöscht"),
    104:  ("System",   "anti_forensics",    "System-Log gelöscht"),
}

_SECURITY_IDS = [eid for eid, (lname, _, _) in WATCH_EVENT_IDS.items() if lname == "Security"]
_SYSTEM_IDS   = [eid for eid, (lname, _, _) in WATCH_EVENT_IDS.items() if lname == "System"]

_PS_TIMEOUT = 20  # Sekunden
_MAX_MSG_LEN = 1200  # Vollständige Message für Feld-Parsing


def _build_ps_script(max_events: int) -> str:
    sec_ids = ",".join(str(x) for x in _SECURITY_IDS)
    sys_ids = ",".join(str(x) for x in _SYSTEM_IDS)
    return rf"""
$out = [System.Collections.Generic.List[object]]::new()
try {{
    $ev = Get-WinEvent -FilterHashtable @{{LogName='Security';Id=@({sec_ids})}} `
          -MaxEvents {max_events} -ErrorAction SilentlyContinue
    if ($ev) {{ $ev | ForEach-Object {{ $out.Add($_) }} }}
}} catch {{}}
try {{
    $ev = Get-WinEvent -FilterHashtable @{{LogName='System';Id=@({sys_ids})}} `
          -MaxEvents 30 -ErrorAction SilentlyContinue
    if ($ev) {{ $ev | ForEach-Object {{ $out.Add($_) }} }}
}} catch {{}}
if ($out.Count -eq 0) {{ Write-Output '[]'; exit 0 }}
$out | Sort-Object TimeCreated -Descending | Select-Object -First {max_events} | ForEach-Object {{
    $raw = $_.Message.Trim()
    if ($raw.Length -gt {_MAX_MSG_LEN}) {{ $raw = $raw.Substring(0,{_MAX_MSG_LEN}) }}
    [PSCustomObject]@{{
        id  = [int]$_.Id
        log = [string]$_.LogName
        t   = $_.TimeCreated.ToString('s')
        rid = [long]$_.RecordId
        msg = $raw.Replace("`r`n", "`n").Replace("`r", "`n")
    }}
}} | ConvertTo-Json -Depth 1 -Compress
"""


class WindowsEventLogCollector(BaseCollector):
    """Liest Windows Security- und System-Event-Log."""

    def __init__(self, max_events: int = 80) -> None:
        self._max = max_events

    def collect(self) -> list[CollectedArtifact]:
        if platform.system() != "Windows":
            log.debug("EventLogCollector: nicht Windows — übersprungen.")
            return []
        raw_events = self._run_powershell()
        now = datetime.now(timezone.utc).isoformat()
        artifacts: list[CollectedArtifact] = []
        for evt in raw_events:
            art = self._to_artifact(evt, now)
            if art is not None:
                artifacts.append(art)
        log.debug("EventLogCollector: %d Artefakte gesammelt.", len(artifacts))
        return artifacts

    def _run_powershell(self) -> list[dict]:
        script = _build_ps_script(self._max)
        try:
            result = subprocess.run(
                ["powershell", "-NonInteractive", "-NoProfile", "-Command", script],
                capture_output=True,
                text=True,
                timeout=_PS_TIMEOUT,
            )
        except (OSError, subprocess.TimeoutExpired):
            log.debug("EventLogCollector: PowerShell-Aufruf fehlgeschlagen.")
            return []

        out = result.stdout.strip()
        if not out or out == "[]":
            return []

        try:
            parsed = json.loads(out)
        except json.JSONDecodeError:
            log.debug("EventLogCollector: JSON-Parse-Fehler.")
            return []

        # PowerShell gibt dict zurück wenn nur 1 Event
        if isinstance(parsed, dict):
            parsed = [parsed]
        return parsed if isinstance(parsed, list) else []

    @staticmethod
    def _to_artifact(evt: dict, fallback_ts: str) -> CollectedArtifact | None:
        try:
            eid = int(evt.get("id", 0))
            if eid not in WATCH_EVENT_IDS:
                return None

            log_name = str(evt.get("log", "Unknown"))
            ts       = str(evt.get("t", fallback_ts)) or fallback_ts
            rid      = str(evt.get("rid", ""))
            msg      = str(evt.get("msg", "")).strip()

            _, category, desc = WATCH_EVENT_IDS[eid]

            # Strukturierte Felder aus Message parsen
            structured = _parse_structured_fields(eid, msg)

            # Basis-Value
            value = f"EventID:{eid} | Log:{log_name} | Time:{ts} | RecordID:{rid}"
            # Strukturierte Felder anhängen (parseable für hunt_events.py)
            for field_key, field_val in structured.items():
                # Keine Pipes im Value erlauben (würde Format brechen)
                safe_val = str(field_val).replace("|", "/")
                value += f" | {field_key}:{safe_val}"
            # Vollständiger Payload (für Evidence-Tab)
            if msg:
                value += f" | RawMsg:{msg[:400].replace(chr(10), ' / ')}"

            return CollectedArtifact(
                source="windows_eventlog",
                artifact_type="event_log_entry",
                name=f"{log_name}/{eid}",
                value=value,
                raw_ref=f"RecordID:{rid}",
                timestamp=ts,
            )
        except Exception:  # noqa: BLE001
            return None


def _parse_structured_fields(eid: int, msg: str) -> dict[str, str]:
    """Extrahiert strukturierte Felder aus einer Windows Event Log Message.

    Sucht nach 'Key: Value' Paaren in der Message und mappt EventID-spezifische
    Felder auf einheitliche interne Keys (sprachunabhängig DE/EN).

    Returns:
        Dict mit Feldern wie SourceIP, ProcessName, ServiceName, etc.
    """
    if not msg:
        return {}

    # Generische Key: Value Extraktion — Liste für Duplikate (z.B. "Account Name" × 2)
    # [ \t]+ statt \s+ — verhindert Zeilensprünge im Match
    _kv_re = re.compile(r"^[ \t]*([^\n:]{3,60}):[ \t]+(\S[^\n]{0,150})", re.MULTILINE)
    kv_pairs: list[tuple[str, str]] = []
    for m in _kv_re.finditer(msg):
        key = m.group(1).strip()
        val = m.group(2).strip()
        if val and val not in ("-", "—", "%%1789", "%%2313"):
            kv_pairs.append((key, val))

    fields: dict[str, str] = {}

    def _first(keys: list[str]) -> str:
        """Gibt den ersten gefundenen Wert zurück."""
        for k in keys:
            for pk, pv in kv_pairs:
                if pk == k:
                    return pv
        return ""

    def _all_values(keys: list[str]) -> list[str]:
        """Gibt alle Werte für die angegebenen Keys zurück (Duplikate inklusive)."""
        result = []
        for k in keys:
            for pk, pv in kv_pairs:
                if pk == k:
                    result.append(pv)
        return result

    if eid == 4625:  # Fehlgeschlagene Anmeldung
        src_ip = _first(["Source Network Address", "Quellnetzwerkadresse"])
        src_port = _first(["Source Port", "Quellport"])
        workstation = _first(["Workstation Name", "Workstationname"])
        failure = _first(["Failure Reason", "Fehlerursache", "Sub Status"])
        # Account Name erscheint mehrfach — letztes ist das Zielkonto
        accounts = _all_values(["Account Name", "Kontoname"])
        target = accounts[-1] if accounts else ""
        if src_ip and src_ip not in ("::1", "-", "127.0.0.1"):
            fields["SourceIP"] = src_ip
        if src_port and src_port != "0":
            fields["SourcePort"] = src_port
        if workstation and workstation not in ("-", "—"):
            fields["Workstation"] = workstation
        if target:
            fields["TargetAccount"] = target
        if failure:
            fields["FailureReason"] = failure[:80]

    elif eid == 4648:  # Explizite Credentials
        target = _first(["Account Name", "Kontoname"])
        server = _first(["Target Server Name", "Zielservername"])
        if target:
            fields["TargetAccount"] = target
        if server:
            fields["TargetServer"] = server

    elif eid == 4688:  # Prozess erstellt
        pname = _first(["New Process Name", "Neuer Prozessname"])
        pid = _first(["New Process ID", "Neue Prozess-ID"])
        parent = _first(["Creator Process Name", "Ersteller-Prozessname"])
        user = _first(["Account Name", "Kontoname"])
        cmd = _first(["Process Command Line", "Prozessbefehlszeile"])
        if pname:
            fields["ProcessName"] = pname
        if pid:
            fields["PID"] = pid.lstrip("0x").upper() if pid.startswith("0x") else pid
        if parent:
            fields["ParentProcess"] = parent
        if user:
            fields["User"] = user
        if cmd and cmd not in ("-", ""):
            fields["CommandLine"] = cmd[:200]

    elif eid in (4697, 7045):  # Dienst installiert
        sname = _first(["Service Name", "Dienstname"])
        spath = _first(["Service File Name", "Dienstdateiname"])
        sacc = _first(["Service Account", "Dienstkonto"])
        stype = _first(["Service Type", "Diensttyp"])
        sstart = _first(["Service Start Type", "Dienststarttyp"])
        if sname:
            fields["ServiceName"] = sname
        if spath:
            fields["ServicePath"] = spath
        if sacc:
            fields["ServiceAccount"] = sacc
        if stype:
            fields["ServiceType"] = stype
        if sstart:
            fields["ServiceStartType"] = sstart

    elif eid == 4698:  # Geplante Aufgabe erstellt
        tname = _first(["Task Name", "Aufgabenname"])
        user = _first(["Account Name", "Kontoname"])
        if tname:
            fields["TaskName"] = tname
        if user:
            fields["User"] = user

    elif eid in (4720, 4722, 4725, 4726):  # Konto-Änderungen
        accounts = _all_values(["Account Name", "Kontoname"])
        new_acc = _first(["New Account Name", "Neuer Kontoname"])
        if new_acc:
            fields["NewAccount"] = new_acc
        elif accounts:
            fields["TargetAccount"] = accounts[-1]

    elif eid in (4732, 4733):  # Gruppe: Mitglied hinzugefügt/entfernt
        member = _first(["Member Name", "Mitgliedsname", "Elementname"])
        group = _first(["Group Name", "Gruppenname"])
        if member:
            fields["MemberName"] = member
        if group:
            fields["GroupName"] = group

    elif eid == 4672:  # Sonderrechte
        user = _first(["Account Name", "Kontoname"])
        privs = _first(["Privileges", "Sonderrechte"])
        if user:
            fields["User"] = user
        if privs:
            fields["Privileges"] = privs[:120]

    elif eid in (1102, 104):  # Log gelöscht
        user = _first(["Account Name", "Kontoname"])
        if user:
            fields["ClearedBy"] = user

    # Payload: erste 300 Zeichen der Message (für Evidence Tab)
    first_line = msg.split("\n")[0].strip()[:200]
    if first_line:
        fields["Payload"] = first_line

    return fields


def collect_eventlog_artifacts(max_events: int = 80) -> list[CollectedArtifact]:
    """Convenience-Funktion — direkt aufrufbar ohne Instanz."""
    return WindowsEventLogCollector(max_events=max_events).collect()
