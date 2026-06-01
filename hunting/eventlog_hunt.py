"""EventLogHunt — Hunt Pack fuer Windows Event Log Eintraege.

Analysiert CollectedArtifacts vom Typ 'event_log_entry' und erstellt
pro interessantem Ereignis ein Finding.

Regeln (17 Event-IDs):
  auth_failure    — 4625 fehlgeschlagene Anmeldung
  auth_explicit   — 4648 explizite Credentials
  auth_ntlm       — 4776 NTLM-Versuch
  privilege       — 4672 Sonderrechte zugewiesen
  account_created — 4720 Konto erstellt
  account_enabled — 4722 Konto aktiviert
  account_disabled— 4725 Konto deaktiviert
  account_deleted — 4726 Konto geloescht
  group_add       — 4732 Gruppe: Mitglied hinzugefuegt
  group_remove    — 4733 Gruppe: Mitglied entfernt
  task_created    — 4698 Geplante Aufgabe erstellt
  task_deleted    — 4699 Geplante Aufgabe geloescht
  task_updated    — 4702 Geplante Aufgabe geaendert
  service_sec     — 4697 Dienst installiert (Security Log)
  service_sys     — 7045 Neuer Dienst (System Log)
  process_created — 4688 Prozess erstellt
  log_cleared     — 1102 / 104 Protokoll geloescht

Noise-Reduktion:
  - Max 10 Findings pro Regel (haeufigstem Event-Typ)
  - 4688 (Prozess erstellt) auf 5 begrenzt — sehr frequent
  - 4672 (Sonderrechte) auf 3 begrenzt — sehr frequent fuer Admin-Sessions
"""

from __future__ import annotations

from collectors.base_collector import CollectedArtifact
from findings import Evidence, Finding
from hunting.base_hunt import BaseHunt

# ─────────────────────────────────────────────────────────────
# Regel-Tabelle
# ─────────────────────────────────────────────────────────────

# EventID → (rule_id, severity, confidence, category, title, summary, empfehlung, max_per_run)
_RULE_MAP: dict[int, tuple[str, str, str, str, str, str, str, int]] = {
    4625: (
        "hunt_failed_logon",
        "warning", "medium", "auth_failure",
        "Fehlgeschlagene Anmeldung erkannt",
        "Ein Anmeldeversuch ist fehlgeschlagen. Mehrere Einträge in kurzer Zeit "
        "können auf einen Brute-Force-Angriff hinweisen.",
        "Prüfe Account-Name und Quell-IP im Event-Log. Bei gehäuften Fehlern: "
        "Account-Lockout-Policy prüfen und Quell-IP sperren.",
        10,
    ),
    4648: (
        "hunt_explicit_credential_logon",
        "warning", "medium", "auth_explicit",
        "Anmeldung mit expliziten Credentials",
        "Ein Prozess hat sich mit explizit angegebenen Credentials angemeldet — "
        "typisch für Pass-the-Hash oder credential stuffing.",
        "Prüfe welcher Prozess die Credentials verwendet und von welchem Konto. "
        "Lateral-Movement-Indikator wenn Konto ungewöhnlich ist.",
        10,
    ),
    4776: (
        "hunt_ntlm_auth",
        "info", "low", "auth_ntlm",
        "NTLM-Authentifizierungsversuch",
        "Ein NTLM-Authentifizierungsversuch wurde protokolliert.",
        "NTLM ist veraltet. Prüfe ob NTLMv1 in Netzwerkeinstellungen deaktiviert ist.",
        5,
    ),
    4672: (
        "hunt_special_privileges",
        "info", "low", "privilege",
        "Sonderrechte (SeDebugPrivilege u.a.) zugewiesen",
        "Einem Konto wurden erweiterte Systemrechte zugewiesen. "
        "Für Administratoren normal — für Standardkonten ungewöhnlich.",
        "Prüfe ob das Konto Administrator-Rechte haben sollte. "
        "Unerwartete Sonderrechte können auf Privilege-Escalation hinweisen.",
        3,
    ),
    4720: (
        "hunt_account_created",
        "warning", "high", "account_change",
        "Neues Benutzerkonto erstellt",
        "Ein neues Windows-Benutzerkonto wurde angelegt. "
        "Unautorisierte Konten können als Backdoor dienen.",
        "Prüfe ob das Konto von einem autorisierten Administrator erstellt wurde. "
        "Unbekannte Konten sofort deaktivieren und untersuchen.",
        10,
    ),
    4722: (
        "hunt_account_enabled",
        "warning", "medium", "account_change",
        "Deaktiviertes Benutzerkonto reaktiviert",
        "Ein zuvor deaktiviertes Konto wurde wieder aktiviert.",
        "Prüfe ob die Aktivierung autorisiert war. "
        "Angreifer reaktivieren oft alte Konten als Backdoor.",
        10,
    ),
    4725: (
        "hunt_account_disabled",
        "info", "low", "account_change",
        "Benutzerkonto deaktiviert",
        "Ein Benutzerkonto wurde deaktiviert.",
        "Prüfe ob die Deaktivierung erwartet war oder ob ein Konto unberechtigt gesperrt wurde.",
        10,
    ),
    4726: (
        "hunt_account_deleted",
        "warning", "high", "account_change",
        "Benutzerkonto gelöscht",
        "Ein Benutzerkonto wurde permanent gelöscht — "
        "kann auf Spuren-Beseitigung hinweisen.",
        "Prüfe ob die Löschung autorisiert war. "
        "Gelöschte Konten können auf Clean-up nach einem Angriff hinweisen.",
        10,
    ),
    4732: (
        "hunt_group_member_added",
        "warning", "medium", "account_change",
        "Mitglied zu Sicherheitsgruppe hinzugefügt",
        "Ein Benutzer wurde einer Windows-Sicherheitsgruppe hinzugefügt. "
        "Aufnahme in privilegierte Gruppen (Administrators, Domain Admins) ist kritisch.",
        "Prüfe Gruppe und Konto. Hinzufügen zu Admin-Gruppen erfordert besondere Prüfung.",
        10,
    ),
    4733: (
        "hunt_group_member_removed",
        "info", "low", "account_change",
        "Mitglied aus Sicherheitsgruppe entfernt",
        "Ein Benutzer wurde aus einer Sicherheitsgruppe entfernt.",
        "Prüfe ob die Entfernung autorisiert war.",
        10,
    ),
    4698: (
        "hunt_scheduled_task_created",
        "warning", "high", "persistence",
        "Geplante Aufgabe erstellt",
        "Eine neue geplante Windows-Aufgabe wurde erstellt — "
        "klassischer Persistenz-Mechanismus, der von Bedrohungsakteuren genutzt wird.",
        "Prüfe Task-Name und Ausführdatei im Windows Task Scheduler. "
        "Unbekannte Tasks deaktivieren und Pfad der Exe prüfen.",
        10,
    ),
    4699: (
        "hunt_scheduled_task_deleted",
        "info", "low", "persistence",
        "Geplante Aufgabe gelöscht",
        "Eine geplante Aufgabe wurde gelöscht.",
        "Prüfe ob der gelöschte Task bekannt war. "
        "Angreifer löschen Tasks um Spuren zu beseitigen.",
        10,
    ),
    4702: (
        "hunt_scheduled_task_updated",
        "warning", "medium", "persistence",
        "Geplante Aufgabe geändert",
        "Eine bestehende geplante Aufgabe wurde modifiziert — "
        "Persistenz durch Überschreiben bekannter Tasks.",
        "Prüfe was an der Aufgabe geändert wurde. "
        "Geänderte Exe-Pfade oder Ausführzeiten sind besonders verdächtig.",
        10,
    ),
    4697: (
        "hunt_service_installed_sec",
        "warning", "high", "persistence",
        "Neuer Dienst installiert (Security Log)",
        "Ein neuer Windows-Dienst wurde im Security-Log protokolliert.",
        "Prüfe Dienstname und Exe unter services.msc. "
        "Unbekannte Dienste sofort deaktivieren.",
        10,
    ),
    7045: (
        "hunt_new_service",
        "warning", "high", "persistence",
        "Neuer Windows-Dienst installiert (System Log)",
        "Ein neuer Dienst wurde im System-Log als installiert protokolliert — "
        "häufiger Persistenz-Mechanismus.",
        "Prüfe Dienstname und ImagePath unter services.msc. "
        "Dienste aus Temp/AppData sind besonders verdächtig.",
        10,
    ),
    4688: (
        "hunt_process_created",
        "info", "low", "process",
        "Prozess erstellt (Event Log)",
        "Ein neuer Prozess wurde im Security-Log protokolliert.",
        "Prüfe Prozess-Pfad und Parent-Prozess. "
        "Prozesse aus Temp/Downloads/AppData besonders beachten.",
        5,
    ),
    1102: (
        "hunt_security_log_cleared",
        "critical", "high", "anti_forensics",
        "Windows-Sicherheitsprotokoll gelöscht",
        "Das Windows-Sicherheits-Eventlog wurde gelöscht — "
        "starker Indikator für Anti-Forensik-Maßnahmen.",
        "Sofort handeln: Prüfe wer das Log gelöscht hat. "
        "Forensische Analyse des Systems empfohlen.",
        10,
    ),
    104: (
        "hunt_system_log_cleared",
        "critical", "high", "anti_forensics",
        "Windows-System-Log gelöscht",
        "Das Windows-System-Eventlog wurde gelöscht.",
        "Prüfe wer das Log gelöscht hat. "
        "Indikator für Anti-Forensik-Maßnahmen.",
        10,
    ),
}


class EventLogHunt(BaseHunt):
    """Hunt Pack — analysiert Windows Event Log Eintraege."""

    def hunt(self, artifacts: list[CollectedArtifact]) -> list[Finding]:
        el_artifacts = [
            a for a in artifacts
            if getattr(a, "artifact_type", "") == "event_log_entry"
            and getattr(a, "source", "") == "windows_eventlog"
        ]
        if not el_artifacts:
            return []

        results: list[Finding] = []
        rule_counts: dict[str, int] = {}

        for art in el_artifacts:
            eid = _parse_event_id(art)
            if eid not in _RULE_MAP:
                continue

            rule_id, severity, confidence, category, title, summary, rec, max_count = _RULE_MAP[eid]

            # Noise-Begrenzung
            if rule_counts.get(rule_id, 0) >= max_count:
                continue
            rule_counts[rule_id] = rule_counts.get(rule_id, 0) + 1

            # Eindeutige ID aus RecordID + EventID
            raw_ref = getattr(art, "raw_ref", "") or ""
            record_num = raw_ref.replace("RecordID:", "").strip() or str(len(results))
            finding_id = f"H-EL-{eid}-{record_num}"

            evidence = Evidence(
                source=getattr(art, "source", "windows_eventlog"),
                check_id=f"eventlog_{eid}",
                title=f"{getattr(art, 'name', '')}: {title}",
                value=getattr(art, "value", ""),
                raw_ref=raw_ref or None,
            )
            results.append(Finding(
                finding_id=finding_id,
                rule_id=rule_id,
                severity=severity,
                confidence=confidence,
                category=category,
                title=f"[EventLog] {title}",
                summary=summary,
                evidence=(evidence,),
                recommendation=rec,
            ))

        return results


def _parse_event_id(art: object) -> int:
    """Extrahiert EventID aus Artifact-Name ('Security/4625' → 4625)."""
    name = getattr(art, "name", "") or ""
    try:
        return int(name.split("/")[-1])
    except (ValueError, IndexError):
        return 0
