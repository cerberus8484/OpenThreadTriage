# HuntingThreats Security Triage & Threat Hunting

**Version 0.7.1-dev** · 2129 Tests (100 % grün) · Ruff clean

> **N8:** `hunt_started_user_path_process` — Neuer Prozess aus AppData/Temp/Downloads → Triage-Hinweis (kein Malware-Claim)  
> **N9:** `process_network_linker` — Started Process + NetworkFlow verknüpft (PID/Name-Match) → SOC-Kontext im Detail Panel  
> **N10:** `hunt_started_user_path_process_with_network` — N8+N9 korreliert → warning/high Finding mit vollständiger Beweiskette  
Lokales Security-Triage- und Threat-Hunting-Tool für Windows.  
https://huntingthreats.de

> Sammelt Systemdaten, bewertet Schwachstellen, erkennt auffällige Zusammenhänge  
> und erstellt nachvollziehbare Findings mit Belegen und nächsten Prüfschritten.

**Kein Antivirus. Kein EDR-Ersatz. Keine automatische Malware-Entfernung.**  
Threat Hunting = Hypothesen bilden, Daten prüfen, Belege korrelieren, Findings ableiten.

---

📖 **[User Guide](docs/USER_GUIDE.md)** · [HTML](docs/USER_GUIDE.html) · [Developer Guide](docs/developer-guide.md) · [Arc42](docs/arc42.md) · [UML](docs/uml.md)

> **N11:** User Guide vollständig überarbeitet — 13 Abschnitte, N1–N10 dokumentiert, Dark SOC HTML mit Sidebar-Navigation

---

## Was es tut

```
Raw Data → Enrichment → Correlation → Finding → Next Action → Report
```

| Modul | Was | Netzwerk? |
|-------|-----|-----------|
| CVE-Scan | Installierte Software gegen NVD/NIST prüfen | Ja (NVD API) |
| PC-Sicherheitschecks | Windows Update, Antivirus/Defender, SMBv1/RDP, Hosts-Datei, Autostart, Browser-Extensions, **Geplante Aufgaben (S1)**, **Windows-Dienste (SVC-1)** | Nein |
| Netzwerkanalyse | Aktive Verbindungen & Prozesse | Opt-in |
| **Triage Findings Engine** | Korreliert Scan-Daten zu Findings mit Beweiskette | Nein |
| **Hunt Engine** | Hypothesen-basierte Findings (RemoteAccess, CveNetwork, ProcessContext) | Nein |
| **Hunt Events SOC View** | NetworkFlowEvents mit Source/Dest/Prozess/Transfer + Auto-Enrichment | Nein |
| **N1 NetworkFlow** | Typisiertes Datenmodell: Source/Dest/Direction/Process/GeoIP/CollectionMethod | Nein |
| **N2 GeoIP/ASN** | Länder + Organisation + ASN für öffentliche Ziel-IPs (gecacht, Privacy-safe) | Opt-in |
| **N3 NetworkFlow→HuntEvent** | Rohe Verbindungen als normalisierte SOC Events (external/listening/local) + Reverse-DNS-FQDN für öffentliche Ziel-IPs | Nein |
| **N4 Hunt Events NetworkFlow Tab** | Zweiter Tab auf Hunt Events Page — alle Flow-Beobachtungen mit GeoIP/Prozess | Nein |
| **N5 Hunt Events Export** | CSV + JSON Export (Finding Events + Network Flow Events) mit scan_id im Dateinamen | Nein |
| **N6 Process Snapshot Diff** | Prozesse vor/nach Scan — started/terminated erkannt via PID+created_at | Nein |
| **N7 Process Events Tab** | Dritter Tab auf Hunt Events Page — started/terminated Prozesse sichtbar | Nein |
| **N8 User-Path Process Hunt** | Prozessstart aus AppData/Temp/Downloads → warning/medium Finding, kein Malware-Claim | Nein |
| **N9 Process-Network Link** | Gestartete Prozesse ↔ NetworkFlows verknüpft (PID/Name-Match), sichtbar im Detail Panel | Nein |
| **N10 Process+Network Hunt** | N8+N9 korreliert: Benutzerpfad-Prozess mit Netzwerkaktivität → warning/high + GeoIP/ASN-Evidence | Nein |
| **H3 Autorun Registry Hunt** | Autostart-Einträge aus HKCU/HKLM Run-Keys — Benutzer-Pfade + Shell-Interpreter → warning/medium | Nein |
| **SVC-1 Windows-Dienste** | 8. Security Check — Win32_Service via Get-CimInstance, PathName/StartMode/StartName | Nein |
| **H5 Windows Service Hunt** | Dienste mit BinaryPath in Benutzer-/Temp-Pfaden oder Shell-Interpreter → warning/medium Finding | Nein |
| **H6 Unquoted Service Path Hunt** | Dienste mit Leerzeichen im BinaryPath ohne Anführungszeichen → warning/medium Finding | Nein |
| **H7 Service Masquerading Hunt** | ServiceName imitiert Windows-Kern-Prozess, BinaryPath nicht in C:\Windows\ → warning/medium Finding | Nein |
| **H8 Remote Access Tool Hunt** | Bekannte RAT/RMM-Tools cross-artifact erkennen (AnyDesk, TeamViewer, VNC ...) → warning/medium Finding | Nein |
| **H9 Suspicious Process Path Hunt** | Laufende Prozesse aus AppData/Temp/Downloads/Desktop/Public → warning/medium Finding | Nein |
| **H10 Suspicious Interpreter Hunt** | LOLBin/Script-Interpreter mit verdächtigen Flags (PowerShell -enc, mshta, Squiblydoo ...) → warning/medium | Nein |
| **H11 Network Listener Hunt** | LISTEN-Socket + proc_exe aus AppData/Temp/Downloads → warning/medium Finding (C2-Indikator) | Nein |
| **EventLog Hunt** | 17 Windows Event-IDs als Hunt Findings (4625, 4688, 7045, 1102, ...) | Nein |
| **G11 Scan Progress** | Live-Fortschritt im Triage-Run-Stepper, Background-Thread, Polling | Nein |
| **False Positive Store** | rule_id-basierte FP-Markierungen, scan-übergreifend persistiert | Nein |
| **Process Deep Context** | Signatur, Hash, Parent-Process, Pfad-Klassifikation pro Netzwerkprozess | Nein |
| **Triage Attention Score** | Transparente Prüfbedarf-Orientierung (0–100) | Nein |
| HTML-Report | Vollständig lokaler Report | Nein |
| **Web-GUI** | SOC-Dashboard im Browser | Nein |
| **Software Updater** | CVE-Pakete + winget-Befehle (read-only) | Nein |

---

## Schnellstart — CLI

```bash
pip install requests psutil jinja2
python triage.py --security-only    # lokale Checks, ~30 Sek
python triage.py                    # vollständiger Scan
```

Oder über den Launcher:

```bash
python triage_launcher.py
```

---

## Web-GUI starten

```bash
pip install flask
python web_app.py
# → http://127.0.0.1:5000
```

### Web-Routen

| Route | Beschreibung |
|-------|-------------|
| `GET /` | SOC-Dashboard — Triage Attention Score, Recent Findings, Modules |
| `GET /triage-run` | Scan-Workflow mit Stepper und Modul-Auswahl |
| `GET /findings` | Triage + Hunt Engine Findings mit Evidence-Tabellen |
| `GET /evidence` | Evidence-Seite — alle Artefakte pro Finding, Slide-in Detail-Panel |
| `GET /cve-review` | CVE-Review: CVSS-Verteilung, Handlungsbedarf, Zur Prüfung |
| `GET /updates` | Software Updater — CVE-betroffene Pakete + winget-Hinweise (read-only) |
| `GET /hunt-events` | Hunt Events SOC View — Finding Events, Network Flow Events, Process Events |
| `GET /hunt-events/export.json` | Export aller Hunt Events als JSON (N5) |
| `GET /hunt-events/export.csv` | Export aller Hunt Events als CSV (N5) |
| `GET /hunt-packs` | Hunt Packs Übersicht — registrierte Packs, Regeln, Status |
| `GET /scan-store` | Scan-Store — gespeicherte Scans, Scan-Verlauf |
| `GET /report` | Reports & Hunt Packs Hub |
| `GET /report/latest` | Letzter Scan-Report in App-Shell |
| `GET /settings` | Settings — NVD API-Key, Cache, Scan-Einstellungen, Upload opt-in |
| `POST /settings/save` | Einstellungen speichern (→ data/config.json) |
| `POST /settings/clear-cache` | NVD-Cache leeren |
| `POST /scan/security-only` | Startet lokalen Sicherheitscheck |
| `POST /scan/full` | Startet vollständige Triage (Consent erforderlich) |
| `GET /health` | Health-Check `{"status": "ok"}` |

**Web-GUI ist Read-only** — keine Patch-Installation, kein Upload über den Browser.

---

## Scan-Persistenz

Alle Web-Scans werden lokal in einer SQLite-Datenbank gespeichert:

```
triagetool/data/scans.db
```

ACID-Transaktionen + WAL-Modus — kein Datenverlust bei Server-Neustart oder Absturz.
Bis zu 50 Scans im Verlauf (FIFO). Die Datei ist in `.gitignore` — kein Commit von Scan-Daten.

Vorhandene `latest_scan.json` / `scan_history.json` werden beim ersten Start automatisch migriert.

---

## Triage Attention Score

Transparente Formel — kein Fake-Score:

```
critical Findings × 25  (max 50)
warning  Findings × 10  (max 30)
actionable CVEs   ×  8  (max 20)
Hunt Findings     ×  8  (max 16)
──────────────────────────────────
Score capped bei 100
```

**Nicht:** "System Risk Score" — der Score ist eine lokale Orientierung, kein Sicherheitsurteil.

---

## Hunt Engine

Die Hunt Engine läuft nach jedem Scan parallel zur Triage Findings Engine:

| Hunt Pack | Regel | Trigger |
|-----------|-------|---------|
| `RemoteAccessHunt` | `hunt_remote_access_stacking` | RDP aktiv + Remote-Tool im Autostart |
| `RemoteAccessHunt` | `hunt_remote_access_listening` | Remote-Tool lauscht auf Port 22/3389/5900 |
| `CveNetworkHunt` | `hunt_cve_network_exposure` | CVE ≥ 7.0 + passendes Netzwerk-Prozess |
| `UnsignedProcessNetworkHunt` | `hunt_unsigned_outbound` | Unsignierter Prozess + externe Verbindung |
| `UnsignedProcessNetworkHunt` | `hunt_suspicious_parent` | Netzwerkprozess via cmd.exe/powershell/wscript |
| `UnsignedProcessNetworkHunt` | `hunt_temp_path_process` | Exe aus Temp/Downloads + externe Verbindung |
| `StartedUserPathProcessHunt` | `hunt_started_user_path_process` | **N8:** Neuer Prozess aus AppData/Temp/Downloads während Scan |
| `ProcessNetworkActivityHunt` | `hunt_started_user_path_process_with_network` | **N10:** N8+N9 korreliert — Benutzerpfad-Prozess + Netzwerkaktivität → high confidence |
| `ScheduledTaskHunt` | `hunt_suspicious_scheduled_task` | **S2:** prüfwürdige geplante Aufgabe (AppData/Temp/Shell-Interpreter/kein Author) → warning/medium |
| `AutorunRegistryHunt` | `hunt_suspicious_autorun_registry` | **H3:** Autostart-Eintrag aus AppData/Temp/Desktop/Shell-Interpreter → warning/medium |
| `WindowsServiceHunt` | `hunt_suspicious_windows_service` | **H5:** Windows-Dienst mit BinaryPath in Benutzer-Pfad oder Shell-Interpreter → warning/medium |
| `UnquotedServicePathHunt` | `hunt_unquoted_service_path` | **H6:** Windows-Dienst mit Leerzeichen im BinaryPath ohne Anführungszeichen → warning/medium |
| `ServiceMasqueradingHunt` | `hunt_service_masquerading` | **H7:** ServiceName imitiert Windows-Kern-Prozess, Pfad nicht in C:\Windows\ → warning/medium |
| `RemoteAccessToolHunt` | `hunt_remote_access_tool` | **H8:** Bekannte RAT/RMM-Tools (AnyDesk, TeamViewer, VNC ...) in Diensten/Autostart/Tasks/Prozessen → warning/medium |
| `SuspiciousProcessPathHunt` | `hunt_suspicious_process_path` | **H9:** Laufende Prozesse aus AppData/Temp/Downloads/Desktop/Public → warning/medium |
| `SuspiciousInterpreterHunt` | `hunt_suspicious_interpreter` | **H10:** LOLBin/Interpreter mit verdächtigen Flags (PowerShell, wscript, mshta, Squiblydoo) → warning/medium |
| `NetworkListenerHunt` | `hunt_network_listener_suspicious_path` | **H11:** LISTEN-Socket mit proc_exe aus AppData/Temp → warning/medium (C2-Indikator) |
| `CorrelationEngine` | `correlation_process_trifecta` | **C1:** H9+H10+H11 für selben Prozess → Compound Finding (2/3: warning/high, 3/3: critical/high) |

Hunt-Findings erscheinen auf `/findings` (getrennt von Triage-Findings) und im vollständigen Report.

### Hunt Events SOC View (`/hunt-events`)

Hunt Findings werden als **NetworkFlowEvents** mit vollem Kontext dargestellt:

```
Hunt Finding → Auto-Enrichment → NetworkFlowEvent → SOC Event Viewer
```

| Kontext | Datenquelle |
|---------|-------------|
| Source Host/IP/Port/MAC | Evidence + lokale Interfaces |
| Destination IP/Port/FQDN/MAC | Evidence + Reverse-DNS + ARP-Tabelle |
| Process (PID, Path, Signed, Parent) | process_context Artifact |
| Transfer (Bytes Sent/Recv) | psutil I/O Counter |

**Auto-Enrichment:** Findings ohne `process_context`-Evidence werden automatisch
mit dem passenden Artifact aus dem Scan-Pool angereichert — funktioniert generisch
für alle Hunt Packs.

---

## Tests

```bash
# Vollständige Testsuite
python -m unittest discover -s tests -v
# Erwartet: 2129 Tests, 100% grün

# Lint
python -m ruff check .
```

---

## Architekturprinzipien

| Prinzip | Umsetzung |
|---------|-----------|
| Privacy by Design | Kein PII, Hostname gehashed, Netzwerk nur mit Consent |
| Lokale Anreicherung | SHA-256, Signatur, Prozesskontext — kein Upload, kein externer Check |
| Read-only Web-GUI | Keine Patch-Installation über Browser |
| Nachvollziehbarkeit | Jedes Finding hat vollständige Beweiskette |
| Keine Panikmeldungen | Keine Aussagen wie "Malware", "infiziert", "kompromittiert" |
| Transparenz | Score-Formel sichtbar, needs_review ≠ Alarm |
| Test-first | Jede neue Funktion braucht Tests vor der Implementierung |

---

## Sicherheitshinweise

- **needs_review** bedeutet: prüfwürdig, nicht automatisch bestätigt gefährdet
- **CVE score=None** aus NVD wird neutral (low) behandelt — kein falscher Alarm
- **Netzwerkanalyse** nur mit expliziter Nutzerbestätigung
- **Patch-Installation** nur über CLI mit Bestätigung pro Paket — niemals automatisch
