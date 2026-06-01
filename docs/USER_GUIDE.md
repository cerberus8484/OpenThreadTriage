# User Guide — HuntingThreats Security Triage & Threat Hunting

**Stand:** 2026-05-27 (v0.7.1-dev)  
**Für:** Privatnutzer, Home-Office-Nutzer und Einsteiger in die IT-Sicherheitsanalyse.

---

## 1. Was ist dieses Tool?

HuntingThreats ist ein **lokales Security-Triage- und Threat-Hunting-Tool für Windows**.  
Es sammelt Systemdaten, bewertet Schwachstellen, erkennt auffällige Zusammenhänge  
und erstellt nachvollziehbare Befunde mit Belegen und nächsten Prüfschritten.

```
Raw Data → Enrichment → Correlation → Finding → Next Action → Report
```

**Was das Tool konkret tut:**

- Installierte Programme gegen bekannte Sicherheitslücken (CVE-Datenbank) prüfen
- Lokale Windows-Konfiguration prüfen (Updates, Virenschutz, Remote-Zugänge, Firewall)
- Aktive Netzwerkverbindungen mit Prozesszuordnung analysieren (nur mit deiner Zustimmung)
- Auffällige Zusammenhänge zwischen Befunden erkennen und korrelieren
- Prozessaktivität während des Scans beobachten
- Nachvollziehbare Befunde mit vollständiger Beweiskette ausgeben

**Threat Hunting bedeutet:**  
Hypothesen bilden, Daten prüfen, Belege korrelieren — nicht automatisch Malware finden.

---

## 2. Was das Tool NICHT tut

| Das Tool tut das NICHT |
|------------------------|
| Es findet keine Malware direkt |
| Es behauptet nie "Malware gefunden" oder "System kompromittiert" |
| Es löscht oder ändert keine Dateien |
| Es installiert ohne deine Bestätigung keine Updates |
| Es lädt keine persönlichen Daten hoch |
| Es ersetzt keinen Antivirus |
| Es ist kein EDR (Endpoint Detection & Response) |
| Es macht keinen Packet-Capture oder Deep Packet Inspection |
| Es gibt keine Garantie auf vollständige Erkennung |

**Wenn das Tool etwas als "auffällig" markiert, bedeutet das: prüfwürdig — nicht automatisch gefährlich.**

---

## 3. Schnellstart

### CLI

```bash
pip install requests psutil jinja2 flask
python triage.py --security-only    # nur lokale Checks, ~30 Sek
python triage.py                    # vollständiger Scan
```

### Web-GUI (empfohlen)

```bash
python web_app.py
# → Browser: http://127.0.0.1:5000
```

**Triage Run starten:**

1. `http://127.0.0.1:5000` aufrufen
2. Auf **Triage Run** klicken
3. Scan-Profil wählen (Security-Only oder Full Scan)
4. Bei Full Scan: Netzwerkanalyse-Zustimmung bestätigen
5. Ergebnisse auf der **Findings**-Seite und im **Dashboard** ansehen

### Web-GUI Übersicht — alle Seiten

| Seite | URL | Was du siehst |
|-------|-----|--------------|
| Dashboard | `/` | Triage Attention Score, Stats-Karten, letzter Scan |
| Triage Run | `/triage-run` | Scan starten, Profil wählen, Live-Fortschritt |
| Findings | `/findings` | Triage- und Hunt-Engine-Befunde mit Evidence |
| Finding Detail | `/evidence` | Alle Belege aus allen Findings durchsuchen |
| CVE Review | `/cve-review` | CVE-Treffer: CVSS, Confidence, Software-Version |
| Software Updater | `/updates` | Pakete mit CVEs, winget-Befehle (read-only) |
| Hunt Events | `/hunt-events` | SOC View: Finding Events, Network Flows, Process Events |
| Hunt Packs | `/hunt-packs` | Registrierte Hunt-Regeln und deren Status |
| Scan Store | `/scan-store` | Gespeicherte Scans, Verlauf |
| Reports | `/report` | Report-Hub: letzter Scan als HTML |
| Settings | `/settings` | NVD API-Key, Cache, Upload opt-in |

---

## 4. Dashboard verstehen

Das Dashboard (`/`) ist deine Zentrale nach einem Scan.

### Triage Attention Score

```
critical Findings × 25  (max 50)
warning  Findings × 10  (max 30)
actionable CVEs   ×  8  (max 20)
Hunt Findings     ×  8  (max 16)
──────────────────────────────────
Score capped bei 100
```

**Der Score ist keine Risikobewertung.** Er zeigt wie viel Prüfbedarf nach dem Scan besteht.  
0 bedeutet: nichts Auffälliges erkannt. 100 bedeutet: mehrere ernste Befunde die Aufmerksamkeit erfordern.  
Es gibt keine Stufe "infiziert" oder "sicher" — nur mehr oder weniger Prüfbedarf.

### Stats-Karten

Die Karten zeigen auf einen Blick:
- Anzahl Findings (Triage + Hunt Engine)
- Anzahl CVEs (gesamt / actionable)
- Anzahl Netzwerkverbindungen
- Anzahl Sicherheitschecks

### Leerzustand

Wenn noch kein Scan gelaufen ist, zeigt das Dashboard "Noch kein Scan" — keine Fake-Daten, kein Demo-Alarm.

---

## 5. Triage Run — Scan starten

Auf der **Triage Run**-Seite (`/triage-run`) kannst du einen Scan starten.

### Scan-Profile

| Profil | Was läuft | Dauer | Wann nutzen |
|--------|-----------|-------|-------------|
| **Security-Only** | Nur lokale Windows-Checks | ~30 Sek | Schnell zwischendurch |
| **Full Triage** | CVE + Netzwerk + Sicherheits-Checks + Hunt Engine | ~3–10 Min | Regelmäßig / gründlich |

### Was beim Full Scan passiert

Der Full Scan durchläuft diese Schritte:

1. **Systemdaten** — Betriebssystem, Hostname (anonymisiert), RAM, CPU
2. **Software-Inventar** — alle installierten Programme aus der Windows Registry
3. **CVE-Scan** — abgleich mit NVD-Datenbank (Internet nötig)
4. **Netzwerkanalyse** — aktive Verbindungen und Prozesse (nur nach Zustimmung)
5. **Artefakte** — Windows EventLog-Einträge und Prozesskontext
6. **Findings** — Korrelation aller Daten zu Befunden mit Beweiskette
7. **Report** — Speichern und Anzeigen der Ergebnisse

### PC-Sicherheitschecks — was geprüft wird

Der Security-Only-Scan und der Full Scan führen diese lokalen Checks aus:

| Check | check_id | Was wird geprüft |
|-------|----------|-----------------|
| Windows Update | `windows_update` | Letztes installiertes Update — bei altem Stand: warning |
| Antivirus / Defender | `antivirus` | Windows Defender aktiv, aktuell, Echtzeitschutz an |
| SMBv1 / RDP | `smb_rdp` | SMBv1 deaktiviert, RDP-Zugang gesichert |
| Hosts-Datei | `hosts_file` | Ungewöhnliche Einträge in `C:\Windows\System32\drivers\etc\hosts` |
| Autostart-Einträge | `autostart` | Registry Run-Keys und Startup-Ordner auf unbekannte Einträge |
| Browser-Extensions | `browser_extensions` | Chrome, Edge, Brave, Firefox — Erweiterungen sichtbar machen |
| Geplante Aufgaben | `scheduled_tasks` | Windows Scheduled Tasks — prüft Execute-Pfad, Interpreter, Author |

**Zu „Geplante Aufgaben":** Ein `warning` bedeutet, dass ein Task aus einem ungewöhnlichen Pfad startet (z.B. `AppData`, `Temp`, `Downloads`), einen Shell-Interpreter nutzt (`powershell.exe`, `cmd.exe`, `wscript.exe`) oder keinen Author hat. Das ist ein Hinweis zum Prüfen — nicht ein Beweis für einen Angriff. Microsoft/Windows-Systempfade werden nicht bewertet. Das Tool deaktiviert oder verändert keine Tasks.

### Netzwerkanalyse-Consent

Bevor die Netzwerkanalyse startet, erscheint eine Bestätigungsabfrage.  
**Ohne deine Zustimmung wird keine Netzwerkanalyse durchgeführt.**  
Es werden keine Paketinhalte gelesen — nur Verbindungsmetadaten (IP, Port, Prozess).

---

## 6. Findings verstehen

Findings sind die korrelierten Befunde des Scans — keine rohen Einzeldaten, sondern fertig ausgewertete Ergebnisse mit Beweiskette.

### Severity (Schweregrad)

| Severity | Bedeutung |
|----------|-----------|
| **critical** | Dringender Handlungsbedarf — prüf das zuerst |
| **warning** | Auffälligkeit — prüfen, aber kein sofortiger Alarm |
| **info** | Hinweis — kein Handlungsbedarf, aber zur Kenntnis |

### Confidence (Sicherheit des Befunds)

| Confidence | Bedeutung |
|------------|-----------|
| **high** | Mehrere unabhängige Signale bestätigen sich gegenseitig |
| **medium** | Ein Signal, aber nicht abschließend bewiesen |
| **low** | Möglicher Hinweis, aber viele Erklärungen denkbar |

**Beispiel:** Ein Prozess aus einem Temp-Pfad, der gleichzeitig eine externe Netzwerkverbindung hat → `warning / high`. Zwei unabhängige Signale zusammen sind stärker als eines allein.

> **Wichtig:** `warning / high` ist kein Beweis für eine Kompromittierung.  
> Es bedeutet: dieses Signal verdient Aufmerksamkeit — nicht: "Das System ist infiziert."  
> `critical` bedeutet: priorisiere das. Nicht: "Angreifer ist aktiv."  
> Die Confidence beschreibt die Signalqualität, nicht die Schuld.

### Category (Kategorie)

| Category | Beschreibung |
|----------|--------------|
| `remote_access` | Remote-Zugang / Fernwartungstools |
| `patch_gap` | Software mit bekannten Sicherheitslücken |
| `process_activity` | Auffällige Prozessaktivität |
| `process_network_activity` | Prozess + Netzwerkaktivität kombiniert |
| `event_log` | Windows Event Log Einträge |

### Rule ID

Jedes Finding hat eine eindeutige `rule_id` — die Regel die den Befund ausgelöst hat.  
Diese ID ist reproduzierbar: bei einem erneuten Scan mit den gleichen Bedingungen löst die gleiche Regel aus.

Beispiele:
- `hunt_started_user_path_process` — N8: neuer Prozess aus Benutzerpfad während Scan
- `hunt_started_user_path_process_with_network` — N10: selbiger Prozess mit Netzwerkaktivität
- `hunt_remote_access_listening` — Remote-Tool lauscht auf bekanntem Remote-Port
- `hunt_suspicious_scheduled_task` — S2: geplante Aufgabe aus ungewöhnlichem Pfad oder mit Shell-Interpreter

### Recommendation

Jedes Finding enthält konkrete nächste Schritte — was du prüfen sollst.  
Das Tool gibt Empfehlungen, handelt aber nicht selbst.

---

## 7. Evidence & Traceability

Evidence (Belege) sind die Rohdaten hinter jedem Finding.  
Das Prinzip: jeder Befund muss auf konkrete Daten zurückführbar sein.

```
Raw Data (Registry, Netzwerk, EventLog)
    ↓
Artifact (gesammelt + angereichert)
    ↓
Evidence (Source, Check-ID, Wert, Raw Reference)
    ↓
Finding (korreliert, bewertet, mit Empfehlung)
```

### Evidence-Typen

| Source | Bedeutung |
|--------|-----------|
| `security_check` | Aus lokalen Windows-Sicherheitschecks |
| `network` | Aus der Netzwerkanalyse |
| `cve` | Aus dem CVE-Scan |
| `process_snapshot_diff` | Prozessänderungen während des Scans |
| `network_flow` | Einzelne Netzwerkverbindung mit Prozesszuordnung |
| `geoip` | Geographische Zuordnung einer IP-Adresse |
| `event_log` | Windows Event Log Eintrag |

### Evidence-Seite (`/evidence`)

Zeigt alle Belege aus allen Findings als durchsuchbare Liste.  
Klick auf eine Zeile öffnet das vollständige Detail-Panel rechts.  
Filter nach Source und Engine möglich.

**Warum das wichtig ist:** Du siehst nicht nur "auffällig" — du siehst *warum* und *woher*.

### Konkrete Beweisketten — Beispiele

| Rohdaten | → Artefakt | → Evidence | → Finding |
|----------|------------|-----------|-----------|
| `psutil` Verbindung `python.exe:49200 → 8.8.8.8:443` | NetworkFlow | `network_flow` | `hunt_unsigned_outbound` |
| Prozess-Snapshot vor/nach Scan | ProcessDiff | `process_snapshot_diff` | `hunt_started_user_path_process` |
| Beide kombiniert | NetworkFlow + ProcessDiff | `network_flow` + `process_snapshot_diff` | `hunt_started_user_path_process_with_network` |
| NVD API → CVE-7045 + Prozess `chrome.exe` | CVE + Network | `cve` + `network` | `hunt_cve_network_exposure` |
| `Get-ScheduledTask` → `⚠ Task` mit `AppData`-Pfad | ScheduledTask Artifact | `security_check` | `hunt_suspicious_scheduled_task` |

Die Rule-ID im Finding zeigt immer welche Regel ausgelöst hat. Die Evidence zeigt welche Rohdaten dazu geführt haben.

---

## 8. CVE Review

Die CVE Review-Seite (`/cve-review`) zeigt alle Schwachstellen-Treffer aus dem NVD-Abgleich.

### Confidence-Stufen

| Confidence | Bedeutung |
|------------|-----------|
| **confirmed** | Installierte Version liegt sicher im bekannten Versionsbereich der CVE |
| **likely** | Wahrscheinlicher Treffer — Versionsbereich nicht vollständig bekannt |
| **needs_review** | CVE passt zum Produkt, aber keine verlässliche Versionszuordnung möglich |

**needs_review ist kein Alarm.** Es bedeutet: Schau dir das einmal an.  
Typische Gründe für needs_review:
- CVE ist alt (≥ 8 Jahre) ohne Versionsbereich
- CVE hat keine CPE-Konfigurationsdaten
- Produktname-Match, aber Version nicht verifizierbar

### Software Updater (`/updates`)

Zeigt alle Pakete mit CVEs und winget-Befehle zum Kopieren.  
**Das Web-Dashboard installiert keine Updates.** Befehle müssen manuell in der CLI ausgeführt werden — dort wird jedes Update einzeln bestätigt.

### False Positives

Findings können als False Positive markiert werden.  
Markierte Findings werden aus der Score-Berechnung ausgenommen und bleiben dauerhaft gespeichert — auch über Scan-Neustarts hinaus.

---

## 9. Hunt Events — SOC Event Viewer

Die Hunt Events-Seite (`/hunt-events`) ist der SOC-Event-Viewer des Tools.  
Sie zeigt drei Ebenen von Telemetrie-Daten in getrennten Tabs.

### Tab 1 — Finding Events

Korrelierte Hunt-Engine-Befunde als Event-Liste:
- Severity-Badge, Rule-ID, Kategorie, Zusammenfassung
- **Detail-Panel rechts** (Klick auf Event):
  - **Übersicht** — Severity, Confidence, Zusammenfassung, Empfehlung
  - **Process Context** — PID, Exe-Pfad, Signatur, Parent-Prozess, User
  - **Network Context** — Source (Host, MAC, IP, Port), Destination (IP, Port, FQDN), State, Direction
  - **Evidence** — alle Belege mit Source und Wert
  - **Netzwerkaktivität** (N9) — wenn der Prozess eine NetworkFlow-Verbindung hatte

### Tab 2 — Network Flow Events

Alle aktiven Netzwerkverbindungen aus dem letzten Full Scan.  
Jede Zeile ist eine **Beobachtung** — kein automatischer Befund.

| Feld | Bedeutung |
|------|-----------|
| `source_ip` | Lokale IP-Adresse des Rechners |
| `source_mac` | MAC-Adresse des lokalen Interfaces (sofern bekannt) |
| `destination_ip` | Ziel-IP-Adresse |
| `destination_fqdn` | Hostname des Ziels via PTR-/Reverse-DNS (sofern vorhanden, sonst `—`) |
| `geoip_country` | Land der Ziel-IP (nur öffentliche IPs, sofern in Datenbank) |
| `geoip_org` | Betreiber-Organisation der Ziel-IP |
| `geoip_asn` | Autonomes System (z.B. `AS16509 Amazon.com`) |
| `direction` | OUTBOUND (ausgehend) / LISTEN (lauschend) / LOCAL (intern) |
| `status` | ESTABLISHED, LISTEN, TIME_WAIT, CLOSE_WAIT, ... |
| `process` | Prozessname und PID |
| `protocol` | TCP / UDP |

**Warum Bytes Sent/Recv fehlen:** Das Tool macht keinen Packet-Capture.  
psutil erfasst nur Verbindungsmetadaten — keine Inhalte, keine laufenden Byte-Zähler pro Verbindung.

**Filter:** Direction, Prozessname, Destination, Severity.

### FQDN — Reverse DNS

`destination_fqdn` entsteht durch einen **PTR-Lookup** (Reverse DNS) zur Ziel-IP.  
Nicht jede IP hat einen PTR-Eintrag — `—` bei FQDN ist kein Fehler, sondern normales Verhalten.

| Situation | FQDN |
|-----------|------|
| Öffentliche IP mit PTR-Eintrag | `lb-140-82-112-25-iad.github.com` |
| Öffentliche IP ohne PTR-Eintrag | `—` (z.B. viele Cloud-IPs) |
| Private/LAN IP (192.168.x.x, 10.x.x.x) | `—` (kein Lookup — Privacy by Design) |
| LISTEN-Socket ohne Gegenstelle | `—` (kein Ziel vorhanden) |

Private IPs werden **nie** extern aufgelöst — weder für GeoIP noch für DNS.

### GeoIP und ASN — Kontext, kein Beweis

GeoIP-Daten (Land, Stadt, Organisation, ASN) sind **Kontextinformation** — keine Sicherheitsaussage.

Was GeoIP zeigt:
- In welchem Land die Ziel-IP registriert ist (nicht zwingend wo der Server steht)
- Welche Organisation die IP betreibt (oft CDN oder Cloud-Provider)
- Welche ASN-Nummer der Netzbetreiber hat

Was GeoIP **nicht zeigt:**
- Wer der eigentliche Dienst hinter der IP ist
- Ob die Verbindung gut oder schlecht ist
- Ob eine Verbindung zu einem Cloud-Provider verdächtig ist

**Beispiel:** `AS16509 Amazon.com` bedeutet: die IP gehört zu AWS.  
Das kann ein legitimer Update-Server, ein CDN, eine SaaS-App oder theoretisch auch etwas anderes sein.  
GeoIP allein ist kein Beweis für irgendetwas.

`GeoIP Unknown` ist erlaubt — nicht jede öffentliche IP ist in der Geolokalisierungsdatenbank bekannt.

### Tab 3 — Process Events

Prozesse die **während des Scans** gestartet oder beendet wurden:

| Badge | Bedeutung |
|-------|-----------|
| **STARTED** (grün) | Prozess nach Before-Snapshot neu gestartet |
| **TERMINATED** (grau) | Prozess nach Before-Snapshot beendet |

Das Tool macht einen Snapshot vor dem Scan und einen danach. Die Differenz zeigt was sich verändert hat.

**Detail-Panel** zeigt:
- PID, Name, Exe-Pfad, Username, Parent-PID
- Verknüpfte Netzwerkaktivität (N9/N10) — wenn der gestartete Prozess eine Verbindung hatte

**Warum das nützlich ist:** Ein Prozess der *während des Scans* startet und gleichzeitig eine Netzwerkverbindung öffnet ist ein stärkeres Signal als beides einzeln.

### Stats-Karten oben

8 Karten in zwei Reihen zeigen auf einen Blick:
- Anzahl Finding Events und Network Flow Events
- External Connections, Listening Ports
- GeoIP-angereicherte Flows
- Gestartete / beendete Prozesse während Scan
- Unveränderte Prozesse

### Export (N5)

```
/hunt-events/export.json  →  Finding Events + Network Flow Events als JSON
/hunt-events/export.csv   →  Finding Events + Network Flow Events als CSV
```

Der Dateiname enthält die Scan-ID zur Nachverfolgbarkeit.

**Was der Export enthält:**
- Finding Events: Severity, Confidence, Category, Rule-ID, Evidence
- Network Flow Events: IP-Adressen, Ports, FQDN, GeoIP, Prozess, Direction, Status

**Was der Export NICHT enthält:**
- Paketinhalte oder Traffic-Mitschnitte
- Passwörter oder Credentials
- Bytes-Zähler pro Verbindung (psutil liefert keine per-Connection-Bytes)
- Prozess-Memory-Dumps
- Persönliche Dateien oder Dokumente

Der Export ist für technische Weiterverarbeitung gedacht — z.B. in Excel/Python oder zur Übergabe an einen Analysten.

---

## 10. Scan Store

Der Scan Store (`/scan-store`) zeigt alle gespeicherten Scans.

- Alle Scans werden in einer lokalen **SQLite-Datenbank** gespeichert (`data/scans.db`)
- Scans überleben Server-Neustarts und Abstürze — ACID-Transaktionen, kein Datenverlust
- Bis zu **50 Scans** im Verlauf (älteste werden automatisch entfernt)
- Kein automatischer Upload, kein Cloud-Backup

**Datei-Persistenz:**
```
data/scans.db    → SQLite-Datenbank, alle Scans (in .gitignore)
data/config.json → Einstellungen (in .gitignore)
```

---

## 11. Datenschutz

| Was | Wie behandelt |
|-----|---------------|
| Hostname | SHA-256 gehasht — nie im Klartext gespeichert oder übertragen |
| Software-Inventar | Bleibt lokal. Upload nur mit explizitem opt-in |
| CVE-Abfragen | Nur Produktname + Version an NVD gesendet — keine System-Infos |
| Netzwerkanalyse | Nur nach deiner Zustimmung. Keine Paketinhalte, kein Deep Packet Inspection |
| GeoIP | Nur öffentliche IP-Adressen werden nachgeschlagen. Gecacht, kein wiederholter Upload |
| Private IPs | 192.168.x.x, 10.x.x.x etc. werden nie an GeoIP-Dienste gesendet |
| Cache | Lokal unter `~/.huntingthreats/cache/` |
| Process Events | Lokale Erfassung — keine Übertragung |
| Hunt Findings | Lokal gespeichert — kein Upload |
| E-Mail-Check | Deaktiviert — wird nicht abgefragt |

**Privacy by Design:** Das Tool ist so gebaut, dass Privatsphäre die Grundeinstellung ist — nicht eine Option.

---

## 12. Grenzen des Tools

Das Tool ist transparent über das was es kann und was nicht.

### Was es kann

- Bekannte CVEs für installierte Software finden
- Lokale Windows-Fehlkonfigurationen erkennen
- Aktive Netzwerkverbindungen sichtbar machen
- Mehrere unabhängige Signale zu einer Beweiskette korrelieren
- Bei konvergierenden High-Confidence-Befunden einen begründeten Verdacht auf Kompromittierung formulieren — mit expliziter Confidence-Angabe
- Einen strukturierten Ausgangspunkt für weitere Analyse liefern

### Was es nicht kann

- **Unbekannte Malware erkennen** — das Tool kennt nur was in der NVD steht
- **Zero-Day-Angriffe erkennen** — CVEs müssen veröffentlicht sein
- **Absoluten forensischen Beweis für eine Kompromittierung erbringen** — keine gerichtsverwertbare Chain of Custody, kein Memory-Forensik, kein Kernel-Callstack. Mehrere konvergierende High-Confidence-Signale stützen aber einen begründeten Verdacht, der eine Untersuchung rechtfertigt.
- **Paketinhalte analysieren** — kein Packet Capture, kein DPI
- **Bytes pro Verbindung messen** — die OS-Verbindungstabelle (`GetExtendedTcpTable` / `/proc/net/tcp`) liefert Verbindungsstatus, nicht Traffic-Zähler. `bytes_sent`/`bytes_received` sind daher immer leer. Per-Flow-Bytes wären nur mit ETW, WFP oder Packet-Capture möglich — das würde Admin-Rechte und einen Kernel-Treiber voraussetzen.
- **Als SIEM, EDR oder Antivirus dienen** — kein Ersatz für professionelles SIEM/EDR
- **Garantieren dass kein Angreifer aktiv ist** — ein sauberer Scan schließt aktive Angriffe nicht aus
- **Alte Scan-Daten nachträglich anreichern** — FQDN, GeoIP und Process Events werden beim Scan-Zeitpunkt erfasst; alte gespeicherte Scans haben diese Felder ggf. leer
- **Zeitpläne geplanter Aufgaben anzeigen** — Trigger (wann ein Task startet: täglich, bei Anmeldung, alle 5 Min) sind in S1 nicht erfasst. `Execute`, `Arguments`, `Author` und `TaskPath` sind vorhanden; Trigger folgen in einem späteren Update.

**Das Tool sagt nie:**  
❌ "Dein System ist infiziert"  
❌ "Malware gefunden"  
❌ "Dein System wurde gehackt"

**Das Tool sagt:**  
✅ "Dieser Prozessstart ist prüfwürdig"  
✅ "Diese CVE passt zu deiner Software-Version"  
✅ "Diese Verbindung hat eine externe Ziel-IP — bitte prüfen"

---

## 13. Troubleshooting

### Kein Scan sichtbar — Dashboard leer

Noch kein Scan gelaufen. Gehe zu **Triage Run** und starte einen Scan.

### Full Scan dauert sehr lange

CVE-Scan schlägt NVD-API-Rate-Limits. Lösung:  
1. Kostenlosen NVD API-Key holen: [nvd.nist.gov/developers/request-an-api-key](https://nvd.nist.gov/developers/request-an-api-key)  
2. Key in den Settings eingeben: `http://127.0.0.1:5000/settings`

### GeoIP zeigt "Unknown" für viele IPs

Private IPs (192.168.x.x, 10.x.x.x) werden nie aufgelöst — das ist korrekt.  
Für öffentliche IPs: GeoIP nutzt einen kostenlosen Dienst — manche IPs sind dort nicht bekannt.

### Manche Prozessfelder leer (SHA256, Signatur)

SHA256 und Signatur werden nur für Prozesse mit Network-Kontext gesammelt.  
Prozesse ohne Netzwerkverbindung haben diese Felder leer — das ist kein Fehler.

### N8/N10 findet nichts — obwohl ich neue Software installiert habe

N8 und N10 beobachten nur Prozesse die **während des Scans** gestartet wurden.  
Software die vor dem Scan schon lief erscheint nicht in Process Events.

### Admin-Rechte verbessern Datenqualität

Ohne Admin-Rechte:
- Manche Registry-Schlüssel sind nicht lesbar
- Hosts-Datei nicht lesbar
- Einige PowerShell-Checks schlagen fehl (Windows Update Status, Defender)

Mit Admin-Rechten: vollständige Ergebnisse.  
Starte `web_app.py` in einem Administrator-Terminal für maximale Datenqualität.

### ModuleNotFoundError

```bash
pip install requests psutil jinja2 flask
```

### Virenschutz meldet das Tool

Das Tool liest die Windows Registry, öffnet Verbindungen zur NVD-API und analysiert laufende Prozesse.  
Manche Antivirusprogramme stufen solches Verhalten als verdächtig ein.  
Das Tool ist Open Source — du kannst den Quellcode selbst prüfen.  
Ausnahmeregel im Antivirus für den Ordner anlegen wenn gewünscht.

### Hosts-Datei "nicht gefunden" oder "Unbekannt"

Als Administrator starten. Oder direkt prüfen:  
`C:\Windows\System32\drivers\etc\hosts`

### Hunt Events zeigen 0 Einträge nach Security-Only Scan

Network Flow Events und Process Events sind nur nach einem **Full Scan** vorhanden.  
Security-Only Scans erzeugen keine Netzwerkdaten und keinen Process-Snapshot.

### FQDN zeigt überall `—`

Das ist normal und kein Fehler. Mögliche Ursachen:
- Die Ziel-IP hat keinen PTR-Record (sehr häufig bei Cloud-/CDN-IPs wie AWS, Cloudflare, Azure)
- Es handelt sich um private IPs (192.168.x.x, 10.x.x.x) — diese werden nie aufgelöst
- DNS hat beim Scan-Zeitpunkt nicht geantwortet

FQDN wird nur beim Scan ermittelt, nicht nachträglich. Ein neuer Full Scan kann neue FQDNs liefern.

### GeoIP zeigt `Unknown` oder kein Land

Nicht jede öffentliche IP ist in der GeoIP-Datenbank eingetragen.  
`Unknown` ist kein Fehler — es bedeutet schlicht keine Daten verfügbar.  
Private IPs werden grundsätzlich nicht aufgelöst.

### Keine Process Events im Tab 3

Process Events entstehen nur bei einem Full Scan mit aktivierter Netzwerkanalyse.  
Wenn der Scan sehr kurz dauert, können Between-Snapshot-Prozesse ausbleiben (keine Prozesse gestartet während des Scans).

### Keine Process-Network-Links sichtbar

Process-Network-Links verbinden einen gestarteten Prozess mit einer Netzwerkverbindung.  
Wenn im Tab 3 Process Events leer sind oder keiner der gestarteten Prozesse eine Verbindung hatte, bleibt die Verknüpfung leer — das ist korrekt.

### Browser zeigt alte Daten / alte Felder leer

Wenn ein Scan vor einem Update gespeichert wurde, fehlen ihm neuere Felder (z.B. `destination_fqdn`).  
Lösung: einen neuen Full Scan starten. Der neue Scan befüllt alle aktuellen Felder.
