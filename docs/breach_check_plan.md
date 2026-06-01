# Email-Datenleck-Check — Planungsdokument

**Status:** Plan (noch nicht implementiert)  
**Zieldatei:** `breach_check.py` (neues Modul)  
**Geplant nach:** Local Security Checks v1 (0.2.0)

---

## 1. Architektur-Entscheidung: Eigenes Modul

Der Email-Datenleck-Check **gehört nicht in `security_checks.py`**.

### Warum?

| `security_checks.py` | `breach_check.py` (neu) |
|---|---|
| Lokal, kein Netzwerk | Externer Dienst (HIBP API) |
| Kein Consent nötig | Explizite Zustimmung vor jeder Abfrage |
| Systemdaten, kein PII | Personenbezogene Email-Adresse |
| Passiv, read-only | Aktive Datenübertragung |
| Keine API-Keys | API-Key ggf. nötig (HIBP Paid) |

**Modulgrenze:**

```
security_checks.py  →  lokale Windows-Checks
breach_check.py     →  externer Email-Datenleck-Check
```

Diese Trennung hält `security_checks.py` sauber und erlaubt es, `breach_check.py`
unabhängig zu testen, zu versionieren und ggf. wegzulassen.

---

## 2. Technische Entscheidung: HIBP-API

### Was ist HIBP?

Have I Been Pwned (haveibeenpwned.com) von Troy Hunt.
Datenbank mit über 12 Milliarden kompromittierten Konten aus bekannten Datenlecks.

### API-Variante: k-Anonymity (Pwned Passwords Prinzip auf Breach-API)

Für Passwort-Hashes nutzt HIBP k-Anonymity (nur die ersten 5 Hash-Zeichen).
Für **Email-Adressen** bietet HIBP das **nicht** — die volle Email wird übertragen.

**Konsequenz:** Der Nutzer muss das explizit wissen und zustimmen.

### API-Endpunkt

```
GET https://haveibeenpwned.com/api/v3/breachedaccount/{email}
Header: hibp-api-key: <KEY>
Header: User-Agent: HuntingThreats-TriageTool/0.2
```

Antwort:
- `200 OK` + JSON-Array → Email ist in Datenlecks
- `404 Not Found` → Email nicht gefunden (ok)
- `401 Unauthorized` → kein oder falscher API-Key
- `429 Too Many Requests` → Rate-Limit erreicht
- `503 Service Unavailable` → API nicht erreichbar

### API-Key Strategie

HIBP v3 benötigt für `/breachedaccount` einen kostenpflichtigen API-Key.
Preis: ca. 3,50 USD/Monat (Stand 2024).

**Optionen:**

| Option | Pro | Con |
|---|---|---|
| A: Kein Key — nur Link zu HIBP | Keine Kosten, kein Datentransfer | Kein Scan im Tool |
| B: Key im Tool fix (HuntingThreats-Key) | Einfach für Nutzer | Kosten für uns, Missbrauch möglich |
| C: Nutzer gibt eigenen Key an | Volle Kontrolle, keine Kosten für uns | Nutzer muss sich registrieren |
| D: Mock-Interface, Key optional | Testbar ohne API, erweiterbar | Mehr Aufwand |

**Empfehlung: Option D als Basis, Option C als Standard-Modus.**

Begründung: Ein Interface/Protokoll-Layer (duck-typed) erlaubt:
- Tests ohne echte API (Mock-Implementierung)
- Austausch der API ohne Codewechsel
- Spätere Pro-Tier-Integration (eigener HuntingThreats-Key für Zahler)

---

## 3. Consent-Flow

**Reihenfolge ist verbindlich — keine Abkürzung:**

```
Schritt 1: Consent-Text anzeigen
           ↓
Schritt 2: Zustimmung abfragen [J/N]
           ↓ nur bei J
Schritt 3: Email-Adresse eingeben
           ↓
Schritt 4: Email-Format validieren (lokal, kein Netzwerk)
           ↓ nur wenn gültig
Schritt 5: API-Abfrage
           ↓
Schritt 6: Ergebnis darstellen
```

### Consent-Text (Vorlage)

```
Email-Datenleck-Check
─────────────────────────────────────────────────────────────────

Dieser Check prüft, ob deine Email-Adresse in bekannten Datenlecks
auftaucht.

Was passiert:
  - Deine Email-Adresse wird an den Dienst "Have I Been Pwned"
    (haveibeenpwned.com) übertragen.
  - Es wird nur geprüft — es werden keine Daten gespeichert oder
    weitergegeben.
  - Der Check ist freiwillig und einmalig.

Was nicht passiert:
  - Deine Email wird nicht dauerhaft gespeichert.
  - Es wird kein Account erstellt.
  - Es findet kein Upload in das CVE-Tool statt.

Mehr Informationen: https://haveibeenpwned.com/Privacy

Email-Datenleck-Check starten? [J/N]:
```

### Eingabe-Validierung (lokal, vor API-Aufruf)

```python
# Nur Format-Check — kein DNS-Lookup, kein Netzwerk
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
```

Ungültige Eingabe → Fehlermeldung + erneut fragen (max. 3 Versuche), dann `unknown`.

---

## 4. Statuswerte

| Status | Bedeutung | Wann |
|---|---|---|
| `ok` | Keine bekannten Datenlecks gefunden | `404` von API |
| `warning` | In bekannten Datenlecks gefunden | `200` von API |
| `unknown` | Nicht geprüft / Fehler / kein Consent | Alle anderen Fälle |

**Kein `critical`** — ein Datenleck bedeutet nicht, dass der PC akut kompromittiert ist.

---

## 5. Fehlerfälle

| Fehlerfall | Verhalten | Statuswert |
|---|---|---|
| Keine Zustimmung (`N` bei Consent) | Sofort beenden, keine Abfrage | `unknown` |
| Ungültige Email-Adresse | Fehlermeldung, max. 3 Versuche | `unknown` |
| Kein Netzwerk / Timeout | Klare Meldung: "Dienst nicht erreichbar" | `unknown` |
| API nicht erreichbar (`503`) | Klare Meldung: "Dienst vorübergehend nicht verfügbar" | `unknown` |
| Rate-Limit (`429`) | Meldung: "Zu viele Anfragen — bitte später erneut versuchen" | `unknown` |
| API-Key fehlt / ungültig (`401`) | Meldung: "API-Key nicht konfiguriert" | `unknown` |
| Unbekannter HTTP-Status | Meldung mit Statuscode | `unknown` |
| Exception / Netzwerkfehler | Exception-Text (ohne PII!) loggen | `unknown` |

**Wichtig:** Im Fehlerfall wird die Email-Adresse **nie** in Logs oder Reports geschrieben.

---

## 6. Datenschutztext (für Report und Konsole)

### Kurz (Konsolen-Ausgabe bei Ergebnis)

```
Email-Datenleck-Check — Hinweis:
Deine Email-Adresse wurde nur einmalig für diese Abfrage verwendet
und nicht gespeichert.
```

### Für HTML-Report

```
Der Email-Datenleck-Check überträgt die eingegebene Email-Adresse
einmalig an "Have I Been Pwned" (haveibeenpwned.com).
Es werden keine weiteren Daten übertragen.
Die Email-Adresse wird nicht im Report gespeichert.
```

**Im Report erscheint nur die Domain** (nicht die vollständige Adresse):

```
Geprüfte Adresse: ***@gmail.com
```

Begründung: Der Report kann gespeichert, geteilt oder an Support geschickt werden.
Die vollständige Email-Adresse soll dabei nicht exponiert werden.

---

## 7. Report-Darstellung (Skizze)

```
┌─────────────────────────────────────────────────────────────────┐
│ ⚠  Email-Datenleck-Check                                        │
│                                                                  │
│ Deine Email-Adresse wurde in 3 bekannten Datenlecks gefunden.    │
│                                                                  │
│ Betroffene Dienste:                                              │
│   • LinkedIn (2021) — Email, Passwort-Hash                       │
│   • Adobe (2013) — Email, Passwort-Hash                          │
│   • Dropbox (2012) — Email, Passwort-Hash                        │
│                                                                  │
│ Empfehlung:                                                      │
│   Ändere dein Passwort bei diesen Diensten, falls du dort noch   │
│   das gleiche Passwort verwendest. Aktiviere Zwei-Faktor-        │
│   Authentifizierung überall wo möglich.                          │
│                                                                  │
│ ℹ  Geprüfte Adresse: ***@gmail.com                              │
│    Datenbasis: haveibeenpwned.com                               │
└─────────────────────────────────────────────────────────────────┘
```

**Nicht:** "Deine Email ist im Darknet!"  
**Sondern:** "Deine Email-Adresse wurde in bekannten Datenlecks gefunden."

---

## 8. Modulstruktur `breach_check.py`

```
breach_check.py
├── BreachResult (dataclass)  →  status, breaches[], checked_at
├── BreachProvider (Protocol)  →  Interface, duck-typed
│     └── check_email(email: str) -> BreachResult
│
├── HibpProvider              →  echte HIBP-API
├── MockProvider              →  für Tests, konfigurierbare Antworten
│
├── check_email_breach()      →  öffentliche Funktion (Consent + Provider)
│     1. Consent-Text anzeigen
│     2. Zustimmung abfragen
│     3. Email einlesen + validieren
│     4. Provider aufrufen
│     5. BreachResult zurückgeben
│
└── format_breach_result()    →  dict im security_checks-Format
      {id, title, status, summary, details, recommendation}
```

**Warum Protocol/Interface?**

- `HibpProvider` braucht API-Key und Netzwerk
- `MockProvider` läuft in Tests ohne Netzwerk
- Später: `HuntingThreatsProProvider` (eigener Key für Pro-Nutzer)
- Tausch ohne Codeänderung in `check_email_breach()`

---

## 9. Testplan

### Unit-Tests (`tests/test_breach_check.py`)

| Testklasse | Was wird getestet |
|---|---|
| `TestEmailValidation` | Gültige/ungültige Formate, Edge Cases |
| `TestConsentFlow` | Zustimmung Ja/Nein, Abbruch |
| `TestMockProvider` | ok (404), warning (200), Fehlerfälle |
| `TestHibpProvider` (mit Mock-HTTP) | HTTP 200/404/401/429/503, Timeout |
| `TestFormatBreachResult` | Ausgabeformat, PII-Maskierung |
| `TestEmailMasking` | `user@gmail.com` → `***@gmail.com` |

### Was NICHT getestet wird (in Unit-Tests)

- Echte HIBP-API-Aufrufe (kein Netzwerk in CI)
- Echte Email-Adressen

### Integrations-Test (manuell, optional)

Separater Test-Marker, nur mit `--integration` Flag aktiv.
Braucht echten HIBP-API-Key in Umgebungsvariable.

---

## 10. Offene Entscheidungen (vor Implementierung klären)

| Frage | Optionen | Empfehlung |
|---|---|---|
| Wer zahlt den API-Key? | Nutzer / HuntingThreats | Nutzer (Option C) als Default |
| Wo wird Key gespeichert? | Config-Datei / Env-Variable / CLI-Flag | `~/.huntingthreats/config.json` |
| Wie oft abfragbar? | Einmalig / pro Session / immer | Einmalig pro Session |
| Launcher-Menüpunkt? | Eigener Punkt [5] oder Teil von [4] | Eigener Punkt |
| Pro-Feature? | Kostenlos / nur mit Pro-Tier | Diskutieren |

---

## Nächster Schritt (wenn Planung abgesegnet)

```
1. breach_check.py anlegen (Skeleton: dataclasses, Protocol, leere Funktionen)
2. test_breach_check.py anlegen (alle geplanten Testklassen, Tests expected to fail)
3. MockProvider implementieren + Tests grün
4. HibpProvider implementieren (echte API)
5. Consent-Flow implementieren
6. triage.py einbinden (neuer --breach-check Flag)
7. Launcher-Menü erweitern
8. HTML-Report Abschnitt ergänzen
9. Doku anpassen
```
