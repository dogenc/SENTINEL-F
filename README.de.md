<p align="center"><a href="https://github.com/dogenc/SENTINEL-F/releases/tag/v3.0.2"><img src="docs/brand/wordmark.de.svg" width="100%" alt="SENTINEL-F 3.0.2 · Digitale Forensik von DGKN@Labs"></a></p>

<p align="center">
  <a href="https://github.com/dogenc/SENTINEL-F/releases/tag/v3.0.2"><img src="docs/brand/version-badge.svg" alt="Version 3.0.2"></a>
  <a href="https://github.com/dogenc/SENTINEL-F/actions/workflows/windows-release.yml"><img src="docs/brand/build-badge.svg" alt="Windows build · GitHub Actions"></a><br>
  <a href="#download"><img src="docs/readme/language.svg" alt="Python 3.12"></a>
  <a href="#download"><img src="docs/brand/windows-badge.svg" alt="Windows 10 / 11 x64"></a>
  <a href="NOTICE"><img src="docs/brand/license-badge.svg" alt="GPL-3.0+ · Attribution"></a>
</p>

<p align="center"><a href="README.md">English</a> · <b>Deutsch</b> · <a href="#download">Download</a> · <a href="docs/case-workbench.md">Handbuch (EN)</a></p>

# SENTINEL-F · VISION

SENTINEL-F ist eine Windows-Anwendung für die statische Dateianalyse und die Bearbeitung forensischer Fälle. Du kannst einen verdächtigen Anhang untersuchen, eingebettete Dateien verfolgen, gemeinsame Indikatoren erkennen und einen signierten Fallstand übergeben. Die Grundfunktionen laufen auch ohne KI-Modell und ARTEX-Server.

**[Behoben in 3.0.2](https://github.com/dogenc/SENTINEL-F/releases/tag/v3.0.2)** · Unter **Dashboard → Geo · Globe** siehst du die Erde auch ohne Internet oder WebGL. Der Globus zeigt GPS-Markierungen und Routen weiter an, wenn die Webansicht nicht starten kann.

**[Download](#download)** · [Screenshots](#screenshots) · [Erster Fall](#erster-fall) · [Analyseumfang](#analyseumfang) · [KI und Schnittstellen](#ki-und-schnittstellen) · [Berichte](#berichte-und-falljournal) · [Datenschutz](#isolation-und-datenschutz) · [Build](#build-und-tests)

## Download

**Update auf 3.0.2** · Schließe SENTINEL-F und installiere das Setup im bisherigen Programmordner. Warte nach dem Start auf **SANDBOX · VERIFIED**. Deine Fälle und Berichte bleiben im bisherigen Benutzerdatenordner. Die portable Version hat einen eigenen Datenordner.

| Windows 10 / 11 · x64 | Größe | Verwendung |
|---|---:|---|
| [**Setup EXE**](https://github.com/dogenc/SENTINEL-F/releases/download/v3.0.2/SENTINEL-F-3.0.2-Setup-win64.exe) | 179,6 MiB | Installation mit Startmenü und optionalem Kontextmenü |
| [**Portable ZIP**](https://github.com/dogenc/SENTINEL-F/releases/download/v3.0.2/SENTINEL-F-3.0.2-Portable-win64.zip) | 279,1 MiB | Vollständig entpacken und `DGKN-FileForensic.exe` starten |
| [**SHA256SUMS.txt**](https://github.com/dogenc/SENTINEL-F/releases/download/v3.0.2/SHA256SUMS.txt) | 203 B | Prüfsummen für beide Pakete |

**Die Windows-Programme tragen keine Herausgebersignatur.** Prüfe vor dem Start die Quelle und vergleiche den SHA-256-Wert mit der veröffentlichten Prüfsumme. Ein übereinstimmender Hash bestätigt die Übereinstimmung der Dateien. Er belegt nicht die Identität des Herausgebers.

```powershell
Get-FileHash .\SENTINEL-F-3.0.2-Setup-win64.exe -Algorithm SHA256
Get-FileHash .\SENTINEL-F-3.0.2-Portable-win64.zip -Algorithm SHA256
```

## Screenshots

Die Aufnahmen zeigen SENTINEL-F 3.0.2 unter Windows mit synthetischen Beispieldaten.

### Evidence Graph

![SENTINEL-F VISION · Evidence Graph](docs/screenshots/3.0.2/vision-dashboard.png)

**E5** zeigt Absender, Empfänger und Betreff der Beispielmail. Die durchgezogene Linie verbindet die Datei mit erfassten Daten. Die gestrichelte Linie zu **E2** kennzeichnet die Bewertung. Über **View in AI analyst** öffnest du die Quelle lokal, ohne eine Anfrage an ein Modell zu senden.

### Geo · Globe

![Dashboard mit Nachtansicht von Europa und Afrika](docs/screenshots/3.0.2/vision-globe.png)

Ziehe mit der Maus, um die Erde zu drehen. Mit dem Mausrad zoomst du, ein Doppelklick setzt die Ansicht zurück. Die NASA-Nachtaufnahme liegt im Programmpaket. **Online 3D** startet die optionale Cesium-Ansicht mit WebGL und externen Kartendiensten. Bei einem Ladefehler bleibt der lokale Globus sichtbar.

### Case workbench

![Fallübersicht mit fünf Analysen und gemeinsamen Indikatoren](docs/screenshots/3.0.2/vision-workbench.png)

Vier der fünf Dateien enthalten dieselbe Domain und URL. Die Tabelle unten links zeigt, wie oft jeder Indikator im Fall vorkommt.

## Erster Fall

1. Starte SENTINEL-F und prüfe den Sandbox-Status oben im Fenster. Brich bei einer fehlgeschlagenen Isolationsprüfung ab.
2. Öffne mit **Strg+O** eine Arbeitskopie. Vergleiche die Empfehlung unter **Analysis → Overview** mit den Befunden unter **Threats**, **Chain** und **Timeline**. Bewahre das Original und das Protokoll der Erfassung separat auf.
3. Lege unter **History** einen Fall an und ordne ihm die Analysen zu. Suche mit **Strg+K** nach **Case Workbench** und wähle den Fall aus.
4. Ein Doppelklick auf einen gemeinsamen Indikator filtert die Treffer. Öffne eine Analyse oder nutze **AI brief**, um die nummerierten Belege zu prüfen.
5. Dokumentiere deine Beobachtung unter **Case journal**. Exportiere den Fall als signiertes ZIP und bewahre eine unabhängige Kopie auf.

**Beispiel** · Drei Scans desselben Anhangs ergeben drei Analysen und einen eindeutigen SHA-256-Wert. Erst wenn eine zweite Datei mit anderem Hash dieselbe URL unter demselben Indikatortyp enthält, erscheint die URL in der gemeinsamen Liste. Ein verbreiteter Webdienst kann den Treffer erklären.

Die Fallübersicht zeigt 100 Analysen pro Seite und bis zu 50 gemeinsame Indikatoren. Die Kennzahlen gelten für alle gefilterten Treffer. **Export full case** umfasst den gesamten ausgewählten Fall, auch wenn ein Filter einzelne Analysen ausblendet.

| Taste | Aktion | Taste | Aktion |
|---|---|---|---|
| `Strg+K` | Ansicht oder Register suchen | `Strg+O` | Datei öffnen |
| `Strg+Umschalt+O` | Ordner prüfen | `F5` | Geladene Datei erneut prüfen |
| `Strg+P` | Bericht exportieren | `Strg+E` | Analyse als JSON exportieren |

## Analyseumfang

| Material | Auswertung |
|---|---|
| Programme und Skripte | Dateisignaturen, abweichende Dateiendungen, PE- und ELF-Metadaten, auffällige Skriptmuster, YARA-Treffer und passende MITRE-ATT&CK-Techniken |
| PDF, Office und RTF | Aktive Inhalte, eingebettete Objekte, externe Verweise, Hinweise auf Schwärzungen und gemeinsame Dokumentkennungen |
| Archive und E-Mails | Verschachtelte Inhalte, Entpackgrenzen, Anhänge und Postfachdaten. Komprimierte RAR-Inhalte bleiben ungeprüft. |
| Windows und Browser | Registry-Dateien, EVTX-Ereignisse mit Sigma-Regeln, Browserverlauf und Downloads aus Chromium-Browsern und Firefox |
| Android und macOS | APK-Berechtigungen, freigegebene Komponenten und Zertifikatsdaten sowie Architektur, Bibliotheken und Signaturdaten von Mach-O-Dateien |
| Fotos und Standorte | EXIF, C2PA-Merkmale, Ähnlichkeiten von Kamerasensoren und Routen aus GPS-Daten mit Zeitangaben. Diese Merkmale allein belegen keine Urheberschaft. |
| Dateisammlungen | Stapelanalysen, überwachte Ordner, IOC-Graphen, ähnliche Dateien, [CopyTrace](docs/copytrace.md) und [Vorschaubilder](docs/thumbnails.md) |

### Erfasste Artefakte

Öffne bei erkannten Formaten **Analysis → Threats → ARTIFACT_INVENTORY**. Das Feld **coverage** zeigt, wie weit die Prüfung gelangt ist.

| Eingabe | Erfasste Daten | Grenze |
|---|---|---|
| Klassisches PCAP 2.4 | Paketanzahl, Erfassungszeiten und einfache Ethernet-Protokollstatistik | Bis 50.000 Datensätze oder zur 64-MiB-Grenze. Kein PCAPNG und keine Rekonstruktion von Sitzungen. |
| Windows-Minidump | Stream-Verzeichnis, Zeitangaben und ausgewählte Eintragszahlen | Bis 1.024 Beschreibungen. Keine Rekonstruktion des Prozessspeichers. |
| Rohe Datenträgerabbilder | Primäre MBR-Einträge oder primäre GPT samt CRC-Prüfung von Kopf und Tabelle | GPT-Tabellen bis 64 KiB. Keine rekursive Dateisystemanalyse. |
| FAT12- und FAT16-Volumes | Hinweise auf gelöschte Dateien im festen Stammverzeichnis | Bis 2.048 Verzeichniseinträge und 100 angezeigte Kandidaten. Keine Wiederherstellung von Dateien. |

[Unterstützte Dateiendungen und genaue Grenzen](docs/case-workbench.md#artifact-coverage)

### Befunde bewerten

Prüfe zuerst die Begründung der Risikoeinstufung. Eine gemessene Archivgröße oder ein Regeltreffer ist eine konkrete Beobachtung. Entropie, Zeitstempel und fehlende Signaturen benötigen Kontext. Achte auf übersprungene Prüfungen, verschlüsselte Inhalte und fehlende Abfragen. **CLEAN** bedeutet, dass die abgeschlossenen Prüfungen kein bekanntes Signal gefunden haben. Ein hoher Wert gibt Anlass zur weiteren Untersuchung.

**Report false alarm** speichert eine signierte JSON-Datei unter `data/fp_reports`. Prüfe vor der Weitergabe die Hashwerte, Befunde und deine eigenen Notizen. Die Anwendung versendet die Datei nicht automatisch.

## KI und Schnittstellen

| Funktion | Arbeitsweise | Grenze |
|---|---|---|
| **Detective** | Ordnet Belege und erstellt bei Bedarf eine regelbasierte Offline-Zusammenfassung. | Vergleiche Aussagen mit den zugrunde liegenden Daten. |
| **AI Analyst → Review** | Ein Ollama-Modell prüft Zeitablauf, Gegenhypothesen und Beweislücken mit getrennten Aufträgen. | Die Zitatprüfung erkennt fehlende oder unbekannte Belegnummern. Die sachliche Richtigkeit musst du selbst beurteilen. |
| **AI brief** | Ergänzt pro weiterem Hash die jüngste Analyse aus demselben Fall. Die Auswahl umfasst bis zu zwölf Dateien nach Risikowert. | Ohne Fallzuordnung gibt es keine Vergleichsdateien. Suchfilter begrenzen diesen Kontext nicht. |
| **ARTEX match** | Sucht lokal nach dem vollständigen SHA-256-Wert in geladenen Befunden und öffnet den ersten Treffer. | Beim Öffnen kann ARTEX eine bestehende Serversitzung aktualisieren. [Verbindung](docs/ARTEX.md) · [ARTEX-Handbuch](README-ARTEX.md) |
| **Ghidra** | Erkennt Ghidra und Java, prüft Installationsdownloads per Hash und erstellt ein Importpaket. | Bei einer aktuell geöffneten Datei kann der Export eine Kopie enthalten. Aus dem Verlauf werden nur Berichtsdaten exportiert. |
| **capa** | Ordnet Fähigkeiten von PE- und ELF-Dateien auf Anforderung ein. | Das optionale Programm läuft außerhalb der Analyse-Sandbox. |

<details>
<summary><b>Ollama einrichten und Lesewerkzeuge verwenden</b></summary>

Die Standardadresse lautet `http://127.0.0.1:11434`. Starte Ollama und wähle unter **AI Analyst** ein installiertes Modell aus. Für Werkzeugaufrufe brauchst du ein kompatibles Modell. Aktiviere **TOOLS** bei einer aktuell geöffneten Datei. Für Fragen zu gespeicherten Befunden genügt der normale Chat.

Die sieben Werkzeuge lesen Dateiinformationen, Hex-Ausschnitte, Zeichenketten, Byte-Muster, Blockentropie, bewertete Befunde und eine PE-Zusammenfassung. Bei historischen Ergebnissen sind die Dateiwerkzeuge deaktiviert. Standardmäßig gelten drei Runden, acht Aufrufe und 6.000 Zeichen pro Werkzeugantwort. Die Einstellungen heißen `DGKN_OLLAMA_TOOL_ROUNDS`, `DGKN_OLLAMA_MAX_TOOL_CALLS` und `DGKN_OLLAMA_TOOL_RESULT_CHARS`.

</details>

## Berichte und Falljournal

**Einzelanalyse** · Mit **Strg+P** erstellst du ein HTML- oder PDF-Dossier. Bewahre die zugehörige Signatur und gegebenenfalls den RFC-3161-Zeitstempel auf. Mit **Strg+E** erhältst du die Analysedaten als JSON.

**Fallübergabe** · Entpacke `manifest.json` und `manifest.json.sig` gemeinsam. Das Manifest enthält Dateinamen, SHA-256-Werte, Hashwerte der gespeicherten Ergebnisse und verkettete Journaleinträge. Die Originaldateien bleiben außen vor. Signiert ist das Manifest im ZIP.

Prüfung aus dem Projektordner mit Python und `cryptography>=48` nach dem Entpacken nach `case`

```powershell
python .\scripts\verify_signature.py .\case\manifest.json
```

Vergleiche beide Schlüsselfingerabdrücke mit einem unabhängigen, vertrauenswürdigen Nachweis. Das Prüfprogramm akzeptiert auch ältere Berichte mit reiner Ed25519-Signatur. Bei einem Fallexport aus Version 3.0.2 muss **SIG-2** mit Ed25519 und ML-DSA-65 vorliegen. [Signaturformat](docs/REPORT-SIGNATURES.md) · [Windows-Signierung](docs/SIGNING.md)

Der Name des Prüfers beruht auf einer Selbstauskunft. Wer die Datenbank kontrolliert, kann die lokale Kette umschreiben oder kürzen. Sichere signierte Zwischenstände unabhängig vom Rechner. Beim Löschen eines Falls wird sein Journal entfernt. Die zugehörigen Analysen bleiben ohne Fallzuordnung erhalten.

## Isolation und Datenschutz

Der Windows-Analyseprozess nutzt AppContainer, eingeschränkte Rechte und ein Job Object. Damit begrenzt SENTINEL-F Netzwerkzugriffe, Unterprozesse, Laufzeit und Speicher. Der Starttest prüft Prozessstarts, Schreibzugriffe auf Benutzerprofil und Registry sowie Netzwerkverbindungen. Kläre fehlgeschlagene Prüfungen vor der weiteren Verwendung. Die Isolation ist keine vollständige virtuelle Maschine.

| Datenfluss | Was du beachten solltest |
|---|---|
| Lokale Daten | Die installierte Version nutzt `%LOCALAPPDATA%\DGKN-FileForensic`, die portable Version `UserData` neben der EXE. `DGKN_USER_DIR` überschreibt den Speicherort. Schütze Datenbank, Berichte, Cache und Signaturschlüssel. |
| Externe Abfragen | `DGKN_HASH_LOOKUP=1` aktiviert SHA-256-Abfragen bei konfigurierten Anbietern. Ein Hash kann eine bekannte Datei identifizieren. |
| Karten und Zeitstempel | Der Globus enthält eine lokale Textur. Detailkarten können Ausschnitte bei NASA GIBS anfordern. Ein konfigurierter Zeitstempeldienst erhält eine Hashanfrage. |
| Optionale Dienste | Ollama verarbeitet ausgewählte Belege. ARTEX verbindet sich mit deinem Server. Das Ghidra-Setup lädt Werkzeuge herunter. Prüfe diese Verbindungen vor der Verarbeitung sensibler Daten. |

Fallfilter strukturieren lokale Datensätze. Sie ersetzen weder eine Rollenverwaltung noch eine Mandantentrennung. Prüfe vor dem Einsatz die Anforderungen deiner Organisation an Zugriff, Aufbewahrung und Weitergabe.

## Build und Tests

Verwende Python 3.12 in der 64-Bit-Version unter Windows. Für den Installer brauchst du zusätzlich Inno Setup 6.

```powershell
git clone https://github.com/dogenc/SENTINEL-F.git
Set-Location SENTINEL-F
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python main.py
```

Nach dem Schließen der Anwendung kannst du die Tests ausführen und die Pakete unter `dist` erstellen.

```powershell
python -m pytest tests -q
.\scripts\build_windows.ps1
```

Beim [Windows-Build für v3.0.2](https://github.com/dogenc/SENTINEL-F/actions/runs/49403358485) bestanden **395 Tests**, 11 wurden übersprungen. Getestet wurden unter anderem die Erddarstellung ohne WebGL, GPS-Punkte und der Ausfall des Webprozesses. Die fertige EXE bestand auch die Selbsttests für den Analyseprozess und die hybride Berichtssignatur.

## Lizenz und Entwicklung

Entwickelt von **DGKN@Labs** mit KI-Unterstützung. Für SENTINEL-F gilt [GPL-3.0-or-later](LICENSE) mit den in [NOTICE](NOTICE) genannten Hinweisen zur Namensnennung. Beachte die [Drittanbieterhinweise](THIRD_PARTY_NOTICES.md). ARTEX ist ein eigenständiger Dienst unter AGPL-3.0 und in keinem der beiden Windows-Pakete enthalten.
