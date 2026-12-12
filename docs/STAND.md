# Stand & nächste Schritte

Stand: 2026-12-12 · für die nächste Arbeitssitzung (Mensch oder Claude)

## Erledigt
- Universelle Analyse für jede Datei (`engines/analyzers/`), Zipbomb- und Bild-Bomben-Erkennung,
  statische Malware-Analyse (PE, ELF, Skripte, Web, LNK, RTF, E-Mail, SQLite, YARA)
- Sandbox (`core/sandbox.py`): Low Integrity + Job Object, Sperren per Test bewiesen
- GUI: THREATS-Tab, Vorschau nur aus der Sandbox, GitHub-README mit Screenshots
- Verlauf & Fälle (`core/history.py`, `gui/history_view.py`, Taste `7`): jede Analyse wird in
  `data/sentinel_history.db` gespeichert, bekannte Dateien werden am SHA-256 erkannt,
  Suche über Name/Hash/IOCs, Ergebnisse lassen sich ohne Neuanalyse wieder öffnen
- Ordner-/Stapelanalyse (`core/batch.py`, `gui/batch_view.py`, Taste `8`, Ordner einfach droppen):
  parallele Sandbox-Worker, Risiko-Sortierung, Duplikate/bekannte Dateien, eigener Fall, CSV-Export
  (gegen CSV-/Formel-Injection abgesichert)
- Watch-Folder (`core/watcher.py`, `gui/watch_view.py`, Taste `9`): Polling, wartet auf fertige
  Downloads, Tray-Alarm ab wählbarer Stufe, läuft im Tray weiter, Autostart; Einstellungen in `data/watch.ini`
- MITRE ATT&CK (`engines/attack.py`, Tab ATT&CK): ~90 Signal-Codes → Techniken, Heatmap nach Taktik,
  `result['attack']`; ältere Verlaufs-Ergebnisse werden nachträglich zugeordnet
- Zeitleiste (`engines/timeline.py`, Tab TIMELINE): FS/EXIF/XMP/PDF/Office/PE/E-Mail, Widerspruchs-Regeln
  mit 14-h-Zeitzonen-Toleranz; fließt bewusst NICHT in den Score (Kalibrierung bleibt), 0 Treffer auf 60 echten Dateien
- Ähnlichkeitssuche (`engines/similarity.py`, Tab SIMILAR): TLSH in reinem Python/numpy (gegen py-tlsh
  verifiziert, 8 MiB ≈ 1 s, darüber kein TLSH), Imphash (außer .NET/sehr häufige), Rich-Header-Hash;
  Tabelle `fingerprints` im Verlauf (Schema-Version 2, Altdaten werden nachgetragen); Batch markiert Varianten
- IOC-Graph (`core/iocgraph.py`, `gui/graph_view.py`, Taste `0`): nur IOCs, die ≥ 2 Dateien teilen,
  harmlose Domains gefiltert, Ähnlichkeitskanten, Cluster = mögliche Kampagnen, Layout je Cluster
- Forensische Berichte (`core/report.py`, Button 📄 REPORT / Ctrl+P, 📄 CASE REPORT im Verlauf): HTML oder PDF
  (Qt-Druck), Beweiskette mit erneuter SHA-256-Prüfung, IOCs entschärft, alles escaped, `<bericht>.sha256`
- README komplett neu mit 13 Screenshots; `config/local_secrets.example.py` als Schlüssel-Vorlage
- Payload-Kette (`engines/payloads.py`, Tab CHAIN): Stufen extrahieren (Archive, Mail/PDF-Anhänge, VBA,
  EncodedCommand, Base64-Blobs, eingebettete PE, Anhang hinter EOF, LNK-Befehl), rekursiv bis Tiefe 3,
  Budget 25 Stufen/128 MiB/150 s; Stufe liegt nur kurz im privaten Temp-Ordner; Score erbt vom Kind;
  0 neue Fehlalarme auf 140 echten Dateien (inkl. .whl/.jar/.gz/.zip)
- Eigene Threat-Intel (`core/intel.py`, Buttons im IOC-Graph): YARA-Regel je Cluster aus geteilten IOCs +
  Imphash, Schwelle per Rückwärtstest, Aktivieren → `data/yara_generated/` (vom YARA-Analysator geladen);
  Export STIX 2.1 / MISP / CSV
- Detektiv-Modus (`engines/detective.py`, Button 🕵 im AI-Panel, Abschnitt im Bericht): Beweisliste [E#],
  regelbasierte Erzählung offline, Ollama nur mit Belegen als JSON, jede Antwort satzweise geprüft (⚠ unbelegt)
- Foto-Echtheit (`engines/analyzers/photo.py`): C2PA erkennen (Signatur nur mit c2pa-python prüfbar),
  harte KI-Marker, PRNU 384² int8 im Verlauf (`fingerprints.kind='prnu'`), Schwelle 6σ; synthetisch 0 Fehlzuordnungen,
  schwache Sensoren/starke Kompression werden verfehlt → Indiz, kein Beweis
- Dokument-Stammbaum (`engines/analyzers/lineage.py`, `core/lineage.py`, Tab LINEAGE): PDF-/ID + Speicherstände,
  XMP DerivedFrom/History/OriginalDocumentID, Word rsidRoot/RSID-Teilmengen; Schutz vor Vorlagen-Zwillingen
  und generischen IDs (> 15 Dateien); Schema-Version 3 mit Nachtrag
- GPS-Bewegungsprofil (`core/geo.py`, `gui/route_dialog.py`, Button 🗺 ROUTE im Verlauf): Etappen mit Haversine,
  > 1100 km/h oder gleiche Sekunde an zwei Orten = unmöglich, > 300 km/h = nur per Flug; 2D-Karte + Globus-Route
- Sicherheitsfix: Dateiname wurde unescaped in Globus-JavaScript eingesetzt → jetzt JSON
- Vorher-Nachher-Vergleich (`engines/diff.py`, Worker-Modus `--sentinel-diff`, `gui/diff_dialog.py`, ⇄ COMPARE im
  Verlauf): Text-Diff, PDF-Seiten, Pixel-Regionen + Heatmap, Byte-Bereiche; Befund-Diff ohne Dateien
- Bugfix: clicked(bool) rutschte als Parameter in ROUTE/CASE REPORT/EXPORT IOCs/YARA RULE/REPORT → Lambdas
- AppContainer-Worker ohne Netzwerk (`core/appcontainer.py`, `SANDBOX_BLOCK_NETWORK`): Profil ohne Capabilities,
  Freigaben nur für Code (nicht data/, reports/, local_secrets.py), Beweisdatei wird in den Job-Ordner kopiert,
  Pfade im Ergebnis zurückgemappt, automatischer Rückfall auf Low IL; neue Sonden `network`, `read_user`
- Signierte Berichte (`core/signing.py`): hybrid Ed25519 + ML-DSA-65 je Arbeitsplatz (FIPS 204, DPAPI unter
  Windows), `.sig` beim Speichern, ✔ VERIFY REPORT im Verlauf; alte `SIG-1`-Dateien (nur Ed25519) bleiben gültig,
  neue Dateien sind `SIG-2`; ohne ML-DSA Rückfall auf `SIG-1`; optional RFC 3161 (`REPORT_TSA_URL`/
  `DGKN_TSA_URL`) → `.tsr`; `cryptography>=48` (hat Windows-Wheels). Schlüssel in `data/signing/` – beim
  PC-Wechsel mitnehmen; ältere App-Versionen prüfen nur `SIG-1`, neue Berichte brauchen also den neuen Build.
  Signatur-Rauchtest `--sentinel-sign-selftest` läuft in `build_windows.ps1` und als eigener CI-Schritt: die
  gebaute EXE signiert und prüft einen Testbericht hybrid.
- Hash-Abfrage (`core/threatintel.py`, Tab INTEL): opt-in (`DGKN_HASH_LOOKUP=1`), nur SHA-256; CIRCL ohne Schlüssel,
  VT/MB mit `VT_API_KEY`/`MB_AUTH_KEY`; Cache 7 Tage (Tabelle `intel_cache`), Ergebnis im Befund/Bericht/Detektiv
- Postfach-Scan (`engines/mailbox_split.py`, Worker-Modus `--sentinel-mailbox`, 📧 im Batch-Scan): PST/OST
  (libpff-python, nur Windows-Wheel), MSG (extract-msg), mbox/Thunderbird, EML-Ordner; Zerlegen im Low-IL-Worker,
  jede Mail danach im AppContainer; Mails bleiben in `data/mailboxes/`. PST mit echter Datei unter Windows testen
- 328 Tests: `python -m pytest tests -q`; unter Linux 305 grün, 23 Windows-only übersprungen
  (Sandbox-Proben, Authenticode, AppContainer). Die Windows-CI führt alle aus.
- Design/Begründungen: `docs/design-universal-threat-analysis.md`

## Fehler-Runde (zuletzt)
- In Bildern/PDFs/Dokumenten versteckte **ELF**-Programme werden jetzt erkannt
  (`_find_embedded_elf` in `engines/analyzers/baseline.py`, Header validiert → keine FPs auf 260 echten Dateien)
- Tests unter Linux grün: 165 bestanden, 17 Windows-only übersprungen
- Batch-Scan: PRNU-Vergleich pro Datei abgeschaltet (`similar(..., use_prnu=False)`) → deutlich schneller
- Analyse-Tabs kompakter (META/JSON), alle 14 Tabs passen ab ~1100 px Breite
- README: ASCII-Logo, „How it works“-Pipeline, Screenshot-Galerie
- Aufgeräumt für die Veröffentlichung: alte Standalone-Skripte (`dgkn_copytrace.py`, `thumbcache_engine_standalone.py`),
  leere `tlsh`-Wheel entfernt, Notizen nach `docs/` verschoben, ungenutzte Importe/Variablen entfernt

## Veröffentlichung
- Lizenz: **GPL-3.0-or-later** (`LICENSE`, `THIRD_PARTY_NOTICES.md`), passend zu PyQt6
- Windows-Builds: `scripts\build_windows.ps1` → `dist\SENTINEL-F-<ver>-Setup-win64.exe` (Inno Setup, `installer/sentinel-f.iss`)
  und `dist\SENTINEL-F-<ver>-Portable-win64.zip` (Marker `portable.txt` → Daten in `UserData\`)
- Release automatisch: `git tag v1.0.0 && git push origin v1.0.0` → GitHub Actions (`.github/workflows/windows-release.yml`)
  testet, baut beide Editionen und hängt sie an ein Release
- Datenorte: Quellcode `data/`, Setup `%LOCALAPPDATA%\DGKN-FileForensic\`, Portable `UserData\`; `DGKN_USER_DIR` überschreibt
- Schlüssel kommen bei der EXE aus `<Nutzerdaten>\local_secrets.py`, die Spec schließt `config.local_secrets` aus
  (auf Linux mit Dummy-Schlüssel gebaut und geprüft: nicht im Build)
- **Unter Windows prüfen:** Setup installieren, Rechtsklick „Mit SENTINEL-F analysieren“, Portable vom USB-Stick,
  Deinstallation (Nutzerdaten bleiben erhalten)

## Windows-CI (GitHub Actions) – grün
- Lauf „Windows build“: alle Tests + Sandbox-Proben auf windows-latest grün, Setup + Portable gebaut
  (SENTINEL-F-1.0.0-Setup-win64.exe, SENTINEL-F-1.0.0-Portable-win64.zip, SHA256SUMS.txt)
- Dabei gefunden und behoben: Testdateinamen mit | < > (unter Windows unzulässig), blockierender Hinweis-Dialog
  beim Postfach-Scan, Postfach-Zerlegung jetzt wie jede Analyse bevorzugt im AppContainer (Datei/Ordner wird
  in den Job-Ordner kopiert), Startprüfung erkannte mailbox.json nicht
- Auf dem GitHub-Runner startet ein reiner Low-IL-Prozess nicht (0xC0000135); die Low-IL-Proben werden dort mit
  Begründung übersprungen, dieselben Proben laufen im AppContainer. Auf normalen PCs lief Low IL (Screenshots).
- Doku-Pushes (`docs/**`, `*.md`, `LICENSE`, `NOTICE`) starten keinen Build (`paths-ignore`).

## v1.5.0 (2026-12-12)
- **Version:** `APP_VERSION = "1.5.0"`; die Titelleiste und die eine neue Aufnahme zeigen 1.5.0.
- **Neue Analyzer:** Registry-Hives (regipy: Autostarts, Dienste, USB, Amcache, ShimCache, UserAssist,
  ShellBags, RecentDocs), Windows-Ereignisprotokolle (python-evtx + 8 eigene Sigma-Regeln), Browser-Spuren
  (Chromium/Firefox-Verlauf und Downloads, keine Cookies/Passwörter), APK (Manifest, Rechte, Zertifikat) und
  Mach-O (Header, Dylibs, Signatur, Stack).
- **capa (optional):** Knopf im Analyse-Reiter für PE/ELF; startet capa.exe nur auf Klick, außerhalb der
  Sandbox, ohne Download. Nicht gefunden = klarer Hinweis.
- **Lokale Agenten-Tools:** Der Ollama-Chat kann mit einem tool-fähigen Modell sieben lesende Werkzeuge
  aufrufen (Dateiinfo, Hex, Strings, Byte-Suche, Entropie, Befunde, PE-Zusammenfassung). Kein Pfad vom
  Modell, keine Schreib-, Netz- oder Shell-Funktion; 3 Runden, 8 Aufrufe, 6.000 Zeichen pro Ergebnis.
  Das Standardmodell phi3 kann keine Tools; dann bleibt der normale Chat. Tests: `test_agent_tools.py`,
  `test_agent.py`, `test_ollama_tools.py` (Tool-Schemas, Grenzen, Stream-Fragmente, Ablehnung ohne Tool-Support).
- **Tests:** 386, davon 363 auf Linux grün und 23 Windows-only übersprungen.
- **Screenshots:** alle 21 alten Bilder gelöscht; genau eine neue Aufnahme
  `docs/screenshots/01-dashboard-v1.5.0.png` aus der laufenden App. Der neue Dateiname umgeht
einen alten GitHub-Bildcache am früheren Pfad `01-dashboard.png` (dort lag noch ein Bild aus 1.3.0).
- **Release:** Windows-CI grün (Lauf 49031393113; Tests, Sandbox-Proben, Signatur-Rauchtest in der EXE).
  Setup 1.5.0 (187 MB) und Portable 1.5.0 (292 MB) mit SHA256SUMS.txt veröffentlicht.
  Ohne Zertifikat sind die Builds unsigniert.

## v1.4.3 (2026-12-12)
- **Version:** `APP_VERSION = "1.4.3"`; Titelleisten, Bericht, YARA-Autor und beide Dialoge zeigen 1.4.3.
- **Dialoge:** Bewegungsprofil und Vergleich zeigen unten links `SENTINEL-F v1.4.3`. Damit nennt jeder der
  21 Screenshots die Version; die beiden Bilder waren vorher pixelgleich mit der 1.4.2-Fassung.
- **Screenshots:** alle 21 Aufnahmen neu aus der laufenden App erzeugt (Bericht signiert, Demo-Daten unverändert).
  Keine Datei ist mit der 1.4.2-Fassung identisch; die sieben README-Bilder zeigen in der Titelleiste 1.4.3.
- **Release:** Windows-CI grün (Lauf 49015514120; Tests, Sandbox-Proben, Signatur-Rauchtest in der EXE),
  Setup 1.4.3 (182 MB) und Portable 1.4.3 (286 MB) mit SHA256SUMS.txt veröffentlicht. Die gebaute EXE lehnt
  eine Herabstufung von SIG-2 auf SIG-1 ab. Ohne Zertifikat sind die Builds unsigniert.

## v1.4.2 (2026-12-12)
- **Hybridsignatur:** `core/signing.py` signiert neue Berichte mit Ed25519 + ML-DSA-65 (FIPS 204, Format
  `SIG-2`) und prüft beide Signaturen. Alte `SIG-1`-Dateien (nur Ed25519) bleiben gültig; der vorhandene
  Ed25519-Schlüssel bleibt unverändert, der ML-DSA-Schlüssel kommt als `mldsa65_*` dazu (DPAPI unter Windows).
  Ohne ML-DSA fällt das Signieren auf `SIG-1` zurück. Herabstufen von `SIG-2` auf `SIG-1` wird erkannt.
- **Signatur-Rauchtest:** `DGKN-FileForensic.exe --sentinel-sign-selftest` signiert und prüft einen
  Testbericht in der gebauten EXE, prüft eine alte `SIG-1`-Datei und weist eine von `SIG-2` auf `SIG-1`
  herabgestufte Datei ab (`downgrade_rejected`); `build_windows.ps1` und ein eigener CI-Schritt brechen bei
  Abweichung ab. Der CI-Schritt schreibt die JSON-Ausgabe in die GitHub-Step-Summary, damit jeder Lauf die
  Ablehnung zeigt.
- **Tests:** 328, davon 305 grün und 23 Windows-only übersprungen. Neuer Test: eine von `SIG-2` auf `SIG-1`
  herabgestufte Datei wird abgelehnt; ein Test prüft das Standalone-Skript.
- **Doku:** Format, signierte Bytes und Prüfweg ohne App in `docs/REPORT-SIGNATURES.md`, Skript
  `scripts/verify_signature.py`.
- **Release:** Windows-CI grün (Lauf 49002281122; Tests, Sandbox-Proben, Signatur-Rauchtest in der EXE),
  Setup 1.4.2 (182 MB) und Portable 1.4.2 (286 MB) mit SHA256SUMS.txt veröffentlicht. SHA-256 beider Dateien
  geprüft; die Portable enthält `cryptography` 51.0.1 mit `_rust.pyd` (ML-DSA-65) und `earth_night.jpg`.
  Ohne Zertifikat sind die Builds unsigniert.

## v1.4.1 (2026-12-12)
- **Erde bei Nacht:** `resources/earth_night.jpg` (NASA Earth at Night, 2048×1024, 185 KB, gemeinfrei)
  ersetzt die abgedunkelten OSM-Kacheln. Cesium nutzt sie per `SingleTileImageryProvider`.
- **Detail-Ebene:** NASA-GIBS-VIIRS-Kacheln (bis Level 8, ca. 600 m/px) blenden unter 7000 km
  Kamerahöhe ein; darüber zeigt der Globus die gebündelte Textur.
- **2-D-Fallback:** zeichnet dieselbe Textur als Kugel; Radar und Äquator nur noch im Drahtgitter.
  Code aufgeräumt (tote Guards, verspätete Deklarationen).
- **README und Screenshots:** Stand v1.4.1, 21 neue Aufnahmen aus der laufenden App.
- **Release:** Windows-CI grün (Tests, Sandbox-Proben, Signatur-Selbsttest), Setup 1.4.1 (182 MB) und
  Portable 1.4.1 (286 MB) veröffentlicht. Im Portable geprüft: `earth_night.jpg` und der GIBS-Detail-Layer
  sind enthalten, die SHA-256 stimmt. Ohne Zertifikat sind die Builds unsigniert.

## v1.4.0 (veröffentlicht 2026-12-12)
- **Ghidra-Bridge (optional):** `core/ghidra.py`, `gui/ghidra_view.py`, Taste `g`. Das Panel findet Ghidra 12.2
  und JDK 25+, zeigt die offiziellen Download-Seiten und richtet beides nach Klick im Datenordner `tools\` ein:
  SHA-256 geprüft, kein Admin, kein PATH, keine Registry. Dazu `sentinel_import.py` in
  `%USERPROFILE%\ghidra_scripts` und ein Export-Paket mit Dateikopie, `sentinel-ghidra.json` und Skript.
- **Schutz der Installation:** 4 GiB freier Platz vor dem Download, Staging-Ordner mit Rollback, Größen- und
  SHA-256-Prüfung, kaputte Downloads werden gelöscht. Symlinks im JDK-Tar werden als normale Datei kopiert;
  Links, die aus dem Zielordner zeigen, bleiben verboten.
- **Geprüft:** kompletter Lauf mit den echten Archiven auf Linux (Ghidra 12.2, 543 MB; Temurin JDK 25.0.5.1,
  135 MB) und dem echten Windows-JDK-Zip (141 MB): Download, Prüfsumme, Entpacken, Marker, Aufräumen,
  `java -version` = 25. Testsuite 298 grün, 23 übersprungen.
- **Windows-CI grün:** Lauf #14 (Tests, Setup 1.4.0 mit 174 MB, Portable 1.4.0 mit 273 MB, SHA256SUMS.txt).
  Die Release-Notizen nennen die Ghidra-Bridge.
- Commits: `09c97bd` (Bridge), `bfcd376` (Windows-Testfix), `1e8e1a2` (Release-Notizen).

### Ghidra – Windows-Prüfung (offen)
Auf einem Windows-10/11-PC mit der Setup- oder Portable-Version durchführen:
1. **Auto-Setup:** `[G] GHIDRA` → AUTO-SETUP bestätigen. Download und Entpacken müssen durchlaufen; danach
   zeigt das Panel „Ghidra 12.2 und Java 25 sind bereit“.
2. **Marker:** `%LOCALAPPDATA%\DGKN-FileForensic\data\ghidra.json` (Portable: `UserData\data\ghidra.json`)
   enthält `ghidra_home`, `java_exe`, `java_major` = 25 und `sha256`. `tools\_download` ist leer.
3. **Ghidra-Start:** LAUNCH startet `ghidraRun.bat` mit dem portablen JDK (JAVA_HOME nur für diesen Prozess).
   Es entsteht kein PATH-Eintrag und kein Registry-Eintrag.
4. **Export:** Datei analysieren → EXPORT → Paket öffnen und `sentinel_import.py` in Ghidra ausführen.
   Urteil, Befunde und IOCs müssen im Programm ankommen. Die Datei verlässt die Sandbox nur mit diesem Klick.
5. **Fehlerfälle:** weniger als 4 GiB frei (Abbruch ohne Download) und Abbruch mitten im Download
   (keine halbe Installation, `tools\` bleibt benutzbar).

## Code-Signierung (vorbereitet 2026-12-12)
- `scripts/sign_windows.ps1` signiert EXE/DLL und das Setup mit `signtool` (SHA-256, RFC-3161-Zeitstempel)
  und prüft jede Signatur mit `signtool verify /pa /all`. Ein Fehler bricht den Build ab.
- `scripts/build_windows.ps1` ruft das Skript automatisch auf, sobald `SENTINEL_SIGN_PFX` gesetzt ist.
  Ohne Zertifikat baut es unverändert unsigniert und nennt den Grund.
- Windows-CI: Secrets `WINDOWS_SIGN_PFX_BASE64` und `WINDOWS_SIGN_PFX_PASSWORD`; die PFX liegt nur in
  `%RUNNER_TEMP%` und wird nach dem Build gelöscht. Die Release-Notizen nennen den Signaturstand.
- **Selbsttest:** der CI-Job `signing-selftest` baut mit `csc.exe` eine kleine Test-EXE, signiert sie mit
  einem temporären Zertifikat und prüft Signatur und Zeitstempel. Er braucht keine Secrets. Die
  Vertrauensprüfung (`signtool verify /pa`) läuft nur mit echtem Zertifikat. Lauf #18 war grün.
- **Offen:** Zertifikat kaufen (OV/EV) oder Azure Trusted Signing einrichten, dann die Secrets eintragen,
  einen Lauf starten und die Signatur auf einem Windows-PC prüfen. Anleitung: `docs/SIGNING.md`.

## Zwei Repos
- **dogenc/DGKN_FileForensic** (privat): Arbeits-Repo mit voller Historie
- **dogenc/SENTINEL-F** (öffentlich): dort liegen `main` und je Release ein Branch `release/v<version>`;
  die Windows-CI baut und veröffentlicht von diesem Branch.

## Release
- **v1.5.0 veröffentlicht (2026-12-12):** https://github.com/dogenc/SENTINEL-F/releases/tag/v1.5.0
  (Setup 187 MB, Portable 292 MB, SHA256SUMS.txt; CI-Lauf 49031393113); Build ohne Zertifikat unsigniert.
- **v1.4.3 veröffentlicht (2026-12-12):** https://github.com/dogenc/SENTINEL-F/releases/tag/v1.4.3
  (Setup 182 MB, Portable 286 MB, SHA256SUMS.txt; CI-Lauf 49015514120); Build ohne Zertifikat unsigniert.
- **v1.4.2 veröffentlicht (2026-12-12):** https://github.com/dogenc/SENTINEL-F/releases/tag/v1.4.2
  (Setup 182 MB, Portable 286 MB, SHA256SUMS.txt; CI-Lauf 49002281122); Build ohne Zertifikat unsigniert.
- **v1.4.1 veröffentlicht (2026-12-12):** https://github.com/dogenc/SENTINEL-F/releases/tag/v1.4.1
  (Setup 182 MB, Portable 286 MB, SHA256SUMS.txt; CI-Lauf 48992135548); Build ohne Zertifikat unsigniert.
- **v1.4.0 veröffentlicht (2026-12-12):** https://github.com/dogenc/SENTINEL-F/releases/tag/v1.4.0
  (Setup 174 MB, Portable 273 MB, SHA256SUMS.txt); Notizen nennen die Ghidra-Bridge.
- **v1.3.0 veröffentlicht (2026-12-11):** https://github.com/dogenc/SENTINEL-F/releases/tag/v1.3.0
- Nächstes Release: `APP_VERSION` in config/settings.py erhöhen, dann Branch `release/v<version>` pushen;
  die CI testet, baut und legt Tag und Release an.

## Offen
1. ~~Alte Bild-Engine: Fehlalarme bei `clone_detected` / `jpeg_ghost`~~ → neu geschrieben
   (Ghost = zweite JPEG-Qualität als zusammenhängende Fläche, Copy-Move = eine dominante Verschiebung).
   0 Treffer auf 58 echten Fotos, 5/5 Klone und 4/5 eingefügte Regionen erkannt (`tests/test_image_forgery.py`).
   **Unter Windows prüfen:** Hintergrundbilder in `C:\Windows\Web\Wallpaper` sollten jetzt sauber sein.
2. **EXE-Build** (`pyinstaller DGKN_FileForensic.spec`) bauen und testen, dabei prüfen,
   ob die Sandbox-Worker mit `--sentinel-worker` / `--sentinel-diff` / `--sentinel-mailbox` in der EXE starten
   (Spec sammelt jetzt alle Projektmodule automatisch, inkl. QtPrintSupport für PDF-Berichte)
3. RAR-Inhalte werden nur am Header erkannt (kein `rarfile`)
4. ~~Netzwerk im Sandbox-Worker nicht gesperrt~~ → AppContainer (`core/appcontainer.py`) umgesetzt.
   **Unter Windows noch einmal prüfen:** `python -m pytest tests/test_sandbox.py -v` (Sonden `network`,
   `read_user`, Analyse im AppContainer). Scheitert die Einrichtung, läuft der Low-IL-Worker weiter
   und `result['sandbox']['network']` nennt den Grund.
5. **Ghidra unter Windows prüfen:** Auto-Setup, Marker, Ghidra-Start und Export – Liste im Abschnitt
   „Ghidra – Windows-Prüfung (offen)“ oben. Der echte Download lief bisher nur auf Linux.

## Nächste Feature-Ideen (Reihenfolge)
1. **Ghidra unter Windows prüfen** (klein): Auto-Setup, Marker, Start und Export auf einem echten PC testen.
   Der echte Download lief nur auf Linux. Erst danach ist die neue Funktion belegt.
2. **Setup und EXE signieren** (Pipeline steht, es fehlt nur das Zertifikat): Windows zeigt sonst
   SmartScreen-Warnungen. Eine Signatur macht Herkunft und Unverändertheit prüfbar – wichtig für
   Behörden und Firmen.
3. **Signiertes Auto-Update** (mittel, setzt Punkt 2 voraus): Nutzer erhalten Sicherheitsfixes ohne neuen
   Download. Das Manifest wird signiert, damit niemand fremden Code unterschiebt.
4. **Falschalarm-Korpus und Kalibrierung** (mittel): gesammelte Falschalarme als Regressionstests nutzen
   und die Trefferquote messbar machen. Weniger Fehlalarme erhöhen das Vertrauen in jedes Urteil.
5. **Ghidra Headless** (groß): `analyzeHeadless` mit dem Import-Skript starten und Funktionen, Strings und
   Aufrufe zurück in die App holen. Aus dem Export wird eine echte Analyse.
- Kleinere Idee: Zeitleisten-Widersprüche optional als (niedrig gewichtetes) Signal in den Score übernehmen.

## Einrichtung auf einem neuen PC
```bash
git clone https://github.com/dogenc/DGKN_FileForensic.git
pip install -r requirements.txt
```
Danach `config/local_secrets.example.py` nach `config/local_secrets.py` kopieren und
`CESIUM_ION_TOKEN` und `MAPTILER_KEY` eintragen (die Datei steht nicht im Repo) oder die Umgebungsvariablen `DGKN_CESIUM_ION_TOKEN` und
`DGKN_MAPTILER_KEY` setzen.
