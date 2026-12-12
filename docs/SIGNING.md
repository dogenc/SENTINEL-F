# Code-Signierung für Setup und EXE

Stand: 2026-12-12. Der Build kann signieren. Ein Zertifikat ist noch nicht gekauft.
Ohne Zertifikat baut die CI wie bisher und die Release-Notizen sagen, dass der Build unsigniert ist.

## Was die Signatur leistet

- Windows prüft Herkunft und Unverändertheit (Authenticode, SHA-256, Zeitstempel).
- SmartScreen warnt seltener, wenn das Zertifikat Reputation hat. Reputation wächst über Wochen.
- Eine Signatur sagt nur, wer gebaut hat. Sie sagt nicht, dass eine Datei harmlos ist.

## Was du brauchst

- Ein Code-Signing-Zertifikat als `.pfx` (OV oder EV, SHA-256). OV reicht für den Anfang.
- Das Zertifikat muss zu einer Organisation oder Person passen; die Prüfung dauert einige Tage.
- Azure Trusted Signing ist eine Alternative ohne eigene PFX-Datei. Sie ist hier nicht verdrahtet.
- Ein EV-Zertifikat auf einem Hardware-Token funktioniert lokal, aber nicht in der CI.

## Secrets in GitHub anlegen

1. PFX als Base64 umwandeln (PowerShell auf dem eigenen PC):

   ```powershell
   [Convert]::ToBase64String([IO.File]::ReadAllBytes("C:\pfad\cert.pfx")) | Set-Clipboard
   ```

2. Repository → Settings → Secrets and variables → Actions → **New repository secret**:
   - `WINDOWS_SIGN_PFX_BASE64` – der Base64-Text
   - `WINDOWS_SIGN_PFX_PASSWORD` – das Passwort der PFX-Datei
3. Optional: `WINDOWS_SIGN_TIMESTAMP_URL` als Repository-Variable für einen anderen Zeitstempel-Dienst.

Der nächste Lauf der Windows-CI signiert dann automatisch. Die CI schreibt die PFX-Datei nur nach
`%RUNNER_TEMP%` und löscht sie nach dem Build wieder.

## Ablauf im Build

1. PyInstaller baut `dist\DGKN-FileForensic\`.
2. `scripts\sign_windows.ps1` signiert alle EXE- und DLL-Dateien in diesem Ordner.
3. Der Rauchtest startet die signierte EXE.
4. Die Portable-ZIP entsteht mit den signierten Dateien.
5. Inno Setup baut das Setup. Danach wird `SENTINEL-F-<ver>-Setup-win64.exe` signiert.
6. Erst dann entstehen `SHA256SUMS.txt` und die Release-Dateien.

Das Skript prüft jede Signatur mit `signtool verify /pa /all`. Ein Fehler bricht den Build ab.
Ohne `SENTINEL_SIGN_PFX` überspringt `build_windows.ps1` den Schritt mit einem Hinweis.

## Lokal testen, ohne Zertifikat zu kaufen

Ein selbstsigniertes Zertifikat reicht zum Testen der Pipeline. Es hilft nicht gegen SmartScreen.

```powershell
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=SENTINEL-F Test" `
        -CertStoreLocation Cert:\CurrentUser\My
$pw = ConvertTo-SecureString -String "test" -Force -AsPlainText
Export-PfxCertificate -Cert $cert -FilePath test-sign.pfx -Password $pw

$env:SENTINEL_SIGN_PFX = (Resolve-Path test-sign.pfx)
$env:SENTINEL_SIGN_PFX_PASSWORD = "test"
./scripts/build_windows.ps1 -SkipInstall
```

## Selbsttest in der CI

Der Workflow `Windows build` hat den Job `signing-selftest`. Er braucht keine Secrets und läuft bei jedem Lauf:

1. Erzeugt ein selbstsigniertes Zertifikat für den aktuellen Benutzer.
2. Exportiert nur die PFX-Datei.
3. Kopiert `notepad.exe`, entfernt die alte Microsoft-Signatur und signiert die Kopie mit
   `scripts/sign_windows.ps1 -SkipVerify -RemoveExisting`.
4. Prüft mit `Get-AuthenticodeSignature`: Der Signierer ist das Testzertifikat, die Signatur ist unversehrt
   (Status `Valid` oder `UnknownError`) und ein Zeitstempel ist da.
5. Entfernt Zertifikat und Dateien wieder.

Das temporäre Zertifikat kommt bewusst in keinen Trust-Store. Der Import in den Root-Store bleibt auf dem
Runner hängen und hat Lauf #15 blockiert. Darum überspringt der Selbsttest die Vertrauensprüfung von
`signtool`. Mit einem echten Zertifikat läuft sie im Build.

Der Job belegt, dass Signieren, Zeitstempel und Signaturprüfung laufen. Er belegt nicht die Reputation
bei SmartScreen.

## Signatur prüfen

```powershell
Get-AuthenticodeSignature dist\SENTINEL-F-1.4.0-Setup-win64.exe | Format-List
signtool verify /pa /all dist\SENTINEL-F-1.4.0-Setup-win64.exe
```

`Status` muss `Valid` sein. Bei einer selbstsignierten Datei steht dort `UnknownError`, weil die
eigene Stelle nicht vertraut wird. Das ist für den Test in Ordnung.

## Grenzen

- Der Uninstaller von Inno Setup entsteht erst bei der Installation. Er ist nicht signiert.
- Reputation bei SmartScreen braucht Zeit und viele Downloads. Eine neue Signatur allein hilft wenig.
- Die PFX-Datei und das Passwort gehören nie ins Repository. `.gitignore` deckt `*.pfx` und `*.p12` ab.
- Ein Zeitstempel hält alte Signaturen gültig, wenn das Zertifikat später abläuft.
