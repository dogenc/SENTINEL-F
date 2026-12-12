# ═══════════════════════════════════════════════════════════════════════════════
#  SENTINEL-F · Code-Signierung (Authenticode)
#
#     $env:SENTINEL_SIGN_PFX = "C:\pfad\cert.pfx"
#     $env:SENTINEL_SIGN_PFX_PASSWORD = "..."
#     pwsh -File scripts\sign_windows.ps1 -Path dist\DGKN-FileForensic
#
#  Signiert alle EXE/DLL unter -Path (oder die genannten Dateien) mit SHA-256 und
#  RFC-3161-Zeitstempel und prüft jede Signatur danach. Ohne PFX bricht das Skript
#  ab; build_windows.ps1 ruft es nur auf, wenn ein Zertifikat gesetzt ist.
# ═══════════════════════════════════════════════════════════════════════════════
param(
    [Parameter(Mandatory = $true)][string[]]$Path,
    [string]$PfxPath = $env:SENTINEL_SIGN_PFX,
    [string]$PfxPassword = $env:SENTINEL_SIGN_PFX_PASSWORD,
    [string]$TimestampUrl = $(if ($env:SENTINEL_SIGN_TIMESTAMP_URL) { $env:SENTINEL_SIGN_TIMESTAMP_URL } else { "http://timestamp.digicert.com" }),
    [switch]$SkipVerify,      # nur für den Selbsttest mit einem nicht vertrauenswürdigen Zertifikat
    [switch]$RemoveExisting   # alte Signatur zuerst entfernen (z. B. bei einer Kopie von notepad.exe)
)
$ErrorActionPreference = "Stop"

function Find-SignTool {
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($root in @("${env:ProgramFiles(x86)}\Windows Kits\10\bin", "$env:ProgramFiles\Windows Kits\10\bin")) {
        if (-not (Test-Path $root)) { continue }
        $hit = Get-ChildItem -Path $root -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
            Sort-Object FullName -Descending | Select-Object -First 1
        if ($hit) { return $hit.FullName }
    }
    throw "signtool.exe nicht gefunden. Windows SDK installieren (Windows Kits\10\bin\x64)."
}

if (-not $PfxPath -or -not (Test-Path $PfxPath)) {
    throw "Kein PFX gefunden. SENTINEL_SIGN_PFX auf die .pfx-Datei setzen."
}

$files = @()
foreach ($p in $Path) {
    if (-not (Test-Path $p)) { throw "Pfad nicht gefunden: $p" }
    if ((Get-Item $p) -is [System.IO.DirectoryInfo]) {
        $files += Get-ChildItem -Path $p -Recurse -File -Include *.exe, *.dll
    } else {
        $files += Get-Item $p
    }
}
$files = @($files | Sort-Object FullName -Unique)
if ($files.Count -eq 0) { throw "Keine EXE/DLL zum Signieren gefunden." }

$signtool = Find-SignTool
foreach ($f in $files) {
    if ($RemoveExisting) {
        & $signtool remove /s $f.FullName | Out-Null
    }
    Write-Host "Signiere $($f.FullName)" -ForegroundColor Cyan
    $signArgs = @("sign", "/fd", "SHA256", "/f", $PfxPath, "/tr", $TimestampUrl, "/td", "SHA256", "/d", "SENTINEL-F")
    if ($PfxPassword) { $signArgs += @("/p", $PfxPassword) }
    $signArgs += $f.FullName
    & $signtool @signArgs
    if ($LASTEXITCODE -ne 0) { throw "Signieren fehlgeschlagen: $($f.Name)" }
}

if ($SkipVerify) {
    Write-Host "Vertrauensprüfung übersprungen (Selbsttest mit temporärem Zertifikat)." -ForegroundColor Yellow
    Write-Host "$($files.Count) Datei(en) signiert." -ForegroundColor Green
} else {
    foreach ($f in $files) {
        & $signtool verify /pa /all $f.FullName | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Signaturprüfung fehlgeschlagen: $($f.Name)" }
        Write-Host "Signatur OK: $($f.Name)" -ForegroundColor Green
    }
    Write-Host "$($files.Count) Datei(en) signiert und geprüft." -ForegroundColor Green
}
