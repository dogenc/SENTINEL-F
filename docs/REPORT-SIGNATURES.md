# Berichtssignaturen: SIG-2 prüfen ohne die App

Stand: 2026-12-12 · SENTINEL-F 1.4.3

Jeder forensische Bericht bekommt beim Speichern eine Datei `<bericht>.sig` (JSON).
Seit 1.4.2 ist sie hybrid signiert: Ed25519 und ML-DSA-65 (FIPS 204, Level 3).
Beide Signaturen müssen passen. Ältere Dateien im Format `SENTINEL-F-SIG-1`
(nur Ed25519) bleiben gültig.

## Dateien

| Datei | Inhalt |
|---|---|
| `<bericht>.html` oder `.pdf` | Der Bericht. |
| `<bericht>.sig` | JSON mit Hashes, Schlüsseln und Signaturen (siehe unten). |
| `<bericht>.tsr` | Optional: RFC-3161-Zeitstempel des Berichts-Hashes. |
| `<bericht>.sha256` | SHA-256 als Text, vom Berichtsschreiber. |

## Format `SENTINEL-F-SIG-2`

| Feld | Typ | Bedeutung |
|---|---|---|
| `format` | Text | `SENTINEL-F-SIG-2` |
| `alg` | Text | `Ed25519+ML-DSA-65` |
| `file` | Text | Dateiname beim Signieren (nur der Name, kein Pfad) |
| `sha256` | Hex | SHA-256 des Berichts |
| `signed_at` | ISO 8601 | Zeitpunkt in UTC, z. B. `2026-12-12T17:08:14+00:00` |
| `signer` | Text | Bearbeiter, wie eingegeben |
| `public_key` | Base64 | Roher Ed25519-Schlüssel (32 Bytes) |
| `key_fingerprint` | Text | SHA-256 des Ed25519-Schlüssels, erste 24 Hex-Zeichen in 4er-Gruppen |
| `pq_public_key` | Base64 | Roher ML-DSA-65-Schlüssel (1952 Bytes) |
| `pq_key_fingerprint` | Text | SHA-256 des ML-DSA-65-Schlüssels, gleiche Darstellung |
| `signature` | Base64 | Ed25519-Signatur (64 Bytes) |
| `pq_signature` | Base64 | ML-DSA-65-Signatur (3309 Bytes) |

### Signierte Bytes

Beide Signaturen liegen über genau diesen Bytes (UTF-8, Zeilen mit `\n`):

```
SENTINEL-F-SIG-2
<sha256>
<signed_at>
<signer>
<file>
```

Beispiel:

```
SENTINEL-F-SIG-2
9f2c…64 hex…
2026-12-12T17:08:14+00:00
M. Wagner · DGKN@Labs
report_20261212_170814.html
```

Der Bericht ist nur dann gültig, wenn **alle** Punkte passen:

1. Der SHA-256 der Berichtsdatei ist gleich `sha256`.
2. Die Ed25519-Signatur (`signature`) passt zu `public_key` und den Bytes oben.
3. Die ML-DSA-65-Signatur (`pq_signature`) passt zu `pq_public_key` und denselben Bytes.

### Warum Herabstufen scheitert

`SIG-1` signiert eine andere Nachricht: Die erste Zeile lautet
`SENTINEL-F-SIG-1`. Wer eine `SIG-2`-Datei auf `SIG-1` ändert oder die
PQ-Felder entfernt, macht damit die Ed25519-Signatur ungültig. Die Prüfung
meldet dann „signature does not match its data“. Das ist Absicht: Niemand kann
die PQ-Signatur unbemerkt abschneiden.

## Altes Format `SENTINEL-F-SIG-1`

| Feld | Bedeutung |
|---|---|
| `format`, `alg` | `SENTINEL-F-SIG-1`, `Ed25519` |
| `file`, `sha256`, `signed_at`, `signer` | Wie bei SIG-2 |
| `public_key`, `key_fingerprint`, `signature` | Ed25519 |

Signierte Bytes: dieselben fünf Zeilen, aber mit `SENTINEL-F-SIG-1` in der
ersten Zeile. Solche Dateien bleiben ohne Ablaufdatum gültig.

## Prüfweg ohne SENTINEL-F

Empfänger brauchen nur Python und die Bibliothek `cryptography` (ab Version 48),
nicht die App:

```bash
python -m pip install "cryptography>=48"
python scripts/verify_signature.py bericht.html
# optional mit eigenem Pfad:
python scripts/verify_signature.py bericht.html bericht.html.sig
```

Das Skript gibt bei Erfolg beide Schlüssel-Fingerabdrücke aus:

```
OK: bericht.html
  Ed25519: valid · key 1A2B 3C4D 5E6F 7A8B 9C0D 1E2F
  ML-DSA-65: valid · key 9F8E 7D6C 5B4A 3928 1706 F5E4
```

Rückgabewerte: `0` gültig, `1` ungültig (Datei geändert, Signatur falsch,
Format unbekannt), `2` Aufruf ohne Datei.

Danach die Fingerabdrücke mit dem Absender vergleichen, am besten über einen
anderen Kanal als die Berichtsdatei. Ein passender Fingerabdruck zeigt, dass
der Schlüssel derselbe ist. Er sagt nicht, ob der Bericht inhaltlich richtig ist.

### Ohne Skript

Wer nur die Datei prüfen will, kann die Schritte von Hand nachbauen:

1. SHA-256 der Berichtsdatei berechnen und mit `sha256` vergleichen.
2. Die fünf Zeilen oben exakt als UTF-8 schreiben (ohne zusätzliches `\n` am Ende).
3. `public_key` und `signature` aus Base64 dekodieren, Ed25519 prüfen.
4. Bei `SIG-2` zusätzlich `pq_public_key` und `pq_signature` dekodieren und
   ML-DSA-65 prüfen. OpenSSL kann das erst ab Version 3.5; ältere Versionen
   kennen ML-DSA nicht.

### Zeitstempel

`<bericht>.tsr` ist die Antwort eines RFC-3161-Dienstes über den SHA-256 des
Berichts. Die volle Kette prüft OpenSSL mit dem TSA-Zertifikat:

```bash
openssl ts -verify -data bericht.html -in bericht.html.tsr -CAfile tsa-ca.pem
```

Der Zeitstempel beweist, wann der Hash existierte. Er ersetzt keine der beiden
Signaturen.
