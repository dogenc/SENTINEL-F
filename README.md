<p align="center"><img src="docs/brand/wordmark.svg" width="100%" alt="SENTINEL-F 3.0.1 · Digital Forensics by DGKN@Labs"></p>

<p align="center">
  <a href="https://github.com/dogenc/SENTINEL-F/releases/tag/v3.0.1"><img src="docs/brand/version-badge.svg" alt="Version 3.0.1"></a>
  <a href="https://github.com/dogenc/SENTINEL-F/actions/workflows/windows-release.yml"><img src="docs/brand/build-badge.svg" alt="Windows build · GitHub Actions"></a><br>
  <a href="#download"><img src="docs/brand/windows-badge.svg" alt="Windows 10 / 11 x64"></a>
  <a href="NOTICE"><img src="docs/brand/license-badge.svg" alt="GPL-3.0+ · Attribution"></a>
</p>

<p align="center"><b>English</b> · <a href="README.de.md">Deutsch</a> · <a href="#download">Download</a> · <a href="docs/case-workbench.md">Case guide</a></p>

# SENTINEL-F · VISION

A Windows desktop application for static file analysis and case review. Examine an attachment, trace its embedded files, compare indicators across a case and export a signed record of your findings. The core workflow runs without an AI model or an ARTEX server.

**[Fixed in 3.0.1](https://github.com/dogenc/SENTINEL-F/releases/tag/v3.0.1)** · The window now fits the available desktop at high display scaling. Drag the edges to resize it or use the standard Windows controls to maximize and restore it. After an update or reinstall, SENTINEL-F refreshes the isolated worker’s file permissions at startup.

**[New in 3.0.0](https://github.com/dogenc/SENTINEL-F/releases/tag/v3.0.0)** · Open **Dashboard → Evidence Graph** to inspect the numbered sources of the current analysis. Solid lines show recorded data. Dashed lines show assessments or context. Case membership alone does not prove a connection. **View in AI analyst** selects the source locally without submitting a prompt. Search sources by ID, type or text. GPS pins automatically switch to the globe.

**[Download](#download)** · [Screenshots](#screenshots) · [First case](#first-case) · [Analysis coverage](#analysis-coverage) · [AI and integrations](#ai-and-integrations) · [Reports](#reports-and-case-journals) · [Privacy](#isolation-and-privacy) · [Build](#build-and-test)

## Download

| Windows 10 / 11 · x64 | Use |
|---|---|
| [**Setup EXE**](https://github.com/dogenc/SENTINEL-F/releases/download/v3.0.1/SENTINEL-F-3.0.1-Setup-win64.exe) | Install with a Start menu entry and optional Explorer integration |
| [**Portable ZIP**](https://github.com/dogenc/SENTINEL-F/releases/download/v3.0.1/SENTINEL-F-3.0.1-Portable-win64.zip) | Extract the entire archive and run `DGKN-FileForensic.exe` |
| [**SHA256SUMS.txt**](https://github.com/dogenc/SENTINEL-F/releases/download/v3.0.1/SHA256SUMS.txt) | Checksums for both packages |

**The Windows binaries are unsigned.** Check the release source and compare the SHA-256 digest before running either package. A matching hash confirms that the bytes match the listed release. It does not authenticate the publisher.

```powershell
Get-FileHash .\SENTINEL-F-3.0.1-Setup-win64.exe -Algorithm SHA256
Get-FileHash .\SENTINEL-F-3.0.1-Portable-win64.zip -Algorithm SHA256
```

## Screenshots

SENTINEL-F 3.0.0 running on Windows with sample data. Both screenshots were captured directly from the application.

### Geo · Globe

![Dashboard showing Europe and Africa at night](docs/screenshots/vision-globe.png)

This capture shows the 2D view with the bundled NASA Earth at Night image. The interactive 3D view requires WebGL and access to online map services.

### Case workbench

![Case workbench with five analyses and shared indicators](docs/screenshots/vision-workbench.png)

Four of the five files share the same domain and URL. The lower-left table shows how many files contain each indicator.

## First case

1. Start SENTINEL-F and check the sandbox status in the title bar. Stop if the isolation check fails.
2. Open a working copy with **Ctrl+O**. Start in **Analysis → Overview**. Compare the decision card with **Threats**, **Chain** and **Timeline**. Keep the original file and its acquisition record separately.
3. In **History**, create a case and assign the relevant analyses. Use **Ctrl+K** to find **Case Workbench**. Select the case before comparing evidence.
4. Double-click a shared indicator to narrow the results. Open a row to inspect the stored analysis or choose **AI brief** to review its numbered evidence.
5. In **Case journal**, record your observation against the selected analysis. Export the signed case ZIP and keep an independent copy.

**Example** · If you scan one attachment three times, the case contains three analyses and one distinct SHA-256. A URL appears in the shared list only when a second distinct file contains that same indicator type and value. A common service can explain the match.

The workbench displays 100 analyses per page and up to 50 shared indicators. Totals reflect all matching records. **Export full case** covers the entire case, including records hidden by the current filters.

![SENTINEL-F VISION · Evidence Graph](docs/screenshots/vision-dashboard.png)

*Dashboard with synthetic demo data. E6 shows the email sender and recipient. E7 is a file in the same case.*

| Shortcut | Action | Shortcut | Action |
|---|---|---|---|
| `Ctrl+K` | Find a view or analysis tab | `Ctrl+O` | Open one file |
| `Ctrl+Shift+O` | Scan a folder | `F5` | Analyse the loaded file again |
| `Ctrl+P` | Export a report | `Ctrl+E` | Export analysis JSON |

## Analysis coverage

| Evidence | What to inspect |
|---|---|
| Executables and scripts | File signatures, mismatched extensions, PE and ELF metadata, suspicious script patterns, YARA findings and applicable MITRE ATT&CK techniques |
| PDF, Office and RTF | Active content, embedded objects, external references, redaction clues and shared document identifiers |
| Archives and mail | Nested payloads, expansion limits, attachment chains and mailbox records. Compressed RAR contents are not unpacked. |
| Windows and browsers | Registry hives, EVTX events with Sigma rules, Chromium and Firefox history and downloads |
| Android and macOS | APK permissions, exported components and certificate metadata. Mach-O architecture, libraries and signature metadata |
| Photos and locations | EXIF, C2PA markers, sensor similarity and routes inferred from dated GPS metadata. These clues alone cannot establish authorship. |
| Collections | Batch scans, watched folders, IOC graphs, similar files, [CopyTrace](docs/copytrace.md) and [thumbnail caches](docs/thumbnails.md) |

### Artifact inventory

Open **Analysis → Threats → ARTIFACT_INVENTORY** for recognized inputs. Check the coverage field before interpreting a partial result.

| Input | What 2.0.0 reads | Limit |
|---|---|---|
| Classic PCAP 2.4 | Packet counts, capture times and basic Ethernet protocol totals | Up to 50,000 records or the 64 MiB scan boundary. No PCAPNG or session reconstruction. |
| Windows MDMP | Stream directory, time and selected list counts | Up to 1,024 descriptors. No reconstruction of process memory. |
| Raw disk images | Primary MBR entries or primary GPT with header and table CRC checks | GPT tables up to 64 KiB. No recursive filesystem scan. |
| FAT12 and FAT16 volume images | Deleted file entry candidates in the fixed root directory | Up to 2,048 slots and 100 displayed candidates. No file recovery. |

[Supported image extensions and parser limits](docs/case-workbench.md#artifact-coverage)

### Reading a verdict

Start with the reasons behind the score. A measured archive expansion or a matching rule is a concrete observation. Entropy, timestamps and missing signatures need context. Check for skipped parsers, encrypted content and unavailable lookups. **CLEAN** means the completed checks found no recognized signal. A high score is a reason to investigate.

**Report false alarm** saves a signed JSON bundle under `data/fp_reports`. Review the hashes, findings and any note you added before sharing. The application does not send the bundle automatically.

## AI and integrations

| Component | How it works | Boundary |
|---|---|---|
| **Detective** | Organizes numbered evidence and can produce an offline rule-based narrative. | Check each statement against the underlying evidence. |
| **AI Analyst → Review** | One configured Ollama model receives separate prompts for chronology, alternative explanations and missing evidence. | Citation checks validate reference IDs. They cannot establish whether a claim follows from a source. |
| **AI brief** | Adds the latest analysis of up to 12 other distinct hashes in the selected case, ranked by score. | Unassigned files receive no case peers. Search filters do not restrict this context. |
| **ARTEX match** | Searches loaded findings for a complete SHA-256 token and opens the first match. | Matching is local. The ARTEX panel can refresh an existing server session. [Connection guide](docs/ARTEX.md) · [Service documentation](README-ARTEX.md) |
| **Ghidra** | Detects Ghidra and Java, offers checksum-checked setup and prepares an import bundle. | A live export can copy a sample. A history export contains report data only. |
| **capa** | Maps capabilities of PE and ELF files on request. | The optional executable runs outside the analysis sandbox. |

<details>
<summary><b>Ollama setup and read-only tools</b></summary>

The default endpoint is `http://127.0.0.1:11434`. Start Ollama and choose an installed model in **AI Analyst**. For native tool calls, select a compatible model and enable **TOOLS** after opening a current file. Leave tools off for standard evidence chat.

The seven tools expose file information, hex ranges, printable strings, byte-pattern matches, block entropy, scored findings and a PE summary. File tools are disabled for historical results. Defaults allow three rounds, eight calls and 6,000 characters per tool response. The settings are `DGKN_OLLAMA_TOOL_ROUNDS`, `DGKN_OLLAMA_MAX_TOOL_CALLS` and `DGKN_OLLAMA_TOOL_RESULT_CHARS`.

</details>

## Reports and case journals

**Single analysis** · Use **Ctrl+P** for an HTML or PDF dossier. Keep the adjacent signature file and any optional RFC 3161 timestamp. Use **Ctrl+E** for machine-readable analysis data.

**Case handover** · Extract `manifest.json` and `manifest.json.sig` together. The manifest includes filenames, SHA-256 values, hashes of stored analysis results and linked journal entries. It excludes original samples. The signature covers the manifest inside the ZIP.

From the repository root, with Python and `cryptography>=48` installed, extract the ZIP into `case` and run the verifier

```powershell
python .\scripts\verify_signature.py .\case\manifest.json
```

Check both key fingerprints against an independently trusted record. The verifier also accepts legacy Ed25519-only reports. For a 2.0 case export, expect **SIG-2** with Ed25519 and ML-DSA-65. [Signature format](docs/REPORT-SIGNATURES.md) · [Windows code signing](docs/SIGNING.md)

Examiner names are self-declared. Anyone who controls the database could rewrite or truncate the local journal. Retain signed snapshots outside the workstation. Deleting a case deletes its journal and leaves its analyses unassigned.

## Isolation and privacy

The default Windows worker uses AppContainer, a restricted token and a Job Object to limit network access, child processes, runtime and memory. The startup probes check process creation, profile writes, registry writes and networking. A failed isolation check needs investigation. The worker is a separate process, not a full virtual machine.

| Data flow | What to consider |
|---|---|
| Local history | Installed builds use `%LOCALAPPDATA%\DGKN-FileForensic`. Portable builds use `UserData` beside the EXE. `DGKN_USER_DIR` overrides the location. Protect the database, reports, cache and signing keys. |
| External lookups | `DGKN_HASH_LOOKUP=1` enables SHA-256 queries to configured providers. A digest can identify a known file. |
| Maps and timestamps | The globe includes a bundled texture. Detail tiles can request map areas from NASA GIBS. A configured timestamp authority receives a digest request. |
| Optional integrations | Ollama receives selected evidence. ARTEX connects to your configured server. Ghidra setup downloads tools. Review these paths before using sensitive data. |

Case filters organize records on a workstation. They do not enforce user roles or provide tenant isolation. For custom handling requirements, validate the deployment and export process in your own environment.

## Build and test

Use 64-bit Python 3.12 on Windows. The installer build also requires Inno Setup 6.

```powershell
git clone https://github.com/dogenc/SENTINEL-F.git
Set-Location SENTINEL-F
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python main.py
```

After closing the application, run the tests and build both packages in `dist`.

```powershell
python -m pytest tests -q
.\scripts\build_windows.ps1
```

The [v2.0.0 Windows run](https://github.com/dogenc/SENTINEL-F/actions/runs/49036089530) recorded **388 passed and 11 skipped** across the application and sandbox suites. All 13 new case and workbench tests passed. The packaged executable also passed the hybrid report signature check.

## License and credits

Developed by **DGKN@Labs** with AI assistance. SENTINEL-F is distributed under [GPL-3.0-or-later](LICENSE) with the attribution terms in [NOTICE](NOTICE). See [third-party notices](THIRD_PARTY_NOTICES.md). ARTEX is a separate AGPL-3.0 service and is excluded from both Windows packages.
