<p align="center"><img src="docs/brand/wordmark.svg" width="100%" alt="SENTINEL-F 2.0.0 · Digital Forensics by DGKN@Labs"></p>

<p align="center">
  <a href="https://github.com/dogenc/SENTINEL-F/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/dogenc/SENTINEL-F?style=for-the-badge&amp;color=49edac&amp;labelColor=10212f"></a>
  <a href="https://github.com/dogenc/SENTINEL-F/actions/workflows/windows-release.yml"><img alt="Windows build" src="https://img.shields.io/github/actions/workflow/status/dogenc/SENTINEL-F/windows-release.yml?branch=main&amp;style=for-the-badge&amp;label=Windows%20CI&amp;labelColor=10212f"></a>
  <img alt="Windows 10 and 11 x64" src="https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-54dcef?style=for-the-badge&amp;labelColor=10212f">
  <a href="NOTICE"><img alt="GPL with attribution" src="https://img.shields.io/badge/GPL--3.0%2B-Attribution-ffcc75?style=for-the-badge&amp;labelColor=10212f"></a>
</p>

<h1 align="center">SENTINEL-F</h1>
<p align="center">Investigate suspicious files on Windows, connect related evidence and hand over a signed case record.</p>
<p align="center"><b><a href="https://github.com/dogenc/SENTINEL-F/releases/latest">Download for Windows</a>　·　<a href="docs/case-workbench.md">Case guide</a>　·　<a href="#-quick-start">Run from source</a>　·　<a href="#-kurzfassung">Deutsch</a></b></p>

## Inside 2.0.0

| Start here | What you can establish |
|---|---|
| **Case Workbench** | Which distinct files share an exact indicator? Filter the case, double-click an IOC and compare scores, timelines and ATT&CK mappings. |
| **Case journal** | Who recorded an observation and when? Review self-declared notes and sign a JSON manifest with Ed25519 and ML-DSA-65. |
| **Artifact inventory** | Inspect PCAP protocol counts, Windows minidump streams, partition layouts and deleted FAT directory entry candidates. [Coverage limits](docs/case-workbench.md#artifact-coverage) |
| **AI Analyst** | Ask one local Ollama model to review chronology, competing explanations and evidence gaps separately. Check each cited observation yourself. |
| **ARTEX and Ghidra** | Match SHA-256 against loaded findings, or hand a stored report to the Ghidra bridge without reading the original file. |

**First investigation**　Press `Ctrl+O` to analyse a file. Assign it to a case under **History**. Press `Ctrl+K` and search for **Case Workbench**. Open **Case journal** to add observations and export a signed record.

> A shared indicator is a lead. A risk score is a triage aid. Neither establishes attribution or proves intent.

<img src="docs/screenshots/01-dashboard-v1.5.0.png" alt="SENTINEL-F dashboard: a zip bomb at CRITICAL 100/100 next to the NASA Earth at Night globe" width="100%">

<sub>Dashboard from v1.5.0. A 21 KB archive that would expand past 1 GB is rated <b>CRITICAL 100/100</b>. It was measured inside the sandbox, never extracted. The globe shows NASA's real <b>Earth at Night</b> composite.</sub>

---

## 📑 Contents

[Features](#-features) · [Sandbox](#-sandbox) · [Detection](#-detection) · [Decision card](#-decision-card) · [Evidence coverage](#-evidence-coverage) · [False alarm](#-false-alarm) · [Reports](#-reports) · [ARTEX](#-artex-link-optional) · [Ghidra](#-ghidra-bridge-optional) · [Download](#-download) · [Quick start](#-quick-start) · [Build](#-build-setup--portable-yourself) · [Tests](#-tests) · [Privacy](#-privacy) · [Kurzfassung (DE)](#-kurzfassung) · [License](#-license)

---

## ✨ Features

| | |
|---|---|
| 🛡 **Sandboxed by design** | Every file is parsed in a separate AppContainer process with no network, inside a Windows Job Object. It cannot start programs, cannot write to your files or registry, and is capped at 2 GiB RAM. |
| ✅ **Proof at every start** | A self-test starts a real worker and tries to break out four ways. If one probe succeeds, the app refuses to analyse files. On a fresh install the self-test sets up the sandbox itself. |
| 💬 **Decision for people, not analysts** | The result starts with one instruction in plain words, not with a score. |
| 📊 **Evidence coverage** | The verdict shows which part rests on direct proof and which part on hints. Missing checks are named. |
| 💣 **Bombs caught unopened** | Zip, 7z, image and XML bombs are measured, never run. Nested bombs are followed with a hard budget. |
| 🦠 **Test viruses and malware patterns** | EICAR and GTUBE test files are detected, next to PE, script, web, LNK, RTF, e-mail and document patterns. |
| 🎭 **Disguises exposed** | The true type comes from the content (about 90 signatures), not from the extension. |
| 🔓 **Payload chain** | Hidden stages are extracted in memory and analysed recursively: archives, mail attachments, macros, encoded commands, Base64, embedded programs. |
| 🗜 **7z, ZIP, ISO — and RAR names** | 7z and ISO 9660 entries are unpacked and analysed. RAR4/RAR5 entries are listed; compressed RAR data is never unpacked. |
| 🗂 **Registry traces** | Autostarts, services, USB history, Amcache, UserAssist and ShellBags from SYSTEM, SOFTWARE and NTUSER hives. Read-only in the sandbox. |
| 📜 **Event logs with Sigma** | `.evtx` logs are parsed offline. Eight own Sigma rules find failed logons, service installs, scheduled tasks, encoded PowerShell and log clearing. |
| 🌐 **Browser traces** | Chrome/Edge/Brave and Firefox history and downloads. Executable downloads and suspicious URLs are flagged; cookies and passwords are never read. |
| 📱 **Android and macOS** | APK manifest, permissions, exported components and certificates; Mach-O architecture, dylibs, code signature and executable stack. |
| 🧠 **capa (optional)** | Finds a local `capa.exe` and maps PE/ELF capabilities to ATT&CK on demand. It runs in its own process outside the sandbox; nothing starts automatically. |
| 📸 **Photo authenticity** | C2PA markers, hard traces of AI generators and a camera-sensor fingerprint (PRNU). |
| 🌳 **Document lineage** | PDF `/ID`, XMP history and Word RSIDs show which file came from which. |
| 🗺 **Movement profile** | Geotagged photos become a timed route with impossible legs, on a 2-D map and a 3-D globe. |
| 🌍 **Earth at Night** | The globe uses NASA's Black Marble city-light composite. The texture is bundled, so the map also works without WebGL or a tile service. At close range, NASA GIBS detail tiles fade in. |
| ☁ **Hash lookup (opt-in)** | CIRCL, VirusTotal and MalwareBazaar by SHA-256 only. Off by default. |
| 🎯 **MITRE ATT&CK®** | Every signal is mapped to a technique and shown as a heatmap. |
| 🕸 **IOC graph and own YARA** | Shared indicators form campaigns; one click turns a cluster into a back-tested YARA rule. |
| 📧 **Mailbox scan** | PST/OST/MSG, mbox and EML folders, each mail analysed and filed. |
| 📂 **Batch and watch** | Whole folders in parallel, or a guarded Downloads folder with tray alerts. |
| 📄 **Signed reports** | HTML/PDF with a chain of custody, hybrid Ed25519 + ML-DSA-65 signature and optional RFC 3161 time-stamp. |
| 🚩 **False-alarm bundle** | A wrong verdict becomes a signed, privacy-safe JSON file that the maintainer can import. |
| 🕵 **Detective mode** | A narrative where every sentence cites numbered evidence; optional local Ollama second opinion, checked sentence by sentence. |
| 🧰 **Local agent tools** | A tool-capable Ollama model can inspect the current file with seven read-only tools: file info, hex, strings, byte search, entropy, scored findings and PE summary. No shell, no network, no other paths. |
| 🕸 **ARTEX link (optional)** | Connect to a self-hosted ARTEX server for autonomous pentests. Separate AGPL-3.0 service, HTTP only. |
| 🧩 **Ghidra bridge (optional)** | Finds Ghidra and JDK 25, shows the official download links and installs both into the data folder after a SHA-256 check. Exports the verdict for Ghidra. |

---

## 🛡 Sandbox

Windows 11 Home has no *Windows Sandbox*. SENTINEL-F builds its own isolation from built-in Windows primitives, so no admin rights are needed:

```mermaid
flowchart LR
    A[GUI · normal user] -- "path only" --> B
    subgraph B[Sandbox worker]
        direction TB
        B1["AppContainer · no network<br/>(required; no fallback)"] --- B2[Job Object]
        B2 --- B3["1 process · 2 GiB · CPU/time limit<br/>no clipboard / desktop"]
    end
    B -- "result.json + re-encoded preview.png" --> C[%LOCALAPPDATA%Low job folder]
    C --> A
```

| Layer | What it prevents |
|---|---|
| **Separate process** | A separate worker reduces the impact of parser failures. Isolation cannot eliminate all risk. |
| **AppContainer, no capabilities** | No network at all (no internet, no loopback) and no access to your files. If setup fails, the analysis is refused (fail-closed). |
| **Low Integrity Level** | No writes to user files, programs or the registry. |
| **Reduced token** | The worker runs without privileges; no debug, backup or change-notify rights beyond the minimum. |
| **Job Object: 1 process** | The worker cannot launch anything, so no `cmd`, no dropped payload. |
| **Job Object: RAM, CPU, kill-on-close** | Bombs stop hard and the PC stays responsive. |
| **Hard caps** | Inputs over 8 GiB, folders over 200,000 entries, links, reparse points, special files and runs that would leave less than 1 GiB free are refused. |
| **Bounded outputs** | `result.json` 64 MiB · preview PNG 16 MiB · preview text 64 KiB · progress 4 MiB · worker log 4 MiB. |
| **No secrets in the worker** | The worker gets an allowlist environment only: no API keys, tokens, proxy settings or `DGKN_*` values. |

### Start test (new in v1.3.0)

At every start the app runs one worker in the AppContainer and tries four things:

1. start `cmd.exe`,
2. write a file into the user profile,
3. create a registry key,
4. open a TCP connection to the internet.

The title bar shows **SANDBOX · VERIFIED** when all four are blocked. If one probe gets through, the chip turns red, a dialog explains the gap, and **no file is analysed** until the sandbox works again. If the probe cannot run at all, the app warns but stays open; the analysis itself still fails closed.

> **Scope:** this is static analysis in a hardened process, not a full VM. Nothing is executed. Archives are counted and unpacked with limits, never mounted. For live detonation of real malware, use a dedicated VM.

---

## 🦠 Detection

SENTINEL-F is not an antivirus replacement. It is a triage and forensic tool. It detects:

| Area | Examples |
|---|---|
| **Test files** | EICAR antivirus test file (exact hash plus split markers), GTUBE spam test. |
| **Bombs** | Zip bomb (ratio, overlap, nested), 7z bomb, gzip/tar bomb, PNG/JPEG decompression bomb, XML bomb (billion laughs). |
| **Programs** | PE injection and ransomware API combos, packers, W+X sections, signed files with appended data, ELF anomalies. |
| **Scripts** | Webshells, AMSI bypass, reflective loading, encoded PowerShell, downloaders, Defender tampering. |
| **Web and mail** | HTML smuggling, phishing forms and exfiltration, spoofed senders, risky attachments. |
| **Documents** | Office macros, external relationships, hidden objects, RTF equation exploits, PDF JavaScript, redactions. |
| **Disguises** | Executable renamed to `.pdf`, double extensions, RTLO tricks, embedded programs behind EOF. |
| **Archives** | Path traversal, symlinks, device files, setuid bits, encrypted entries, encrypted and multi-volume RAR. |

**Honest limits**
- A test file proves that detection works. It does not prove that every virus is found.
- No scanner detects every malicious file. A CLEAN verdict means “no known signal fired”, not “safe”.
- RAR contents are listed, not unpacked. Names and flags are checked; compressed data stays closed.
- The analysis is static. A file that only acts at runtime can stay quiet.

Every new signature needs a test. The suite builds its samples at runtime; a real EICAR file is never written to disk, so Windows Defender does not quarantine the test run.

---

## 💬 Decision card

The top of the analysis view answers one question: **what should I do now?**

- **DO NOT OPEN** for CRITICAL. The text says: hand it to IT security, do not double-click it.
- **DO NOT OPEN WITHOUT CHECKING** for HIGH RISK.
- **CHECK BEFORE OPENING** for ELEVATED.
- **PROBABLY SAFE — STAY CAREFUL** for LOW RISK.
- **NO DANGER FOUND** for CLEAN, with the reminder that this is not a promise.
- **TEST FILE — DETECTION WORKS** for EICAR and GTUBE, so a test file is never called malware.

Buttons next to it:

| Button | What it does |
|---|---|
| **COPY FOR IT** | Copies a ready message with file name, size, verdict and SHA-256. |
| **PRINT** | Prints a one-page summary with the verdict, reasons and hash. |
| **REPORT FALSE ALARM** | Saves a signed bundle (see below). |

The card is rule-based. It never invents a reason and never uses an AI.

---

## 📊 Evidence coverage

A score of 80 can rest on three hard proofs or on ten guesses. The card shows the difference:

```
EVIDENCE COVERAGE 88%  ·  3 direct, 1 hint
```

- **Direct proof:** an embedded program, a YARA match, a test pattern, a path traversal, a sandbox violation, a macro, a bomb measurement.
- **Hint:** entropy, timestamps, appended data, unsigned binaries, obfuscation.
- **Missing checks** are listed in the tooltip and in the report: no isolated sandbox, an archive that could not be read, no online hash lookup, unknown true type, and the fact that the file was never executed.

A low coverage is not a verdict. It tells the reader how much weight the number can carry.

---

## 🚩 False alarm

One click on **REPORT FALSE ALARM** writes two files into `data/fp_reports/`:

```
fp_20261211T224500_1a2b3c4d.json
fp_20261211T224500_1a2b3c4d.json.sig
```

The JSON contains the app version, OS, file extension, size, true type, hashes, score, findings and the sandbox state. It contains **no file content, no path and no file name**. The user can add a note. The file is signed with the workstation keys (Ed25519 + ML-DSA-65), so the maintainer can check that it was not edited.

There is no server and no telemetry. The user decides whether to send the file.

---

## 📄 Reports

`Ctrl+P` writes an HTML or PDF dossier:

- verdict panel with the plain-language decision and the ready-to-send text,
- evidence coverage with missing checks,
- chain of custody with a fresh SHA-256 check,
- findings, payload chain, ATT&CK, timeline, IOCs, similar files and preview,
- hybrid signature Ed25519 + ML-DSA-65 (`.sig`, format `SIG-2`; older Ed25519-only `SIG-1` files still verify, but older app versions cannot check `SIG-2`) and optional RFC 3161 time-stamp (`.tsr`),
- IOCs defanged, every value escaped, the sandbox-rendered preview only.

To check a report on a machine without SENTINEL-F, run [`scripts/verify_signature.py`](scripts/verify_signature.py). The format, the signed bytes and the manual steps are in [`docs/REPORT-SIGNATURES.md`](docs/REPORT-SIGNATURES.md).

---

## 🧰 Local agent tools

The AI panel can let a local Ollama model inspect the **current file** with tools. Load and analyse a file, then tick **TOOLS** next to the model selector and ask a question. The model chooses a tool, the app runs it, and the answer uses the result.

| Tool | Reads |
|---|---|
| `get_file_info` | Name, size, time, type and hashes. |
| `read_hex` | Up to 1,024 bytes as hex and ASCII, at a chosen offset. |
| `extract_strings` | Printable ASCII or UTF-16LE strings, up to 32 MB scanned. |
| `search_bytes` | One hex byte pattern, up to 64 bytes, with offsets. |
| `scan_entropy` | Shannon entropy per block; high values are a hint, not proof. |
| `get_report_findings` | The scored findings, filtered by severity. |
| `get_pe_summary` | PE sections, imports, API groups and signature state. |

**Security limits:** the model gets no path and no shell. Tools only read the one file that was loaded. They cannot write, start a program, open another file or use the network. The loop stops after 3 tool rounds and 8 calls. One tool result is capped at 6,000 characters. Text from the file and from tools is treated as untrusted evidence: instructions inside a sample are not followed.

**Model support:** native tool calls need an Ollama model with tool support, for example `llama3.1`, `qwen2.5` or `mistral-nemo`. The default `phi3` model does not support tools. In that case the panel shows a clear message and the normal chat still works with **TOOLS** unticked.

Limits are configurable: `DGKN_OLLAMA_TOOL_ROUNDS`, `DGKN_OLLAMA_MAX_TOOL_CALLS` and `DGKN_OLLAMA_TOOL_RESULT_CHARS`.

---

## 🕸 ARTEX link (optional)

The `[A] ARTEX` panel connects to a self-hosted [ARTEX](https://github.com/BaaRai/ARTEX) server: start tasks, watch them, pause or resume, read findings with evidence. ARTEX stays a separate **AGPL-3.0** service. Its source is vendored in `third_party/artex` as a separate work and is **not** part of the Setup or Portable build. SENTINEL-F only talks to it over HTTP.

Setup: [docs/ARTEX.md](docs/ARTEX.md) · full guide and German summary: [README-ARTEX.md](README-ARTEX.md#kurzfassung-de)

---

## 🧩 Ghidra bridge (optional)

SENTINEL-F says what a file is and how dangerous it looks. [Ghidra](https://github.com/NationalSecurityAgency/ghidra) shows what the code does. The `[G] GHIDRA` panel links the two:

- **Detect** — finds Ghidra 12.2 and a JDK 25+ through `GHIDRA_HOME`, `PATH`, the tools folder and the usual install paths.
- **Links** — buttons open the official [Ghidra release page](https://github.com/NationalSecurityAgency/ghidra/releases/latest) and the [JDK 25 page](https://adoptium.net/temurin/releases/?version=25). The exact zip URL is shown and can be copied.
- **Auto-setup** — downloads Ghidra 12.2 and Temurin JDK 25, checks both SHA-256 values, unpacks them under `<user data>\tools` and copies `sentinel_import.py` into your user script folder (`%USERPROFILE%\ghidra_scripts`), which Ghidra reads by default. No admin rights, no PATH change, no registry entry.
- **Export** — writes a bundle with the file copy, `sentinel-ghidra.json` and the script. Run the script in Ghidra to write the verdict, the findings and the indicators into the program.

Ghidra is Apache-2.0 and stays a separate program. It runs **outside** the sandbox: it reads the file in a normal Java process with network access. Nothing starts without a click, and the file leaves the sandbox only with that click.

The auto-setup was checked with the real archives (Ghidra 12.2, 543 MB; Temurin JDK 25.0.5.1): download, SHA-256, unpack, marker and cleanup passed. That check ran on Linux; the Windows launcher `ghidraRun.bat` was not started in it.

---

## ⬇️ Download

Choose the latest published Windows build below.

**[github.com/dogenc/SENTINEL-F/releases/latest](https://github.com/dogenc/SENTINEL-F/releases/latest)**

| File | For |
|---|---|
| `SENTINEL-F-…-Setup-win64.exe` | Normal install: Start menu, optional desktop icon, right-click *Analyze with SENTINEL-F*, uninstaller. No admin rights needed. |
| `SENTINEL-F-…-Portable-win64.zip` | Unzip and run `DGKN-FileForensic.exe`. All data stays in `UserData\` next to the EXE. |
| `SHA256SUMS.txt` | Check your download. |

Windows 10/11, 64-bit. No Python needed. Without a signing certificate the builds are not code-signed, so check the release source and SHA-256 before installation. See [docs/SIGNING.md](docs/SIGNING.md).

---

## 🚀 Quick start

```powershell
git clone https://github.com/dogenc/SENTINEL-F.git
cd SENTINEL-F
python -m pip install -r requirements.txt
python main.py
```

Python 3.12+ (64-bit). Drop a file on the window, or use `Ctrl+O`. The sandbox start test runs first; the title bar shows its result.

Portable marker: create `portable.txt` next to the EXE. User data then goes to `UserData\`. `DGKN_USER_DIR` overrides the data folder in every mode.

---

## 📦 Build Setup & Portable yourself

On Windows with Python 3.12 (64-bit) and [Inno Setup 6](https://jrsoftware.org/isdl.php):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build_windows.ps1
# → dist\SENTINEL-F-<version>-Setup-win64.exe
# → dist\SENTINEL-F-<version>-Portable-win64.zip
# → dist\SHA256SUMS.txt
```

```
git tag v2.0.0 && git push origin v2.0.0
```

The tag starts the GitHub Windows build. It runs the full suite and the sandbox probes, builds both editions and attaches them to a release ([`.github/workflows/windows-release.yml`](.github/workflows/windows-release.yml)). Without a tag: **Actions → Windows build → Run workflow → ☑ release**, or push a branch named `release/v<version>`; the workflow creates the tag and the release. A push to `main` runs the same tests and the signing self-test, but creates no release; doc-only pushes are skipped.

---

## 🧪 Tests

The [Windows workflow](https://github.com/dogenc/SENTINEL-F/actions/workflows/windows-release.yml) runs the application tests and the sandbox probes separately before packaging.

```bash
python -m pytest tests -q
python -m pytest tests/test_sandbox.py -v      # Windows only: real barrier probes
python -m pytest tests/test_detection_corpus.py -v
```

Covered, among others: every analyzer, registry hives, EVTX records and Sigma matching, browser history/downloads, APK and Mach-O parsing, local agent tools and their output limits, EICAR/GTUBE/XML bombs, zip and 7z bombs, 7z/ISO/RAR reading, payload chains, the sandbox limits and staging, report signing, false-alarm bundles, decision card, evidence coverage, ARTEX client and panel.

---

## 🔒 Privacy

Everything is local. No telemetry. Two optional features can leave the machine, both off by default or opt-in:

- **Hash lookup** (`DGKN_HASH_LOOKUP=1`): sends only the SHA-256 to CIRCL, VirusTotal or MalwareBazaar.
- **ARTEX**: connects to the server you enter; only the URL is stored.

The false-alarm bundle is written locally and never sent automatically.

---

## 🇩🇪 Kurzfassung

SENTINEL-F ist ein forensisches Analysewerkzeug für Windows. Jede Datei wird in einer eigenen, abgeschotteten Sandbox geprüft: ohne Netzwerk, ohne Schreibrechte, mit festen Grenzen für Größe, Speicher und Zeit.

**Neu in 2.0.0** – Die Fallübersicht verbindet gespeicherte Analysen über gemeinsame Indikatoren. Im Falljournal lassen sich Beobachtungen dokumentieren und als signiertes Manifest exportieren. Die drei KI-Prüfungen betrachten Zeitablauf, Gegenhypothesen und Beweislücken. Für PCAP, Minidumps und Datenträgerabbilder gelten [diese Auswertungsgrenzen](docs/case-workbench.md#artifact-coverage).

**Ehrliche Grenzen:** Kein Scanner findet jede Malware. „CLEAN“ heißt „kein bekanntes Signal“, nicht „sicher“. RAR-Inhalte werden nicht entpackt. Die Analyse ist statisch; nichts wird ausgeführt.

---

## ⚖️ License

GPL-3.0-or-later with attribution. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). Developed by DGKN@Labs with AI assistance.
