# ARTEX link for SENTINEL-F

ARTEX is a separate self-hosted service for autonomous penetration testing.
SENTINEL-F includes a client panel for it. The panel does not contain, start or
modify ARTEX. It connects to a running ARTEX server over HTTP, starts and
controls tasks, and shows findings with their evidence.

This page explains:

- what ARTEX does,
- how SENTINEL-F is connected,
- what happens when you press a button,
- what the panel can and cannot do,
- how the link is tested,
- where the security and licence limits are.

The setup commands are in [docs/ARTEX.md](docs/ARTEX.md).

## Kurzfassung (DE)

**Was ARTEX macht**

ARTEX ist ein eigener Dienst für automatisierte Penetrationstests. Ein Planer
zerlegt ein Ziel in Schritte. Arbeiter führen Werkzeuge in einer Sandbox aus.
Jeder Fund wird mit Beweis gespeichert. SENTINEL-F führt diese Tests nicht aus.

**Wie SENTINEL-F verbunden wird**

SENTINEL-F spricht nur über HTTP mit dem ARTEX-Server. In der Seitenleiste
`[A] ARTEX` die URL und das Admin-Passwort eingeben, dann **CONNECT** drücken.
Die Anwendung prüft den Server, meldet sich an und hält den Sitzungsschlüssel
nur im Speicher. Gespeichert wird nur die URL. Aufgaben und Funde werden alle
5 Sekunden aktualisiert.

**Was das Panel nicht kann**

- ARTEX nicht starten oder installieren.
- Docker, PostgreSQL und das Modell nicht einrichten.
- Keine lokalen Modelle oder `.gguf`-Dateien suchen.
- Keine Funde in forensische Berichte übernehmen.
- Nicht offline arbeiten.
- Kein Passwort und keinen Sitzungsschlüssel speichern.
- Nicht prüfen, ob du ein Ziel testen darfst.

## In simple words

1. Start ARTEX separately with Docker.
2. Open `[A] ARTEX` in SENTINEL-F.
3. Enter the ARTEX URL and the admin password. Press **CONNECT**.
4. Create a task: name the target and say what must be proven.
5. ARTEX plans the test, runs tools and records findings.
6. SENTINEL-F shows the tasks and the findings with their evidence.

## What ARTEX does

ARTEX is an autonomous penetration-testing system. "Autonomous" means it does
not need a person to choose every step. You give it a goal, and ARTEX decides
which steps to try next. The actual testing happens in ARTEX, not in
SENTINEL-F.

A task runs in a loop:

1. **You define the scope.** A task has a description and a goal. The
   description names the target and the rules of engagement. The goal says what
   must be proven. For example: "Find exposed admin interfaces on
   `staging.example.com` and prove whether default credentials work."
2. **The planner builds a plan.** The planner splits the goal into smaller
   intents. With the configured LLM, ARTEX chooses which intent to try next.
3. **Workers execute the steps.** Workers run real tools for the intents, for
   example reconnaissance, HTTP checks or vulnerability checks.
4. **The sandbox runner isolates the work.** The runner executes the tools in
   the ARTEX sandbox, not directly in the SENTINEL-F process.
5. **Findings are stored.** A finding is a possible weakness. ARTEX stores the
   severity, the affected asset, the status, a summary and the evidence. The
   evidence can include the request and response that prove the finding.
6. **The loop continues.** ARTEX repeats the plan-and-test cycle until the goal
   is reached, the task is paused, or the task stops.

You can pause a running task and resume it later. You can also create a task
without a target for analysis work; the goal must then contain the exact marker
`[targetless]`.

### What ARTEX is not

- It is not part of SENTINEL-F. It is a separate program with its own process,
  database, API and web UI.
- It is not the file-forensics engine of SENTINEL-F. It does not analyze a
  dropped file and it does not write a SENTINEL-F forensic report.
- It is not installed by the SENTINEL-F Setup or Portable build.
- It is not a tool for testing arbitrary systems on the internet. Use it only
  on systems you own or have written permission to test.

## The two programs

| | SENTINEL-F | ARTEX |
|---|---|---|
| Role | File-forensic desktop suite and ARTEX control panel | Autonomous penetration-testing server |
| Runs on | Windows desktop (the panel) | Docker host with Linux containers |
| Main parts | PyQt6 GUI, local analysis engines, `ArtexClient` | Go server, PostgreSQL 16, sandbox runner, LLM endpoint |
| Does the penetration test | No | Yes |
| Licence | GPL-3.0-or-later with attribution | AGPL-3.0 |
| Included in Setup / Portable | The panel code | No |

The two programs talk only over the ARTEX HTTP API. No ARTEX module is
imported, and no ARTEX code is linked into SENTINEL-F.

## Architecture

```
┌──────────────────────────── SENTINEL-F (desktop) ───────────────────────────┐
│  [A] ARTEX                                                                  │
│    │                                                                        │
│    ▼                                                                        │
│  gui/artex_view.py  ──  tables, buttons, dialogs, 5 s refresh timer         │
│    │  worker threads (the window does not freeze)                           │
│    ▼                                                                        │
│  core/artex_client.py  ──  HTTP + JSON, 15 s timeout, token in memory       │
└───────────────────────────────────┬─────────────────────────────────────────┘
                                    │  http://127.0.0.1:8787
                                    ▼
┌──────────────────────────── ARTEX server (Docker) ──────────────────────────┐
│  REST API + web UI                                                          │
│    ├─ planner ──▶ intents ──▶ workers ──▶ sandbox runner ──▶ target         │
│    ├─ PostgreSQL 16: tasks, findings, evidence                              │
│    └─ LLM endpoint: helps choose the next step                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

Only the HTTP arrow crosses the boundary between the two programs.

### The parts in SENTINEL-F

- **`gui/artex_view.py`** is the panel. It draws the connection bar, the task
  table, the findings table and the evidence pane. It also holds the new-task
  dialog and the setup-help dialog. Network calls run in worker threads, so the
  window stays responsive.
- **`core/artex_client.py`** is the HTTP client. It normalizes the URL, checks
  the server, logs in, lists tasks, creates tasks, sends pause/resume commands
  and reads findings. It raises `ArtexError` with the HTTP status for the panel.
- **`gui/main_window.py`** adds the sidebar entry `[A] ARTEX`, the stack page
  with index 10, the shortcut `A`, and a refresh when the page is shown.
- **`config/settings.py`** holds the default URL
  (`http://127.0.0.1:8787`) and the request timeout (15 seconds).

### The parts in ARTEX

- **The ARTEX server** owns the tasks, the planner, the workers and the web UI.
- **PostgreSQL 16** stores tasks, findings and evidence.
- **The sandbox runner** executes the testing tools in an isolated environment.
- **The LLM endpoint** helps the planner choose the next step. It can be a
  hosted model or a local model served by Ollama, LM Studio or llama.cpp.

## What happens when you connect

The panel does not trust the URL blindly. It follows this order:

1. **Normalize the URL.** `127.0.0.1:8787` becomes
   `http://127.0.0.1:8787`. A URL without `http://` or `https://` is completed.
   Other schemes are refused.
2. **Check the service.** `GET /api/health` must return `{"ok": true}`.
   A random web server on the same port does not pass this check.
3. **Check the first-run state.** `GET /api/auth/status` must report
   `{"initialized": true}`. If ARTEX is not set up yet, the panel says so and
   points to the setup help.
4. **Log in.** `POST /api/auth/login` sends the fixed user name `ARTEX` and the
   password from the panel. ARTEX returns a session token.
5. **Keep the token in memory.** The token is used as
   `Authorization: Bearer <token>` for the task and finding calls. The password
   is not stored by SENTINEL-F. Only the URL is saved, in `data/artex.ini`.
6. **Load the task list.** `GET /api/tasks` returns the tasks and the active
   task. The panel shows them and starts its refresh timer.

The URL is saved only after a successful login. A failed login does not change
the saved URL.

While the page is visible, the panel refreshes the task list every 5 seconds.
It does not refresh while a request is already running. When the page is
hidden, the timer stops. When you return to the page, it refreshes once.

If any call returns HTTP 401, ARTEX has ended the session. The panel
disconnects, clears the tables and asks for the password again. ARTEX v0.7.1
has no logout route, so a normal disconnect simply drops the token locally and
clears the password field.

### The API calls

| Action | Request |
|---|---|
| Connection check | `GET /api/health`, `GET /api/auth/status` |
| Login | `POST /api/auth/login` with user `ARTEX` and the admin password |
| Task list | `GET /api/tasks` |
| New task | `POST /api/tasks` with `name`, `description` and `goal` |
| Pause / resume | `POST /api/tasks/{id}/control` with `pause` or `resume` |
| Findings | `GET /api/exploration/findings?task={id}` |

The client also has a `delete_task` call for scripts and tests. The panel has no
delete button, so a task cannot be deleted by accident from the GUI.

## Creating a task

Press **+ NEW TASK**. The dialog asks for three fields:

- **NAME** (optional): a short label such as "Staging web".
- **DESCRIPTION**: the target and the rules of engagement. This field is
  required. It tells ARTEX what it may test.
- **GOAL**: what must be proven, and what counts as success. Name the target
  here too.

The panel checks the goal before it sends the request:

- The goal must be at least **80 UTF-8 bytes** long.
- The goal must name a target: a URL, a domain, an IPv4 address,
  `localhost:port`, or an absolute path.
- The exact marker `[targetless]` skips both rules. Use it only for an analysis
  task that has no target.

These checks mirror the ARTEX server rules, so an obvious mistake is shown
before a request is sent. The panel cannot check whether you are allowed to test
the target. That responsibility stays with you.

After a successful `POST /api/tasks`, ARTEX returns the new task. The panel
selects it, shows a message and refreshes the list. If the ARTEX runner is not
running, task creation can fail with HTTP 503; the server message is shown in
the hint line below the connection bar.

## Reading the panel

### Connection bar

| Control | What it does |
|---|---|
| **URL** | Address of the ARTEX server. The default is `http://127.0.0.1:8787`. |
| **PASSWORD** | ARTEX admin password. It stays in memory and is not saved. |
| **CONNECT / DISCONNECT** | Logs in, or ends the local session and clears the tables. |
| **OPEN ARTEX UI** | Opens the ARTEX web UI in the default browser. |
| **SETUP HELP** | Opens a plain-language guide for Docker, the setup token, local models and `.gguf` files. |

The status chip shows one of three states:

- **OFFLINE** — no session.
- **ONLINE** — connected and ready.
- **WORKING** — a request is running.

### Task table

| Column | Meaning |
|---|---|
| **STATUS** | Task state, for example `RUNNING`, `PAUSED`, `DONE` or `FAILED`. |
| **TASK** | Task name, or `TASK <id>` when the name is empty. |
| **DESCRIPTION / TARGET** | The description from the task. The goal is in the tooltip. |
| **SEVERITY** | Finding counts as `C<critical> H<high> M<medium> L<low>`. |
| **RUNNING** | Number of workers active for the task. |
| **LAST ACTIVITY** | Time of the last recorded activity, in local time. |

Select a task to load its findings. The selection survives a refresh, so the
table does not jump back to the first row every 5 seconds.

### Findings and evidence

The findings table is sorted by severity: critical, high, medium, low. It shows
the severity, the finding name, the affected asset, the status and the
timestamp. Select a finding to read its summary and its captured evidence in the
pane below the table.

The panel reads findings only. It does not copy them into the SENTINEL-F history
database or into a forensic report.

### Task controls

- **PAUSE** is enabled for a running, queued or created task.
- **RESUME** is enabled for a paused task.
- **REFRESH** loads the task list immediately.
- **OPEN ARTEX UI** is useful for settings that the panel does not expose, such
  as the LLM configuration.

### Screenshots

![ARTEX panel in SENTINEL-F](docs/screenshots/22-artex-panel.png)

The sidebar shows `[A] ARTEX`. The panel is connected to
`http://127.0.0.1:8787`. The note under the URL says that new tasks and control
commands go to this server and that the password is not stored.

- **Tasks:** running *Staging web*, paused *API surface* and finished *Lab recon*,
  with target text, severity counts (`C1 H2 M1 L0`), running workers and last
  activity.
- **Findings:** four findings of the selected task, ordered by severity:
  a critical admin API without authentication, two high findings and one medium.
- **Evidence:** the selected critical finding shows its summary and the captured
  request (`GET /v1/admin/users`, `Host: api.example.com`).

![New ARTEX task dialog](docs/screenshots/23-artex-new-task.png)

The dialog asks for a name, a target description and a goal. The description
names the allowed target; the goal names the target and the success criterion.
The hint repeats the server rule: at least 80 characters, the server counts
UTF-8 bytes, and a target, or the marker `[targetless]` in lowercase.

## What the panel does not do

- It does not install, start or stop ARTEX.
- It does not install Docker, PostgreSQL or an LLM.
- It does not choose or start a local model.
- It does not search the computer for Ollama, LM Studio or `.gguf` files.
- It does not run a penetration test itself. Every test runs on the ARTEX
  server.
- It does not turn findings into forensic reports.
- It does not work offline.
- It does not store the admin password or the session token.
- It does not bypass the ARTEX rules for goals, targets or permissions.

## Setup and first start

ARTEX needs Docker, PostgreSQL, an LLM and the sandbox runner. PostgreSQL runs
as a container. You do not install Go or PostgreSQL on the host.

### Requirements

- Docker Desktop on Windows or macOS, or Docker Engine on Linux.
- Docker Compose and buildx.
- Enough disk space for the ARTEX images and the database.
- An LLM endpoint for real planning. You can connect the panel without one, but
  starting a test task needs a model.
- A target you own or are allowed to test.

### One command

```bash
python scripts/artex_stack.py up
```

The script:

1. checks Docker, Compose and buildx,
2. creates `third_party/artex/.env` with a random PostgreSQL password and a
   random runner token,
3. builds the ARTEX images,
4. starts PostgreSQL, ARTEX and the runner,
5. waits until `/api/health` answers.

On Windows and macOS it adds the `docker-compose.desktop.yml` overlay that
ARTEX needs there. Docker Desktop must already be installed and running.

Other commands:

```bash
python scripts/artex_stack.py doctor   # Docker, ports and .env
python scripts/artex_stack.py status   # container status
python scripts/artex_stack.py logs     # last server log lines
python scripts/artex_stack.py down     # stop, keep data and database
```

### First start

Open <http://127.0.0.1:8787>. On the first start, ARTEX prints a setup token.
Paste the token and choose the admin password. The in-app **SETUP HELP** button
shows the same steps in simple words.

The API and the web UI use port `8787`. The traffic proxy uses port `8788`.

### Local models and GGUF

ARTEX does not read a `.gguf` file directly. It sends requests to an LLM HTTP
endpoint. To use a local model, run a server that exposes one:

- **Ollama:** import the GGUF file with a `Modelfile`, create the model and
  start Ollama. Set the ARTEX provider to `ollama` and use
  `http://host.docker.internal:11434/v1` when ARTEX runs in Docker.
- **LM Studio or llama.cpp:** start the OpenAI-compatible server and use its
  `/v1` base URL.
- For a model on the same PC, add the exact `host:port` to
  `ARTEX_LLM_PRIVATE_ENDPOINTS` in `third_party/artex/.env`. Otherwise ARTEX
  refuses private model addresses.

SENTINEL-F does not scan the PC for models. The model configuration belongs to
the ARTEX server.

### Connect and use

1. Start SENTINEL-F and open **ARTEX** in the sidebar (key `A`).
2. Keep `http://127.0.0.1:8787`, or enter the address of your server.
3. Enter the ARTEX admin password and press **CONNECT**.
4. Press **+ NEW TASK** and fill in the description and the goal.
5. Select the task and read its findings.
6. Use **PAUSE** and **RESUME** when you need to stop or continue a task.

## Security and privacy

ARTEX is an offensive tool. SENTINEL-F is only the control panel. These limits
matter:

- **Authorization:** test only systems you own or have written permission to
  test. The panel checks that a goal contains a target string; it cannot check
  that you are allowed to test that target.
- **Scope:** the description and the goal are sent to ARTEX and to its LLM.
  They can contain host names, paths and other sensitive details. Do not put
  secrets in a task description.
- **Transport:** use HTTPS when ARTEX runs on another computer. Over plain HTTP,
  the password and the session token travel unencrypted.
- **Credentials:** SENTINEL-F stores only the URL, in `data/artex.ini`. The
  password and the token stay in memory. The password field is masked and is
  cleared on disconnect.
- **Admin rights:** the ARTEX admin password gives full control of the ARTEX
  server. The panel has no separate user accounts or roles.
- **Findings:** the panel keeps findings in memory for display. It does not write
  them to the SENTINEL-F history database or to reports.
- **Server trust:** a server that answers like ARTEX receives the admin password.
  Use a server you control, and check the URL before you connect.
- **Logs:** the panel writes connection and error messages to the SENTINEL-F
  log. It does not log the password or the token.

## Licence and source separation

ARTEX is **AGPL-3.0**. SENTINEL-F is **GPL-3.0-or-later** with the attribution
terms in `NOTICE`.

The unmodified ARTEX v0.7.1 source is kept in `third_party/artex/` as a separate
work. It keeps its own licence, and it is not linked into SENTINEL-F. The Setup
and Portable builds do not include that folder. SENTINEL-F talks to ARTEX only
through HTTP.

See `third_party/artex/VENDORED.md` and `THIRD_PARTY_NOTICES.md` for the origin
and the licence notes.

## Tests and verification

The ARTEX code has three test files:

- `tests/test_artex_client.py` tests URL normalization, rejection of
  credentials in the URL, the goal rules, login, task listing, task creation,
  pause control, findings, a wrong password, a missing token, an unreachable
  server and a refused redirect. It uses a local stub server.
- `tests/test_artex_view.py` tests the tables, severity sorting, selection
  handling, malformed rows, stale session results, the setup-help text, goal
  validation, a successful connect and refresh, and a 401 login error.
- `tests/test_artex_stack.py` tests `.env` creation with random secrets, the
  `doctor` output, and hiding the one-time setup token from CI output.

The focused ARTEX suite passes:

```text
20 passed
```

These tests use a stub server. They do not start Docker or a real ARTEX. The
real stack is tested in GitHub Actions by `.github/workflows/artex-stack.yml`.
That job builds and starts the vendored Docker stack, waits for
`/api/health`, sets the first password with the setup token, checks that a wrong
password returns HTTP 401, logs in, creates a targetless task, finds it in the
task list, calls the findings endpoint, deletes the task and confirms that it
left the list. It needs no LLM key.

Run the workflow manually here:
<https://github.com/dogenc/SENTINEL-F/actions/workflows/artex-stack.yml>.

The stack job checks the real endpoints and response shapes. It does not prove
an LLM-driven exploration or generated findings, because the test task is
targetless and has no exploration.

## Troubleshooting

| Message or symptom | Likely cause | What to do |
|---|---|---|
| `Cannot reach ARTEX at ...` | ARTEX is not running, the URL or port is wrong, or a firewall blocks the connection. | Start the stack, check the URL and use port `8787`. |
| `This address does not answer like an ARTEX server.` | The URL points to another service or to the proxy port. | Use the ARTEX API/UI port `8787`, not `8788`. |
| `ARTEX is not set up yet.` | The first-run password was never set. | Open the ARTEX web UI, paste the setup token and set the password. |
| `Incorrect username or password` | The password is wrong. | Enter the ARTEX admin password again. The user name is always `ARTEX`. |
| The session ends with a 401 | The ARTEX session expired or the server restarted. | Connect again with the password. |
| Task creation fails with HTTP 503 | The ARTEX runner is not up. | Check `python scripts/artex_stack.py status` and the logs. |
| The task list stays empty | No tasks exist yet, or the task call failed. | Read the hint line, then create a task or press **REFRESH**. |
| No findings yet | The task just started, the model is missing, or nothing was found. | Wait for the task, check the LLM configuration in the ARTEX UI, and refresh. |
| A `.gguf` file does not work | ARTEX needs a running model endpoint, not a model file. | Serve the model with Ollama, LM Studio or llama.cpp and set the endpoint in ARTEX. |
| The password is gone after a restart | This is intended. Only the URL is saved. | Enter the password again. |

## Version history

- **v1.2.0** — first release with the ARTEX panel.
- **v1.2.1** — fresh Windows Setup and Portable builds from `main`. The
  released application code is the same as v1.2.0, and the ARTEX panel is
  included.
- **v1.2.2** — the sandbox hardening and the ARTEX fixes are in the published
  Windows build. Changes since v1.2.1: the expanded ARTEX guide, the updated
  setup help, credential and redirect hardening, the stale-session guard,
  malformed-response handling, the JPEG appended-data fix, fail-closed
  AppContainer starts, hard input and output caps, an allowlisted worker
  environment and safe staging without links or alternate streams.

## Files for maintainers

| File | Purpose |
|---|---|
| `core/artex_client.py` | HTTP client: health, login, tasks, create, control, findings |
| `gui/artex_view.py` | Panel: connection bar, setup help, task table, findings, evidence, new-task dialog |
| `gui/main_window.py` | Sidebar entry `[A] ARTEX`, view index 10, shortcut `A` |
| `config/settings.py` | `ARTEX_URL`, `ARTEX_TIMEOUT` |
| `tests/test_artex_client.py` | Client tests against a local stub server |
| `tests/test_artex_view.py` | Panel flow tests: tables, malformed data, stale sessions, connect, 401, refresh, setup help |
| `scripts/artex_stack.py` | One-command Docker start: checks, `.env`, build, health |
| `scripts/artex_check.py` | API check: setup, login, task create/list/delete, findings |
| `.github/workflows/artex-stack.yml` | CI job: build, start and test the real stack |
| `tests/test_artex_stack.py` | `.env` secrets and doctor output |
| `docs/ARTEX.md` | Setup, API, limits and licence note |
| `third_party/artex/` | Unmodified ARTEX v0.7.1 source (AGPL-3.0, separate program) |
| `third_party/README.md` | Why the source is there and how it is separated |
| `third_party/artex/VENDORED.md` | Origin, commit and licence of the vendored copy |
| `THIRD_PARTY_NOTICES.md` | Licence overview, including the vendored ARTEX source |
