# feature/artex — ARTEX link for SENTINEL-F

This branch adds an optional panel that connects SENTINEL-F to a self-hosted
[ARTEX](https://github.com/BaaRai/ARTEX) server. It is separate from `main`
and changes no forensic code.

**Branch description (for GitHub):**

> Adds the optional **ARTEX** panel to SENTINEL-F. It logs in to a self-hosted
> ARTEX server over its HTTP API, lists tasks, creates tasks, pauses and
> resumes them, shows findings with their captured evidence, and opens the
> ARTEX web UI. The unmodified ARTEX v0.7.1 source is vendored as a separate
> AGPL-3.0 work; the builds do not include it. Tested against the ARTEX v0.7.1
> API with a local stub server. A GitHub Actions job builds and starts the real
> Docker stack and tests health, setup, login, task creation and cleanup, the
> task list and findings.

## What this branch changes

| File | Change |
|---|---|
| `core/artex_client.py` | HTTP client: health, login, tasks, create, control, findings |
| `gui/artex_view.py` | ARTEX panel: connection bar, setup help, task table, findings, evidence, new-task dialog |
| `gui/main_window.py` | Sidebar entry `[A] ARTEX`, view index 10, shortcut `A` |
| `config/settings.py` | `ARTEX_URL`, `ARTEX_TIMEOUT` |
| `tests/test_artex_client.py` | Client tests against a local stub server |
| `scripts/artex_stack.py` | One-command Docker start: checks, `.env`, build, health |
| `scripts/artex_check.py` | API check: setup, login, task create/list/delete, findings |
| `.github/workflows/artex-stack.yml` | CI job: build, start and test the real stack |
| `tests/test_artex_stack.py` | `.env` secrets and doctor output |
| `tests/test_artex_view.py` | Panel flow tests: connect, 401, refresh, setup help |
| `docs/ARTEX.md` | Setup, API, limits and licence note |
| `README.md` | Highlight row and a section with two screenshots |
| `docs/screenshots/22-artex-panel.png` | Connected panel |
| `docs/screenshots/23-artex-new-task.png` | New-task dialog |
| `third_party/artex/` | Unmodified ARTEX v0.7.1 source (AGPL-3.0, separate program) |
| `third_party/README.md` | Why the source is there and how it is separated |
| `third_party/artex/VENDORED.md` | Origin, commit and licence of the vendored copy |
| `THIRD_PARTY_NOTICES.md` | Licence overview, including the vendored ARTEX source |

## Screenshots

### Connected panel

![ARTEX panel in SENTINEL-F](docs/screenshots/22-artex-panel.png)

The sidebar shows the new entry `[A] ARTEX`. The panel is connected to
`http://127.0.0.1:8787`; the note under the URL says that new tasks and control
commands go to this server and that the password is not stored.

- **Tasks:** running *Staging web*, paused *API surface* and finished *Lab recon*,
  with target text, severity counts (`C1 H2 M1 L0`), running workers and last activity.
- **Findings:** four findings of the selected task, ordered by severity:
  critical admin API without authentication, two high findings and one medium.
- **Evidence:** the selected critical finding shows its summary and the captured
  request (`GET /v1/admin/users`, `Host: api.example.com`).

### New task

![New ARTEX task dialog](docs/screenshots/23-artex-new-task.png)

The dialog asks for a name, a target description and a goal. The description
names the allowed target; the goal names the target and the success criterion.
The hint repeats the server rule: at least 80 characters and a target, or the
exact marker `[targetless]`.

## How it works

The panel sends these requests to the ARTEX HTTP API:

| Action | Request |
|---|---|
| Connection check | `GET /api/health`, `GET /api/auth/status` |
| Login | `POST /api/auth/login` (user `ARTEX`, password from the panel) |
| Task list | `GET /api/tasks` |
| New task | `POST /api/tasks` with `name`, `description`, `goal` |
| Pause / resume | `POST /api/tasks/{id}/control` with `pause` or `resume` |
| Findings | `GET /api/exploration/findings?task={id}` |

The session token stays in memory. Only the URL is saved, in `data/artex.ini`.
A 401 ends the session and asks for the password again. The list refreshes
every 5 seconds while the panel is visible.

The panel has a **SETUP HELP** button. Its short guide explains the first
steps in simple words, including Docker, the setup token and local models.
It also says that a `.gguf` file is a model file, not a running model, and that
SENTINEL-F does not search the computer for Ollama, LM Studio or GGUF files.

## Test

```bash
pip install -r requirements.txt pytest pytest-timeout
python -m pytest tests -q
# 200 passed, 23 skipped (Linux)
```

The panel tests run against a local stub: connect, a 401 login error, refresh
and selection retention. The stack tests cover `.env` creation and the doctor
output. The local environment has no Docker, so `doctor` reports the missing
Docker daemon here. The GitHub Actions job built and started the real Docker
stack and **passed**: `/api/health`, first-run setup, a 401 login rejection,
login, task creation, its task-list entry, findings and deletion. Run:
<https://github.com/dogenc/SENTINEL-F/actions/runs/48792657541>.

### Real stack in GitHub Actions

`.github/workflows/artex-stack.yml` runs on a manual start, on pushes to `main`
or `feature/artex`, and on pull requests that touch the bridge, the panel, the
stack helper or the vendored source. It builds the vendored stack with Docker Compose, starts PostgreSQL, ARTEX and the
runner, and checks `/api/health`. Then it reads the one-time setup token from
the `artex` log and runs `scripts/artex_check.py --create-task`, which:

- sets the first password with the setup token,
- checks that a wrong password returns HTTP 401,
- logs in and calls `GET /api/tasks`,
- creates a targetless test task and finds its entry in the task list,
- calls `GET /api/exploration/findings?task=...` for that task,
- deletes the test task and confirms that it left the list.

No LLM key is needed. The test task is targetless and is not explored; its
findings list is empty. The job checks the real task and findings endpoints,
not findings produced by an exploration. The run on commit `78c00d8` passed
every step, including task creation and cleanup:
<https://github.com/dogenc/SENTINEL-F/actions/runs/48792657541>. Start the
workflow here: <https://github.com/dogenc/SENTINEL-F/actions/workflows/artex-stack.yml>.

## Licence

ARTEX is **AGPL-3.0**. The vendored copy in `third_party/artex/` keeps its
licence and is not linked into SENTINEL-F. The SENTINEL-F builds do not contain
it. See `third_party/artex/VENDORED.md` and `THIRD_PARTY_NOTICES.md`.

## Before a merge

- ARTEX needs PostgreSQL, an LLM and the sandbox runner. Task creation fails
  with HTTP 503 when the runner is not up.
- Use HTTPS for a remote server; over plain HTTP the password and token travel
  unencrypted.
- Read `docs/ARTEX.md` for the Docker setup and the security limits.
- The panel reads findings only; it does not copy them into forensic reports.
