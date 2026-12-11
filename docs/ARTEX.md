# ARTEX link (optional)

[ARTEX](https://github.com/BaaRai/ARTEX) is a self-hosted system for autonomous
penetration testing. A planner splits a goal into intents, workers run real tools,
and every finding keeps the request and response that prove it.

SENTINEL-F can connect to an ARTEX server and show its work in the panel
**ARTEX** (sidebar `[A]`). The panel does not start ARTEX. The unmodified
ARTEX source is vendored in `third_party/artex` as a separate work; the
SENTINEL-F builds do not contain it.

For a complete explanation of what ARTEX does, how the panel is built, what
happens in each step and how the link is tested, see
[README-ARTEX.md](../README-ARTEX.md). This page covers setup and operation.

> **Licence:** ARTEX is **AGPL-3.0**. SENTINEL-F only talks to it over HTTP.
> The vendored copy keeps its own licence and is not linked into SENTINEL-F.
> SENTINEL-F stays GPL-3.0.

## What the panel does

- Log in to ARTEX with the admin password (the user name is always `ARTEX`).
- List tasks with status, target text, severity counts and running workers.
- Start a task with a name, a description (target and rules of engagement) and a goal.
- Pause and resume a task.
- Read findings with severity, asset, status, summary and evidence.
- Refresh every 5 seconds while the panel is visible.
- Open the full ARTEX web UI in the browser.

The URL is saved in `data/artex.ini`. The password and the session token stay in
memory only.

## Requirements

ARTEX needs **PostgreSQL**, an **LLM** (Anthropic/OpenAI-compatible or Ollama) and
the sandbox runner. Task creation fails with HTTP 503 when the runner is not up.

## Start ARTEX

ARTEX runs with Docker. Docker builds the Go server and starts PostgreSQL 16
from the official image. You do not install Go or PostgreSQL on the host.

### One command (recommended)

```bash
python scripts/artex_stack.py up
```

The script checks Docker, Compose and buildx, creates `third_party/artex/.env`
with a random PostgreSQL password and runner token, builds the images, starts
the stack and waits for `/api/health`. On Windows and macOS it adds the
`docker-compose.desktop.yml` overlay that ARTEX needs there.

Docker Desktop must be installed and running. The script does not install it:
that needs admin rights and acceptance of the Docker terms. Get it from
<https://www.docker.com/products/docker-desktop/>.

Other commands:

```bash
python scripts/artex_stack.py doctor   # Docker, ports and .env
python scripts/artex_stack.py status   # container status
python scripts/artex_stack.py logs     # last server log lines
python scripts/artex_stack.py down     # stop, keep data and database
```

Open <http://127.0.0.1:8787>. The first start prints the setup token. Paste it,
then set the admin password. The API listens on 8787, the traffic proxy on
`8788`.

### Manual setup

```bash
cd third_party/artex
cp .env.example .env      # set POSTGRES_PASSWORD, ARTEX_RUNNER_TOKEN and an LLM key
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
docker compose logs artex | grep "Setup token"
```

On Windows or macOS, add `-f docker-compose.yml -f docker-compose.desktop.yml`
to each `docker compose` command.

## Check a running server

`scripts/artex_check.py` tests a running ARTEX with the same client as the
panel. On a new server it sets the first password with the setup token, then
checks a wrong password (HTTP 401), login, the task list and task findings:

```bash
ARTEX_ADMIN_PASSWORD='your-password' \
ARTEX_SETUP_TOKEN='token-from-the-log' \
ARTEX_URL=http://127.0.0.1:8787 \
python scripts/artex_check.py
```

Add `--create-task` to create a targetless test task, check its list entry and
findings, and delete it again. The script also deletes the task when a later
check fails. On an initialized server, omit `ARTEX_SETUP_TOKEN`. The script
prints `ARTEX_API_OK` and exits 0 when every check passes.

GitHub Actions runs the same check against the real Docker stack in
`.github/workflows/artex-stack.yml`. The job creates and deletes a targetless
test task. It needs no LLM key: it verifies the real endpoints and response
shapes, not an exploration with generated findings. The run on commit
`78c00d8` passed every step:
<https://github.com/dogenc/SENTINEL-F/actions/runs/48792657541>.

## Local models and GGUF

ARTEX does not read GGUF files itself. It sends requests to an LLM HTTP
endpoint. To use a local model, run a server that exposes one:

- **Ollama:** import a GGUF file with a `Modelfile` (`FROM ./model.gguf`),
  create the model with `ollama create NAME -f Modelfile`, and start Ollama.
  Set the ARTEX provider to `ollama` and the base URL to
  `http://host.docker.internal:11434/v1` when ARTEX runs in Docker.
- **LM Studio or llama.cpp:** start the OpenAI-compatible server and use its
  `/v1` base URL with an OpenAI-format profile.
- For a model on the same PC, add the exact `host:port` to
  `ARTEX_LLM_PRIVATE_ENDPOINTS` in `.env`; otherwise ARTEX refuses private
  model addresses.

SENTINEL-F does not scan the PC for Ollama, LM Studio or loose GGUF files. It
only connects to the ARTEX server, which owns the model configuration. The
GitHub Actions runner also cannot see a model on your PC: for real findings in
CI, use a reachable model endpoint or a self-hosted runner.

## Docker, Go and PostgreSQL

| Part | How it runs | Licence |
|---|---|---|
| Docker Engine or Docker Desktop | Runs the containers | Engine: Apache-2.0. Desktop: proprietary; free for personal use, education and small businesses under Docker's terms. |
| Go | Builds the ARTEX server inside the image | BSD-3-Clause |
| PostgreSQL 16 | Official container; stores tasks and findings | PostgreSQL Licence |

Go, PostgreSQL and Docker Engine are open source and allow this use. Docker
Desktop is proprietary; its terms decide whether your use is free. SENTINEL-F
does not install or bundle Docker Desktop. See <https://go.dev/LICENSE> and
<https://www.postgresql.org/about/licence/>.

## Connect SENTINEL-F

1. Start SENTINEL-F and open **ARTEX** in the sidebar (key `A`).
2. Keep the URL `http://127.0.0.1:8787`, or enter the address of your server.
3. Enter the ARTEX admin password and press **CONNECT**.
4. Press **+ NEW TASK** to start a test. The goal must be at least 80 characters
   (the server counts UTF-8 bytes) and must name the target (URL, host, IP or
   path). Use `[targetless]` only for an analysis task without a target.
5. Select a task to read its findings.

The panel uses the ARTEX HTTP API: `/api/health`, `/api/auth/status`,
`/api/auth/login`, `/api/tasks`, `/api/exploration/findings` and
`/api/tasks/{id}/control`.

## Limits

- Findings are read-only in SENTINEL-F. They are not copied into forensic reports.
- The panel needs a reachable ARTEX server. It has no offline mode.
- For a remote server use **HTTPS**. Over plain HTTP the password and the token
  travel unencrypted.

## Security

ARTEX is an offensive tool. Use it only against systems you own or that you are
explicitly allowed to test. The task description and goal are sent to the ARTEX
server and to its LLM.
