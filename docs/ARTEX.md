# ARTEX link (optional)

[ARTEX](https://github.com/BaaRai/ARTEX) is a self-hosted system for autonomous
penetration testing. A planner splits a goal into intents, workers run real tools,
and every finding keeps the request and response that prove it.

SENTINEL-F can connect to an ARTEX server and show its work in the panel
**ARTEX** (sidebar `[A]`). The panel does not start ARTEX. The unmodified
ARTEX source is vendored in `third_party/artex` as a separate work; the
SENTINEL-F builds do not contain it.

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

```bash
# Either use the vendored copy (v0.7.1):
cd third_party/artex
# or clone a newer version:
# git clone https://github.com/BaaRai/ARTEX.git && cd ARTEX
cp .env.example .env      # set POSTGRES_PASSWORD, ARTEX_RUNNER_TOKEN and an LLM key
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
docker compose logs artex | grep "Setup token"
```

Open <http://localhost:8787>, enter the setup token and set the admin password.
The API then listens on the same port, and the traffic proxy on `8788`.

## Connect SENTINEL-F

1. Start SENTINEL-F and open **ARTEX** in the sidebar (key `A`).
2. Keep the URL `http://127.0.0.1:8787`, or enter the address of your server.
3. Enter the ARTEX admin password and press **CONNECT**.
4. Press **+ NEW TASK** to start a test. The goal must be at least 80 characters
   and must name the target (URL, host, IP or path). Use `[targetless]` only for
   an analysis task without a target.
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
