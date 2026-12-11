# Vendored ARTEX source

- Upstream: https://github.com/BaaRai/ARTEX
- Version: v0.7.1
- Commit: `6479ed70f339057118e32b93df238850eed658b7`
- License: **AGPL-3.0** (see `LICENSE` in this folder)
- Copied: 2026-12-11
- Changes: **none**. This is an unmodified copy of the tag.

## Why it is here

ARTEX is a separate program: a Go server with PostgreSQL and an LLM. SENTINEL-F
talks to it over HTTP only. This copy makes the branch self-contained, so the
server can be built from the repository without another download.

## Separation

- No ARTEX code is linked into SENTINEL-F, and no ARTEX module is imported.
- The SENTINEL-F Setup and Portable builds do not include this folder.
- The AGPL-3.0 in this folder applies to ARTEX. SENTINEL-F keeps its own
  GPL-3.0-or-later licence.
- Do not present a modified ARTEX as the original, and keep the license and
  copyright notices.

## Build or start

From the repository root, one command checks Docker, creates `.env`, builds
the images with Go inside Docker and starts PostgreSQL:

```bash
python scripts/artex_stack.py up
```

Manual alternative:

```bash
cd third_party/artex
cp .env.example .env      # POSTGRES_PASSWORD, ARTEX_RUNNER_TOKEN, LLM key
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
```

The web UI then listens on <http://localhost:8787>.
