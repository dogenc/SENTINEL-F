#!/usr/bin/env python3
"""Start the vendored ARTEX stack with Docker Compose.

Docker builds the Go server and starts PostgreSQL 16 from the official image.
Go and PostgreSQL do not need a local install. This script does not install
Docker itself: that needs admin rights and the Docker licence terms.

Usage:
    python scripts/artex_stack.py up       # check, create .env, build, start
    python scripts/artex_stack.py doctor   # check the requirements only
    python scripts/artex_stack.py status   # docker compose ps
    python scripts/artex_stack.py logs     # last 120 lines of the server log
    python scripts/artex_stack.py down     # stop the stack, keep the data
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ARTEX_DIR = ROOT / "third_party" / "artex"
ENV_FILE = ARTEX_DIR / ".env"
ENV_EXAMPLE = ARTEX_DIR / ".env.example"
DESKTOP_OVERLAY = "docker-compose.desktop.yml"
HEALTH_URL = "http://127.0.0.1:8787/api/health"
PORTS = (8787, 8788)
DOCKER_DESKTOP = "https://www.docker.com/products/docker-desktop/"
DOCKER_ENGINE = "https://docs.docker.com/engine/install/"


class StackError(RuntimeError):
    """A problem the user can fix, with a short hint."""


def _quiet(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(args, cwd=ARTEX_DIR, text=True, capture_output=True)


def _run(args: list[str], check: bool = True) -> subprocess.CompletedProcess:
    print("$ " + " ".join(args), flush=True)
    return subprocess.run(args, cwd=ARTEX_DIR, check=check, text=True)


def _compose(*args: str) -> list[str]:
    cmd = ["docker", "compose", "-f", "docker-compose.yml"]
    if sys.platform in ("win32", "darwin") and (ARTEX_DIR / DESKTOP_OVERLAY).exists():
        cmd += ["-f", DESKTOP_OVERLAY]
    return cmd + list(args)


def _install_hint() -> str:
    if sys.platform in ("win32", "darwin"):
        return (f"Install Docker Desktop and start it: {DOCKER_DESKTOP}\n"
                "Docker Desktop is free for personal use, education and small businesses. "
                "The installation needs admin rights.")
    return (f"Install Docker Engine with the Compose v2 and buildx plugins: {DOCKER_ENGINE}\n"
            "The installation needs root.")


def _docker_problems() -> list[str]:
    problems = []
    if not shutil.which("docker"):
        problems.append("Docker is not installed or not on PATH.\n" + _install_hint())
        return problems
    if _quiet(["docker", "info"]).returncode != 0:
        problems.append("Docker is installed but not reachable. Start Docker Desktop "
                        "(Windows/macOS) or the Docker service (Linux), and check that "
                        "your user may use the Docker socket.")
    if _quiet(["docker", "compose", "version"]).returncode != 0:
        problems.append("Docker Compose v2 is missing. Update Docker Desktop or install "
                        "the compose plugin.")
    if _quiet(["docker", "buildx", "version"]).returncode != 0:
        problems.append("Docker buildx is missing. ARTEX builds its images with buildx.")
    return problems


def _health_ok() -> bool:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(HEALTH_URL, timeout=3) as resp:
            data = json.load(resp)
    except (OSError, ValueError):
        return False
    return bool(isinstance(data, dict) and data.get("ok"))


def _port_free(port: int) -> bool:
    with socket.socket() as sock:
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def _env_text() -> str:
    try:
        return ENV_FILE.read_text(encoding="utf-8")
    except OSError:
        return ""


def _env_problems() -> list[str]:
    if not ENV_FILE.exists():
        return ["third_party/artex/.env is missing. `up` creates it."]
    text = _env_text()
    problems = []
    if re.search(r"(?m)^POSTGRES_PASSWORD=(?:change-me-please)?\s*$", text):
        problems.append("POSTGRES_PASSWORD is empty or still `change-me-please`. "
                        "Set a real password in third_party/artex/.env.")
    if re.search(r"(?m)^ARTEX_RUNNER_TOKEN=\s*$", text):
        problems.append("ARTEX_RUNNER_TOKEN is empty. Set a random token in "
                        "third_party/artex/.env.")
    return problems


def _llm_configured() -> bool:
    text = _env_text()
    return bool(re.search(r"(?m)^(?:ANTHROPIC_API_KEY|OPENAI_API_KEY)=.+$", text))


def create_env() -> bool:
    """Create .env from the example with fresh secrets. Never overwrite."""
    if ENV_FILE.exists():
        return False
    text = ENV_EXAMPLE.read_text(encoding="utf-8")
    text, pass_n = re.subn(r"(?m)^POSTGRES_PASSWORD=.*$",
                           "POSTGRES_PASSWORD=" + secrets.token_urlsafe(24), text)
    text, token_n = re.subn(r"(?m)^ARTEX_RUNNER_TOKEN=.*$",
                            "ARTEX_RUNNER_TOKEN=" + secrets.token_urlsafe(32), text)
    if not pass_n or not token_n:
        raise StackError("The ARTEX .env example changed. Update scripts/artex_stack.py.")
    ENV_FILE.write_text(text, encoding="utf-8")
    print(f"Created {ENV_FILE.relative_to(ROOT)} with random PostgreSQL and runner secrets.")
    print("It is ignored by git. Do not share it.")
    return True


def wait_health(timeout: int = 120) -> None:
    print(f"Waiting for {HEALTH_URL} ...", flush=True)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _health_ok():
            print("ARTEX answers.")
            return
        time.sleep(2)
    raise StackError("ARTEX did not answer in time. Read the log:\n"
                     "  python scripts/artex_stack.py logs")


def setup_token_hint() -> None:
    if os.environ.get("ARTEX_HIDE_SETUP_TOKEN") == "1":
        print("\nIf the UI asks for a setup token, read it with:")
        print("  python scripts/artex_stack.py logs")
        return
    result = _quiet(_compose("logs", "--no-color", "--tail=300", "artex"))
    lines = [line.strip() for line in result.stdout.splitlines() if "Setup token" in line]
    if lines:
        print("\nFirst start only. Open the ARTEX UI and paste this setup token:")
        print("  " + lines[-1])
    else:
        print("\nIf the UI asks for a setup token, read it with:")
        print("  python scripts/artex_stack.py logs")


def cmd_doctor() -> None:
    print("ARTEX stack check")
    print(f"  source: {ARTEX_DIR}")
    hard = _docker_problems()
    if _health_ok():
        print("  OK    ARTEX already answers on 127.0.0.1:8787")
    else:
        for port in PORTS:
            (print(f"  OK    port {port} is free") if _port_free(port)
             else hard.append(f"Port {port} is already in use. Stop the other service."))
    for problem in hard:
        print("  FAIL  " + problem.replace("\n", "\n        "))
    if not ENV_FILE.exists():
        print("  WARN  .env is missing; `up` creates it with random secrets.")
    else:
        for problem in _env_problems():
            print("  FAIL  " + problem)
    if not _llm_configured():
        print("  WARN  No LLM key in .env. The console starts, but exploration needs "
              "an Anthropic/OpenAI key or a local model. Set it in .env or in the UI.")
    print("  INFO  Go and PostgreSQL run inside Docker. No local Go or PostgreSQL "
          "install is needed.")
    if hard:
        raise StackError("Docker is not ready. Fix the FAIL lines above.")
    print("\nDocker is ready. Start the stack with: python scripts/artex_stack.py up")


def cmd_up() -> None:
    if _health_ok():
        print("ARTEX already answers on 127.0.0.1:8787. Use `down` before a fresh start.")
        return
    problems = _docker_problems()
    if problems:
        raise StackError("\n".join(problems))
    for port in PORTS:
        if not _port_free(port):
            raise StackError(f"Port {port} is already in use. Stop the other service.")
    create_env()
    env_problems = _env_problems()
    if env_problems:
        raise StackError("\n".join(env_problems))
    if not _llm_configured():
        print("Note: no LLM key in .env yet. You can add it later in the ARTEX UI "
              "(System, LLM).")

    _run(_compose("build", "artex", "artex-runner"))
    _run(_compose("--profile", "build-only", "build",
                  "artex-worker", "artex-egress-proxy"))
    _run(_compose("up", "-d"))
    wait_health()
    print("\nARTEX is up: http://127.0.0.1:8787")
    setup_token_hint()
    print("\nIn SENTINEL-F: sidebar [A] ARTEX, URL http://127.0.0.1:8787, "
          "then connect with the admin password.")


def cmd_down() -> None:
    _run(_compose("down"))
    print("Stopped. The database and keys stay in third_party/artex (data/, keys/).")


def cmd_status() -> None:
    _run(_compose("ps"))


def cmd_logs() -> None:
    _run(_compose("logs", "--no-color", "--tail=120", "artex"))


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build and start the vendored ARTEX stack with Docker.",
        epilog="Docker Desktop is not installed by this script.",
    )
    sub = parser.add_subparsers(dest="command")
    commands = {
        "up": (cmd_up, "check Docker, create .env, build and start"),
        "doctor": (cmd_doctor, "check Docker, ports and .env without a build"),
        "status": (cmd_status, "show the container status"),
        "logs": (cmd_logs, "show the last 120 server log lines"),
        "down": (cmd_down, "stop the stack and keep the data"),
    }
    for name, (func, help_text) in commands.items():
        sub.add_parser(name, help=help_text).set_defaults(func=func)
    args = parser.parse_args()
    func = getattr(args, "func", cmd_up)
    try:
        func()
    except StackError as exc:
        print(f"\nERROR: {exc}", file=sys.stderr)
        return 1
    except subprocess.CalledProcessError as exc:
        print(f"\nERROR: command failed with exit code {exc.returncode}.", file=sys.stderr)
        return exc.returncode or 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
