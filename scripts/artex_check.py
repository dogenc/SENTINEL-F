#!/usr/bin/env python3
"""Check a running ARTEX server from the SENTINEL-F client.

The CI stack job runs this after Docker Compose is up. It sets the first
password when the server is new, checks that a wrong password gets 401, logs
in, and reads the task list and findings. With --create-task it also creates a
targetless test task, checks its list entry and findings, then deletes it.

The server URL, password and setup token come from the arguments or from
ARTEX_URL, ARTEX_ADMIN_PASSWORD and ARTEX_SETUP_TOKEN.
"""
from __future__ import annotations

import argparse
import os
import sys
import time
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.artex_client import ArtexClient, ArtexError  # noqa: E402

TASK_GOAL = (
    "[targetless] SENTINEL-F CI smoke test. Create this task, confirm it in "
    "the task list, read its findings, then delete it. Do not scan or contact "
    "any target."
)


def _ok(message: str) -> None:
    print("OK: " + message, flush=True)


def _fail(message: str) -> None:
    print("FAIL: " + message, file=sys.stderr)
    raise SystemExit(1)


def _task_list(client: ArtexClient) -> list:
    data = client._request("GET", "/api/tasks")
    if not isinstance(data, dict) or not isinstance(data.get("tasks"), list):
        _fail(f"task list has an unexpected shape: {type(data).__name__}")
    return data["tasks"]


def _wait_for_task(client: ArtexClient, task_id: str, timeout: float = 10.0):
    deadline = time.monotonic() + timeout
    while True:
        for task in _task_list(client):
            if str(task.get("id") or "") == task_id:
                return task
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.25)


def _cleanup_task(client: ArtexClient, task_id: str, timeout: float = 10.0) -> bool:
    """Delete the test task and confirm that it left the task list."""
    for attempt in range(3):
        try:
            client.delete_task(task_id)
            break
        except ArtexError as exc:
            if exc.status == 404:
                break
            if exc.status != 409 or attempt == 2:
                print(f"FAIL: delete task {task_id}: {exc}", file=sys.stderr)
                return False
            time.sleep(1.0)

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            data = client._request("GET", "/api/tasks")
            if isinstance(data, dict) and isinstance(data.get("tasks"), list):
                ids = [str(task.get("id") or "") for task in data["tasks"]]
                if task_id not in ids:
                    return True
        except ArtexError as exc:
            print(f"WARN: task list during cleanup: {exc}", file=sys.stderr)
        time.sleep(0.25)
    return False


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Test health, setup, login, tasks, findings and task cleanup on ARTEX.")
    parser.add_argument("--url", default=os.environ.get("ARTEX_URL", "http://127.0.0.1:8787"))
    parser.add_argument("--password", default=os.environ.get("ARTEX_ADMIN_PASSWORD", ""))
    parser.add_argument("--setup-token", default=os.environ.get("ARTEX_SETUP_TOKEN", ""))
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--create-task", action="store_true",
                        help="create a targetless test task, check it and delete it")
    args = parser.parse_args()

    if not args.password:
        _fail("Set ARTEX_ADMIN_PASSWORD or pass --password.")
    client = ArtexClient(args.url, timeout=args.timeout)
    created_id = ""
    cleanup_ok = True

    try:
        health = client.health()
        if health.get("ok") is not True:
            _fail(f"health did not answer ok=true: {health}")
        _ok("health answers ok=true")

        if client.auth_status():
            _ok("server is already initialized")
        else:
            if not args.setup_token:
                _fail("ARTEX is not initialized and no setup token is set. "
                      "Read it from the artex log and set ARTEX_SETUP_TOKEN.")
            first = client._request("POST", "/api/auth/init", {
                "password": args.password,
                "setup_token": args.setup_token,
            }, auth=False)
            if not isinstance(first, dict) or not first.get("token"):
                _fail("first-run setup returned no token.")
            client.token = str(first["token"])
            _ok("first-run setup sets the password")

        client.token = ""
        try:
            client.login(args.password + "-wrong")
        except ArtexError as exc:
            if exc.status != 401:
                _fail(f"a wrong password returned HTTP {exc.status}, expected 401.")
        else:
            _fail("a wrong password was accepted.")
        _ok("wrong password is rejected with HTTP 401")

        client.login(args.password)
        _ok("login returns a session token")

        tasks = _task_list(client)
        _ok(f"task list returns an array ({len(tasks)} tasks)")

        if args.create_task:
            created = client.create_task("SENTINEL-F CI smoke test", TASK_GOAL)
            created_id = str(created.get("id") or "")
            if not created_id:
                _fail("task creation returned no id.")
            _ok(f"test task {created_id} was created")
            if _wait_for_task(client, created_id) is None:
                _fail(f"test task {created_id} is not in the task list.")
            _ok(f"test task {created_id} is in the task list")
            tasks = _task_list(client)

        # The panel asks for findings by task. Without --create-task a fresh
        # stack has no task; task 0 then checks the same route and returns [].
        if args.create_task:
            task_id = created_id
            note = ""
        elif tasks:
            task_id = str(tasks[0].get("id") or "")
            if not task_id:
                _fail("the first task has no id.")
            note = ""
        else:
            task_id = "0"
            note = " (no task exists on this fresh stack)"
        query = urllib.parse.urlencode({"task": task_id})
        findings = client._request("GET", "/api/exploration/findings?" + query)
        if not isinstance(findings, list):
            _fail(f"findings for task {task_id} are not an array.")
        _ok(f"findings for task {task_id} return an array ({len(findings)}){note}")

    except ArtexError as exc:
        _fail(f"{exc} (HTTP {exc.status})")
    finally:
        if created_id:
            if _cleanup_task(client, created_id):
                _ok(f"test task {created_id} was deleted")
            else:
                print(f"FAIL: test task {created_id} was not removed.", file=sys.stderr)
                cleanup_ok = False

    if not cleanup_ok:
        _fail("the test task was not removed.")
    print("ARTEX_API_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
