"""
╔══════════════════════════════════════════════════════════════╗
║   ARTEX CLIENT — optional bridge to a self-hosted ARTEX      ║
╚══════════════════════════════════════════════════════════════╝

ARTEX (https://github.com/BaaRai/ARTEX) is a separate penetration-testing
service: Go binary + PostgreSQL + an LLM. SENTINEL-F does not run it; this
module talks to its HTTP API, so the app needs a running ARTEX server.

Licence: ARTEX is AGPL-3.0. This module only calls the HTTP API. The
unmodified ARTEX source lives in third_party/artex as a separate work and is
not linked into SENTINEL-F. Do not paste ARTEX source into this module.

API (ARTEX v0.7.x):
    GET  /api/health                     public
    GET  /api/ready                      public
    GET  /api/auth/status                public  → {"initialized": bool}
    POST /api/auth/login                 public  → {"token": str}
    GET  /api/tasks                      auth    → {"tasks": [...], "active": id}
    POST /api/tasks                      auth    → task
    DELETE /api/tasks/{id}               auth    → {deleted: id, ...}
    GET  /api/exploration/findings?task= auth    → [finding, ...]
    POST /api/tasks/{id}/control         auth    → {action: pause|resume|resume_planning}
"""
from __future__ import annotations

import json
import re
import socket
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_TIMEOUT = 15.0
ARTEX_USERNAME = "ARTEX"      # the only account the ARTEX server accepts
GOAL_MIN_CHARS = 80           # server rule: goal_gate.go, at least 80 UTF-8 bytes

# The server refuses a goal that names no target. Mirror the usual forms here,
# so the panel can say what is missing before a request is sent.
# Mirrors goal_gate.go: URL, domain, IPv4, localhost:port or an absolute path.
_TARGET_RE = re.compile(
    r"https?://"
    r"|\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b"                       # IPv4
    r"|\blocalhost:\d+\b"
    r"|\b[a-z0-9][a-z0-9-]{1,61}\.[a-z]{2,}(?::\d+)?(?:/\S*)?\b"   # domain
    r"|(?:^|\s)/[a-z0-9_-]+(?:/[a-z0-9_.-]+)+",                     # absolute path
    re.IGNORECASE,
)


class ArtexError(Exception):
    """A failed ARTEX request. status is the HTTP code, 0 for network errors."""

    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status


def normalize_base_url(url: str) -> str:
    """Return http(s)://host[:port][/path] without a trailing slash."""
    url = (url or "").strip().rstrip("/")
    if not url:
        raise ArtexError("Enter the ARTEX URL, for example http://127.0.0.1:8787")
    if "://" not in url:
        url = "http://" + url
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        raise ArtexError("The ARTEX URL is not valid.") from None
    if parts.username or parts.password:
        raise ArtexError(
            "The ARTEX URL must not contain a user name or password. "
            "Enter the password in the password field."
        )
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ArtexError("The ARTEX URL must start with http:// or https://")
    path = parts.path.rstrip("/")
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def goal_problem(goal: str) -> str:
    """Return a hint for a goal the server would refuse, else an empty string."""
    text = (goal or "").strip()
    if "[targetless]" in text:
        return ""
    # The server counts UTF-8 bytes (len() in Go), not characters.
    if len(text.encode("utf-8")) < GOAL_MIN_CHARS:
        return (f"The goal needs at least {GOAL_MIN_CHARS} characters. "
                "The server counts UTF-8 bytes, so some characters count more "
                "than once. Name the target and say what counts as success.")
    if not _TARGET_RE.search(text):
        return ("The goal names no target. Add the URL, host, IP or path under test. "
                "Use [targetless] only for an analysis task without a target.")
    return ""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects so the bearer token never goes to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect())


def _error_text(raw: bytes, status: int) -> str:
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        data = None
    if isinstance(data, dict) and data.get("error"):
        return str(data["error"])
    text = raw.decode("utf-8", "replace").strip()
    return text[:300] if text else f"ARTEX answered with HTTP {status}."


class ArtexClient:
    """Small blocking client. Run calls in a worker thread from the GUI."""

    def __init__(self, base_url: str, token: str = "", timeout: float = DEFAULT_TIMEOUT):
        self.base_url = normalize_base_url(base_url)
        self.token = token or ""
        self.timeout = timeout

    # ── transport ────────────────────────────────────────────────────────
    def _request(self, method: str, path: str, payload=None, auth: bool = True):
        body = None if payload is None else json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(self.base_url + path, data=body, method=method)
        req.add_header("Accept", "application/json")
        if body is not None:
            req.add_header("Content-Type", "application/json")
        if auth and self.token:
            req.add_header("Authorization", "Bearer " + self.token)
        try:
            with _OPENER.open(req, timeout=self.timeout) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            if 300 <= exc.code < 400:
                exc.close()
                raise ArtexError(
                    "ARTEX answered with a redirect. Enter the final server URL.",
                    exc.code,
                ) from None
            raw = exc.read()
            raise ArtexError(_error_text(raw, exc.code), exc.code) from None
        except urllib.error.URLError as exc:
            reason = getattr(exc, "reason", exc)
            raise ArtexError(f"Cannot reach ARTEX at {self.base_url}: {reason}", 0) from None
        except (socket.timeout, TimeoutError):
            raise ArtexError(f"ARTEX did not answer within {int(self.timeout)} s.", 0) from None
        if not raw:
            return None
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise ArtexError("ARTEX answered with data that is not JSON.", 0) from None

    # ── public endpoints ─────────────────────────────────────────────────
    def health(self) -> dict:
        data = self._request("GET", "/api/health", auth=False)
        return data if isinstance(data, dict) else {}

    def ready(self) -> bool:
        data = self._request("GET", "/api/ready", auth=False)
        return bool(isinstance(data, dict) and data.get("ready"))

    def auth_status(self) -> bool:
        data = self._request("GET", "/api/auth/status", auth=False)
        return bool(isinstance(data, dict) and data.get("initialized"))

    def login(self, password: str, username: str = ARTEX_USERNAME) -> str:
        data = self._request("POST", "/api/auth/login",
                             {"username": username, "password": password}, auth=False)
        token = (data or {}).get("token") if isinstance(data, dict) else ""
        if not token:
            raise ArtexError("ARTEX did not return a session token.")
        self.token = token
        return token

    def logout(self) -> None:
        # ARTEX v0.7.1 has no logout route. Drop the token locally.
        self.token = ""

    # ── tasks ────────────────────────────────────────────────────────────
    def tasks(self) -> list:
        data = self._request("GET", "/api/tasks")
        return list(data.get("tasks") or []) if isinstance(data, dict) else []

    def create_task(self, description: str, goal: str, name: str = "") -> dict:
        data = self._request("POST", "/api/tasks", {
            "name": name or "",
            "description": description or "Unnamed task",
            "goal": goal,
        })
        return data if isinstance(data, dict) else {}

    def control(self, task_id: str, action: str) -> dict:
        if action not in ("pause", "resume", "resume_planning"):
            raise ValueError("action must be pause, resume or resume_planning")
        tid = urllib.parse.quote(str(task_id), safe="")
        data = self._request("POST", f"/api/tasks/{tid}/control", {"action": action})
        return data if isinstance(data, dict) else {}

    def delete_task(self, task_id: str) -> dict:
        """Delete a task, its agents and its task data."""
        tid = urllib.parse.quote(str(task_id), safe="")
        data = self._request("DELETE", f"/api/tasks/{tid}")
        return data if isinstance(data, dict) else {}

    # ── findings ─────────────────────────────────────────────────────────
    def findings(self, task_id: str) -> list:
        query = urllib.parse.urlencode({"task": str(task_id)})
        data = self._request("GET", "/api/exploration/findings?" + query)
        if isinstance(data, dict):
            return list(data.get("items") or [])
        return list(data or [])
