#!/usr/bin/env python3
"""
scripts/data-server.py
======================
Local live-data server for the floci-stack dashboard.

Exposes:
  GET  /health                 — {"ok": true}
  GET  /data/<file>.json       — serve latest JSON from dashboard/public/data/
  GET  /live                   — SSE stream: pushes all 5 data files every second
  GET  /session                — per-process action token (allowed origins only)
  POST /run/<script>           — run an allowlisted script (scan/verify/drift/deploy)
  POST /trigger                — fire the GitHub Actions pipeline (repository_dispatch)

Usage
-----
  python3 scripts/data-server.py            # default port 7788
  python3 scripts/data-server.py --port 7788

Then open the dashboard with the server running:
  wrangler pages dev dashboard/public --port 8788
  # or just open dashboard/public/index.html directly

The dashboard auto-detects the server at http://localhost:7788 and switches
from 10s file-polling to 1s SSE live updates.

SEC_INTENT
----------
Binds to 127.0.0.1 only — never reachable outside the WSL host.
Runs scripts from the repo's scripts/ directory only.
Script allowlist is hard-coded — no arbitrary command execution.

Browser-borne attacks (any web page can send requests to localhost):
  * Host header must be localhost/127.0.0.1 → blocks DNS-rebinding.
  * CORS is only granted to ALLOWED_ORIGINS (not "*"), so other sites
    cannot read any response, including /session.
  * State-changing endpoints are POST-only, require an allowed Origin, and
    require the X-Floci-Token header (random per process start). A custom
    header forces a CORS preflight, which disallowed origins fail.
  * Auto-triggering the GitHub pipeline is opt-in (--auto-trigger-pipeline).
"""
from __future__ import annotations

import argparse
import hmac
import json
import os
import secrets
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
SCRIPT_DIR = Path(__file__).parent.resolve()
ROOT_DIR   = SCRIPT_DIR.parent
DATA_DIR   = ROOT_DIR / "dashboard" / "public" / "data"

# ---------------------------------------------------------------------------
# Script allowlist — maps run-name → script path relative to ROOT_DIR
# SEC_INTENT: only these scripts can be triggered via /run/<name>
# ---------------------------------------------------------------------------
ALLOWED_SCRIPTS: dict[str, Path] = {
    "scan":   SCRIPT_DIR / "scan.sh",
    "verify": SCRIPT_DIR / "verify.sh",
    "drift":  SCRIPT_DIR / "drift-check.sh",
    "deploy": SCRIPT_DIR / "deploy.sh",
}

# ---------------------------------------------------------------------------
# Browser access control
# ---------------------------------------------------------------------------
# Origins allowed to read responses and call POST endpoints. Extend with
# --allow-origin. "null" (file://) is intentionally NOT allowed — serve the
# dashboard with `wrangler pages dev dashboard/public` instead.
ALLOWED_ORIGINS: set[str] = {
    "http://localhost:8788",
    "http://127.0.0.1:8788",
    "https://shift-left-cloud-sandbox.pages.dev",
}
ALLOWED_HOSTS: set[str] = {"localhost", "127.0.0.1", "[::1]"}

# Random per-process secret required on every state-changing request.
ACTION_TOKEN = secrets.token_urlsafe(32)

# ---------------------------------------------------------------------------
# Data file map — maps SSE key → JSON file
# ---------------------------------------------------------------------------
DATA_FILES: dict[str, Path] = {
    "scan":   DATA_DIR / "tfsec-last.json",
    "deploy": DATA_DIR / "deploy-last.json",
    "verify": DATA_DIR / "verify-last.json",
    "drift":  DATA_DIR / "drift-last.json",
    "agent":  DATA_DIR / "agent-actions.json",
}

# ---------------------------------------------------------------------------
# GitHub pipeline trigger — fires repository_dispatch on the repo
# Requires GH_TOKEN env var (gh auth token) with repo scope.
# ---------------------------------------------------------------------------
GH_REPO = "arifbazli/shift-left-cloud-sandbox"

def trigger_pipeline() -> dict[str, Any]:
    """POST a repository_dispatch event to trigger the GitHub Actions pipeline."""
    token = os.environ.get("GH_TOKEN") or _read_gh_token()
    if not token:
        return {"error": "GH_TOKEN not set and gh CLI token not found"}

    url = f"https://api.github.com/repos/{GH_REPO}/dispatches"
    payload = json.dumps({"event_type": "dashboard-refresh"}).encode()
    # URL is a hard-coded https:// constant, so S310 (scheme audit) does not apply.
    req = urllib.request.Request(  # noqa: S310
        url,
        data=payload,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept":        "application/vnd.github+json",
            "Content-Type":  "application/json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310
            # 204 No Content = success
            return {"triggered": True, "http_status": resp.status}
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")[:200]
        return {"triggered": False, "http_status": e.code, "error": body}
    except Exception as e:
        return {"triggered": False, "error": str(e)}


def _read_gh_token() -> str:
    """Read token from gh CLI credential store (best-effort)."""
    try:
        result = subprocess.run(
            ["gh", "auth", "token"],
            capture_output=True, text=True, timeout=5
        )
        return result.stdout.strip()
    except Exception:
        return ""


# ---------------------------------------------------------------------------
# Auto-refresh schedule — how often each script re-runs automatically
# ---------------------------------------------------------------------------
AUTO_REFRESH: dict[str, int] = {
    "scan":   60,   # tfsec: 60s  (fast, pure static analysis)
    "verify": 30,   # verify: 30s (direct API calls to floci-core)
    "drift":  45,   # drift-check: 45s (terraform plan)
    # deploy is NOT auto-scheduled — only runs on explicit /run/deploy
}

# ---------------------------------------------------------------------------
# Script runner — runs in a background thread so /run/ returns immediately
# ---------------------------------------------------------------------------
_running: dict[str, bool] = {}
_lock = threading.Lock()

def run_script(name: str) -> dict[str, Any]:
    """Run an allowlisted script. Returns {started, already_running, error}."""
    script = ALLOWED_SCRIPTS.get(name)
    if not script:
        return {"error": f"unknown script '{name}'"}
    if not script.exists():
        return {"error": f"script not found: {script}"}

    with _lock:
        if _running.get(name):
            return {"started": False, "already_running": True}
        _running[name] = True

    def _run():
        env = {
            **os.environ,
            "AWS_ACCESS_KEY_ID":     "test",
            "AWS_SECRET_ACCESS_KEY": "test",
            "AWS_DEFAULT_REGION":    "us-east-1",
            "FLOCI_ENDPOINT":        os.environ.get("FLOCI_ENDPOINT", "http://localhost:4566"),
        }
        try:
            subprocess.run(
                ["bash", str(script)],
                cwd=str(ROOT_DIR),
                env=env,
                timeout=120,
            )
        except Exception as e:
            print(f"[data-server] script {name} error: {e}", file=sys.stderr)
        finally:
            with _lock:
                _running[name] = False

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    return {"started": True, "script": name}


# ---------------------------------------------------------------------------
# Scheduler — auto-runs scripts on their configured intervals
# ---------------------------------------------------------------------------
def _scheduler(auto_trigger_pipeline: bool = False):
    """Background thread: runs each auto-scheduled script on its interval.
    Also fires all scripts once immediately at startup so data is never stale.
    Triggers the GitHub pipeline every 10 min only when auto_trigger_pipeline.
    """
    # Track when each script last ran (epoch seconds)
    last_run: dict[str, float] = {}
    last_pipeline_trigger: float = 0

    # Stagger initial runs by 2 s each so they don\'t all hammer the
    # endpoint simultaneously at startup.
    for i, name in enumerate(AUTO_REFRESH):
        time.sleep(i * 2)
        print(f"[data-server] auto-run startup: {name}")
        run_script(name)
        last_run[name] = time.time()

    while True:
        time.sleep(5)   # check every 5 s; actual fire depends on interval
        now = time.time()
        for name, interval in AUTO_REFRESH.items():
            if now - last_run.get(name, 0) >= interval:
                with _lock:
                    already = _running.get(name, False)
                if not already:
                    run_script(name)
                    last_run[name] = now
        # Opt-in: auto-trigger GitHub Actions pipeline every 10 min
        if auto_trigger_pipeline and now - last_pipeline_trigger >= 600:
            result = trigger_pipeline()
            status = "OK" if result.get("triggered") else result.get("error", "?")
            print(f"[data-server] pipeline trigger: {status}")
            last_pipeline_trigger = now

# ---------------------------------------------------------------------------
# Read all data files into one snapshot dict
# ---------------------------------------------------------------------------
def read_snapshot() -> dict[str, Any]:
    snapshot: dict[str, Any] = {}
    for key, path in DATA_FILES.items():
        try:
            with open(path) as f:
                snapshot[key] = json.load(f)
        except FileNotFoundError:
            snapshot[key] = None
        except json.JSONDecodeError as e:
            snapshot[key] = {"__error": f"JSON parse error: {e}"}
        except Exception as e:
            snapshot[key] = {"__error": str(e)}

    # Inject running state so the dashboard can show a spinner
    snapshot["_running"] = {k: v for k, v in _running.items() if v}
    snapshot["_ts"] = time.time()
    # Inject file mtimes so dashboard can show true data freshness
    snapshot["_mtimes"] = {}
    for key, path in DATA_FILES.items():
        try:
            snapshot["_mtimes"][key] = path.stat().st_mtime
        except FileNotFoundError:
            snapshot["_mtimes"][key] = None
    return snapshot

# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):

    def log_message(self, fmt, *args):  # suppress default access log noise
        pass

    # ── access-control helpers ────────────────────────────────────────────
    def _origin(self) -> str | None:
        return self.headers.get("Origin")

    def _origin_allowed(self) -> bool:
        return self._origin() in ALLOWED_ORIGINS

    def _host_allowed(self) -> bool:
        host = (self.headers.get("Host") or "").strip().lower()
        if host.startswith("["):                      # [::1]:7788
            hostname = host.split("]")[0] + "]"
        else:
            hostname = host.rsplit(":", 1)[0] if ":" in host else host
        return hostname in ALLOWED_HOSTS

    def _token_ok(self) -> bool:
        supplied = self.headers.get("X-Floci-Token", "")
        return hmac.compare_digest(supplied, ACTION_TOKEN)

    def _cors(self):
        origin = self._origin()
        if origin in ALLOWED_ORIGINS:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "X-Floci-Token, Content-Type")
            # Chrome Private Network Access preflight (public site → localhost)
            self.send_header("Access-Control-Allow-Private-Network", "true")
        self.send_header("Cache-Control", "no-store")

    # ── verbs ─────────────────────────────────────────────────────────────
    def do_OPTIONS(self):
        if not self._host_allowed() or not self._origin_allowed():
            self._err(403, "forbidden")
            return
        self.send_response(204)
        self._cors()
        self.end_headers()

    def do_GET(self):
        if not self._host_allowed():
            self._err(403, "invalid Host header")
            return
        path = self.path.split("?")[0].rstrip("/")

        # ── /health ────────────────────────────────────────────────────────
        if path == "/health":
            self._json({"ok": True, "server": "data-server/1.1"})

        # ── /session  (hand the action token to an allowed origin) ─────────
        elif path == "/session":
            if not self._origin_allowed():
                self._err(403, "origin not allowed")
                return
            self._json({"token": ACTION_TOKEN})

        # ── /data/<file>.json ──────────────────────────────────────────────
        elif path.startswith("/data/") and path.endswith(".json"):
            filename = path[len("/data/"):]
            # Security: no path traversal
            if "/" in filename or "\\" in filename or ".." in filename:
                self._err(400, "invalid path")
                return
            fpath = DATA_DIR / filename
            if not fpath.is_file():
                self._err(404, "not found")
                return
            try:
                self._json(json.loads(fpath.read_text()))
            except Exception as e:
                self._err(500, str(e))

        # ── /live  (SSE) ───────────────────────────────────────────────────
        elif path == "/live":
            self._sse()

        elif path == "/trigger" or path.startswith("/run/"):
            self._err(405, "use POST with X-Floci-Token")

        else:
            self._err(404, "not found")

    def do_POST(self):
        # SEC_INTENT: every state-changing action passes all three checks.
        if not self._host_allowed():
            self._err(403, "invalid Host header")
            return
        if not self._origin_allowed():
            self._err(403, "origin not allowed")
            return
        if not self._token_ok():
            self._err(401, "missing or invalid X-Floci-Token")
            return
        path = self.path.split("?")[0].rstrip("/")

        # ── /run/<script> ──────────────────────────────────────────────────
        if path.startswith("/run/"):
            name = path[len("/run/"):]
            result = run_script(name)
            self._json(result, 400 if "error" in result else 200)

        # ── /trigger  (fire GitHub Actions pipeline) ───────────────────────
        elif path == "/trigger":
            self._json(trigger_pipeline())

        else:
            self._err(404, "not found")

    def _json(self, obj: Any, status: int = 200):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self._cors()
        self.end_headers()
        self.wfile.write(body)

    def _err(self, status: int, msg: str):
        self._json({"error": msg}, status)

    def _sse(self):
        """Server-Sent Events stream. Pushes a snapshot every second."""
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Accel-Buffering", "no")
        self._cors()
        self.end_headers()

        last_snapshot_json = ""
        try:
            while True:
                snap = read_snapshot()
                snap_json = json.dumps(snap)

                # Only push when data actually changed (reduces repaints)
                if snap_json != last_snapshot_json:
                    msg = f"data: {snap_json}\n\n"
                    self.wfile.write(msg.encode())
                    self.wfile.flush()
                    last_snapshot_json = snap_json

                time.sleep(1)
        except (BrokenPipeError, ConnectionResetError):
            pass  # client disconnected — normal

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", type=int, default=7788)
    parser.add_argument("--host", type=str, default="127.0.0.1",
                        help="Bind address (default 127.0.0.1 — localhost only)")
    parser.add_argument("--allow-origin", action="append", default=[],
                        help="Extra dashboard origin allowed to call this server (repeatable)")
    parser.add_argument("--auto-trigger-pipeline", action="store_true",
                        help="Also fire the GitHub pipeline every 10 minutes (off by default)")
    parser.add_argument("--no-scheduler", action="store_true",
                        help="Do not auto-run scan/verify/drift in the background")
    args = parser.parse_args()
    ALLOWED_ORIGINS.update(args.allow_origin)

    DATA_DIR.mkdir(parents=True, exist_ok=True)

    if not args.no_scheduler:
        sched = threading.Thread(target=_scheduler, args=(args.auto_trigger_pipeline,),
                                 daemon=True, name="scheduler")
        sched.start()

    # Threading server: an open /live SSE stream must not block other requests.
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    server.daemon_threads = True
    print(f"data-server listening on http://{args.host}:{args.port}")
    print("  GET  /health        — health check")
    print("  GET  /live          — SSE stream (1s updates)")
    print("  GET  /data/<f>.json — serve data file")
    print(f"  POST /run/<script>  — run script (allowed: {', '.join(ALLOWED_SCRIPTS)})")
    print("  POST /trigger       — fire GitHub Actions pipeline (repository_dispatch)")
    print(f"  allowed origins: {', '.join(sorted(ALLOWED_ORIGINS))}")
    print(f"  root: {ROOT_DIR}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\ndata-server stopped.")

if __name__ == "__main__":
    main()
