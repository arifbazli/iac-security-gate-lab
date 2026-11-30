"""Security tests for scripts/data-server.py's HTTP access control."""
import http.client
import json
import threading
from http.server import ThreadingHTTPServer

import pytest

from conftest import load_script

ds = load_script("scripts/data-server.py", "data_server")
GOOD_ORIGIN = "http://localhost:8788"


@pytest.fixture(scope="module")
def server():
    calls = []
    ds.run_script = lambda name: calls.append(name) or {"started": True, "script": name}
    ds.trigger_pipeline = lambda: calls.append("trigger") or {"triggered": True}
    srv = ThreadingHTTPServer(("127.0.0.1", 0), ds.Handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1], calls
    srv.shutdown()


def req(port, method, path, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    h = {"Host": f"localhost:{port}"}
    h.update(headers or {})
    c.request(method, path, headers=h)
    r = c.getresponse()
    body = r.read()
    return r.status, dict(r.getheaders()), (json.loads(body) if body else None)


def test_health_ok(server):
    port, _ = server
    status, _, body = req(port, "GET", "/health")
    assert status == 200 and body["ok"] is True


def test_dns_rebinding_host_rejected(server):
    port, _ = server
    status, _, _ = req(port, "GET", "/health", {"Host": "evil.example:7788"})
    assert status == 403


def test_no_wildcard_cors(server):
    port, _ = server
    _, headers, _ = req(port, "GET", "/health", {"Origin": "https://evil.example"})
    assert "Access-Control-Allow-Origin" not in headers


def test_allowed_origin_gets_cors(server):
    port, _ = server
    _, headers, _ = req(port, "GET", "/health", {"Origin": GOOD_ORIGIN})
    assert headers["Access-Control-Allow-Origin"] == GOOD_ORIGIN


def test_get_run_is_not_an_action(server):
    port, calls = server
    status, _, _ = req(port, "GET", "/run/deploy")
    assert status == 405 and "deploy" not in calls


def test_session_requires_allowed_origin(server):
    port, _ = server
    assert req(port, "GET", "/session")[0] == 403
    assert req(port, "GET", "/session", {"Origin": "https://evil.example"})[0] == 403
    status, _, body = req(port, "GET", "/session", {"Origin": GOOD_ORIGIN})
    assert status == 200 and body["token"] == ds.ACTION_TOKEN


@pytest.mark.parametrize("headers", [
    {},                                                     # no origin, no token
    {"Origin": "https://evil.example", "X-Floci-Token": ds.ACTION_TOKEN},
    {"Origin": GOOD_ORIGIN},                                # no token
    {"Origin": GOOD_ORIGIN, "X-Floci-Token": "wrong"},
])
def test_post_rejected_without_origin_and_token(server, headers):
    port, calls = server
    before = list(calls)
    status, _, _ = req(port, "POST", "/run/deploy", headers)
    assert status in (401, 403)
    assert calls == before


def test_post_with_origin_and_token_runs(server):
    port, calls = server
    h = {"Origin": GOOD_ORIGIN, "X-Floci-Token": ds.ACTION_TOKEN}
    assert req(port, "POST", "/run/scan", h)[0] == 200
    assert req(port, "POST", "/trigger", h)[0] == 200
    assert calls[-2:] == ["scan", "trigger"]


def test_preflight_from_evil_origin_refused(server):
    port, _ = server
    status, headers, _ = req(port, "OPTIONS", "/run/deploy", {"Origin": "https://evil.example"})
    assert status == 403 and "Access-Control-Allow-Origin" not in headers


def test_data_path_traversal_blocked(server):
    port, _ = server
    assert req(port, "GET", "/data/..%2f..%2fetc.json")[0] in (400, 404)
    assert req(port, "GET", "/data/../x.json")[0] in (400, 404)
