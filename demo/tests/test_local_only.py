"""Local-only API: Host header check (DNS rebinding) and same-origin check for
state-changing requests (CSRF)."""


def test_foreign_host_header_rejected(stub_client_factory):
    c = stub_client_factory({})
    assert c.get("/api/status").status_code == 200
    assert c.get("/api/status", headers={"host": "localhost:8000"}).status_code == 200
    for bad in ("evil.example", "evil.example:8000", "127.0.0.1:9999", "127.0.0.1", "127.0.0.1.evil:8000"):
        r = c.get("/api/status", headers={"host": bad})
        assert r.status_code == 400, bad
    assert c.get("/", headers={"host": "rebind.attacker.test:8000"}).status_code == 400


def test_cross_origin_state_change_rejected(stub_client_factory):
    c = stub_client_factory({})
    epoch = c.get("/api/status").json()["epoch"]
    for bad in ("http://evil.example", "http://localhost:8000", "null", "https://127.0.0.1:8000"):
        r = c.post("/api/reset", headers={"origin": bad})
        assert r.status_code == 403, bad
    assert c.get("/api/status").json()["epoch"] == epoch          # nothing was reset
    # same origin (what the demo page sends) and no Origin at all (curl, tests) are accepted
    assert c.post("/api/reset", headers={"origin": "http://127.0.0.1:8000"}).status_code == 200
    assert c.post("/api/reset").status_code == 200
    # read-only requests are not blocked by the Origin check
    assert c.get("/api/accounts", headers={"origin": "http://evil.example"}).status_code == 200


def test_page_and_static_files_are_not_cached_stale(stub_client_factory):
    c = stub_client_factory({})
    for path in ("/", "/static/js/app.js", "/static/style.css"):
        r = c.get(path)
        assert r.status_code == 200 and r.headers.get("cache-control") == "no-cache", path
    assert "no-cache" not in (c.get("/api/status").headers.get("cache-control") or "")
