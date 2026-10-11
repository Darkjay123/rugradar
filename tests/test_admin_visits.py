import pytest
from fastapi.testclient import TestClient
from rugradar import store, api

KEY = open("/workspace/.rugradar_admin_key").read().strip() if __import__("os").path.exists("/workspace/.rugradar_admin_key") else None
UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile Safari"


@pytest.fixture(autouse=True)
def tmp_store(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "_DB", str(tmp_path / "s.sqlite"))
    monkeypatch.setattr(store, "_URL", None)
    monkeypatch.setenv("ADMIN_TOKEN", "test-token")


def c():
    return TestClient(api.app)


def test_admin_needs_key():
    assert c().get("/api/admin/stats").status_code == 401
    assert c().get("/api/admin/stats", headers={"authorization": "Bearer nope"}).status_code == 401


def test_visits_counted_once_per_visitor_and_bots_skipped():
    cl = c()
    h = {"user-agent": UA, "x-vercel-ip-country": "NG", "x-real-ip": "1.2.3.4"}
    for _ in range(3):
        assert cl.post("/api/v", json={"path": "/", "ref": "https://t.co/abc"}, headers=h).status_code == 204
    cl.post("/api/v", json={"path": "/r/abc123"}, headers={**h, "x-real-ip": "5.6.7.8", "user-agent": "Mozilla/5.0 (Windows NT 10.0)"})
    cl.post("/api/v", json={"path": "/"}, headers={**h, "user-agent": "Googlebot/2.1"})
    cl.post("/api/v", json={"path": "/admin"}, headers=h)
    j = cl.get("/api/admin/stats?days=7", headers={"authorization": "Bearer test-token"}).json()
    assert j["totals"]["views"] == 4 and j["totals"]["visitors"] == 2
    top = {k: dict(v) for k, v in j["top"].items()}
    assert top["ref"]["x.com"] == 3 and top["country"]["NG"] == 4
    assert top["page"] == {"home": 3, "shared report": 1} and top["device"] == {"mobile": 3, "desktop": 1}


def test_owner_key_hash_works():
    if KEY:
        assert c().get("/api/admin/stats", headers={"authorization": f"Bearer {KEY}"}).status_code == 200


def test_pages_served():
    cl = c()
    assert cl.get("/og.png").headers["content-type"] == "image/png"
    assert "RugRadar admin" in cl.get("/admin").text
    assert 'og:image" content="https://rugradar-dun.vercel.app/og.png' in cl.get("/").text


def test_geo_country():
    from fastapi.testclient import TestClient
    from rugradar.api import app
    c = TestClient(app)
    assert c.get("/api/geo", headers={"x-vercel-ip-country": "ng"}).json() == {"country": "NG"}
    assert c.get("/api/geo").json() == {"country": ""}
