"""The read-only cockpit (DESIGN-blue-fusion.md section 7 / BF3) is served by the
broker as static files, same-origin with the read endpoints it calls."""
from fastapi.testclient import TestClient


def _client() -> TestClient:
    from app.main import app

    return TestClient(app)


def test_cockpit_index_is_served():
    c = _client()
    r = c.get("/cockpit/")
    assert r.status_code == 200
    assert "Vantage Cockpit" in r.text
    assert "app.js" in r.text


def test_cockpit_assets_are_served():
    c = _client()
    js = c.get("/cockpit/app.js")
    assert js.status_code == 200
    assert "/graph" in js.text  # it reads the dual-graph endpoint
    css = c.get("/cockpit/style.css")
    assert css.status_code == 200
