import os
import sys

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))

from database import Base, get_db  # noqa: E402
from main import app  # noqa: E402

TEST_DB_URL = "sqlite:///./test_vulntracker.db"
engine = create_engine(TEST_DB_URL, connect_args={"check_same_thread": False})
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


app.dependency_overrides[get_db] = override_get_db
client = TestClient(app, raise_server_exceptions=False)


@pytest.fixture(autouse=True)
def reset_db():
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def register_and_login(username="alice", email="alice@example.com", password="password123"):
    client.post("/auth/register", json={"username": username, "email": email, "password": password})
    resp = client.post("/auth/login", json={"username": username, "password": password})
    return resp.json()["access_token"]


def auth_headers(token):
    return {"Authorization": f"Bearer {token}"}


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_health():
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_register_user():
    resp = client.post("/auth/register", json={
        "username": "bob",
        "email": "bob@example.com",
        "password": "secret",
    })
    assert resp.status_code == 201
    assert resp.json()["username"] == "bob"


def test_register_duplicate_username():
    payload = {"username": "bob", "email": "bob@example.com", "password": "secret"}
    client.post("/auth/register", json=payload)
    resp = client.post("/auth/register", json={**payload, "email": "bob2@example.com"})
    assert resp.status_code == 400


def test_login_success():
    client.post("/auth/register", json={"username": "alice", "email": "alice@example.com", "password": "pw"})
    resp = client.post("/auth/login", json={"username": "alice", "password": "pw"})
    assert resp.status_code == 200
    assert "access_token" in resp.json()


def test_login_wrong_password():
    client.post("/auth/register", json={"username": "alice", "email": "alice@example.com", "password": "pw"})
    resp = client.post("/auth/login", json={"username": "alice", "password": "wrong"})
    assert resp.status_code == 401


def test_create_scan():
    token = register_and_login()
    resp = client.post("/scans", json={
        "title": "Reflected XSS in search",
        "description": "User input is echoed without sanitisation",
        "severity": "high",
        "affected_component": "GET /search",
    }, headers=auth_headers(token))
    assert resp.status_code == 201
    assert resp.json()["title"] == "Reflected XSS in search"


def test_list_scans():
    token = register_and_login()
    client.post("/scans", json={
        "title": "Test finding",
        "severity": "low",
        "affected_component": "misc",
    }, headers=auth_headers(token))
    resp = client.get("/scans", headers=auth_headers(token))
    assert resp.status_code == 200
    assert len(resp.json()) == 1


def test_search_scans():
    # TODO: add assertions for search results
    token = register_and_login()
    client.post("/scans", json={
        "title": "SQL Injection via login",
        "severity": "critical",
        "affected_component": "POST /auth/login",
    }, headers=auth_headers(token))
    resp = client.get("/scans/search?q=SQL", headers=auth_headers(token))
    assert resp.status_code == 200


def test_update_scan_status():
    token = register_and_login()
    scan_id = client.post("/scans", json={
        "title": "Open redirect",
        "severity": "medium",
        "affected_component": "redirect handler",
    }, headers=auth_headers(token)).json()["id"]

    resp = client.patch(f"/scans/{scan_id}", json={"status": "in_progress"}, headers=auth_headers(token))
    assert resp.status_code == 200
    assert resp.json()["status"] == "in_progress"


def test_delete_scan():
    token = register_and_login()
    scan_id = client.post("/scans", json={
        "title": "Stale finding",
        "severity": "low",
        "affected_component": "misc",
    }, headers=auth_headers(token)).json()["id"]

    resp = client.delete(f"/scans/{scan_id}", headers=auth_headers(token))
    assert resp.status_code == 204


# ---------------------------------------------------------------------------
# Shared report links
# ---------------------------------------------------------------------------

def _make_scan(token, title="Exposed admin panel"):
    return client.post("/scans", json={
        "title": title,
        "severity": "high",
        "affected_component": "/admin",
    }, headers=auth_headers(token)).json()["id"]


def _share_token(share_url):
    return share_url.rsplit("/", 1)[-1]


def test_share_link_roundtrip_without_password():
    token = register_and_login()
    scan_id = _make_scan(token)
    resp = client.post(f"/scans/{scan_id}/share", headers=auth_headers(token))
    assert resp.status_code == 201
    body = resp.json()
    assert body["share_url"].startswith("http://localhost:8000/share/")
    assert body["password_protected"] is False

    shared = client.get(f"/share/{_share_token(body['share_url'])}")
    assert shared.status_code == 200
    assert shared.json()["id"] == scan_id
    assert "owner_id" not in shared.json()


def test_share_link_requires_auth():
    resp = client.post("/scans/1/share")
    assert resp.status_code in (401, 403)


def test_cannot_share_someone_elses_scan():
    alice = register_and_login()
    scan_id = _make_scan(alice)
    mallory = register_and_login("mallory", "mallory@example.com", "password123")
    resp = client.post(f"/scans/{scan_id}/share", headers=auth_headers(mallory))
    assert resp.status_code == 404


def test_share_link_with_password():
    token = register_and_login()
    scan_id = _make_scan(token)
    url = client.post(f"/scans/{scan_id}/share", json={"password": "auditor-pass-1"},
                      headers=auth_headers(token)).json()["share_url"]
    t = _share_token(url)

    assert client.get(f"/share/{t}").status_code == 401
    assert client.get(f"/share/{t}", params={"password": "wrong-password"}).status_code == 401
    ok = client.get(f"/share/{t}", params={"password": "auditor-pass-1"})
    assert ok.status_code == 200
    assert ok.json()["id"] == scan_id


def test_share_password_too_short_rejected():
    token = register_and_login()
    scan_id = _make_scan(token)
    resp = client.post(f"/scans/{scan_id}/share", json={"password": "abc"}, headers=auth_headers(token))
    assert resp.status_code == 422


def test_unknown_share_token_is_404():
    assert client.get("/share/does-not-exist").status_code == 404


def test_expired_share_link_is_404():
    from datetime import datetime, timedelta

    import models

    token = register_and_login()
    scan_id = _make_scan(token)
    url = client.post(f"/scans/{scan_id}/share", headers=auth_headers(token)).json()["share_url"]

    db = TestingSessionLocal()
    link = db.query(models.ShareLink).first()
    link.expires_at = datetime.utcnow() - timedelta(seconds=1)
    db.commit()
    db.close()

    assert client.get(f"/share/{_share_token(url)}").status_code == 404


def test_share_token_not_stored_in_plaintext():
    import models

    token = register_and_login()
    scan_id = _make_scan(token)
    url = client.post(f"/scans/{scan_id}/share", headers=auth_headers(token)).json()["share_url"]
    raw = _share_token(url)

    db = TestingSessionLocal()
    link = db.query(models.ShareLink).first()
    db.close()
    assert link.token_hash != raw
    assert len(link.token_hash) == 64


# ---------------------------------------------------------------------------
# Security regression tests (one per fixed finding)
# ---------------------------------------------------------------------------

def test_jwt_alg_none_is_rejected():
    import base64
    import json

    register_and_login()

    def b64(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()

    forged = f"{b64({'alg': 'none', 'typ': 'JWT'})}.{b64({'sub': 'alice', 'exp': 9999999999})}."
    resp = client.get("/scans", headers=auth_headers(forged))
    assert resp.status_code == 401


def test_search_is_not_sql_injectable_and_only_returns_own_scans():
    alice = register_and_login()
    _make_scan(alice, "alice secret finding")
    bob = register_and_login("bob", "bob@example.com", "password123")
    _make_scan(bob, "bob finding")

    resp = client.get("/scans/search", params={"q": "' OR '1'='1"}, headers=auth_headers(bob))
    assert resp.status_code == 200
    assert resp.json()["count"] == 0

    resp = client.get("/scans/search", params={"q": "finding"}, headers=auth_headers(bob))
    titles = [r["title"] for r in resp.json()["results"]]
    assert titles == ["bob finding"]


def test_cannot_read_another_users_scan():
    alice = register_and_login()
    scan_id = _make_scan(alice)
    bob = register_and_login("bob", "bob@example.com", "password123")
    assert client.get(f"/scans/{scan_id}", headers=auth_headers(bob)).status_code == 404
    assert client.get(f"/scans/{scan_id}", headers=auth_headers(alice)).status_code == 200


def test_login_does_not_log_password(caplog):
    client.post("/auth/register", json={"username": "carol", "email": "c@example.com", "password": "hunter2-xyz"})
    with caplog.at_level("DEBUG"):
        client.post("/auth/login", json={"username": "carol", "password": "wrong-guess-123"})
        client.post("/auth/login", json={"username": "carol", "password": "hunter2-xyz"})
    assert "hunter2-xyz" not in caplog.text
    assert "wrong-guess-123" not in caplog.text


def test_cors_does_not_reflect_arbitrary_origin():
    resp = client.get("/health", headers={"Origin": "https://evil.example"})
    assert resp.headers.get("access-control-allow-origin") is None


def test_share_link_locks_after_repeated_bad_passwords():
    token = register_and_login()
    scan_id = _make_scan(token)
    url = client.post(f"/scans/{scan_id}/share", json={"password": "auditor-pass-1"},
                      headers=auth_headers(token)).json()["share_url"]
    t = _share_token(url)
    for _ in range(5):
        assert client.get(f"/share/{t}", params={"password": "nope-nope"}).status_code == 401
    # Even the right password no longer works once the link is locked.
    assert client.get(f"/share/{t}", params={"password": "auditor-pass-1"}).status_code == 404


def test_share_password_via_header_and_no_store():
    token = register_and_login()
    scan_id = _make_scan(token)
    url = client.post(f"/scans/{scan_id}/share", json={"password": "auditor-pass-1"},
                      headers=auth_headers(token)).json()["share_url"]
    resp = client.get(f"/share/{_share_token(url)}", headers={"X-Share-Password": "auditor-pass-1"})
    assert resp.status_code == 200
    assert resp.headers["cache-control"] == "no-store"
    assert resp.headers["referrer-policy"] == "no-referrer"


def test_access_log_redacts_share_password():
    import logging

    from main import _RedactQueryString

    rec = logging.LogRecord("uvicorn.access", logging.INFO, __file__, 1,
                            '%s - "%s %s HTTP/%s" %d',
                            ("1.2.3.4", "GET", "/share/abc?password=topsecret", "1.1", 200), None)
    _RedactQueryString().filter(rec)
    assert "topsecret" not in rec.getMessage()
    assert "abc" not in rec.getMessage()


def test_bad_token_error_does_not_leak_secret():
    # In the starter code an alg=none token raised a non-JWT error whose text
    # (the signing key) was returned to the client by the global handler.
    import base64
    import json

    from config import SECRET_KEY

    def b64(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()

    forged = f"{b64({'alg': 'none', 'typ': 'JWT'})}.{b64({'sub': 'alice', 'exp': 9999999999})}."
    resp = client.get("/scans", headers=auth_headers(forged))
    assert resp.status_code == 401
    assert SECRET_KEY not in resp.text
    assert "traceback" not in resp.text.lower()


def test_unhandled_errors_return_generic_body():
    from fastapi import APIRouter

    router = APIRouter()

    @router.get("/__boom")
    def boom():
        raise RuntimeError("secret internal detail")

    app.include_router(router)
    resp = client.get("/__boom")
    assert resp.status_code == 500
    assert resp.json() == {"detail": "Internal server error"}


def test_opening_link_without_password_does_not_count_as_attempt():
    token = register_and_login()
    scan_id = _make_scan(token)
    url = client.post(f"/scans/{scan_id}/share", json={"password": "auditor-pass-1"},
                      headers=auth_headers(token)).json()["share_url"]
    t = _share_token(url)
    for _ in range(10):
        assert client.get(f"/share/{t}").status_code == 401
    assert client.get(f"/share/{t}", params={"password": "auditor-pass-1"}).status_code == 200


def test_deleting_scan_kills_its_share_links():
    token = register_and_login()
    scan_id = _make_scan(token, "to be deleted")
    url = client.post(f"/scans/{scan_id}/share", headers=auth_headers(token)).json()["share_url"]
    client.delete(f"/scans/{scan_id}", headers=auth_headers(token))
    # SQLite may hand the same id to the next scan; the old link must not follow it.
    _make_scan(token, "new unrelated scan")
    assert client.get(f"/share/{_share_token(url)}").status_code == 404
