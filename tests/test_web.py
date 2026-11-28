import json
import re

import pytest

from vendorguard.security import UserDirectory
from vendorguard.web.app import create_app

from .conftest import AS_OF


@pytest.fixture
def app(tmp_path):
    return create_app({"TESTING": True, "DATA_DIR": str(tmp_path), "USERS": UserDirectory.demo("pw"),
                       "USE_AI": False, "AS_OF": AS_OF})


def csrf(client, path="/login"):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def login(client, user):
    token = csrf(client)
    r = client.post("/login", data={"username": user, "password": "pw", "csrf": token})
    assert r.status_code == 302, r.get_data(as_text=True)
    return csrf(client, "/")


def test_requires_login_and_sets_security_headers(app):
    c = app.test_client()
    r = c.get("/")
    assert r.status_code == 302 and "/login" in r.location
    r = c.get("/login")
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Frame-Options"] == "DENY"


def test_post_without_csrf_is_rejected(app):
    c = app.test_client()
    assert c.post("/login", data={"username": "alice", "password": "pw"}).status_code == 400


def test_bad_password_and_lockout(app):
    c = app.test_client()
    for _ in range(5):
        assert c.post("/login", data={"username": "alice", "password": "x", "csrf": csrf(c)}).status_code == 401
    assert c.post("/login", data={"username": "alice", "password": "pw", "csrf": csrf(c)}).status_code == 429


def test_open_redirect_blocked(app):
    c = app.test_client()
    r = c.post("/login?next=//evil.example", data={"username": "alice", "password": "pw", "csrf": csrf(c)})
    assert r.location.endswith("/")


def test_full_flow_through_ui(app):
    analyst, reviewer, viewer = app.test_client(), app.test_client(), app.test_client()
    t = login(analyst, "alice")
    r = analyst.post("/assess/new", data={"sample": "larkspur_payroll", "csrf": t})
    assert r.status_code == 302
    aid = r.location.rsplit("/", 1)[-1]
    page = analyst.get(f"/a/{aid}").get_data(as_text=True)
    assert "DRAFT" in page and "Larkspur Payroll Co." in page
    assert "sk_live" not in page and "10.20.4.17" not in page  # secrets are masked even for staff
    analyst.post(f"/a/{aid}/submit", data={"csrf": t})

    # viewer cannot see drafts
    vt = login(viewer, "dave")
    assert viewer.get(f"/a/{aid}").status_code == 404
    assert aid not in viewer.get("/").get_data(as_text=True)

    rt = login(reviewer, "bob")
    reviewer.post(f"/a/{aid}/accept-rules", data={"csrf": rt})
    reviewer.post(f"/a/{aid}/finding/F-001", data={"csrf": rt, "disposition": "modified",
                                                   "severity": "Critical", "note": "shared root confirmed"})
    reviewer.post(f"/a/{aid}/approve", data={"csrf": rt})
    r = reviewer.post(f"/a/{aid}/publish", data={"csrf": rt})  # missing confirmation
    assert "confirmation" in reviewer.get(f"/a/{aid}").get_data(as_text=True)
    reviewer.post(f"/a/{aid}/publish", data={"csrf": rt, "confirm": "yes"})
    page = reviewer.get(f"/a/{aid}").get_data(as_text=True)
    assert "Published" in page and "SHA-256" in page

    # viewer can now read the published report
    assert viewer.get(f"/a/{aid}").status_code == 200
    report = json.loads(viewer.get(f"/a/{aid}/report.json").get_data(as_text=True))
    assert report["state"] == "published" and report["approved_by"] == "bob"
    md = viewer.get(f"/a/{aid}/report.md").get_data(as_text=True)
    assert "DRAFT" not in md and "CONFIDENTIAL" in md

    audit = reviewer.get("/audit").get_data(as_text=True)
    assert "Hash chain verified" in audit and "assessment.published" in audit
    assert viewer.get("/audit").status_code == 403


def test_invalid_upload_rejected(app):
    c = app.test_client()
    t = login(c, "alice")
    import io
    r = c.post("/assess/new", data={"csrf": t, "file": (io.BytesIO(b'{"vendor": {}}'), "q.json")},
               content_type="multipart/form-data")
    assert r.status_code == 400 and "failed validation" in r.get_data(as_text=True)
