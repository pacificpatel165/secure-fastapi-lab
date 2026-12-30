"""Each test is an attack, or a mistake, that must fail."""
import sqlite3
import time

import jwt
import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from conftest import PASSWORD, SECRET

NOTE = {"title": "plan", "body": "private"}


def test_owner_can_use_own_note(client, login):
    a = login("alice")
    nid = client.post("/notes", json=NOTE, headers=a).json()["id"]
    assert client.get(f"/notes/{nid}", headers=a).json()["body"] == "private"
    assert client.delete(f"/notes/{nid}", headers=a).status_code == 204


def test_other_user_cannot_read_list_or_delete(client, login):
    a, b = login("alice"), login("bob")
    nid = client.post("/notes", json=NOTE, headers=a).json()["id"]
    assert client.get(f"/notes/{nid}", headers=b).status_code == 404
    assert client.delete(f"/notes/{nid}", headers=b).status_code == 404
    assert client.get("/notes", headers=b).json() == []
    assert client.get(f"/notes/{nid}", headers=a).status_code == 200


def test_cannot_set_owner_or_extra_fields(client, login):
    r = client.post("/notes", json={**NOTE, "owner_id": 99}, headers=login("alice"))
    assert r.status_code == 422


def claims(**over):
    now = int(time.time())
    return {"sub": "1", "iss": "secure-fastapi-lab", "aud": "notes-api", "iat": now, "exp": now + 60, **over}


@pytest.mark.parametrize("token", [
    jwt.encode(claims(), "", algorithm="none"),
    jwt.encode(claims(), "x" * 64, algorithm="HS256"),
    jwt.encode(claims(exp=int(time.time()) - 5), SECRET, algorithm="HS256"),
    jwt.encode(claims(aud="other-api"), SECRET, algorithm="HS256"),
    jwt.encode(claims(iss="someone-else"), SECRET, algorithm="HS256"),
    jwt.encode({"sub": "1"}, SECRET, algorithm="HS256"),
    "not-a-token",
], ids=["alg-none", "wrong-key", "expired", "wrong-audience", "wrong-issuer", "missing-claims", "garbage"])
def test_bad_tokens_are_refused(client, login, token):
    login("alice")
    assert client.get("/notes", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_no_token(client):
    assert client.get("/notes").status_code == 401


def test_injection_text_is_only_text(client, login):
    a = login("alice")
    evil = "x'); DROP TABLE notes;--"
    client.post("/notes", json={"title": evil, "body": evil}, headers=a)
    assert client.get("/notes", headers=a).json()[0]["title"] == evil


def test_password_is_not_stored_in_clear(client, login, tmp_path):
    login("alice")
    stored = sqlite3.connect(tmp_path / "test.db").execute("SELECT password FROM users").fetchone()[0]
    assert PASSWORD not in stored


def test_same_answer_for_unknown_user_and_wrong_password(client, login):
    login("alice")
    a = client.post("/login", json={"username": "alice", "password": "wrong-password-1"})
    b = client.post("/login", json={"username": "nobody", "password": "wrong-password-1"})
    assert (a.status_code, a.json()) == (b.status_code, b.json()) == (401, {"detail": "wrong username or password"})


def test_guessing_is_rate_limited(make_client):
    c = make_client(auth_limit=3)
    creds = {"username": "alice", "password": "wrong-password-1"}
    codes = [c.post("/login", json=creds).status_code for _ in range(5)]
    assert codes == [401, 401, 401, 429, 429]


def test_errors_do_not_echo_input(client):
    r = client.post("/register", json={"username": "alice", "password": "short-pw"})
    assert r.status_code == 422 and "short-pw" not in r.text


def test_large_body_refused_even_without_length(client):
    assert client.post("/register", content=b"x" * 20_000).status_code == 413
    chunks = (b"x" * 4096 for _ in range(8))
    assert client.post("/register", content=chunks).status_code == 413


def test_unknown_host_refused(tmp_path):
    c = TestClient(create_app(str(tmp_path / "h.db"), SECRET), base_url="http://evil.example")
    assert c.get("/health").status_code == 400


def test_headers_and_no_docs(client):
    r = client.get("/health")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert client.get("/docs").status_code == client.get("/openapi.json").status_code == 404


def test_weak_secret_stops_start(tmp_path):
    with pytest.raises(RuntimeError):
        create_app(str(tmp_path / "w.db"), "short")
