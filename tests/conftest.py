import pytest
from fastapi.testclient import TestClient

from app.main import create_app

SECRET = "t" * 64
PASSWORD = "correct-horse-battery"


@pytest.fixture
def make_client(tmp_path):
    def make(**kw):
        kw.setdefault("auth_limit", 100)
        app = create_app(str(tmp_path / "test.db"), SECRET, **kw)
        return TestClient(app, base_url="http://localhost")
    return make


@pytest.fixture
def client(make_client):
    return make_client()


@pytest.fixture
def login(client):
    def _login(name):
        creds = {"username": name, "password": PASSWORD}
        client.post("/register", json=creds)
        token = client.post("/login", json=creds).json()["access_token"]
        return {"Authorization": f"Bearer {token}"}
    return _login
