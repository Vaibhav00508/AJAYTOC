import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import create_app  # noqa: E402


class FakeClock:
    """Controllable time source so expiry and lockout can be tested instantly."""

    def __init__(self, start: float = 1_700_000_000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def app(clock):
    return create_app({"TESTING": True, "SECRET_KEY": "test-secret", "CLOCK": clock})


@pytest.fixture
def client(app):
    return app.test_client()


def csrf(client):
    with client.session_transaction() as s:
        return s.get("csrf", "")


def login(client, username="student", password="Secure@123"):
    client.get("/login")  # obtain CSRF token
    return client.post("/login", data={
        "username": username, "password": password, "csrf_token": csrf(client),
    })


def post(client, url, json=None):
    return client.post(url, json=json if json is not None else {},
                       headers={"X-CSRF-Token": csrf(client)})


@pytest.fixture
def logged_in(client):
    resp = login(client)
    assert resp.status_code == 302
    return client
