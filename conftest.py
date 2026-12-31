"""Shared authenticated test client for protected application endpoints."""
import os
import secrets
import pytest
from fastapi.testclient import TestClient


os.environ.setdefault("VERITAS_RATE_LIMIT", "0")  # limits have their own test


def authed_client(app):
    client = TestClient(app)
    suffix = secrets.token_hex(8)
    response = client.post('/api/v1/auth/register', json={
        'name': 'Test Analyst',
        'email': f'test-{suffix}@example.test',
        'password': 'test-password-123',
    })
    assert response.status_code == 200, response.text
    return client


@pytest.fixture(autouse=True)
def _clear_quota_pause():
    from verification import router
    router._search_blocked_until = 0.0
    yield
