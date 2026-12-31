"""Protected API surface and same-origin cookie contract."""
from fastapi.testclient import TestClient
import main


def test_application_endpoints_require_session():
    client = TestClient(main.app)
    checks = [
        ("post", "/api/v1/analyse/text", {"json": {"text": "hello"}}),
        ("post", "/api/v1/investigate", {"json": {"urls": ["https://example.com"]}}),
        ("post", "/api/v1/compare", {"json": {"items": [{"id": "a", "text": "one"}, {"id": "b", "text": "two"}]}}),
        ("post", "/api/v1/verify", {"json": {"text": "A claim to check"}}),
        ("post", "/api/v1/verify/link", {"json": {"url": "https://example.com"}}),
        ("get", "/api/v1/incidents", {}),
        ("post", "/api/v1/incidents", {"json": {"title": "test"}}),
    ]
    for method, path, kwargs in checks:
        assert getattr(client, method)(path, **kwargs).status_code == 401, path


def test_public_bootstrap_and_logout_remain_available():
    client = TestClient(main.app)
    assert client.get("/health").status_code == 200
    assert client.get("/api/v1/contract").status_code == 200
    assert client.get("/api/v1/detectors").status_code == 200
    assert client.post("/api/v1/auth/logout").status_code == 200
