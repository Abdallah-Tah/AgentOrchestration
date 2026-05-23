import base64
import hashlib
import hmac
import json
import time

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from src.api.middleware import AuthMiddleware


TEST_SECRET = "test-jwt-secret"


@pytest.fixture(autouse=True)
def jwt_env(monkeypatch):
    monkeypatch.setenv("JWT_SECRET", TEST_SECRET)
    monkeypatch.setenv("JWT_AUDIENCE", "agent-worker-api")


def encode_segment(payload):
    if not isinstance(payload, bytes):
        payload = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def jwt_token(claims, secret=TEST_SECRET, alg="HS256"):
    header = {"alg": alg, "typ": "JWT"}
    signing_input = f"{encode_segment(header)}.{encode_segment(claims)}"
    signature = hmac.new(
        secret.encode("utf-8"),
        signing_input.encode("ascii"),
        hashlib.sha256,
    ).digest()
    return f"{signing_input}.{encode_segment(signature)}"


def unsigned_jwt_token(claims):
    header = {"alg": "none", "typ": "JWT"}
    return f"{encode_segment(header)}.{encode_segment(claims)}."


def make_client():
    app = FastAPI()
    app.add_middleware(AuthMiddleware)

    @app.get("/api/v2/agents")
    async def protected_agents():
        return {"ok": True}

    @app.get("/api/v2/auth/token")
    async def token_route():
        return {"token": "issued"}

    return TestClient(app)


def auth_header(**claims):
    payload = {
        "aud": "agent-worker-api",
        "scope": "agent:worker",
        "exp": int(time.time()) + 300,
        "jti": "live-token",
    }
    payload.update(claims)
    return {"Authorization": f"Bearer {jwt_token(payload)}"}


def test_anonymous_request_is_denied():
    response = make_client().get("/api/v2/agents")

    assert response.status_code == 401
    assert response.text == "Unauthorized"


def test_malformed_bearer_token_is_denied():
    response = make_client().get(
        "/api/v2/agents",
        headers={"Authorization": "Bearer opaque-token"},
    )

    assert response.status_code == 401
    assert response.text == "malformed_token"


def test_unsigned_token_is_denied():
    payload = {
        "aud": "agent-worker-api",
        "scope": "agent:worker",
        "exp": int(time.time()) + 300,
    }

    response = make_client().get(
        "/api/v2/agents",
        headers={"Authorization": f"Bearer {unsigned_jwt_token(payload)}"},
    )

    assert response.status_code == 401
    assert response.text == "unsupported_algorithm"


def test_invalid_signature_is_denied():
    payload = {
        "aud": "agent-worker-api",
        "scope": "agent:worker",
        "exp": int(time.time()) + 300,
    }

    response = make_client().get(
        "/api/v2/agents",
        headers={
            "Authorization": (
                f"Bearer {jwt_token(payload, secret='wrong-secret')}"
            )
        },
    )

    assert response.status_code == 401
    assert response.text == "invalid_signature"


def test_missing_jwt_secret_is_denied(monkeypatch):
    monkeypatch.delenv("JWT_SECRET", raising=False)

    response = make_client().get("/api/v2/agents", headers=auth_header())

    assert response.status_code == 401
    assert response.text == "jwt_secret_missing"


def test_unsupported_algorithm_is_denied():
    response = make_client().get(
        "/api/v2/agents",
        headers={"Authorization": f"Bearer {jwt_token({}, alg='none')}"},
    )

    assert response.status_code == 401
    assert response.text == "unsupported_algorithm"


def test_wrong_audience_is_denied():
    response = make_client().get(
        "/api/v2/agents",
        headers=auth_header(aud="browser-client"),
    )

    assert response.status_code == 401
    assert response.text == "invalid_audience"


def test_missing_expiration_is_denied():
    payload = {
        "aud": "agent-worker-api",
        "scope": "agent:worker",
        "jti": "live-token",
    }

    response = make_client().get(
        "/api/v2/agents",
        headers={"Authorization": f"Bearer {jwt_token(payload)}"},
    )

    assert response.status_code == 401
    assert response.text == "missing_exp"


def test_expired_token_is_denied():
    response = make_client().get(
        "/api/v2/agents",
        headers=auth_header(exp=int(time.time()) - 1),
    )

    assert response.status_code == 401
    assert response.text == "expired_token"


def test_revoked_token_is_denied(monkeypatch):
    monkeypatch.setenv("REVOKED_JWT_IDS", "revoked-token")

    response = make_client().get(
        "/api/v2/agents",
        headers=auth_header(jti="revoked-token"),
    )

    assert response.status_code == 401
    assert response.text == "revoked_token"


def test_insufficient_scope_is_denied():
    response = make_client().get(
        "/api/v2/agents",
        headers=auth_header(scope="profile:read"),
    )

    assert response.status_code == 403
    assert response.text == "insufficient_scope"


def test_valid_agent_worker_token_is_allowed():
    response = make_client().get("/api/v2/agents", headers=auth_header())

    assert response.status_code == 200
    assert response.json() == {"ok": True}


def test_auth_token_route_still_bypasses_auth():
    response = make_client().get("/api/v2/auth/token")

    assert response.status_code == 200
    assert response.json() == {"token": "issued"}
