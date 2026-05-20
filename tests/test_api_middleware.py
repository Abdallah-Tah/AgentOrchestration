from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.api.middleware import AuthMiddleware
from src.api.server import create_app


def test_cors_preflight_reaches_cors_without_auth():
    client = TestClient(create_app())

    response = client.options(
        "/api/v2/agents",
        headers={
            "Origin": "https://example.com",
            "Access-Control-Request-Method": "GET",
        },
    )

    assert response.status_code == 200
    assert (
        response.headers["access-control-allow-origin"]
        == "https://example.com"
    )
    assert response.headers["access-control-allow-methods"]


def test_real_options_request_still_requires_auth():
    client = TestClient(create_app())

    response = client.options(
        "/api/v2/agents",
        headers={"Origin": "https://example.com"},
    )

    assert response.status_code == 401
    assert response.text == "Unauthorized"


def test_authenticated_request_clears_auth_state_after_success():
    app = FastAPI()
    seen_states = []

    @app.get("/api/v2/protected")
    async def protected():
        return {"ok": True}

    app.add_middleware(AuthMiddleware)

    @app.middleware("http")
    async def capture_state_after_auth(request, call_next):
        response = await call_next(request)
        seen_states.append(dict(request.state._state))
        return response

    client = TestClient(app)

    response = client.get(
        "/api/v2/protected",
        headers={"Authorization": "Bearer test-token"},
    )

    assert response.status_code == 200
    assert seen_states == [{}]


def test_authenticated_request_clears_auth_state_after_exception():
    app = FastAPI()
    captured_states = []

    @app.get("/api/v2/fails")
    async def fails():
        raise RuntimeError("boom")

    app.add_middleware(AuthMiddleware)

    @app.middleware("http")
    async def capture_state_after_auth(request, call_next):
        try:
            return await call_next(request)
        finally:
            captured_states.append(dict(request.state._state))

    client = TestClient(app, raise_server_exceptions=False)

    response = client.get(
        "/api/v2/fails",
        headers={"Authorization": "Bearer test-token"},
    )

    assert response.status_code == 500
    assert captured_states == [{}]
