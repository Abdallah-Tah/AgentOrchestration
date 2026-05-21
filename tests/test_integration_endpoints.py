from fastapi.testclient import TestClient

from src.api import routes
from src.api.server import create_app
from src.api.integrations import IntegrationEndpointService


AUTH_HEADERS = {"Authorization": "Bearer test-token"}


def client_with_fresh_service():
    routes.integration_endpoints = IntegrationEndpointService()
    return TestClient(create_app()), routes.integration_endpoints


def test_authorized_registration_accepts_safe_https_callback():
    client, service = client_with_fresh_service()

    response = client.post(
        "/api/v2/integrations/endpoints",
        headers=AUTH_HEADERS,
        json={
            "workspace_id": "workspace-a",
            "name": "deploy-webhook",
            "callback_url": "https://hooks.example.com/agent/events",
        },
    )

    assert response.status_code == 201
    body = response.json()
    assert body["workspace_id"] == "workspace-a"
    assert body["name"] == "deploy-webhook"
    assert body["callback_url"] == "https://hooks.example.com/agent/events"
    assert body["endpoint_id"]
    assert service.count() == 1


def test_registration_requires_authorization_before_validation_or_mutation():
    client, service = client_with_fresh_service()

    response = client.post(
        "/api/v2/integrations/endpoints",
        json={
            "workspace_id": "workspace-a",
            "name": "deploy-webhook",
            "callback_url": "http://127.0.0.1/internal",
        },
    )

    assert response.status_code == 401
    assert response.text == "Unauthorized"
    assert service.count() == 0


def test_malformed_callback_url_fails_closed_before_mutation():
    client, service = client_with_fresh_service()

    response = client.post(
        "/api/v2/integrations/endpoints",
        headers=AUTH_HEADERS,
        json={
            "workspace_id": "workspace-a",
            "name": "deploy-webhook",
            "callback_url": "not-a-url",
        },
    )

    assert response.status_code == 422
    assert "https" in response.json()["detail"]
    assert service.count() == 0


def test_private_ip_callback_url_is_rejected_before_mutation():
    client, service = client_with_fresh_service()

    response = client.post(
        "/api/v2/integrations/endpoints",
        headers=AUTH_HEADERS,
        json={
            "workspace_id": "workspace-a",
            "name": "deploy-webhook",
            "callback_url": "https://10.0.0.5/internal",
        },
    )

    assert response.status_code == 422
    assert "IP address is not allowed" in response.json()["detail"]
    assert service.count() == 0


def test_localhost_and_credentialed_callbacks_are_rejected_without_mutation():
    client, service = client_with_fresh_service()

    for callback_url in (
        "https://localhost/internal",
        "https://token@example.com/callback",
    ):
        response = client.post(
            "/api/v2/integrations/endpoints",
            headers=AUTH_HEADERS,
            json={
                "workspace_id": "workspace-a",
                "name": "deploy-webhook",
                "callback_url": callback_url,
            },
        )

        assert response.status_code == 422

    assert service.count() == 0
