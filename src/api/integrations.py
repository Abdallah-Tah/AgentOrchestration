"""Integration endpoint registration service."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Dict
from urllib.parse import urlparse
from uuid import uuid4


class UnsafeCallbackURLError(ValueError):
    """Raised when an integration callback URL is unsafe."""


@dataclass(frozen=True)
class IntegrationEndpoint:
    endpoint_id: str
    workspace_id: str
    name: str
    callback_url: str

    def public_dict(self) -> Dict[str, str]:
        return {
            "endpoint_id": self.endpoint_id,
            "workspace_id": self.workspace_id,
            "name": self.name,
            "callback_url": self.callback_url,
        }


class IntegrationEndpointService:
    """Registers endpoints after fail-closed callback validation."""

    def __init__(self) -> None:
        self._endpoints: Dict[str, IntegrationEndpoint] = {}

    def register_endpoint(
        self,
        *,
        workspace_id: str,
        name: str,
        callback_url: str,
    ) -> IntegrationEndpoint:
        safe_callback = validate_callback_url(callback_url)
        endpoint = IntegrationEndpoint(
            endpoint_id=str(uuid4()),
            workspace_id=workspace_id,
            name=name,
            callback_url=safe_callback,
        )
        self._endpoints[endpoint.endpoint_id] = endpoint
        return endpoint

    def count(self) -> int:
        return len(self._endpoints)


def validate_callback_url(callback_url: str) -> str:
    """Return a normalized callback URL, or raise before any state mutation."""
    if not isinstance(callback_url, str) or not callback_url.strip():
        raise UnsafeCallbackURLError(
            "callback_url must be a non-empty string"
        )

    parsed = urlparse(callback_url.strip())
    if parsed.scheme.lower() != "https":
        raise UnsafeCallbackURLError("callback_url must use https")
    if not parsed.hostname:
        raise UnsafeCallbackURLError("callback_url must include a hostname")
    if parsed.username or parsed.password:
        raise UnsafeCallbackURLError(
            "callback_url must not include credentials"
        )
    if parsed.fragment:
        raise UnsafeCallbackURLError(
            "callback_url must not include a fragment"
        )

    hostname = parsed.hostname.rstrip(".").lower()
    if hostname == "localhost" or hostname.endswith(".localhost"):
        raise UnsafeCallbackURLError("callback_url host is not allowed")

    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        return callback_url.strip()

    if (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    ):
        raise UnsafeCallbackURLError("callback_url IP address is not allowed")

    return callback_url.strip()
