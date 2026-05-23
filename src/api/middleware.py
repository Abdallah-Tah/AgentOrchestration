"""API middleware components."""

import base64
import binascii
import hashlib
import hmac
import json
import logging
import os
import time
from typing import Any, Callable, Optional, Tuple, Union
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

logger = logging.getLogger(__name__)


class AuthMiddleware(BaseHTTPMiddleware):
    _AUTH_STATE_KEYS = ("authenticated", "auth_token", "jwt_claims")

    async def dispatch(
        self, request: Request, call_next: Callable
    ) -> Response:
        try:
            if self._requires_auth(request):
                token = request.headers.get("Authorization", "")
                if not token.startswith("Bearer "):
                    return Response(status_code=401, content="Unauthorized")

                claims, error = self._validate_bearer_token(token[7:])
                if error:
                    status_code = 403 if error == "insufficient_scope" else 401
                    return Response(status_code=status_code, content=error)

                request.state.authenticated = True
                request.state.auth_token = token
                request.state.jwt_claims = claims

            return await call_next(request)
        finally:
            self._clear_auth_state(request)

    def _requires_auth(self, request: Request) -> bool:
        if (
            not request.url.path.startswith("/api/v2")
            or request.url.path == "/api/v2/auth/token"
        ):
            return False
        return not self._is_cors_preflight(request)

    def _is_cors_preflight(self, request: Request) -> bool:
        return (
            request.method == "OPTIONS"
            and "origin" in request.headers
            and "access-control-request-method" in request.headers
        )

    def _validate_bearer_token(
        self,
        token: str,
    ) -> Tuple[dict[str, Any], Optional[str]]:
        decoded = self._decode_and_verify_jwt(token)
        if isinstance(decoded, str):
            return {}, decoded
        claims = decoded

        expected_algorithm = os.getenv("JWT_ALGORITHM", "HS256")
        if claims.pop("_jwt_alg", None) != expected_algorithm:
            return {}, "unsupported_algorithm"

        if not os.getenv("JWT_SECRET"):
            return {}, "jwt_secret_missing"

        expected_audience = os.getenv("JWT_AUDIENCE", "agent-worker-api")
        if not self._claim_contains(claims.get("aud"), expected_audience):
            return {}, "invalid_audience"

        if claims.get("exp") is None:
            return {}, "missing_exp"
        if not self._time_claim_is_valid(
            claims.get("exp"), past_allowed=False
        ):
            return {}, "expired_token"
        if not self._time_claim_is_valid(
            claims.get("nbf"), future_allowed=False
        ):
            return {}, "token_not_yet_valid"
        if not self._time_claim_is_valid(
            claims.get("iat"), future_allowed=False
        ):
            return {}, "future_issued_token"

        revoked_ids = {
            token_id.strip()
            for token_id in os.getenv("REVOKED_JWT_IDS", "").split(",")
            if token_id.strip()
        }
        if claims.get("jti") in revoked_ids:
            return {}, "revoked_token"

        if not self._has_scope(claims):
            return {}, "insufficient_scope"

        return claims, None

    def _decode_and_verify_jwt(
        self, token: str
    ) -> Union[dict[str, Any], str]:
        parts = token.split(".")
        if len(parts) != 3:
            return "malformed_token"
        try:
            header = self._decode_json_segment(parts[0])
            claims = self._decode_json_segment(parts[1])
        except (ValueError, json.JSONDecodeError, binascii.Error):
            return "malformed_token"

        if not isinstance(header, dict) or not isinstance(claims, dict):
            return "malformed_token"

        algorithm = header.get("alg")
        expected_algorithm = os.getenv("JWT_ALGORITHM", "HS256")
        if algorithm != expected_algorithm:
            return "unsupported_algorithm"

        if expected_algorithm != "HS256":
            return "unsupported_algorithm"

        secret = os.getenv("JWT_SECRET")
        if not secret:
            return "jwt_secret_missing"

        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        expected_signature = hmac.new(
            secret.encode("utf-8"),
            signing_input,
            hashlib.sha256,
        ).digest()
        try:
            submitted_signature = self._decode_base64_segment(parts[2])
        except (ValueError, binascii.Error):
            return "malformed_token"
        if not hmac.compare_digest(submitted_signature, expected_signature):
            return "invalid_signature"

        claims["_jwt_alg"] = algorithm
        return claims

    def _decode_json_segment(self, segment: str) -> Any:
        return json.loads(
            self._decode_base64_segment(segment).decode("utf-8")
        )

    def _decode_base64_segment(self, segment: str) -> bytes:
        padded = segment + "=" * (-len(segment) % 4)
        return base64.urlsafe_b64decode(padded.encode("ascii"))

    def _time_claim_is_valid(
        self,
        value: Any,
        past_allowed: bool = True,
        future_allowed: bool = True,
    ) -> bool:
        if value is None:
            return True
        try:
            timestamp = float(value)
        except (TypeError, ValueError):
            return False
        now = time.time()
        if not past_allowed and timestamp <= now:
            return False
        if not future_allowed and timestamp > now:
            return False
        return True

    def _claim_contains(self, claim: Any, expected: str) -> bool:
        if isinstance(claim, str):
            return claim == expected
        if isinstance(claim, list):
            return expected in claim
        return False

    def _has_scope(self, claims: dict[str, Any]) -> bool:
        raw_scopes = claims.get("scope", claims.get("scp", ""))
        if isinstance(raw_scopes, str):
            scopes = set(raw_scopes.split())
        elif isinstance(raw_scopes, list):
            scopes = {str(scope) for scope in raw_scopes}
        else:
            scopes = set()
        return "agent:worker" in scopes or "agent:admin" in scopes

    def _clear_auth_state(self, request: Request) -> None:
        state = getattr(request.state, "_state", {})
        for key in self._AUTH_STATE_KEYS:
            state.pop(key, None)


class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, max_requests: int = 100, window: int = 60):
        super().__init__(app)
        self.max_requests = max_requests
        self.window = window
        self._requests = {}

    async def dispatch(
        self,
        request: Request,
        call_next: Callable,
    ) -> Response:
        client_ip = request.client.host if request.client else "unknown"
        now = time.time()

        if client_ip not in self._requests:
            self._requests[client_ip] = []

        self._requests[client_ip] = [
            t
            for t in self._requests[client_ip]
            if now - t < self.window
        ]

        if len(self._requests[client_ip]) >= self.max_requests:
            return Response(status_code=429, content="Too many requests")

        self._requests[client_ip].append(now)
        return await call_next(request)


class LoggingMiddleware(BaseHTTPMiddleware):
    async def dispatch(
        self,
        request: Request,
        call_next: Callable,
    ) -> Response:
        start = time.time()
        response = await call_next(request)
        duration = time.time() - start
        logger.info(
            "%s %s %s %.3fs",
            request.method,
            request.url.path,
            response.status_code,
            duration,
        )
        return response

# 2019-03-01T18:35:19 update

# 2019-04-03T13:22:05 update

# 2019-04-30T17:18:49 update

# 2019-08-20T09:29:03 update

# 2019-08-30T15:52:06 update

# 2019-11-23T16:58:42 update

# 2020-02-18T10:04:07 update

# 2020-04-21T17:35:30 update

# 2020-05-22T11:10:34 update

# 2020-07-02T12:31:26 update

# 2020-07-05T13:52:59 update

# 2020-08-21T20:36:45 update

# 2021-01-19T09:17:15 update

# 2021-01-29T11:34:24 update

# 2021-02-04T15:21:21 update

# 2021-04-19T19:23:15 update

# 2021-05-20T16:50:15 update

# 2021-06-22T19:23:44 update

# 2021-09-09T13:44:55 update

# 2021-09-16T09:30:20 update

# 2021-10-14T20:42:33 update

# 2021-12-28T16:39:14 update

# 2022-01-26T19:07:27 update

# 2022-01-28T08:03:41 update

# 2022-03-23T12:17:02 update

# 2022-04-06T12:12:27 update

# 2022-04-21T14:53:01 update

# 2022-06-30T08:37:32 update

# 2022-07-06T10:44:45 update

# 2022-11-02T11:12:47 update

# 2022-11-15T20:54:21 update

# 2022-11-23T14:13:34 update

# 2023-01-26T10:03:44 update

# 2023-02-09T17:08:10 update

# 2023-02-16T10:04:00 update

# 2023-03-14T11:52:03 update

# 2023-04-10T12:42:07 update

# 2023-04-26T10:43:39 update

# 2023-06-27T08:18:07 update

# 2023-08-30T15:30:40 update

# 2023-08-30T14:10:05 update

# 2023-10-09T18:32:46 update

# 2023-11-21T20:35:55 update

# 2024-03-07T19:17:39 update

# 2024-04-01T18:06:19 update

# 2024-07-18T15:37:34 update

# 2024-07-25T09:21:53 update

# 2024-08-12T14:24:22 update

# 2024-11-18T08:50:54 update

# 2025-04-08T12:43:05 update

# 2025-06-03T08:10:47 update

# 2025-06-12T08:37:52 update

# 2025-06-17T08:36:56 update

# 2025-07-02T18:09:42 update

# 2025-07-22T12:39:21 update

# 2025-10-13T12:13:46 update

# 2025-12-05T09:44:22 update

# 2025-12-22T18:34:47 update

# 2026-01-26T15:36:23 update

# 2026-02-13T12:36:40 update

# 2026-02-26T11:07:15 update

# 2026-03-19T11:00:17 update

# 2026-03-27T12:58:53 update

# 2026-05-12T17:19:36 update
