from __future__ import annotations

import http.client
import json
import threading
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

import pytest

from personal_canon.gateway import (
    MAX_REQUEST_BYTES,
    GatewayServer,
    create_gateway_server,
    validate_bind_host,
)


@dataclass(frozen=True)
class QueryFixture:
    status: str
    results: tuple[dict[str, object], ...]


class FakeService:
    def __init__(self) -> None:
        self.query_calls: list[dict[str, object]] = []
        self.proposal_calls: list[dict[str, object]] = []
        self.denial_audits: list[dict[str, object]] = []

    def query_by_token(
        self,
        token: str,
        question: str,
        *,
        scope: str | None = None,
        max_results: int | None = None,
    ) -> object:
        self.query_calls.append(
            {
                "token": token,
                "question": question,
                "scope": scope,
                "max_results": max_results,
            }
        )
        return QueryFixture(
            status="ok",
            results=(
                {
                    "claim_id": "clm_demo_001",
                    "statement": "A fictional communication preference.",
                },
            ),
        )

    def submit_proposal_by_token(
        self,
        token: str,
        *,
        operation: str,
        page_id: str,
        base_revision: str,
        candidate: Mapping[str, object],
        basis: str,
        confidence: str,
        source_refs: Sequence[str],
    ) -> object:
        self.proposal_calls.append(
            {
                "token": token,
                "operation": operation,
                "page_id": page_id,
                "base_revision": base_revision,
                "candidate": candidate,
                "basis": basis,
                "confidence": confidence,
                "source_refs": tuple(source_refs),
            }
        )
        return {"status": "pending_review", "proposal_id": "prop_demo_001"}

    def audit_transport_denial(
        self,
        *,
        operation: str,
        reason_code: str,
        token: str | None = None,
    ) -> None:
        self.denial_audits.append(
            {"operation": operation, "reason_code": reason_code, "token": token}
        )


class ExplodingService(FakeService):
    def query_by_token(
        self,
        token: str,
        question: str,
        *,
        scope: str | None = None,
        max_results: int | None = None,
    ) -> object:
        del token, question, scope, max_results
        raise RuntimeError(r"C:\PrivateVault\owner.md secret-token-value")


class PathReturningService(FakeService):
    def query_by_token(
        self,
        token: str,
        question: str,
        *,
        scope: str | None = None,
        max_results: int | None = None,
    ) -> object:
        del token, question, scope, max_results
        return Path(r"C:\PrivateVault\owner.md")


@pytest.fixture
def gateway() -> Iterator[tuple[FakeService, str, int]]:
    service = FakeService()
    server = create_gateway_server(service, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield service, str(host), int(port)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def request(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    headers: Mapping[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    connection = http.client.HTTPConnection(host, port, timeout=5)
    try:
        connection.request(method, path, body=body, headers=dict(headers or {}))
        response = connection.getresponse()
        response_body = response.read()
        response_headers = {
            key.casefold(): value for key, value in response.headers.items()
        }
        return response.status, response_headers, response_body
    finally:
        connection.close()


def json_request(
    host: str,
    port: int,
    path: str,
    body: object,
    *,
    token: str | None = "pcn_test_token",
    content_type: str = "application/json",
) -> tuple[int, dict[str, str], object, bytes]:
    headers = {"Content-Type": content_type}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    status, response_headers, raw = request(
        host,
        port,
        "POST",
        path,
        body=json.dumps(body, separators=(",", ":")).encode(),
        headers=headers,
    )
    return status, response_headers, json.loads(raw), raw


def test_health_and_capabilities_are_path_free_and_non_admin(
    gateway: tuple[FakeService, str, int],
) -> None:
    service, host, port = gateway
    status, headers, raw = request(host, port, "GET", "/health")
    assert status == 200
    assert json.loads(raw) == {"status": "ok"}
    assert headers["cache-control"] == "no-store"

    status, _, raw = request(host, port, "GET", "/v1/capabilities")
    capabilities = json.loads(raw)
    assert status == 200
    assert capabilities["local_only"] is True
    assert capabilities["admin_operations"] is False
    assert capabilities["maximum_request_bytes"] == MAX_REQUEST_BYTES
    assert b"path" not in raw.lower()
    assert service.query_calls == []


def test_query_requires_bearer_and_passes_strict_fields(
    gateway: tuple[FakeService, str, int],
) -> None:
    service, host, port = gateway
    body = {
        "question": "What fictional communication style is preferred?",
        "scope": "profile.communication-style",
        "max_results": 3,
    }
    status, headers, payload, _ = json_request(host, port, "/v1/query", body)
    assert status == 200
    assert payload == {
        "status": "ok",
        "results": [
            {
                "claim_id": "clm_demo_001",
                "statement": "A fictional communication preference.",
            }
        ],
    }
    assert headers["content-type"] == "application/json; charset=utf-8"
    assert service.query_calls == [
        {
            "token": "pcn_test_token",
            "question": body["question"],
            "scope": body["scope"],
            "max_results": 3,
        }
    ]

    status, headers, payload, _ = json_request(
        host, port, "/v1/query", body, token=None
    )
    assert status == 401
    assert headers["www-authenticate"] == 'Bearer realm="personal-canon"'
    assert payload == {
        "error": {
            "code": "authentication_required",
            "message": "Authentication is required.",
        }
    }
    assert len(service.query_calls) == 1
    assert service.denial_audits == [
        {
            "operation": "query",
            "reason_code": "authentication_required",
            "token": None,
        }
    ]


def test_proposal_endpoint_passes_only_candidate_workflow_fields(
    gateway: tuple[FakeService, str, int],
) -> None:
    service, host, port = gateway
    body = {
        "operation": "add_claim",
        "page_id": "projects.alpha",
        "base_revision": "sha256:fictional",
        "candidate": {
            "statement": "A fictional offline preference.",
            "sensitivity": "contextual",
        },
        "basis": "A fictional project discussion.",
        "confidence": "medium",
        "source_refs": ["src_demo_001"],
    }
    status, _, payload, _ = json_request(host, port, "/v1/proposals", body)

    assert status == 200
    assert payload == {"status": "pending_review", "proposal_id": "prop_demo_001"}
    assert service.proposal_calls == [
        {
            "token": "pcn_test_token",
            **body,
            "source_refs": ("src_demo_001",),
        }
    ]


@pytest.mark.parametrize(
    ("raw", "expected_code"),
    [
        (b"[]", "invalid_request"),
        (b'{"question":"one","question":"two"}', "invalid_json"),
        (b'{"question":NaN}', "invalid_json"),
        (b'{"question":', "invalid_json"),
        (b'{"question":"ok","unexpected":true}', "invalid_request"),
    ],
)
def test_json_and_request_shapes_are_strict(
    gateway: tuple[FakeService, str, int], raw: bytes, expected_code: str
) -> None:
    service, host, port = gateway
    status, _, response = request(
        host,
        port,
        "POST",
        "/v1/query",
        body=raw,
        headers={
            "Authorization": "Bearer pcn_test_token",
            "Content-Type": "application/json",
        },
    )
    assert status == 400
    assert json.loads(response)["error"]["code"] == expected_code
    assert service.query_calls == []
    assert service.denial_audits == [
        {
            "operation": "query",
            "reason_code": expected_code,
            "token": "pcn_test_token",
        }
    ]


def test_content_type_and_request_size_are_enforced(
    gateway: tuple[FakeService, str, int],
) -> None:
    service, host, port = gateway
    status, _, payload, _ = json_request(
        host,
        port,
        "/v1/query",
        {"question": "fictional"},
        content_type="text/plain",
    )
    assert status == 415
    assert isinstance(payload, dict)
    media_error = payload.get("error")
    assert isinstance(media_error, dict)
    assert media_error.get("code") == "unsupported_media_type"

    status, _, response = request(
        host,
        port,
        "POST",
        "/v1/query",
        body=b" " * (MAX_REQUEST_BYTES + 1),
        headers={
            "Authorization": "Bearer pcn_test_token",
            "Content-Type": "application/json",
        },
    )
    assert status == 413
    assert json.loads(response)["error"]["code"] == "payload_too_large"
    assert service.query_calls == []


@pytest.mark.parametrize("service", [ExplodingService(), PathReturningService()])
def test_service_failures_never_expose_exception_text_or_private_paths(
    service: FakeService,
) -> None:
    server = GatewayServer(service, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        status, _, _, raw = json_request(
            str(host), int(port), "/v1/query", {"question": "fictional"}
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    assert status == 500
    lowered = raw.lower()
    assert b"internal_error" in lowered
    assert b"privatevault" not in lowered
    assert b"secret-token-value" not in lowered
    assert b"traceback" not in lowered


def test_admin_and_unknown_endpoints_are_not_exposed(
    gateway: tuple[FakeService, str, int],
) -> None:
    service, host, port = gateway
    status, _, raw = request(host, port, "GET", "/v1/admin/policies")
    assert status == 404
    assert json.loads(raw)["error"]["code"] == "not_found"

    status, _, payload, _ = json_request(
        host, port, "/v1/admin/proposals/accept", {"proposal_id": "prop_demo"}
    )
    assert status == 404
    assert isinstance(payload, dict)
    endpoint_error = payload.get("error")
    assert isinstance(endpoint_error, dict)
    assert endpoint_error.get("code") == "not_found"
    assert service.proposal_calls == []

    status, _, raw = request(host, port, "DELETE", "/v1/query")
    assert status == 405
    assert json.loads(raw)["error"]["code"] == "method_not_allowed"
    assert b"<html" not in raw.lower()


@pytest.mark.parametrize(
    "host",
    ["0.0.0.0", "::", "192.0.2.10", "example.invalid", ""],
)
def test_non_loopback_bind_is_rejected(host: str) -> None:
    with pytest.raises(ValueError, match=r"loopback|non-empty"):
        validate_bind_host(host)


def test_loopback_bind_and_explicit_unsafe_override() -> None:
    assert validate_bind_host("127.0.0.1") == "127.0.0.1"
    assert validate_bind_host("::1") == "::1"
    assert validate_bind_host("localhost") == "localhost"
    assert (
        validate_bind_host("0.0.0.0", unsafe_development=True) == "0.0.0.0"
    )
