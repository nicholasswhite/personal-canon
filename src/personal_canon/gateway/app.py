"""Small, loopback-only HTTP adapter for the Personal Canon service layer."""

from __future__ import annotations

import ipaddress
import json
import socket
from collections.abc import Mapping, Sequence
from contextlib import suppress
from dataclasses import asdict, is_dataclass
from datetime import date, datetime
from enum import Enum
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Protocol, cast
from urllib.parse import urlsplit

MAX_REQUEST_BYTES = 64 * 1024
_QUERY_FIELDS = frozenset(("question", "scope", "max_results"))
_PROPOSAL_FIELDS = frozenset(
    (
        "operation",
        "page_id",
        "base_revision",
        "candidate",
        "basis",
        "confidence",
        "source_refs",
    )
)
_PROPOSAL_REQUIRED_FIELDS = _PROPOSAL_FIELDS - {"base_revision"}
_PROPOSAL_OPERATIONS = frozenset(
    ("add_claim", "amend_claim", "change_status", "add_qualifier")
)
_CONFIDENCES = frozenset(("low", "medium", "high", "confirmed"))


class GatewayService(Protocol):
    """Service surface exposed through the unprivileged project gateway."""

    def query_by_token(
        self,
        token: str,
        question: str,
        *,
        scope: str | None = None,
        max_results: int | None = None,
    ) -> object: ...

    def submit_proposal_by_token(
        self,
        token: str,
        *,
        operation: str,
        page_id: str,
        base_revision: str | None,
        candidate: Mapping[str, object],
        basis: str,
        confidence: str,
        source_refs: Sequence[str],
    ) -> object: ...

    def audit_transport_denial(
        self,
        *,
        operation: str,
        reason_code: str,
        token: str | None = None,
    ) -> None: ...


class _RequestError(Exception):
    def __init__(self, status: HTTPStatus, code: str) -> None:
        self.status = status
        self.code = code
        super().__init__(code)


def validate_bind_host(host: str, *, unsafe_development: bool = False) -> str:
    """Reject public/wildcard binds unless explicitly enabled for development."""

    if not isinstance(host, str) or not host.strip():
        raise ValueError("gateway bind host must be non-empty")
    candidate = host.strip()
    if unsafe_development:
        return candidate

    unwrapped = (
        candidate[1:-1]
        if candidate.startswith("[") and candidate.endswith("]")
        else candidate
    )
    if unwrapped.casefold() == "localhost":
        # Resolve once to reject an unexpectedly modified hosts/DNS entry.  The
        # actual bind performs the operating system's normal resolution again.
        try:
            addresses = socket.getaddrinfo(
                unwrapped, None, type=socket.SOCK_STREAM, flags=socket.AI_ADDRCONFIG
            )
        except OSError as exc:
            raise ValueError("gateway bind host could not be resolved") from exc
        if not addresses or any(
            not ipaddress.ip_address(address[4][0]).is_loopback for address in addresses
        ):
            raise ValueError("gateway must bind to a loopback address")
        return unwrapped

    try:
        address = ipaddress.ip_address(unwrapped.split("%", 1)[0])
    except ValueError as exc:
        raise ValueError("gateway must bind to a loopback IP address") from exc
    if not address.is_loopback:
        raise ValueError("gateway must bind to a loopback address")
    return unwrapped


class GatewayServer(ThreadingHTTPServer):
    """Threaded HTTP server containing only the project-facing service."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        service: GatewayService,
        *,
        host: str = "127.0.0.1",
        port: int = 8765,
        unsafe_development: bool = False,
    ) -> None:
        if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
            raise ValueError("gateway port must be between 0 and 65535")
        bind_host = validate_bind_host(
            host, unsafe_development=unsafe_development
        )
        if ":" in bind_host:
            self.address_family = socket.AF_INET6
        self.service = service
        super().__init__((bind_host, port), _GatewayHandler)


def create_gateway_server(
    service: GatewayService,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    unsafe_development: bool = False,
) -> GatewayServer:
    """Construct a validated gateway server without starting its loop."""

    return GatewayServer(
        service,
        host=host,
        port=port,
        unsafe_development=unsafe_development,
    )


def _strict_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_json_constant(_value: str) -> object:
    raise ValueError("non-finite JSON number")


def _json_compatible(value: object) -> object:
    """Convert service result models without accepting filesystem paths."""

    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, Enum):
        return _json_compatible(value.value)
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if is_dataclass(value) and not isinstance(value, type):
        return _json_compatible(asdict(value))
    if isinstance(value, Mapping):
        converted: dict[str, object] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("response object keys must be strings")
            converted[key] = _json_compatible(item)
        return converted
    if isinstance(value, (list, tuple)):
        return [_json_compatible(item) for item in value]
    raise TypeError("service returned a non-JSON response")


def _required_text(
    body: Mapping[str, object], field: str, *, maximum: int
) -> str:
    value = body.get(field)
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise _RequestError(HTTPStatus.BAD_REQUEST, "invalid_request")
    return value


class _GatewayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "PersonalCanonGateway/1"
    sys_version = ""

    @property
    def gateway(self) -> GatewayServer:
        return cast(GatewayServer, self.server)

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(15.0)

    def log_message(self, _format: str, *args: object) -> None:
        # The embedded gateway is quiet by default.  In particular, bearer
        # tokens and exception strings never enter the default HTTP log.
        return

    def log_error(self, _format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        path = urlsplit(self.path)
        if path.query or path.fragment:
            self._error(HTTPStatus.NOT_FOUND, "not_found")
            return
        if path.path == "/health":
            self._write_json(HTTPStatus.OK, {"status": "ok"})
            return
        if path.path == "/v1/capabilities":
            self._write_json(
                HTTPStatus.OK,
                {
                    "schema_version": 1,
                    "transport": "loopback_http",
                    "local_only": True,
                    "maximum_request_bytes": MAX_REQUEST_BYTES,
                    "endpoints": ["query", "proposals"],
                    "admin_operations": False,
                },
            )
            return
        self._error(HTTPStatus.NOT_FOUND, "not_found")

    def do_POST(self) -> None:
        path = urlsplit(self.path)
        if path.query or path.fragment or path.path not in (
            "/v1/query",
            "/v1/proposals",
        ):
            self._error(HTTPStatus.NOT_FOUND, "not_found")
            return
        operation = "query" if path.path == "/v1/query" else "proposal"
        token: str | None = None
        try:
            token = self._bearer_token()
            body = self._read_json_object()
            if path.path == "/v1/query":
                result = self._query(token, body)
            else:
                result = self._proposal(token, body)
            self._write_json(HTTPStatus.OK, result)
        except _RequestError as exc:
            with suppress(Exception):
                self.gateway.service.audit_transport_denial(
                    operation=operation,
                    reason_code=exc.code,
                    token=token,
                )
            self._error(exc.status, exc.code)
        except PermissionError:
            self._error(HTTPStatus.FORBIDDEN, "access_denied")
        except ValueError:
            self._error(HTTPStatus.BAD_REQUEST, "invalid_request")
        except Exception:
            # Never serialize exception text: it can contain vault paths,
            # protected content, credentials, or a stack trace.
            self._error(HTTPStatus.INTERNAL_SERVER_ERROR, "internal_error")

    def do_DELETE(self) -> None:
        self._method_not_allowed()

    def do_PATCH(self) -> None:
        self._method_not_allowed()

    def do_PUT(self) -> None:
        self._method_not_allowed()

    def do_OPTIONS(self) -> None:
        self._method_not_allowed()

    def _method_not_allowed(self) -> None:
        self._error(HTTPStatus.METHOD_NOT_ALLOWED, "method_not_allowed")

    def _bearer_token(self) -> str:
        values = self.headers.get_all("Authorization", failobj=[])
        if len(values) != 1:
            raise _RequestError(HTTPStatus.UNAUTHORIZED, "authentication_required")
        authorization = values[0]
        scheme, separator, token = authorization.partition(" ")
        if (
            scheme.casefold() != "bearer"
            or not separator
            or not token
            or token != token.strip()
            or any(character.isspace() for character in token)
            or len(token) > 4096
        ):
            raise _RequestError(HTTPStatus.UNAUTHORIZED, "authentication_required")
        return token

    def _read_json_object(self) -> dict[str, object]:
        transfer_encoding = self.headers.get("Transfer-Encoding")
        if transfer_encoding is not None:
            self.close_connection = True
            raise _RequestError(HTTPStatus.BAD_REQUEST, "invalid_request")

        content_types = self.headers.get_all("Content-Type", failobj=[])
        if len(content_types) != 1:
            raise _RequestError(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type"
            )
        media_type = content_types[0].split(";", 1)[0].strip().casefold()
        if media_type != "application/json":
            raise _RequestError(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type"
            )

        lengths = self.headers.get_all("Content-Length", failobj=[])
        if len(lengths) != 1:
            self.close_connection = True
            raise _RequestError(HTTPStatus.LENGTH_REQUIRED, "length_required")
        try:
            length = int(lengths[0], 10)
        except ValueError as exc:
            self.close_connection = True
            raise _RequestError(HTTPStatus.BAD_REQUEST, "invalid_request") from exc
        if length < 0:
            self.close_connection = True
            raise _RequestError(HTTPStatus.BAD_REQUEST, "invalid_request")
        if length > MAX_REQUEST_BYTES:
            self.close_connection = True
            raise _RequestError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "payload_too_large")
        raw = self.rfile.read(length)
        if len(raw) != length:
            self.close_connection = True
            raise _RequestError(HTTPStatus.BAD_REQUEST, "invalid_request")
        try:
            decoded = raw.decode("utf-8")
            value = json.loads(
                decoded,
                object_pairs_hook=_strict_object,
                parse_constant=_reject_json_constant,
            )
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise _RequestError(HTTPStatus.BAD_REQUEST, "invalid_json") from exc
        if not isinstance(value, dict):
            raise _RequestError(HTTPStatus.BAD_REQUEST, "invalid_request")
        return cast(dict[str, object], value)

    def _query(self, token: str, body: Mapping[str, object]) -> object:
        if set(body) - _QUERY_FIELDS:
            raise _RequestError(HTTPStatus.BAD_REQUEST, "invalid_request")
        question = _required_text(body, "question", maximum=8192)
        scope_value = body.get("scope")
        if scope_value is not None and (
            not isinstance(scope_value, str)
            or not scope_value.strip()
            or len(scope_value) > 300
        ):
            raise _RequestError(HTTPStatus.BAD_REQUEST, "invalid_request")
        maximum = body.get("max_results")
        if maximum is not None and (
            not isinstance(maximum, int)
            or isinstance(maximum, bool)
            or not 1 <= maximum <= 100
        ):
            raise _RequestError(HTTPStatus.BAD_REQUEST, "invalid_request")
        return self.gateway.service.query_by_token(
            token,
            question,
            scope=scope_value,
            max_results=maximum,
        )

    def _proposal(self, token: str, body: Mapping[str, object]) -> object:
        fields = set(body)
        if fields - _PROPOSAL_FIELDS or not _PROPOSAL_REQUIRED_FIELDS.issubset(fields):
            raise _RequestError(HTTPStatus.BAD_REQUEST, "invalid_request")
        operation = _required_text(body, "operation", maximum=40)
        if operation not in _PROPOSAL_OPERATIONS:
            raise _RequestError(HTTPStatus.BAD_REQUEST, "invalid_request")
        page_id = _required_text(body, "page_id", maximum=300)
        raw_revision = body.get("base_revision")
        if raw_revision is not None and (
            not isinstance(raw_revision, str)
            or not raw_revision.strip()
            or len(raw_revision) > 300
        ):
            raise _RequestError(HTTPStatus.BAD_REQUEST, "invalid_request")
        base_revision = raw_revision
        basis = _required_text(body, "basis", maximum=8192)
        confidence = _required_text(body, "confidence", maximum=20)
        if confidence not in _CONFIDENCES:
            raise _RequestError(HTTPStatus.BAD_REQUEST, "invalid_request")
        candidate = body.get("candidate")
        if not isinstance(candidate, dict):
            raise _RequestError(HTTPStatus.BAD_REQUEST, "invalid_request")
        source_refs = body.get("source_refs")
        if (
            not isinstance(source_refs, list)
            or len(source_refs) > 128
            or any(
                not isinstance(source, str)
                or not source
                or len(source) > 300
                for source in source_refs
            )
        ):
            raise _RequestError(HTTPStatus.BAD_REQUEST, "invalid_request")
        return self.gateway.service.submit_proposal_by_token(
            token,
            operation=operation,
            page_id=page_id,
            base_revision=base_revision,
            candidate=cast(dict[str, object], candidate),
            basis=basis,
            confidence=confidence,
            source_refs=cast(list[str], source_refs),
        )

    def _write_json(self, status: HTTPStatus, payload: object) -> None:
        try:
            compatible = _json_compatible(payload)
            encoded = json.dumps(
                compatible,
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            ).encode("utf-8")
        except (TypeError, ValueError):
            if status == HTTPStatus.INTERNAL_SERVER_ERROR:
                encoded = b'{"error":{"code":"internal_error","message":"Request failed."}}'
            else:
                self._error(HTTPStatus.INTERNAL_SERVER_ERROR, "internal_error")
                return
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(encoded)

    def _error(self, status: HTTPStatus, code: str) -> None:
        messages = {
            "authentication_required": "Authentication is required.",
            "unsupported_media_type": "Content-Type must be application/json.",
            "length_required": "Content-Length is required.",
            "payload_too_large": "Request body is too large.",
            "method_not_allowed": "Method not allowed.",
            "not_found": "Endpoint not found.",
            "access_denied": "Request was not authorized.",
            "internal_error": "Request failed.",
            "invalid_json": "Request body must be valid JSON.",
            "invalid_request": "Request was not accepted.",
        }
        if status == HTTPStatus.UNAUTHORIZED:
            # send_response and headers are handled manually so the bearer
            # challenge remains present on all authentication failures.
            payload = {"error": {"code": code, "message": messages[code]}}
            compatible = _json_compatible(payload)
            encoded = json.dumps(compatible, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("WWW-Authenticate", 'Bearer realm="personal-canon"')
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(encoded)
            return
        self._write_json(
            status,
            {"error": {"code": code, "message": messages.get(code, "Request failed.")}},
        )


__all__ = [
    "MAX_REQUEST_BYTES",
    "GatewayServer",
    "GatewayService",
    "create_gateway_server",
    "validate_bind_host",
]
