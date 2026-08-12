"""Suite-wide safety fixtures."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Iterator

import pytest


@pytest.fixture(autouse=True)
def block_external_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Allow local gateway tests while failing every external connection."""

    real_connect = socket.socket.connect
    real_getaddrinfo = socket.getaddrinfo

    def is_loopback(host: object) -> bool:
        if not isinstance(host, str):
            return False
        candidate = host.split("%", 1)[0]
        if candidate.casefold() == "localhost":
            return True
        try:
            return ipaddress.ip_address(candidate).is_loopback
        except ValueError:
            return False

    def guarded_connect(self: socket.socket, address: object) -> None:
        if self.family in {socket.AF_INET, socket.AF_INET6} and (
            not isinstance(address, tuple) or not address or not is_loopback(address[0])
        ):
            raise AssertionError("external network access is forbidden in tests")
        real_connect(self, address)  # type: ignore[arg-type]

    def guarded_getaddrinfo(
        host: bytes | str | None,
        port: bytes | str | int | None,
        family: int = 0,
        type: int = 0,
        proto: int = 0,
        flags: int = 0,
    ) -> list[tuple[int, int, int, str, tuple[object, ...]]]:
        if host is not None:
            text_host = host.decode("ascii") if isinstance(host, bytes) else host
            if not is_loopback(text_host):
                raise AssertionError("external name resolution is forbidden in tests")
        return real_getaddrinfo(host, port, family, type, proto, flags)  # type: ignore[return-value]

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket, "getaddrinfo", guarded_getaddrinfo)
    yield
