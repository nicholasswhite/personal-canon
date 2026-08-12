"""Project exception hierarchy.

The vault modules deliberately expose small, typed exceptions so callers can
fail closed without inspecting PyYAML or operating-system exception strings.
"""

from __future__ import annotations

from pathlib import Path


class PersonalCanonError(Exception):
    """Base class for expected Personal Canon failures."""


class VaultError(PersonalCanonError):
    """Base class for vault parsing, validation, and mutation failures."""


class VaultPathError(VaultError):
    """A requested or discovered path is not safe for the configured vault."""


class VaultParseError(VaultError):
    """A vault file cannot be decoded or parsed safely."""

    def __init__(self, message: str, *, path: Path | None = None) -> None:
        self.path = path
        super().__init__(f"{path}: {message}" if path is not None else message)


class VaultValidationError(VaultError):
    """Parsed vault data does not conform to the supported schema."""

    def __init__(
        self,
        message: str,
        *,
        path: Path | None = None,
        field: str | None = None,
    ) -> None:
        self.path = path
        self.field = field
        location = str(path) if path is not None else "vault data"
        if field:
            location = f"{location} [{field}]"
        super().__init__(f"{location}: {message}")


class UnsupportedSchemaVersion(VaultValidationError):
    """A file uses a schema version this build must not interpret."""

    def __init__(
        self,
        version: object,
        *,
        path: Path | None = None,
        field: str = "schema_version",
    ) -> None:
        self.version = version
        super().__init__(
            f"unsupported schema version {version!r}", path=path, field=field
        )


class DuplicateIdentifierError(VaultValidationError):
    """An identifier is repeated within or across canonical vault files."""

    def __init__(
        self,
        kind: str,
        identifier: str,
        *,
        first_path: Path | None = None,
        second_path: Path | None = None,
    ) -> None:
        self.kind = kind
        self.identifier = identifier
        self.first_path = first_path
        self.second_path = second_path
        first = f" (first seen in {first_path})" if first_path is not None else ""
        super().__init__(
            f"duplicate {kind} {identifier!r}{first}",
            path=second_path,
            field=f"{kind}_id",
        )


class StaleRevisionError(VaultError):
    """A canonical page changed after a caller captured its revision."""

    def __init__(self, expected: str, actual: str, *, path: Path) -> None:
        self.expected = expected
        self.actual = actual
        self.path = path
        super().__init__(
            f"{path}: stale page revision (expected {expected}, found {actual})"
        )
