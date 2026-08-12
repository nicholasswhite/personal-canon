"""Project identity and gateway credential helpers.

The public project descriptor contains only ``project_id``.  The authoritative
root binding and the one-way gateway credential digest live in the control
database.
"""

from __future__ import annotations

import hashlib
import ntpath
import os
import posixpath
import re
import secrets
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

PathFlavor = Literal["windows", "posix"]

_PROJECT_ID_RE = re.compile(r"^prj_[A-Za-z0-9_-]{16,}$")
_TOKEN_PREFIX = "ncp_"


class ProjectError(ValueError):
    """Base error for invalid project identity operations."""


class ProjectNotFoundError(ProjectError):
    """Raised when a project identifier is not registered."""


class ProjectRevokedError(ProjectError):
    """Raised when an operation requires an active project."""


@dataclass(frozen=True, slots=True)
class Project:
    """Public, non-secret project registry record."""

    project_id: str
    canonical_root: str
    display_name: str | None
    purpose: str
    created_at: str
    revoked_at: str | None
    revision: int

    @property
    def active(self) -> bool:
        return self.revoked_at is None


@dataclass(frozen=True, slots=True)
class ProjectRegistration:
    """Registration result.

    ``gateway_token`` is populated only when a credential is newly generated.
    It is never recoverable from the database and is ``None`` when an existing
    root is registered again.
    """

    project: Project
    gateway_token: str | None
    created: bool


def normalize_project_root(
    root: str | os.PathLike[str],
    *,
    flavor: PathFlavor | None = None,
    must_exist: bool = True,
) -> str:
    """Return a deterministic canonical project-root key.

    Runtime calls resolve the real filesystem path.  ``flavor`` exists mainly
    for deterministic cross-platform tests and import tooling; an explicitly
    selected non-native flavor cannot be checked against the local filesystem.
    Windows keys normalize separators and case because both are
    case-insensitive identity details on supported Windows filesystems.
    """

    raw = os.fspath(root)
    if not isinstance(raw, str) or not raw.strip():
        raise ProjectError("project root must be a non-empty path")
    if "\x00" in raw:
        raise ProjectError("project root contains a NUL byte")

    native_flavor: PathFlavor = "windows" if os.name == "nt" else "posix"
    selected = flavor or native_flavor
    if selected not in ("windows", "posix"):
        raise ProjectError(f"unsupported path flavor: {selected!r}")

    if selected == native_flavor:
        path = Path(raw).expanduser()
        try:
            resolved = path.resolve(strict=must_exist)
        except OSError as exc:
            raise ProjectError(f"unable to resolve project root: {exc}") from exc
        if must_exist and not resolved.is_dir():
            raise ProjectError("project root must be an existing directory")
        normalized = os.path.normpath(str(resolved))
        if selected == "windows":
            normalized = ntpath.normpath(normalized.replace("/", "\\"))
            return normalized.casefold()
        return normalized

    if must_exist:
        raise ProjectError(
            "cannot verify an explicitly non-native path flavor; "
            "pass must_exist=False"
        )

    if selected == "windows":
        normalized = ntpath.normpath(raw.replace("/", "\\"))
        if not ntpath.isabs(normalized):
            raise ProjectError("Windows project root must be absolute")
        return normalized.casefold()

    # Pure POSIX normalization for deterministic testing on Windows.
    if not raw.startswith("/"):
        raise ProjectError("POSIX project root must be absolute")
    return posixpath.normpath(raw.replace("\\", "/"))


def new_project_id() -> str:
    """Generate an opaque project identifier."""

    return "prj_" + secrets.token_urlsafe(18)


def new_gateway_token() -> str:
    """Generate a high-entropy bearer token suitable for one-time display."""

    return _TOKEN_PREFIX + secrets.token_urlsafe(32)


def hash_gateway_token(token: str) -> str:
    """Return the non-reversible digest stored by the control plane."""

    if not isinstance(token, str) or not token.startswith(_TOKEN_PREFIX):
        raise ProjectError("malformed gateway token")
    return "sha256:" + hashlib.sha256(token.encode("utf-8")).hexdigest()


def project_from_row(row: sqlite3.Row) -> Project:
    """Map a project table row without exposing its credential digest."""

    return Project(
        project_id=row["project_id"],
        canonical_root=row["canonical_root"],
        display_name=row["display_name"],
        purpose=row["purpose"],
        created_at=row["created_at"],
        revoked_at=row["revoked_at"],
        revision=row["revision"],
    )


def validate_project_id(project_id: str) -> None:
    if not isinstance(project_id, str) or not _PROJECT_ID_RE.fullmatch(project_id):
        raise ProjectError("malformed project ID")


__all__ = [
    "PathFlavor",
    "Project",
    "ProjectError",
    "ProjectNotFoundError",
    "ProjectRegistration",
    "ProjectRevokedError",
    "hash_gateway_token",
    "new_gateway_token",
    "new_project_id",
    "normalize_project_root",
    "validate_project_id",
]
