"""Atomic mutations of canonical Markdown pages."""

from __future__ import annotations

import os
import stat
import tempfile
from contextlib import suppress
from dataclasses import replace
from pathlib import Path

import yaml

from personal_canon.errors import (
    DuplicateIdentifierError,
    StaleRevisionError,
    VaultError,
    VaultValidationError,
)
from personal_canon.models import Claim, VaultPage
from personal_canon.vault.parser import canonical_page_revision, parse_page
from personal_canon.vault.traversal import resolve_vault_path
from personal_canon.vault.validator import (
    DEFAULT_LIMITS,
    ValidationLimits,
    page_to_mapping,
    validate_page,
)


def render_page(
    page: VaultPage, *, limits: ValidationLimits = DEFAULT_LIMITS
) -> str:
    """Render canonical front matter followed by the page's Markdown body."""

    validate_page(page, limits=limits)
    yaml_text = yaml.safe_dump(
        page_to_mapping(page, include_defaults=False),
        allow_unicode=True,
        default_flow_style=False,
        sort_keys=False,
        width=1_000,
    )
    # ``body`` starts immediately after the closing delimiter's line ending,
    # so the separator newline is not part of it and is added explicitly.
    return f"---\n{yaml_text}---\n{page.body}"


def _atomic_replace(path: Path, content: bytes) -> None:
    """Flush a same-directory temporary file and atomically replace *path*."""

    try:
        original_mode = stat.S_IMODE(path.stat().st_mode)
    except OSError as exc:
        raise VaultError(f"{path}: cannot inspect canonical page before write") from exc

    descriptor = -1
    temporary: Path | None = None
    try:
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
        )
        temporary = Path(temporary_name)
        with os.fdopen(descriptor, "wb") as stream:
            descriptor = -1
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        with suppress(OSError):
            os.chmod(temporary, original_mode)
        # Windows ACLs are inherited from the directory; chmod support can be
        # partial. Failure here does not make the atomic replace unsafe.
        os.replace(temporary, path)
        temporary = None

        if os.name != "nt":
            # Persist the directory entry where the platform supports it.
            flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            directory_fd = os.open(path.parent, flags)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    except OSError as exc:
        raise VaultError(f"{path}: atomic page write failed") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if temporary is not None:
            with suppress(OSError):
                temporary.unlink(missing_ok=True)


def rewrite_page(
    path: str | os.PathLike[str],
    page: VaultPage,
    *,
    expected_revision: str | None = None,
    vault_root: str | os.PathLike[str] | None = None,
    limits: ValidationLimits = DEFAULT_LIMITS,
) -> VaultPage:
    """Atomically replace page front matter while preserving its Markdown body.

    ``expected_revision`` provides stale-proposal protection. The page is
    parsed and validated again immediately before the replacement.
    """

    requested = Path(path)
    if vault_root is None:
        try:
            resolved = requested.expanduser().resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise VaultError(f"{requested}: canonical page cannot be resolved") from exc
    else:
        resolved = resolve_vault_path(vault_root, requested)

    current = parse_page(resolved, vault_root=vault_root, limits=limits)
    if expected_revision is not None and current.revision != expected_revision:
        raise StaleRevisionError(expected_revision, current.revision, path=resolved)
    if page.page_id != current.page_id:
        raise VaultValidationError(
            "page_id is a stable canonical identity and cannot be changed by rewrite",
            path=resolved,
            field="page_id",
        )

    candidate = replace(page, body=current.body, path=resolved, revision="")
    validate_page(candidate, limits=limits)
    rendered = render_page(candidate, limits=limits)

    # Re-read just before replacement so ordinary concurrent/manual edits are
    # detected rather than silently overwritten.
    latest = parse_page(resolved, vault_root=vault_root, limits=limits)
    required_revision = expected_revision or current.revision
    if latest.revision != required_revision:
        raise StaleRevisionError(required_revision, latest.revision, path=resolved)

    _atomic_replace(resolved, rendered.encode("utf-8"))
    written = parse_page(resolved, vault_root=vault_root, limits=limits)
    expected_written_revision = canonical_page_revision(rendered)
    if written.revision != expected_written_revision:
        raise VaultError(f"{resolved}: page revision mismatch after atomic write")
    return written


def append_claim(
    path: str | os.PathLike[str],
    claim: Claim,
    *,
    expected_revision: str | None = None,
    vault_root: str | os.PathLike[str] | None = None,
    limits: ValidationLimits = DEFAULT_LIMITS,
) -> VaultPage:
    """Validate and atomically append one claim to a canonical page."""

    current = parse_page(path, vault_root=vault_root, limits=limits)
    if expected_revision is not None and current.revision != expected_revision:
        assert current.path is not None
        raise StaleRevisionError(expected_revision, current.revision, path=current.path)
    if any(existing.claim_id == claim.claim_id for existing in current.claims):
        raise DuplicateIdentifierError(
            "claim",
            claim.claim_id,
            first_path=current.path,
            second_path=current.path,
        )
    candidate = replace(current, claims=(*current.claims, claim), revision="")
    return rewrite_page(
        current.path or Path(path),
        candidate,
        expected_revision=expected_revision or current.revision,
        vault_root=vault_root,
        limits=limits,
    )


atomic_rewrite_page = rewrite_page
append_claim_atomic = append_claim


__all__ = [
    "append_claim",
    "append_claim_atomic",
    "atomic_rewrite_page",
    "render_page",
    "rewrite_page",
]
