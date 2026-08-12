"""Containment-aware traversal for untrusted vault directory trees."""

from __future__ import annotations

import os
import stat
from collections.abc import Iterator
from pathlib import Path

from personal_canon.errors import VaultPathError

SOURCE_FILENAMES = frozenset({"sources.yaml", "sources.yml"})


def canonical_vault_root(root: str | os.PathLike[str]) -> Path:
    """Resolve and validate a configured vault root."""

    candidate = Path(root).expanduser()
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise VaultPathError(f"vault root cannot be resolved: {candidate}") from exc
    if not resolved.is_dir():
        raise VaultPathError(f"vault root is not a directory: {resolved}")
    return resolved


def _is_within(root: Path, candidate: Path) -> bool:
    try:
        return os.path.commonpath(
            (os.path.normcase(str(root)), os.path.normcase(str(candidate)))
        ) == os.path.normcase(str(root))
    except ValueError:
        # Different Windows drives, or otherwise incomparable paths.
        return False


def resolve_vault_path(
    root: str | os.PathLike[str],
    candidate: str | os.PathLike[str],
    *,
    must_exist: bool = True,
) -> Path:
    """Resolve *candidate* and reject any result outside *root*.

    Relative candidates are interpreted under the configured root. Resolving
    the complete path also catches an escaping symlink or junction in an
    intermediate component.
    """

    resolved_root = canonical_vault_root(root)
    requested = Path(candidate).expanduser()
    if not requested.is_absolute():
        requested = resolved_root / requested
    try:
        resolved = requested.resolve(strict=must_exist)
    except (OSError, RuntimeError) as exc:
        raise VaultPathError(f"vault path cannot be resolved: {requested}") from exc
    if not _is_within(resolved_root, resolved):
        raise VaultPathError(
            f"vault path escapes configured root: {requested} -> {resolved}"
        )
    return resolved


def _is_reparse_point(path: Path) -> bool:
    """Return true for POSIX symlinks and Windows symlink/junction reparse points."""

    try:
        if path.is_symlink():
            return True
        is_junction = getattr(path, "is_junction", None)
        if is_junction is not None and is_junction():
            return True
        attributes = getattr(path.lstat(), "st_file_attributes", 0)
        return bool(attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))
    except OSError as exc:
        raise VaultPathError(f"cannot inspect vault path: {path}") from exc


def _validate_reparse_target(root: Path, path: Path) -> None:
    try:
        target = path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise VaultPathError(f"broken or unresolvable link in vault: {path}") from exc
    if not _is_within(root, target):
        raise VaultPathError(f"link escapes configured vault root: {path} -> {target}")


def iter_vault_files(root: str | os.PathLike[str]) -> Iterator[Path]:
    """Yield ordinary files below *root* without following reparse points.

    Safe in-root links are deliberately skipped so aliases cannot cause cycles
    or make one canonical page appear twice. An escaping link is an error even
    when its target does not happen to match an indexed filename.
    """

    resolved_root = canonical_vault_root(root)
    pending = [resolved_root]
    while pending:
        directory = pending.pop()
        try:
            entries = sorted(
                os.scandir(directory), key=lambda item: item.name.casefold(), reverse=True
            )
        except OSError as exc:
            raise VaultPathError(f"cannot enumerate vault directory: {directory}") from exc

        for entry in entries:
            path = Path(entry.path)
            if _is_reparse_point(path):
                _validate_reparse_target(resolved_root, path)
                continue
            try:
                if entry.is_dir(follow_symlinks=False):
                    pending.append(path)
                elif entry.is_file(follow_symlinks=False):
                    # Defend against a rename/reparse race before exposing it.
                    resolved = resolve_vault_path(resolved_root, path)
                    if _is_reparse_point(path):
                        _validate_reparse_target(resolved_root, path)
                        continue
                    yield resolved
            except OSError as exc:
                raise VaultPathError(f"cannot inspect vault entry: {path}") from exc


def iter_vault_pages(root: str | os.PathLike[str]) -> Iterator[Path]:
    """Yield canonical Markdown pages, including ordinary nested pages.

    A vault-level or directory-level ``README.md`` is descriptive collateral,
    not a canonical knowledge page, and is intentionally ignored.
    """

    for path in iter_vault_files(root):
        if path.suffix.casefold() == ".md" and path.name.casefold() != "readme.md":
            yield path


def iter_source_files(root: str | os.PathLike[str]) -> Iterator[Path]:
    """Yield source catalogs named ``sources.yaml`` or ``sources.yml``."""

    for path in iter_vault_files(root):
        if path.name.casefold() in SOURCE_FILENAMES:
            yield path


__all__ = [
    "SOURCE_FILENAMES",
    "canonical_vault_root",
    "iter_source_files",
    "iter_vault_files",
    "iter_vault_pages",
    "resolve_vault_path",
]
