"""Path normalization and physical-boundary checks."""

from __future__ import annotations

import os
from pathlib import Path


class PathBoundaryError(ValueError):
    """A configured path violates a required storage boundary."""


def canonical_path(path: str | Path, *, must_exist: bool = False) -> Path:
    candidate = Path(path).expanduser()
    if must_exist and not candidate.exists():
        raise PathBoundaryError(f"Path does not exist: {candidate}")
    return candidate.resolve(strict=must_exist)


def path_identity(path: str | Path, *, must_exist: bool = True) -> str:
    """Return a comparison key that follows Windows case semantics."""

    resolved = canonical_path(path, must_exist=must_exist)
    return os.path.normcase(os.path.normpath(str(resolved)))


def is_within(path: str | Path, root: str | Path) -> bool:
    candidate = canonical_path(path)
    boundary = canonical_path(root)
    try:
        candidate.relative_to(boundary)
    except ValueError:
        return False
    return True


def require_separate(path: str | Path, forbidden_root: str | Path, *, label: str) -> Path:
    resolved = canonical_path(path)
    forbidden = canonical_path(forbidden_root)
    if is_within(resolved, forbidden) or is_within(forbidden, resolved):
        raise PathBoundaryError(f"{label} must be outside the engine repository")
    return resolved


def discover_engine_root(start: str | Path | None = None) -> Path | None:
    """Find a source checkout root; installed wheels intentionally return None."""

    candidate = canonical_path(start or Path(__file__))
    if candidate.is_file():
        candidate = candidate.parent
    for parent in (candidate, *candidate.parents):
        if (parent / "pyproject.toml").is_file() and (parent / "src" / "personal_canon").is_dir():
            return parent
    return None
