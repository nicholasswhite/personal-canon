"""Fail if the distributable tree contains common private/runtime artifacts.

Set PERSONAL_CANON_FORBIDDEN_TERMS to a semicolon-separated list of owner-specific
names, paths, or identifiers before a public release. Values are never printed.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BLOCKED_PARTS = {
    "_handoff",
    ".personal-canon-runtime",
    ".venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "private-vault",
    "runtime",
}
BLOCKED_SUFFIXES = {
    ".db",
    ".sqlite",
    ".sqlite3",
    ".token",
    ".secret",
    ".pem",
    ".key",
}
BLOCKED_DATABASE_SIDECARS = ("-wal", "-shm", "-journal")
TEXT_SUFFIXES = {
    ".css",
    ".html",
    ".ini",
    ".json",
    ".md",
    ".py",
    ".toml",
    ".txt",
    ".yaml",
    ".yml",
}
ABSOLUTE_PRIVATE_PATHS = (
    re.compile(r"[A-Za-z]:" + r"\\Users\\" + r"[^\\\s]+\\", re.IGNORECASE),
    re.compile("/" + r"home/[^/\s]+/"),
)
SECRET_ASSIGNMENT = re.compile(
    r"(?i)(?:api[_-]?key|access[_-]?token|bearer[_-]?token|client[_-]?secret)\s*[:=]\s*[\"']?[A-Za-z0-9_./+-]{16,}"
)


def candidate_files() -> list[Path]:
    command = ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"]
    output = subprocess.check_output(command, cwd=ROOT)
    return [ROOT / item.decode("utf-8") for item in output.split(b"\0") if item]


def blocked_path_reason(relative: Path) -> str | None:
    """Return a privacy reason for a path that must never be published."""

    folded_parts = tuple(part.casefold() for part in relative.parts)
    if any(part in BLOCKED_PARTS for part in folded_parts):
        return "blocked path"
    if any(
        part == ".personal-canon" and folded_parts[index + 1].startswith("credentials")
        for index, part in enumerate(folded_parts[:-1])
    ):
        return "generated bridge credential"
    if relative.suffix.casefold() in BLOCKED_SUFFIXES:
        return "runtime/secret suffix"
    if relative.name.casefold().endswith(BLOCKED_DATABASE_SIDECARS):
        return "database sidecar"
    return None


def main() -> int:
    failures: list[str] = []
    private_terms = [
        value.casefold()
        for value in os.environ.get("PERSONAL_CANON_FORBIDDEN_TERMS", "").split(";")
        if value.strip()
    ]
    for path in candidate_files():
        relative = path.relative_to(ROOT)
        blocked_reason = blocked_path_reason(relative)
        if blocked_reason is not None:
            failures.append(f"{blocked_reason}: {relative}")
            continue
        if not path.is_file() or path.suffix.casefold() not in TEXT_SUFFIXES:
            continue
        try:
            content = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            failures.append(f"non-UTF-8 public text file: {relative}")
            continue
        if any(pattern.search(content) for pattern in ABSOLUTE_PRIVATE_PATHS):
            failures.append(f"absolute private-looking path: {relative}")
        if SECRET_ASSIGNMENT.search(content):
            failures.append(f"secret-looking assignment: {relative}")
        folded = content.casefold()
        if any(term in folded for term in private_terms):
            failures.append(f"configured private term: {relative}")

    if failures:
        print("Public hygiene check failed:", file=sys.stderr)
        for failure in sorted(set(failures)):
            print(f"- {failure}", file=sys.stderr)
        return 1
    print(f"Public hygiene check passed ({len(candidate_files())} files inspected).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
