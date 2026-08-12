"""Generate a non-authoritative, commit-safe project bridge."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from personal_canon.paths import canonical_path
from personal_canon.util import atomic_write_text


@dataclass(frozen=True, slots=True)
class DirectiveResult:
    directive_path: Path
    descriptor_path: Path


def generate_directive(
    *,
    project_id: str,
    project_root: str | Path,
    purpose: str,
    allow_scopes: tuple[str, ...],
    deny_scopes: tuple[str, ...],
    proposal_scopes: tuple[str, ...],
    endpoint: str = "http://127.0.0.1:8765",
) -> DirectiveResult:
    """Write guidance and a descriptor; neither contains credentials or authority."""

    root = canonical_path(project_root, must_exist=True)
    if not root.is_dir():
        raise ValueError("Project root must be a directory")
    directive_path = root / "PERSONAL_CANON.md"
    descriptor_path = root / ".personal-canon" / "project.toml"
    allowed = _bullets(allow_scopes, "No read scopes are currently granted.")
    denied = _bullets(deny_scopes, "No explicit deny scopes are currently listed.")
    proposals = _bullets(proposal_scopes, "No proposal scopes are currently granted.")
    directive = f"""# Personal Canon Knowledge Directive

## Project

- Project ID: `{project_id}`
- Purpose: {purpose}

Personal Canon access is optional and task-specific. Retrieve personal context only
when it materially affects the current task.

## Descriptive policy summary

Read scopes:

{allowed}

Explicit deny scopes:

{denied}

Proposal scopes:

{proposals}

This summary is not authoritative. Personal Canon enforces policy from its external
control directory. Editing this file or `.personal-canon/project.toml` cannot grant
or expand access.

## Query behavior

Ask narrow questions. Preserve every result's kind, confidence, temporal status,
qualifiers, and provenance. An empty response does not prove that a claim does
not exist. Do not seek the private vault path or bypass the gateway.

Example:

```powershell
personal-canon-project query --project-root . --scope profile.communication-style `
  "What feedback style is relevant?"
```

## Proposed updates

Do not edit canonical knowledge. Submit a proposal within a granted proposal
scope. A proposal remains a candidate until the owner reviews it, and rejection
must leave the vault unchanged.

## Local security limit

Personal Canon enforces least privilege among cooperative projects. It does not
isolate hostile software running as the same operating-system user.
"""
    descriptor = (
        "schema_version = 1\n"
        f'project_id = "{_toml_escape(project_id)}"\n'
        f'endpoint = "{_toml_escape(endpoint)}"\n'
        "\n# Non-secret and non-authoritative. Never add a token or policy here.\n"
    )
    atomic_write_text(directive_path, directive)
    atomic_write_text(descriptor_path, descriptor)
    return DirectiveResult(directive_path, descriptor_path)


def _bullets(values: tuple[str, ...], empty: str) -> str:
    if not values:
        return empty
    return "\n".join(f"- `{value}`" for value in sorted(values))


def _toml_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')
