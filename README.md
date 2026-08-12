# Personal Canon

Personal Canon is a local-first personal-context gateway. Canonical knowledge stays
in owner-controlled Markdown while explicitly registered projects receive only
claim-level results allowed by an authoritative, server-side policy.

The MVP is designed around four separate locations:

1. this reusable engine repository;
2. an owner-selected Markdown vault outside the repository;
3. an external runtime directory containing policy, proposals, audit data, and
   a disposable SQLite FTS5 index;
4. a registered project containing only a generated directive and non-secret
   descriptor.

Projects cannot grant themselves access by editing their descriptor. Read and
proposal authority are separate, deny rules override allow rules, and accepted
proposals are the only project-originated path to canonical changes.

> [!IMPORTANT]
> Personal Canon reduces accidental disclosure between cooperative local projects.
> It does not isolate hostile software running with the same operating-system
> account and filesystem permissions. Strong isolation requires OS accounts,
> ACLs, containers, or a separate service boundary.

## Current status

This repository contains the first CLI-first MVP. The detailed quick start and
verified command transcript are maintained in `docs/project-integration.md` and
`VERIFICATION.md`.

Version 0.1 is a clean pre-release identity transition. Runtime databases and
gateway tokens from earlier development snapshots are unsupported; initialize
a new runtime and re-register projects.

## Development

Python 3.11 or newer is required.

```powershell
py -m venv .venv
.\.venv\Scripts\python -m pip install --upgrade pip
.\.venv\Scripts\python -m pip install -e ".[dev]"
.\.venv\Scripts\python -m pytest
.\.venv\Scripts\python -m ruff check .
.\.venv\Scripts\python -m mypy src
```

For the exact Windows/Python 3.12 toolchain used for release verification, add
`-c requirements-dev.lock` to the install command. The lock is a pip constraints
snapshot; `pyproject.toml` remains the portable, bounded dependency declaration
used across the CI matrix.

The test suite and core application make no external network calls. The only
runtime HTTP option is a loopback-only standard-library gateway.

`personal-canon` is the trusted owner/admin command. Generated project guidance uses
the restricted `personal-canon-project` command, which contains only query and
proposal submission. That split prevents accidental admin-tool use; it is not a
sandbox against hostile software running as the same OS user.

All public examples describe the invented lunar cartographer Rowan Vale and the
fictional Orbit Atlas project. Never place a real vault or runtime directory
inside this repository.

## License

[MIT](LICENSE)
