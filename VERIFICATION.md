# Verification record

Final local verification was performed on 2026-08-12 from the committed,
renamed tree. This record intentionally omits user-specific paths, credentials,
query bodies, and temporary project IDs. The current commit identifier is
derived at handoff time with Git and is not embedded in documentation.

## Verified environment

- Windows 11 (`10.0.26200`)
- CPython 3.12.10
- SQLite 3.49.1 with FTS5
- pip 26.2.1
- Git 2.54.0 for Windows

The portable dependency ranges are in `pyproject.toml`. The exact Windows and
CPython 3.12 verification constraints are in `requirements-dev.lock`.

## Fresh installation

The following PowerShell sequence was run from the repository. The verification
root was a new system-temporary directory outside the engine, vault examples,
and any project workspace.

```powershell
$VerifyRoot = Join-Path ([IO.Path]::GetTempPath()) "personal-canon-release-20260812"
Test-Path -LiteralPath $VerifyRoot
New-Item -ItemType Directory -Path $VerifyRoot | Out-Null
py -3.12 -m venv (Join-Path $VerifyRoot "venv")
$Python = Join-Path $VerifyRoot "venv\Scripts\python.exe"
& $Python -m pip install --upgrade pip
& $Python -m pip install -e ".[dev]" -c requirements-dev.lock
& $Python -m pip check
& $Python -m pip freeze --exclude-editable
```

Results:

- the preflight `Test-Path` result was `False`;
- the editable package and both console entry points installed successfully;
- all packages resolved to the versions in `requirements-dev.lock`;
- `pip check` reported `No broken requirements found`.

## Automated gates

```powershell
& $Python -m pytest -q
& $Python -m pytest --cov --cov-branch --cov-report=term -q
& $Python -m ruff check .
& $Python -m mypy src
```

Results:

- pytest: `131 passed, 2 skipped`;
- branch-aware coverage: `82%` across 3,372 statements;
- Ruff: `All checks passed`;
- mypy strict mode: `Success: no issues found in 26 source files`.

The two Windows skips are expected and explicit: one asserts POSIX mode-bit
behavior, and one needs directory-symlink privilege. The separate Windows
junction-escape test passed. An autouse fixture rejects non-loopback name
resolution and socket connections for every test; local gateway tests remain
enabled. Thus the application and test suite require no external network call.
Dependency installation and isolated package building may resolve packages from
the configured pip index.

## Clean-clone reproduction

After the rename commit, a second new temporary checkout and external virtual
environment ran this path-neutral PowerShell sequence:

```powershell
$CloneRoot = Join-Path ([IO.Path]::GetTempPath()) "personal-canon-clone-20260812"
$CloneVenv = Join-Path ([IO.Path]::GetTempPath()) "personal-canon-clone-venv-20260812"
git clone --no-local (Get-Location) $CloneRoot
py -3.12 -m venv $CloneVenv
$ClonePython = Join-Path $CloneVenv "Scripts\python.exe"
& $ClonePython -m pip install --upgrade pip
& $ClonePython -m pip install -e "$CloneRoot[dev]" `
  -c (Join-Path $CloneRoot "requirements-dev.lock")
& $ClonePython -m pip check
Push-Location $CloneRoot
& $ClonePython -m pytest -q
& $ClonePython -m ruff check .
& $ClonePython -m mypy src
& $ClonePython scripts/acceptance_demo.py
& $ClonePython scripts/public_hygiene.py
& $ClonePython -m build
& $ClonePython scripts/inspect_release.py dist
Pop-Location
```

The clone contained only committed files and began clean. Results reproduced
the primary run: `131 passed, 2 skipped`; Ruff and strict mypy passed; coverage
remained 82%; the Alpha/Beta acceptance scenario passed; public hygiene
inspected 69 files; and the 31-entry wheel and 70-entry source archive passed
inspection. No local handoff or private deployment state was available in the
clone.

## End-to-end acceptance

```powershell
& $Python scripts/acceptance_demo.py
```

The script used a system-temporary external vault, external runtime, and two
temporary registered project roots. It returned `status: passed` with all of
these checks true:

- Project Alpha retrieved one permitted communication claim with safe
  provenance and no whole-page content;
- an explicit `profile.health` deny overrode Alpha's parent `profile` allow;
- registered Project Beta, with no grants, was default-denied;
- both proposal submissions left the vault digest unchanged;
- rejecting the first proposal left every vault byte unchanged;
- accepting the second proposal changed only `projects/alpha.md`, advanced its
  revision, added reviewer identity/time, and made the claim searchable after
  the index rebuild;
- audit events covered two registrations, policy setup, four queries, two
  submissions, rejection, acceptance/index rebuild, and revocation without
  query text, proposal content, or token fields;
- revoking Alpha denied its subsequent query.

Observed minimized event counts were:

```text
index_rebuild=1
policy_change=1
project_registration=2
project_revocation=1
proposal_review=2
proposal_submission=2
query=4
```

The automated suite additionally proves malformed/duplicate/unsafe YAML
rejection; duplicate identifiers and dangling provenance rejection; Windows
path normalization; symlink/junction containment; default deny, hierarchical
allow, deny precedence, sensitivity ceilings, policy expiry/disable, and
revocation; stale-index fail-closed behavior; minimized result scopes; proposal
preauthorization and stale-write safety; append-only audit minimization;
transport-denial auditing; loopback-only gateway binding; and detection of an
interrupted cross-store proposal acceptance by `personal-canon doctor`.

## Commands and package artifacts

```powershell
& "$VerifyRoot\venv\Scripts\personal-canon.exe" --help
& "$VerifyRoot\venv\Scripts\personal-canon-project.exe" --help
& $Python -m build --outdir (Join-Path $VerifyRoot "dist-final") .
& $Python scripts/inspect_release.py (Join-Path $VerifyRoot "dist-final")
py -3.12 -m venv (Join-Path $VerifyRoot "wheel-venv")
$WheelPython = Join-Path $VerifyRoot "wheel-venv\Scripts\python.exe"
& $WheelPython -m pip install `
  (Join-Path $VerifyRoot "dist-final\personal_canon-0.1.0-py3-none-any.whl")
& $WheelPython -m pip check
```

Results:

- the owner CLI exposed setup, vault, index, registry/policy, directive, query,
  review, audit, doctor, and loopback gateway commands;
- the restricted project CLI exposed only query and proposal submission;
- `personal_canon-0.1.0.tar.gz` and
  `personal_canon-0.1.0-py3-none-any.whl` built successfully;
- archive inspection rejected unsafe paths by policy and confirmed that the
  31-entry wheel and 70-entry source archive contained no local handoff,
  runtime, vault, database, sidecar, token, secret, or path-traversal entry.
- a second runtime-only virtual environment installed the built wheel and its
  sole runtime dependency, passed `pip check`, and launched both entry points.

## Public-tree and Git hygiene

```powershell
& $Python scripts/public_hygiene.py
git diff --check
git check-ignore -v _handoff/HANDOFF.md `
  control.sqlite3 control.sqlite3-wal index.sqlite3-shm
git status --short --ignored
```

The hygiene scan passed with owner-specific forbidden terms supplied through
`PERSONAL_CANON_FORBIDDEN_TERMS` (the terms are intentionally not recorded here).
It inspected 69 committed public files. Git ignore checks matched the local
handoff, loose handoff artifacts, databases,
WAL/SHM sidecars, caches, and virtual environments. No generated runtime,
vault, credential, token, database, index, audit, build output, or handoff file
is tracked. Every tracked example is explicitly fictional.

GitHub Actions is configured for Ubuntu and Windows on Python 3.11 through 3.14 and
runs tests, Ruff, mypy, source hygiene, package build, and artifact inspection.
The remote workflow is checked separately after publication.

## Dependency review

The built wheel has one runtime dependency, PyYAML 6.0.3, whose installed
metadata declares the MIT license. Installed development dependencies declare
MIT, BSD, Apache-2.0, or MPL-2.0 licenses; MPL-2.0 appears only in development
tooling.

`pip-audit 2.10.1` reported no known vulnerabilities in the exact
`requirements-dev.lock` set. A separate audit of the upgraded runtime-only
wheel environment also reported no known dependency vulnerabilities; the local
unpublished `personal-canon` distribution itself was skipped because it is not
present in the package index.

## Security limitation verified, not eliminated

Personal Canon is a least-privilege gateway for cooperative local projects, not a
sandbox against hostile code running as the same OS user. Markdown, the index,
and control SQLite cannot commit in one cross-store transaction. Exceptions
are rolled back; a process/power interruption at the remaining boundary is
detected by `doctor` from the exact recovery backup and requires an owner-led
manual restore. See `docs/security-model.md` and `docs/threat-model.md`.
