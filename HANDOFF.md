# Personal Canon repository handoff

Updated 2026-08-12 from the renamed source tree. The current branch and commit
identifier are deliberately not hard-coded; derive them with `git branch
--show-current`, `git log -1 --oneline`, and `git status --short --branch`.

## Current state

Thread A, the end-to-end MVP, is complete at package version `0.1.0`. The public
repository contains only engine code, strict schemas and tests, synthetic
examples, documentation, CI, and release tooling. The original local handoff
and its three loose artifacts remain excluded through `.git/info/exclude` and
the build configuration; they are neither source inputs nor release content.

Final local gates are recorded in `VERIFICATION.md`: 131 tests passed with two
platform-appropriate skips, strict mypy and Ruff passed, branch-aware coverage
was 82%, the fictional Alpha/Beta acceptance scenario passed, and both renamed
release archives passed privacy/runtime-path inspection. A separate fresh clone
and fresh external Python 3.12 environment reproduced the complete gates
without the local handoff or any private deployment state.

## Implemented architecture

- Canonical UTF-8 Markdown/YAML vault with strict duplicate-key, schema, enum,
  size/depth, identifier, revision, provenance, and path-containment checks.
- Rebuildable SQLite FTS5 index with one row per claim, canonical vault digest,
  source/page sensitivity floors, SQL-side allow/deny filtering, deny
  precedence, deterministic limits, effective result scopes, and stale-index
  fail-closed checks.
- External SQLite control plane for canonical project roots, hashed one-time
  bearer tokens, immutable policy revisions, default-deny read/proposal rules,
  proposals/reviews, and fixed-schema append-only minimized audit events.
- Service boundary that alone composes identity, policy, search, proposals,
  canonical writes, index refresh, rollback, recovery backups, and auditing.
- Trusted owner/admin `personal-canon` CLI plus restricted `personal-canon-project` CLI
  for query and proposal submission only.
- Generated `PERSONAL_CANON.md` and non-secret client descriptor; neither is trusted
  as policy or contains a credential.
- Optional standard-library HTTP gateway with strict JSON and size limits,
  bearer authentication, generic errors, transport-denial auditing, no admin
  endpoints, and loopback-only binding unless explicitly overridden for unsafe
  development.
- Windows-first path tests including case/separator normalization and junction
  containment, with portable CI on Windows and Ubuntu.

## Start here next time

1. Run `git status --short --branch` and `git log -1 --oneline`.
2. Read `README.md`, `VERIFICATION.md`, `docs/architecture.md`, and
   `docs/security-model.md`.
3. Recreate the pinned verification environment using
   `requirements-dev.lock`, then run pytest, Ruff, mypy, the acceptance demo,
   source hygiene, build, and artifact inspection exactly as recorded.
4. Keep every real vault and runtime physically outside this checkout. Never
   copy a token into a descriptor, directive, command transcript, or Git.
5. Run `personal-canon doctor` before proposal review and backup operations.

## Known boundary and recovery

An accepted proposal crosses canonical Markdown, a disposable SQLite index,
and canonical control SQLite. They cannot share one atomic transaction.
Ordinary failures restore the exact pre-write page and rebuild or remove the
index. A process/power interruption after the page/index update but before the
review transaction can leave a candidate canonical while its proposal remains
open. `personal-canon doctor` detects that evidence without returning paths or claim
text. The MVP requires the owner to stop access, restore the proposal's exact
`.md` backup from the external runtime recovery directory, rebuild the index,
and rerun `doctor` before retrying. Automatic journal reconciliation is
deferred.

## Deliberately deferred

- hostile same-user isolation, separate admin authentication, and remote or
  multi-user deployment;
- automatic interrupted-acceptance recovery and multi-file conflict merging;
- encrypted storage, managed secrets, signed/tamper-evident audit export, and
  encrypted backup/sync;
- embeddings, cloud services, MCP adapters, importers, autonomous extraction,
  voice/avatar features, GUI, and incremental indexing;
- sealed one-time interactive grants.

The owner approved the Personal Canon name and public GitHub publication at
`https://github.com/nicholasswhite/personal-canon`, under the intentionally
public account identity recorded in package metadata. Package registries, tags,
and GitHub Releases remain outside this authorization. Derive the live remote
and workflow state with `git remote -v` and `gh run list` rather than relying on
this point-in-time handoff.

Version 0.1 is a clean pre-release identity transition. Earlier development
runtime databases and gateway tokens are intentionally unsupported; initialize
a new runtime and re-register projects.
