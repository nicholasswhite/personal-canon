# Architecture

Personal Canon deliberately separates public engine code, canonical knowledge,
control state, and consuming projects.

```text
registered project
    |  narrow question / candidate proposal
    v
CLI or 127.0.0.1 gateway
    |  resolve identity and load authoritative policy
    v
control.sqlite3                 index.sqlite3
projects, rules, proposals      disposable FTS5 claims
audit events                    policy fields beside text
    |                                |
    +------------ service -----------+
                     |
              validated Markdown vault
              (external and canonical)
```

The vault and runtime directory must both be outside the source checkout and
must not be nested inside one another. The project bridge contains only a
generated `PERSONAL_CANON.md` and `.personal-canon/project.toml`; neither contains a
credential or authoritative rule.

## Canonical and derived state

Canonical owner knowledge is Markdown with validated YAML front matter.
`sources.yaml` holds safe source metadata. Accepted changes are written by
creating a same-directory temporary file, flushing it, and atomically replacing
the destination.

The control database is canonical control-plane state: registrations, hashed
gateway credentials, policy rules, proposals, review decisions, and append-only
audit events. It must be backed up separately from the vault.

The FTS5 database is derived and disposable. A full rebuild validates the vault,
constructs a replacement database, and atomically swaps it into place. Search
filters scope, sensitivity, and claim status in SQL as part of candidate
selection; it does not first fetch unrestricted snippets into application
memory.

## Read flow

1. Resolve an existing, enabled project by canonical root or gateway token.
2. Load the enabled, unexpired policy from the external control database.
3. Validate the optional requested scope and result bound.
4. Refuse when no allow covers the request or a deny covers it.
5. Query FTS5 using only allowed scopes, with deny rules and sensitivity applied
   to the SQL query.
6. Return individual claims with kind, confidence, status, qualifiers, only the
   claim scopes matched by an effective allow, and safe source IDs—never a
   whole page or source body by default.
7. Append a minimized audit event. Query text is represented only by a digest.

No match and no authorization share the same public `no_authorized_results`
shape. Internal audit reason codes remain content-free.

## Proposal flow

Projects receive proposal authority separately from read authority. Submission
validates the target scope and claim, captures the page's normalized SHA-256
revision, and stores an immutable candidate without touching Markdown. Owner
review rejects stale base revisions. Acceptance promotes the candidate through
an atomic page update and rebuilds the derived index; rejection changes only
control-plane status. Both paths are audited.

Markdown, the derived index, and control SQLite cannot participate in one
cross-store transaction. Before acceptance, Personal Canon retains an exact page
backup in the external runtime. Ordinary exceptions roll back the page and
rebuild or remove the index. If process or power loss occurs after the page
replacement but before the review transaction, `personal-canon doctor` detects the
open proposal whose candidate reached canonical Markdown and directs the owner
to manual recovery; the MVP does not silently reconcile that state.

## Interfaces

The owner/admin `personal-canon` CLI is authoritative for setup, policy, review, and
diagnostics. A separate `personal-canon-project` command exposes only query and
proposal submission, providing an accidental-misuse boundary for cooperative
project agents. The standard-library HTTP gateway exposes the same restricted
project operations plus health and capabilities. It binds to `127.0.0.1` by
default and refuses a non-loopback bind unless an explicit unsafe-development
flag is supplied. There are no HTTP policy or review endpoints.

This interface split is not authentication against arbitrary code running as
the same OS user: such code can still invoke the owner CLI or access readable
local files. Use OS accounts, ACLs, or containers for that stronger boundary.

## Versioning and concurrency

Vault, configuration, control schema, index schema, descriptors, and HTTP
payloads all start at schema version 1. SQLite mutations use transactions and
busy timeouts. Atomic file replacement prevents readers from observing partial
canonical or index writes. The MVP does not coordinate simultaneous manual
Markdown editing beyond proposal base-revision checks.
