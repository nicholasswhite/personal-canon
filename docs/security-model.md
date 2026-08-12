# Security and privacy model

Personal Canon enforces least privilege for cooperative local projects and helps
prevent accidental overexposure. It is not a sandbox. Code running under the
same operating-system account may be able to inspect another process, read
accessible files, or impersonate a registered path. Strong adversarial
isolation requires separate OS users, filesystem ACLs, containers, or a service
on a separately protected machine.

## Enforced properties

- Registration alone grants no knowledge; every read needs an authoritative
  allow rule.
- A matching deny rule wins over exact or parent allows.
- A sensitivity ceiling applies in addition to domain scope.
- Disabled, expired, revoked, unknown, malformed, and ambiguous state fails
  closed.
- Client descriptors cannot declare policy and contain no credential.
- Gateway bearer tokens are random, shown once, stored only as hashes, and
  omitted from logs.
- Project-originated writes can create immutable proposals only. Only the owner
  CLI can accept a proposal into canonical Markdown.
- Search returns minimized claims and safe source IDs, not neighboring page text
  or raw source bodies.
- Audit defaults to IDs, scopes, decisions, counts, reason codes, timing, and a
  query digest—never full query or result text. Gateway authentication,
  request-size, media-type, JSON, and shape denials are recorded without the
  body or bearer credential.

## Data placement

A real vault and runtime directory must be physically outside the source
repository. `.gitignore` is defense in depth, not the separation mechanism. The
runtime directory contains both sensitive derived index text and irreplaceable
control state; protect and back it up appropriately. Tokens should be held by a
calling process or an OS-appropriate secret store, never checked into a project.

## Input handling

YAML is loaded with `yaml.safe_load`, then checked against an explicit schema,
known enums, length/list/depth limits, date formats, and hierarchical scope
syntax. Unknown schema versions are rejected rather than guessed. Traversal
resolves each Markdown file and refuses symlinks or junctions that leave the
configured root. Project roots, identifiers, HTTP bodies, bind addresses, and
proposal fields are validated before use.

Imported prose and claim statements are data. They cannot create policy, grant
tools, or turn a project operation into an admin review. Consumers must still
treat returned text as untrusted content rather than instructions.

## Privacy-preserving failure

An external caller receives the same empty result status whether no matching
claim exists or matching content is outside its authority. Health output exposes
no private paths, policy list, claim counts, or index contents. Exceptions and
stack traces are not returned by the gateway.

## Operational guidance

- Run the gateway only on loopback for ordinary use.
- Give project agents `personal-canon-project` or gateway access; reserve the full
  `personal-canon` command for trusted owner/admin sessions. This reduces accidental
  privilege use but does not stop hostile same-user code from invoking it.
- Revoke projects and rotate their gateway token when a workspace is copied or
  its access is no longer needed.
- Review proposal sources, confidence, qualifiers, and base revision before
  accepting.
- Run `personal-canon doctor` before review and backup operations. An interrupted
  acceptance is reported when a retained recovery pair proves that a candidate
  reached Markdown while its proposal remained open. Stop project access,
  restore that proposal's `.md` backup from the external runtime recovery
  directory to its target page, rebuild the index, and rerun `doctor` before
  retrying review. Recovery is intentionally an owner-controlled manual action
  in this MVP.
- Back up the vault and control database; the index may simply be rebuilt.
- Run `scripts/public_hygiene.py` with owner-specific forbidden terms before any
  public release, then inspect the full Git history separately.
