# Threat model

## Assets and boundaries

Protected assets include claims, classifications, provenance, the existence of
denied knowledge, the vault location, policy, gateway credentials, proposals,
review decisions, and audit history. The owner CLI and Personal Canon runtime are
trusted. Registered projects are partially trusted. Client input, imported
content, paths, front matter, and HTTP requests are untrusted.

## Threats and controls

| Threat | MVP control | Residual risk |
|---|---|---|
| Project edits its descriptor to add access | Descriptor is ignored for authorization; policy is external | Same-user code may directly inspect the runtime without OS isolation |
| Missing or ambiguous grant | Default deny and strict schema validation | Owner can still grant an overly broad parent scope |
| Allow and deny both match | Deny is applied in deterministic scope evaluation and SQL filtering | Policy design errors remain possible and are auditable |
| Search snippet crosses into denied content | One FTS row per claim; filtered SQL candidates; no page narrative returned | The external index itself contains sensitive derived text and must be protected |
| Denial reveals claim existence | Generic no-authorized-results response | Timing may still vary on a local machine |
| Project silently changes identity knowledge | Project API can only create immutable proposals | Owner may accept a low-quality proposal without careful review |
| Manual edit races with acceptance | Base revision checked immediately before atomic replacement | Concurrent manual writes outside Personal Canon have platform-dependent race windows |
| Process or power loss interrupts cross-store acceptance | Exact pre-write backup, transactional review/audit, fail-closed stale index, and `doctor` recovery detection | Markdown, index, and control SQLite cannot share one atomic transaction; recovery is manual in the MVP |
| Malicious YAML constructs objects | `safe_load`, explicit types/enums/limits, unknown version rejection | PyYAML remains a dependency that needs maintenance |
| Symlink or junction escapes vault | Resolve each candidate and verify containment; reject link escapes | Host filesystem behavior and privileges vary |
| Prompt injection in a claim | Content is returned as data and cannot change policy or admin authority | A consuming agent may still follow malicious prose unless it treats results as untrusted |
| Token leaks through logs | Hash at rest; never audit token or request header | Caller shell/process handling can still leak a token |
| Gateway exposed to a network | Loopback default; non-loopback refused without explicit unsafe override | Loopback is reachable by other same-user/local processes |
| Cooperative project accidentally invokes admin workflow | Generated guidance uses restricted `personal-canon-project`; gateway has no admin endpoints | Same-user code can still invoke the owner `personal-canon` executable directly |
| Audit leaks sensitive questions | Digest, IDs, scopes, count, and reason only | Scope names and access patterns are still sensitive metadata |
| Git captures a real vault/runtime | Physical separation, ignore rules, hygiene scanner, release checklist | Git history needs explicit owner-specific review before publication |

## Out of scope for the MVP

- hostile-code isolation within one OS account;
- encrypted storage or secret-manager integration;
- remote/multi-user authentication and authorization;
- denial timing equalization;
- signed audit chains or tamper-evident external logging;
- automatic conflict merging;
- automatic recovery of an interrupted cross-store proposal acceptance;
- sealed one-time interactive grants.

These limitations are intentional and must not be obscured by the generated
directive or product documentation.
