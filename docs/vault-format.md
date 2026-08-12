# Vault format, schema version 1

The vault is an ordinary directory of UTF-8 Markdown pages plus one
`sources.yaml`. Markdown remains canonical and can be edited without Personal Canon.
Every indexed `.md` page starts with strict YAML front matter delimited by
`---` lines.

```yaml
schema_version: 1
page_id: profile.communication-style
title: Communication Style
classification: general
tags: [collaboration]
aliases: [feedback preferences]
claims:
  - claim_id: clm_example_001
    statement: A fictional person prefers evidence before recommendations.
    kind: explicit_preference
    confidence: confirmed
    status: current
    sensitivity: general
    valid_from: 2026-01-10
    valid_to: null
    first_observed_at: 2026-01-10T10:00:00Z
    last_confirmed_at: 2026-01-10T10:00:00Z
    sources: [src_example_001]
    qualifiers: []
    supersedes: []
    contradicted_by: []
---

# Communication Style

Optional human-oriented narrative follows the front matter.
```

Required page fields are `schema_version`, `page_id`, `title`,
`classification`, and `claims`. Supported classifications/sensitivities, from
least to most restrictive, are `general`, `contextual`, `sensitive`, `sealed`,
and `prohibited`.

Each claim requires `claim_id`, `statement`, `kind`, `confidence`, `status`,
`sensitivity`, and at least one source ID. Supported kinds are:

- `explicit_fact`
- `explicit_preference`
- `historical_fact`
- `current_state`
- `inference`
- `tentative_observation`
- `nonliteral_or_humor`
- `correction`

Confidence is one of `low`, `medium`, `high`, or `confirmed`. Status is one of
`current`, `historical`, `superseded`, `disputed`, `retracted`, or `candidate`.
Candidate status belongs in proposals and is not returned as canonical current
knowledge.

Page IDs and optional claim `scope_tags` use lower-case hierarchical segments,
for example `projects.orbit-atlas`. A claim may narrow but cannot escape its
page domain. Effective sensitivity is never lower than the page classification.

## Sources

`sources.yaml` contains metadata, not raw transcripts:

```yaml
schema_version: 1
sources:
  - source_id: src_example_001
    source_type: owner_entry
    observed_at: 2026-01-10T10:00:00Z
    location: local://fictional/owner-entry/001
    content_digest: sha256:fictional-example
    retention: owner_controlled
    notes: Fictional public example.
```

Query results normally expose only source IDs. A source body is never inferred
from `location` or returned through the MVP gateway.

## Revisions and validation

A page revision is `sha256:` plus a digest of normalized UTF-8 content. Proposal
submission captures that revision and acceptance refuses a stale value.
Validation rejects duplicate page, claim, and source IDs; dangling sources;
unknown fields or enums; malformed dates and scopes; excessive metadata; unsafe
YAML object tags; and files resolving outside the vault.

See `examples/fictional-vault/` for a complete synthetic vault covering facts,
preferences, history, inference, correction, supersession, and sensitivity.
