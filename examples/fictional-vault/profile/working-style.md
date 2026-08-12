---
schema_version: 1
page_id: profile.working-style
title: Fictional Working Style
classification: contextual
tags:
  - uncertainty
  - correction
  - fictional
claims:
  - claim_id: clm_demo_inference_001
    statement: Rowan may prefer reviewing star charts in the afternoon.
    kind: inference
    confidence: medium
    status: current
    sensitivity: contextual
    valid_from: 2026-02-04
    valid_to: null
    first_observed_at: 2026-02-04T15:45:00Z
    last_confirmed_at: null
    sources:
      - src_demo_observation_001
    qualifiers:
      - This is a limited observation and has not been owner-confirmed.
    supersedes: []
    contradicted_by: []
  - claim_id: clm_demo_old_schedule_001
    statement: Rowan always reviews star charts before dawn.
    kind: tentative_observation
    confidence: low
    status: superseded
    sensitivity: contextual
    valid_from: 2026-02-03
    valid_to: 2026-02-04
    first_observed_at: 2026-02-03T09:15:00Z
    last_confirmed_at: null
    sources:
      - src_demo_project_001
    qualifiers:
      - Superseded after the observation was found to be too broad.
    supersedes: []
    contradicted_by:
      - clm_demo_correction_001
  - claim_id: clm_demo_correction_001
    statement: The earlier claim that Rowan always reviews charts before dawn was overly broad.
    kind: correction
    confidence: confirmed
    status: current
    sensitivity: contextual
    valid_from: 2026-02-04
    valid_to: null
    first_observed_at: 2026-02-04T15:45:00Z
    last_confirmed_at: 2026-02-04T15:45:00Z
    sources:
      - src_demo_owner_001
    qualifiers: []
    supersedes:
      - clm_demo_old_schedule_001
    contradicted_by: []
---

# Fictional Working Style

These claims demonstrate uncertainty, correction, and superseded status.
