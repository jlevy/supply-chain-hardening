---
type: is
id: is-01mapqe26hsv4ws1ehfsggd597
title: "Phase 1: Create data/tools.yaml single source of truth and containerized tests/verify-tools.py CI harness"
kind: feature
status: open
priority: 1
version: 2
labels: []
dependencies:
  - type: blocks
    target: is-01mapqe56kwd1ah07st82f9r80
parent_id: is-01mapqe0pk2bb71b44fmhq4nwv
created_at: 2026-12-25T13:49:49.134Z
updated_at: 2026-12-25T13:49:55.147Z
---
Single structured YAML matrix of tool flags, env vars, units, shipped defaults, min versions, and doc URLs for npm, pnpm, Yarn, Bun, uv, pip, Cargo, Go, Bundler, Dependabot, Renovate, plus tests/verify-tools.py to verify doc sync and run scheduled containerized smoke tests so Issue #8-class drift cannot recur.
