---
type: is
id: is-01mapqe4nr4ze0pfsexktzw73r
title: "Phase 2: Add copy-paste templates/ starter configs and SHA-pinned supply-chain CI gate workflow"
kind: feature
status: open
priority: 2
version: 1
labels: []
dependencies: []
parent_id: is-01mapqe0pk2bb71b44fmhq4nwv
created_at: 2026-12-25T13:49:51.671Z
updated_at: 2026-12-25T13:49:51.671Z
---
Ship ready-to-drop starter configs under templates/ (pnpm-workspace.yaml, .cargo/config.toml, pyproject.toml, .yarnrc.yml, bunfig.toml, .github/dependabot.yml, CODEOWNERS covering workflows/agent hooks/skills) and a SHA-pinned CI gate running zizmor, osv-scanner, and audit_workspace.py --only unicode, dogfooded here with .github/workflows/actions.lock and Immutable Releases.
