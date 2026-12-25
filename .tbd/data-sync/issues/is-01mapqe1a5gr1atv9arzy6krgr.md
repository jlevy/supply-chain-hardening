---
type: is
id: is-01mapqe1a5gr1atv9arzy6krgr
title: "Decide Option C scope: reusable CI workflow hosting, native agentskills.io skill, and RubyGems/OCI playbooks"
kind: task
status: open
priority: 1
version: 4
labels: []
dependencies:
  - type: blocks
    target: is-01mapqe4nr4ze0pfsexktzw73r
  - type: blocks
    target: is-01mapqe56kwd1ah07st82f9r80
  - type: blocks
    target: is-01mapqe5v6g25gafsehk650dy3
parent_id: is-01mapqe0pk2bb71b44fmhq4nwv
created_at: 2026-12-25T13:49:48.228Z
updated_at: 2026-12-25T13:49:55.693Z
---
Three open maintainer decisions from docs/project/research/research-2026-12-24-supply-chain-landscape-and-architecture.md before Phases 2-3: (1) host a versioned reusable GitHub Actions workflow vs copy-only templates/.github/workflows/; (2) ship skills/supply-chain-hardening/SKILL.md directly so tbd and downstream repos can pin it by commit SHA; (3) add slim (~180-line) playbooks for RubyGems/Bundler and Containers/OCI images.
