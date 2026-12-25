---
type: is
id: is-01mapqdz7z65zj4ep42zq7d54j
title: Upgrade tbd repository setup from 0.4.2 (f06) to 0.14.0 (f08)
kind: chore
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01mammsepz5csygmvvbjee0thq
review: null
created_at: 2026-12-25T13:49:46.110Z
updated_at: 2026-12-25T13:49:47.386Z
closed_at: 2026-12-25T13:49:47.386Z
close_reason: Upgraded tbd setup 0.4.2 -> 0.14.0 (f06 -> f08) via tbd setup --auto; tbd doctor reports healthy.
resolution: null
duplicate_of: null
---
Ran tbd setup --auto to upgrade repo format f06->f08, refresh .tbd/config.yml, AGENTS.md, .agents/skills/tbd/SKILL.md, .agents/hooks.json, .claude/ and .codex/ hooks and tier agents. Verified with tbd doctor (all checks healthy). 9 new policy grants left unanswered pending user review per setup-tbd.
