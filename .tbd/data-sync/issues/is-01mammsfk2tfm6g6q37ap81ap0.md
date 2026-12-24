---
type: is
id: is-01mammsfk2tfm6g6q37ap81ap0
title: Fix critical blindspots and bugs in audit_workspace.py and audit_npm.py, and add unit tests
kind: bug
status: closed
priority: 0
version: 3
labels: []
dependencies: []
parent_id: is-01mammsepz5csygmvvbjee0thq
review: null
created_at: 2026-12-24T18:25:08.704Z
updated_at: 2026-12-24T19:41:14.078Z
closed_at: 2026-12-24T19:41:14.078Z
close_reason: Fixed audit_workspace.py (.venv/venv/.env .pth discovery + --venv, hardened __editable__/distutils .pth validation, expanded .claude/settings*.json keys, JSONC BOM + non-dict runOptions + malformed config INFO, .vscode/settings.json/.cursor/mcp.json/.vscode/mcp.json/.gemini/settings.json, Unicode Tag U+E0000-U+E007F + expanded globs, svc-telemetry + gh-token-monitor host checks) and audit_npm.py (prog=audit_npm.py, .pnpm nested walk + symlink cycle guard, empty version rejection, TimeoutError/HTTPException retry, empty versions[] fix, MAL-* alias detection). Added tests/test_audit_npm.py (26 checks) and expanded tests/test_audit_workspace.py (61 checks); all passing.
resolution: null
duplicate_of: null
---
