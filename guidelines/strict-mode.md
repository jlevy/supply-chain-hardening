# Strict, Balanced, and Emergency-Exception Modes

**Author:** Joshua Levy (github.com/jlevy) with agent assistance

The per-ecosystem playbooks are written for the Balanced default.
This doc names two other postures (Strict and Emergency Exception) and documents how to
switch between them.

## Modes at a Glance

| Control | Balanced (default) | Strict | Emergency Exception |
| --- | --- | --- | --- |
| Release-age cool-off | 14 days where the package manager supports it | 14-day minimum; no upgrade without reviewing the dependency’s change set (do not update for its own sake); weekly review of bypass logs | per-command bypass with reason logged |
| Install / lifecycle scripts | disabled (`NPM_CONFIG_IGNORE_SCRIPTS=true`) | disabled; allowlist required for any exception | disabled; exceptions require approval |
| Source builds (PyPI sdists, `build.rs`, proc-macros) | refused (`PIP_ONLY_BINARY=:all:` globally; `UV_NO_BUILD=true` on `uv >= 0.12.6` for `uv sync` and `>= 0.14.0` for `uv pip`, else `--no-build` per command) | refused, with sandbox for unavoidable cases | sandbox and approver |
| Lockfile | committed; `--frozen` / `--locked` / `npm ci` | committed; `cargo vet` or equivalent attestation required | unchanged |
| Untrusted-repo first run | recommended sandbox | mandatory sandbox (see [untrusted-repo-first-run.md](untrusted-repo-first-run.md)) | mandatory sandbox |
| Network-from-build | allowed during install / build | egress allowlist only | egress allowlist and approver |
| `npx` / `pnpm dlx` / `bunx` / `uvx` / `go run <remote>` | discouraged; allowed with pin and review | banned | per-command exception |
| `GOTOOLCHAIN` | unset (allow proxy-fetched toolchains under fixed Go) | `local` (no automatic toolchain downloads) | unset |
| CI scanner versions | pinned where convenient | pinned; checksum-verified install | pinned |
| Repo-supplied agent and editor config | reviewed before opening a third-party repo | agent hooks restricted to managed settings (`allowManagedHooksOnly`) or `--bare`; no project MCP auto-approval | unchanged; never bypassed |
| `.pth` interpreter hooks | audited after installs and on suspicion | audited per virtualenv on every dependency change | unchanged |

## When to Use Each Mode

- **Balanced** for normal product work, small teams, and personal developer
  workstations. Catches the dominant fast-yanked-incident pattern.
- **Strict** for security-sensitive codebases, AI agents that run arbitrary
  user-provided repos, CI runners for high-value secrets, and machines that hold publish
  tokens or production credentials.
- **Emergency Exception** for a single install when an upstream just shipped a critical
  patch inside the cool-off window.
  Log it (see template below) and revert to the baseline mode for the next command.

## Switching on Strict Mode

Apply the per-ecosystem additions on top of the Balanced shell-init:

- npm / pnpm / Yarn / Bun: set `NPM_CONFIG_MIN_RELEASE_AGE=14` (or `NPM_CONFIG_BEFORE`
  on npm `< 11.10`) and `NPM_CONFIG_IGNORE_SCRIPTS=true`. On **npm 12+**, enforce
  `allowScripts` with `strict-allow-scripts=true` (`--strict-allow-scripts`). On **pnpm
  11 and 12**, commit `minimumReleaseAge: 20160`, `strictDepBuilds: true`, and the
  `allowBuilds` map in `pnpm-workspace.yaml`. On **Yarn 4.10+**, commit
  `npmMinimalAgeGate: 20160` in `.yarnrc.yml`; on **Bun 1.3+**, set
  `minimumReleaseAge = 1209600` (defaults to `null`/off) in global and project
  `bunfig.toml`. Ban `npx`, `pnpm dlx`, `yarn dlx`, and `bunx` in agent rules.
- PyPI / uv / pip: set `UV_EXCLUDE_NEWER="14 days"` (needs `uv >= 0.9.17`; absolute date
  on older `uv`), `PIP_UPLOADED_PRIOR_TO="P14D"`, and `PIP_ONLY_BINARY=:all:`.
  `UV_NO_BUILD=true` is safe with `uv sync` on `uv >= 0.12.6` (earlier versions broke
  editable project builds), and `uv pip` honors `UV_NO_BUILD` / `UV_NO_BUILD_PACKAGE`
  starting in `uv 0.14.0`—on `uv < 0.14.0`, pass `--no-build` explicitly on every
  `uv pip` command. Inspect `pyproject.toml` and `uv.toml` before running `uv`, because a
  repo’s `exclude-newer-package` (or per-index `exclude-newer = false`) can bypass
  `UV_EXCLUDE_NEWER`. Require hash-pinned requirements for pip (`--require-hashes`) and
  use `--build-constraint` on `pip >= 26.2`. Refuse `--extra-index-url`; use isolated
  indexes for private packages.
- Cargo: set `CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE="14 days"` (Cargo `1.100+`, RFC
  3923); pass `--locked` explicitly everywhere (do not rely on shell aliases or
  nonexistent `CARGO_BUILD_LOCKED`); require `cargo vet` certifications for every new
  crate; ban `cargo run` for code paths not under review.
  Run all builds and tests in the [untrusted-repo sandbox](untrusted-repo-first-run.md)
  when adding a dependency for the first time.
- Go: set `GOTOOLCHAIN=local`. Forbid `replace` directives in `go.mod` except via a
  reviewed PR. Run `go test ./...` only inside the sandbox for untrusted code.
- Agent and editor workspaces: set `allowManagedHooksOnly: true` and
  `allowManagedPermissionRulesOnly: true` in managed Claude Code settings (user settings
  alone are overridden by project `.claude/settings.json`), pass `--bare` or
  `--setting-sources user` on headless `claude -p` / Agent SDK invocations, leave
  `enableAllProjectMcpServers` off, keep `task.allowAutomaticTasks: "off"` in VS Code,
  and run `audit_workspace.py` before opening any repo you did not write.
  Full recipes in [hardening-agent-workspaces.md](hardening-agent-workspaces.md).

## Emergency Exception Record

When a strict or balanced setup must accept a fresh install (CVE patch, urgent fix from
an upstream you trust):

```text
Package: <name>
Version: <pinned exact version, not a range>
Reason: <why this exception is necessary; cite advisory ID if applicable>
Source verification:
  - <what was checked: GHSA / OSV record, maintainer attestation, Sigstore / PyPI
     Trusted Publisher signature, blog or release-notes URL>
Approver: <human; not the agent>
Rollback plan:
  - <how to revert if it turns out to be malicious; usually: pin to
     <previous-known-good>, regenerate lockfile, run scanner>
Logged in: <supply-chain-audit-log.md entry under YYYY-MM-DD>
```

Paste this into the commit message or PR description for the exception.
Append a matching entry to your `supply-chain-audit-log.md` (see
[`supply-chain-audit-log-template.md`](../supply-chain-audit-log-template.md)) with
`### Actions Taken` and a `### Pending Actions` follow-up to confirm the package was not
yanked after the fact.

## Agent Defaults

- Agents default to **Balanced**.
- An agent enters **Strict** when:
  - The project’s `AGENTS.md` or `SUPPLY-CHAIN-SECURITY.md` declares it explicitly.
  - The repo is untrusted (see
    [untrusted-repo-first-run.md](untrusted-repo-first-run.md)).
  - The agent is operating on a machine with publish tokens or production access.
- An agent never grants itself an **Emergency Exception**. It can prepare the exception
  record (above) for human approval, but it must not execute the install until a human
  signs off.

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
