# NPM Operational Hardening

**Last updated:** 2026-12-24

**Author:** Joshua Levy (github.com/jlevy) with agent assistance

The minimum action list to harden a workstation or CI runner against the 2025-2026 npm
supply-chain attack wave, and to check whether you have already been compromised.
Full threat model, per-platform setup, IOC feeds, and scanning tools in
[research-npm-supply-chain-hardening.md](../research/research-npm-supply-chain-hardening.md).

This guide is install-side (protecting you as a *consumer*). If you also *publish* npm
packages, harden the release pipeline too: use OIDC trusted publishing instead of
long-lived tokens, enable staged publishing (`npm stage publish` / `npm stage approve`,
npm 11.15+), and follow [`hardening-ci-cd.md`](hardening-ci-cd.md).
By mid-2026 a valid provenance badge stopped being evidence of anything but pipeline
identity: @antv forged Sigstore attestations at runtime, and Miasma, IronWorm, and the
keyv worm all republished through stolen OIDC credentials with attestations that verify.

Two behaviours of the 2026 worms defeat assumptions this guide used to rest on:

- **They bring their own runtime.** The keyv and Hades payloads download a standalone
  Bun binary from GitHub releases and run under it.
  Not having Bun installed is not protection, and detection keyed to `node` process
  trees misses them.
- **They plant repository-level autostart config.** A payload that also writes
  `.claude/settings.json` or `.vscode/tasks.json` re-executes the next time anyone opens
  the folder, with no `npm install` involved.
  Cleaning `node_modules` does not remove it; see
  [`hardening-agent-workspaces.md`](hardening-agent-workspaces.md).

## Setup

### Step 0: The Ten-Minute Setup

Every current JavaScript package manager now has a native rolling release-age window and
a user-level config file.
For most people this is the whole install-side setup: run the line for each tool you
actually use, once, and it applies to every project on the machine.

```sh
npm config set min-release-age 14 --location=user            # npm 11.10+; days
pnpm config set minimumReleaseAge 20160 --location=user      # pnpm 10.16+; minutes
yarn config set --home npmMinimalAgeGate 20160               # Yarn 4.10+; minutes
```

Bun uses a config file rather than a CLI command.
Bun honors a global `$XDG_CONFIG_HOME/.bunfig.toml` (when `XDG_CONFIG_HOME` is an
absolute path) or `~/.bunfig.toml` (otherwise) for both `bun add` and `bun install`, so
you can set a workstation floor there; however, setting `XDG_CONFIG_HOME` causes Bun to
skip `~/.bunfig.toml`, and a project-local `./bunfig.toml` overrides global settings, so
also commit `./bunfig.toml` per repository for team policy:

```toml
# ~/.bunfig.toml (or $XDG_CONFIG_HOME/.bunfig.toml) and ./bunfig.toml per project.
# Bun 1.3+; seconds (1209600 = 14 days). Defaults to null (disabled) unless set.
[install]
minimumReleaseAge = 1209600
```

For Python (`uv` and `pip`), see [`hardening-pypi.md`](hardening-pypi.md).

Verify each one took effect:

```sh
npm config get min-release-age        # 14
pnpm config get minimumReleaseAge     # 20160
yarn config get npmMinimalAgeGate     # 20160
```

This is enough for a single-developer workstation.
Everything else on the install side lives behind the
[Advanced Setup](#advanced-setup-only-if-you-need-it) boundary below; skip straight to
[Compromise Assessment](#compromise-assessment) if none of its situations is yours.

### Agent Ban List

Do not run `npx`, `pnpm dlx`, `bunx`, or `yarn dlx` without an explicit version pin and
a review of the resolved `pkg@version`. These tools fetch and execute the latest
published code, bypassing your cool-off window.
Use `pnpm dlx <pkg>@<exact-version>` and read the resolved version before allowing
execution. Full agent rules are in [`../AGENTS.md`](../AGENTS.md) → “Safety Rule For
Agents”.

For untrusted first-runs, see
[`untrusted-repo-first-run.md`](untrusted-repo-first-run.md).

## Advanced Setup: Only If You Need It

Each step below names the situation it exists for.
If none applies, Step 0 was the whole setup.

- **Steps 1-3** (env-var script, shell init, verification): CI runners, policy that
  subprocesses and GUI-launched agents must inherit, npm older than 11.10, and pnpm’s
  YAML policy file.
- **Step 4**: the day you genuinely need a version younger than 14 days.
- **Step 5**: enforcing the cool-off at upgrade-proposal time as well as at resolution
  time.

### Step 1: Create the Hardening Script (CI, Subprocesses, and Older Tools)

Use this when a config file is not enough: CI runners, processes that must inherit the
policy through the environment, and npm older than 11.10 (which lacks `min-release-age`
and needs the absolute-date fallback).

The `~/.npm-hardening.sh` env-var recipe below applies to **npm (all versions) and pnpm
10.x**. **pnpm 11 and 12 changed how they read config** (see the pnpm 11 and 12 box
after the script); if you are on pnpm 11 or 12, use the YAML recipe (or `PNPM_CONFIG_*`
/ `pnpm_config_*`) instead, or pnpm will silently ignore these `NPM_CONFIG_*` variables.

Create `~/.npm-hardening.sh` with the protection env vars for your tools:

```sh
# Pick ONE of the two npm blocks below; setting both is not supported.

# (A) npm 11.10+ — preferred. Rolling window in days, no date arithmetic.
export NPM_CONFIG_MIN_RELEASE_AGE=14

# (B) npm older than 11.10 — legacy fallback only, since those versions have no
# rolling window. Comment out block (A) if you use this. Recomputes an absolute
# cutoff at shell start: BSD date (macOS) primary, GNU date (Linux/WSL) fallback.
# NPM_HARDENING_BEFORE="$(date -u -v-14d '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null \
#   || date -u -d '14 days ago' '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null)"
# [ -n "$NPM_HARDENING_BEFORE" ] && export NPM_CONFIG_BEFORE="$NPM_HARDENING_BEFORE"
# unset NPM_HARDENING_BEFORE

# pnpm 10.x native rolling check; 20160 = 14 days in minutes. Requires pnpm 10.16-10.x.
# (pnpm 11 and 12 ignore this name; see the pnpm 11 and 12 box below.)
export NPM_CONFIG_MINIMUM_RELEASE_AGE=20160

# Defeat install scripts. Primary exfil vector in worm-class attacks.
export NPM_CONFIG_IGNORE_SCRIPTS=true

# The two below are pnpm 10.x only. Skip them entirely unless you actually run
# pnpm 10.x: npm warns and ignores them, and pnpm 11/12 do not read NPM_CONFIG_* at
# all (and already default strictDepBuilds to true).
# npm users: use `npm ci` in CI and after lockfile changes; it is npm's non-mutating
# install mode and the equivalent of pnpm's frozen-lockfile.
export NPM_CONFIG_FROZEN_LOCKFILE=true
export NPM_CONFIG_STRICT_DEP_BUILDS=true
```

> **pnpm 11 (verified on 11.29.1) and pnpm 12 (verified on 12.30.1) read config
> differently.** pnpm 12 is a full Rust rewrite that preserves pnpm 11’s YAML config
> format and lockfile.
> Per the [pnpm 11 release notes](https://pnpm.io/blog/releases/11.0), pnpm **no longer
> reads `npm_config_*` / `NPM_CONFIG_*` environment variables**; the env prefix is now
> `pnpm_config_*` / `PNPM_CONFIG_*` (e.g. `PNPM_CONFIG_MINIMUM_RELEASE_AGE`), and
> `.npmrc` is auth/registry only.
> When both casings are present in the environment for the same setting, whichever
> appears later in the environment wins; env vars override config files and CLI flags
> override env vars. Put the policy in `pnpm-workspace.yaml` (project) or
> `~/.config/pnpm/config.yaml` (global) so it cannot be silently dropped:
> 
> ```yaml
> # pnpm-workspace.yaml (or ~/.config/pnpm/config.yaml)
> minimumReleaseAge: 20160        # 14 days in minutes (default in v11/v12 is 1440 = 1 day)
> minimumReleaseAgeExclude: []    # add per-package exceptions here (documented only)
> ignoreScripts: true             # block lifecycle scripts by default
> strictDepBuilds: true           # default true in v11/v12; fail on unreviewed build scripts
> allowBuilds:                    # map: only these packages may run build scripts
>   esbuild: true
> ```
> 
> Run `pnpm install --frozen-lockfile` in CI for the lockfile guarantee.
> The `PNPM_CONFIG_*` / `pnpm_config_*` env prefix works for processes that do not read
> the YAML, but the YAML is the durable, reviewable source of truth.

> **npm 12 (verified on 12.2.3) blocks dependency lifecycle scripts by default.** This
> is the control `NPM_CONFIG_IGNORE_SCRIPTS=true` was standing in for, now shipped as
> the registry client’s default.
> `preinstall`, `install`, `postinstall`, `prepare`, and implicit `node-gyp` builds do
> not run for dependencies unless the root package’s `allowScripts` policy permits them.
> 
> Keep `NPM_CONFIG_IGNORE_SCRIPTS=true` set anyway: it still works in npm 12, it covers
> older npm on other machines, and it is what your CI runner and your agent’s subprocess
> inherit.
> 
> Four npm 12 controls alter the recipes in this guide:
> 
> - **Approvals are per-package and version-pinned.** Use `npm approve-scripts` (or
>   `npm install-scripts` subcommands) to audit and approve pending lifecycle scripts:
>   `npm approve-scripts --allow-scripts-pending` lists what is waiting,
>   `npm approve-scripts <pkg>` records `"pkg@1.2.3": true` in `package.json`’s
>   `allowScripts` field (narrowed to the exact version you reviewed), and `npm rebuild`
>   then runs them. Review the diff of `allowScripts` like you would a lockfile diff,
>   because an approval is a standing grant of code execution.
> - **Enforce hard failures in CI with `strict-allow-scripts`.** Locally, npm 12
>   soft-skips unapproved scripts with a warning; in CI, pass `--strict-allow-scripts`
>   (or set `strict-allow-scripts=true` in `.npmrc` /
>   `NPM_CONFIG_STRICT_ALLOW_SCRIPTS=true`) so any unapproved dependency script fails
>   the build immediately.
> - **Git and remote-URL dependencies are blocked by default.** `allow-git` and
>   `allow-remote` default to `"none"`; `npm install <tarball-url>` and
>   `npm install git+https://...` fail until you pass `--allow-remote` or `--allow-git`.
>   Step 4’s surgical install needs those flags on npm 12.
> - **Unknown config handling tightened.** Unknown *command-line flags* always error.
>   Unknown `.npmrc` keys are still warnings unless `strict-npmrc=true`, which makes
>   them hard errors. Keep the pnpm-only names (`NPM_CONFIG_FROZEN_LOCKFILE`,
>   `NPM_CONFIG_MINIMUM_RELEASE_AGE`, `NPM_CONFIG_STRICT_DEP_BUILDS`) in the environment
>   as Step 1 does, not in `.npmrc` and not as npm CLI flags, so `strict-npmrc` cannot
>   turn them into errors.
> 
> npm 12 also requires Node `^22.22.2 || ^24.15.0 || >=26.0.0` and removes
> `npm shrinkwrap`; rename `npm-shrinkwrap.json` to `package-lock.json` if you still
> have one. `--dangerously-allow-all-scripts` exists and is named accurately; do not use
> it in CI.

> **Set Yarn and Bun’s release-age gates explicitly—do not rely on defaults.**
> 
> - **Bun `minimumReleaseAge` defaults to `null` (disabled / off by default),** not 3
>   days. Bun’s own documentation previously used a 3-day (`259200`) example that looked
>   like a default and caused confusion upstream; without an explicit setting, Bun
>   installs brand-new releases immediately.
> - **Yarn `npmMinimalAgeGate` defaults to `0` (disabled) on Yarn 4.10–4.14 and `1d` (1
>   day) from Yarn 4.15+**
>   ([`yarnpkg/berry#7135`](https://github.com/yarnpkg/berry/pull/7135)), not 1 week.
>   Yarn 4.17+ also supports per-scope `npmMinimalAgeGate` settings.
> 
> Set both to the 14-day policy and commit the project config file so the window is a
> reviewed decision rather than whatever the installed tool version defaults to:
> 
> ```yaml
> # .yarnrc.yml (Yarn 4.10+). Minutes; 20160 = 14 days.
> npmMinimalAgeGate: 20160
> npmPreapprovedPackages: []   # exact locators or globs exempted from the gate
> ```
> 
> ```toml
> # bunfig.toml (Bun 1.3+). Seconds; 1209600 = 14 days.
> [install]
> minimumReleaseAge = 1209600
> minimumReleaseAgeExcludes = []
> ```
> 
> **Bun config and CLI caveats to know about:**
> 
> - **Global config path and project override:** Bun *does* honor global
>   `$XDG_CONFIG_HOME/.bunfig.toml` (when `XDG_CONFIG_HOME` is set to an absolute path)
>   or `~/.bunfig.toml` (otherwise) for `bun add` and `bun install`. Two traps remain:
>   if `XDG_CONFIG_HOME` is set, Bun skips `~/.bunfig.toml`; and any project-local
>   `./bunfig.toml` overrides global settings.
>   Set the global file as a workstation floor and still commit `./bunfig.toml` per
>   repository for team policy.
> - **`bunx` accepts `--minimum-release-age` and does nothing with it**
>   ([oven-sh/bun#30748](https://github.com/oven-sh/bun/issues/30748)). The flag is a
>   no-op: a 100-year window still installs the newest version.
>   This is a concrete reason `bunx` stays on the Agent Ban List (in the Setup section
>   above) rather than being “safe if you pass the age flag.”
> 
> Bun applies the gate at resolution, so a version already pinned in `bun.lock` installs
> without its age being re-checked
> ([oven-sh/bun#30525](https://github.com/oven-sh/bun/issues/30525)). Every tool here
> behaves that way, which is why lockfile review stays on the list: a gate protects the
> moment a dependency is added or moved, not a lockfile that already captured something.

### Step 2: Source from Shell Init

Pick the line for every shell you use.
Detail on each in
[research-npm-supply-chain-hardening.md](../research/research-npm-supply-chain-hardening.md#part-3-best-practices-for-hardening).

- **zsh** (any OS): add to `~/.zshenv`
  `[ -r "$HOME/.npm-hardening.sh" ] && . "$HOME/.npm-hardening.sh"`
- **bash, interactive** (any OS): add the same line to `~/.bashrc`.
- **bash, login** (macOS Terminal default, SSH sessions): add the same line to
  `~/.bash_profile` or `~/.profile`.
- **fish**: add to `~/.config/fish/conf.d/npm-hardening.fish`:
  ```fish
  # npm 11.10+ (rolling window in days). For npm < 11.10, comment this out and
  # uncomment the NPM_CONFIG_BEFORE fallback below.
  set -gx NPM_CONFIG_MIN_RELEASE_AGE 14
  # set -gx NPM_CONFIG_BEFORE (date -u -v-14d '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null; or date -u -d '14 days ago' '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null)
  set -gx NPM_CONFIG_IGNORE_SCRIPTS true

  # pnpm 10.x only; pnpm 11/12 users: use pnpm-workspace.yaml or PNPM_CONFIG_* instead.
  set -gx NPM_CONFIG_MINIMUM_RELEASE_AGE 20160
  set -gx NPM_CONFIG_FROZEN_LOCKFILE true
  set -gx NPM_CONFIG_STRICT_DEP_BUILDS true
  ```
- **Windows PowerShell**: add to `$PROFILE` (see
  [research-npm-supply-chain-hardening.md](../research/research-npm-supply-chain-hardening.md#powershell-7-pwsh)).
- **Linux systemd user environment**: put in
  `~/.config/environment.d/npm-hardening.conf` (see
  [research-npm-supply-chain-hardening.md](../research/research-npm-supply-chain-hardening.md#systemd-user-environment-linux-specific)).

### Step 3: Verify

```sh
# Shell-state check: every variable is set in the current shell.
env | grep -E '^NPM_CONFIG_(BEFORE|MIN_RELEASE_AGE|MINIMUM_RELEASE_AGE|IGNORE_SCRIPTS|FROZEN_LOCKFILE|STRICT_DEP_BUILDS)='

# Tool view: npm and pnpm 10.x report what they actually honor (cross-check with shell).
npm config get min-release-age        # 14 (npm 11.10+; or `npm config get before` on older npm)
npm config get ignore-scripts         # true
pnpm config get minimum-release-age   # 20160 (pnpm 10.x)
pnpm config get ignore-scripts        # true
pnpm config get frozen-lockfile       # true
```

`npm` warns “Unknown env config ‘frozen-lockfile’ / ‘minimum-release-age’”. Those are
pnpm-only features; npm still functions correctly.

**pnpm 11 and 12 verification** (the `NPM_CONFIG_*` view above does not apply; confirm
the YAML or `PNPM_CONFIG_*` is actually honored):

```sh
pnpm --version                     # 11.x or 12.x
pnpm config get minimumReleaseAge  # 20160 (not 1440)
pnpm config get strictDepBuilds    # true
pnpm config get ignoreScripts      # true
# Smoke test: A just-published version must be refused by the 14-day gate.
pnpm add --dry-run <some-package-published-in-the-last-day> 2>&1 | head
```

Env-var-only setups are not visible to GUI-launched agents or non-interactive
subprocesses that do not inherit your shell environment.
If you run agents through a desktop launcher (Claude Code app, IDE plugins,
launchd-spawned processes), confirm the variables are present **in the agent’s own
process** with `env | grep` rather than trusting your terminal’s view.
On Linux, prefer `~/.config/environment.d/npm-hardening.conf` for systemd-launched
processes (see the research doc).

#### Names and Units Differ Between npm and pnpm

| Tool | Setting | Unit |
| --- | --- | --- |
| npm (any) | `NPM_CONFIG_BEFORE` | absolute ISO 8601 date |
| npm 11.10+ | `NPM_CONFIG_MIN_RELEASE_AGE` | days (integer) |
| pnpm 10.16-10.x | `NPM_CONFIG_MINIMUM_RELEASE_AGE` | minutes (integer) |
| pnpm 11+ / 12+ | `minimumReleaseAge` in `pnpm-workspace.yaml` (env: `PNPM_CONFIG_MINIMUM_RELEASE_AGE` / `pnpm_config_minimum_release_age`) | minutes (integer) |

Script-execution policy differs the same way:

| Tool | Setting | Default |
| --- | --- | --- |
| npm 11 and earlier | `ignore-scripts` | scripts run |
| npm 12+ | `allowScripts` in `package.json` (managed with `npm approve-scripts` / `npm install-scripts`), plus `strict-allow-scripts` for CI | scripts blocked (soft-skip locally; fail with `strict-allow-scripts`) |
| pnpm 10.16-10.x | `onlyBuiltDependencies` / `neverBuiltDependencies` | scripts run |
| pnpm 11+ / 12+ | `allowBuilds` map plus `strictDepBuilds` | `strictDepBuilds: true` |

Do not set both `NPM_CONFIG_BEFORE` and `NPM_CONFIG_MIN_RELEASE_AGE` for npm; pick one
based on your npm version.
For **pnpm 10.x**, `NPM_CONFIG_MINIMUM_RELEASE_AGE` (note the spelling: `MINIMUM`, not
`MIN`) is safe to set alongside `BEFORE`; pnpm enforces the stricter of the two.
For **pnpm 11 and 12**, none of the `NPM_CONFIG_*` names are read at all; use the YAML
config (or the `PNPM_CONFIG_*` / `pnpm_config_*` env prefix) from the Step 1 box.

### Step 4: When You Intentionally Need a Fresh Package

The cool-off gate applies at **version resolution**, so the safest exception touches a
single vetted package instead of relaxing the gate for the whole dependency graph.
Prefer a surgical install (below); relax the gate only when no tarball or git ref is
fetchable.

#### Verify First

Confirm the publisher, maintainers, publish time, and integrity hash for the *exact*
version before installing.
For a package you maintain, also confirm the published tarball matches the git tag you
cut.

```sh
npm view <pkg>@<version> _npmUser maintainers time.<version> dist.integrity dist.shasum dist.tarball
```

Check that `_npmUser` / `maintainers` are who you expect, `time.<version>` matches the
release you intend to take, and `dist.integrity` / `dist.shasum` match the upstream
release notes (or your own build output).
Copy the `dist.tarball` URL for the next step (it already has the correct path for
scoped packages).

#### Scoped Exclude (Preferred)

Every current package manager can exempt one package from the gate without touching the
rest of the graph.
Prefer this: it is one committed line, it is visible in review, and it
does not require reconstructing a tarball URL.

```sh
npm config set min-release-age-exclude <pkg>      # npm 12; repeatable
```

```yaml
# pnpm-workspace.yaml
minimumReleaseAgeExclude: ["<pkg>"]

# .yarnrc.yml — exact locators or globs
npmPreapprovedPackages: ["<pkg>@<version>"]
```

```toml
# bunfig.toml
[install]
minimumReleaseAgeExcludes = ["<pkg>"]
```

Pin the exact version in `package.json` alongside the exclude, and **delete the exclude
once the version ages past the window.** An exclude left in place silently exempts that
package from every future upgrade, which is how a one-off exception becomes a permanent
hole.

#### Surgical Install (When You Cannot Use an Exclude)

Install the one package you vetted without touching the global gate.
Resolution-time controls (`before` / `minimum-release-age`) still apply to that
package’s dependencies, so the rest of the graph stays quarantined.

```sh
# Direct tarball URL (use the dist.tarball value from the verify step).
# npm 12 blocks remote-URL installs by default, hence --allow-remote:
npm install --allow-remote https://registry.npmjs.org/<pkg>/-/<pkg>-<version>.tgz
pnpm add --no-frozen-lockfile https://registry.npmjs.org/<pkg>/-/<pkg>-<version>.tgz

# Git ref (strongest for packages you maintain: auditable source, pinned tag).
# npm 12 blocks git dependencies by default, hence --allow-git:
npm install --allow-git git+https://github.com/<org>/<repo>#v<version>
```

Drop `--allow-remote` / `--allow-git` on npm 11 and earlier, where they are unknown
flags and will error.

Adding any package updates the lockfile; that mutation is expected and is separate from
the age gate (pass `--no-frozen-lockfile` to pnpm if your config sets
`frozen-lockfile`). The point is that neither command relaxes `before` /
`minimum-release-age`, and neither can linger in an interactive shell the way an
exported env var can.

#### Relax the Gate (Last Resort)

Only when the package has no fetchable tarball or git ref.
Unset the age gate **inline for one command**—never `export` it—and cover both naming
variants since you may not recall which your tool honors:

```sh
NPM_CONFIG_BEFORE= NPM_CONFIG_MIN_RELEASE_AGE=0 NPM_CONFIG_MINIMUM_RELEASE_AGE=0 \
  pnpm add --no-frozen-lockfile <pkg>@<exact-version>
```

This re-resolves the whole dependency graph without the cool-off, so pin the exact
version and re-check the resolved tree (`pnpm why <pkg>`, lockfile diff) before
committing.

#### Verify-Then-Install Checklist

Every exception, whichever install method you use, follows the same three steps and ends
in the [exception process](../README.md#the-exception-process):

1. **Verify:**
   `npm view <pkg>@<version> _npmUser maintainers time.<version> dist.integrity dist.shasum`;
   confirm publisher, publish time, and integrity (plus the git-tag match for packages
   you maintain).
2. **Install surgically:** tarball URL or git ref; do not touch the global age gate.
3. **Record:** log the exception in `supply-chain-audit-log.md` with the reason (a CVE
   ID for security patches), the exact `package@version` pin, and the verified integrity
   hash. Agents prepare this record; a human signs off.

The env vars in Step 1 enforce the 14-day default; everything in Step 5 helps you hold
the line at upgrade time.

### Step 5: Enforce the 14-Day Cool-Off at Upgrade Time

`NPM_CONFIG_MINIMUM_RELEASE_AGE` gates resolution; `npm-check-updates --cooldown` gates
the upgrade decision itself.
Use it (works on npm/pnpm/yarn projects):

```sh
# Refuse any candidate version younger than 14 days
pnpm dlx npm-check-updates@<pinned-version> --cooldown 14

# CI-style: exit non-zero if any fresh-enough upgrade is available
pnpm dlx npm-check-updates@<pinned-version> --cooldown 14 --errorLevel 2
```

For a specific version, query the publish time directly and wait if it is too new:

```sh
npm view <pkg> time            # all publish times
npm view <pkg> time.<version>  # one version; if < 14 days ago, wait
```

Optional pre-push guard that checks **resolved** versions from the lockfile or installed
tree (`npm ls`) rather than raw semver ranges in `package.json` (ranges like `^1.2.3`
check only the range floor, not the actual installed version):

```sh
#!/usr/bin/env bash
# scripts/check-package-age.sh—wire into a pre-push hook (lefthook/husky).
# Reads resolved direct-dependency versions from `npm ls` (requires node_modules;
# for pnpm, substitute `pnpm list --depth=0 --json` or parse pnpm-lock.yaml).
set -euo pipefail
COOLDOWN_DAYS=14
now=$(date -u +%s)
fail=0
while read -r name version; do
  published=$(npm view "$name@$version" "time.$version" 2>/dev/null) || continue
  [ -z "$published" ] && continue
  pub_ts=$(date -u -d "$published" +%s 2>/dev/null \
    || date -u -jf '%Y-%m-%dT%H:%M:%S' "${published%.*}" +%s)
  age=$(( (now - pub_ts) / 86400 ))
  if [ "$age" -lt "$COOLDOWN_DAYS" ]; then
    echo "✗ $name@$version is only ${age}d old (< $COOLDOWN_DAYS)"
    fail=1
  fi
done < <(npm ls --all --depth=0 --json 2>/dev/null | node -e '
  const d = JSON.parse(require("fs").readFileSync(0, "utf8"));
  for (const [n, info] of Object.entries(d.dependencies || {})) {
    if (info && info.version) console.log(n, info.version);
  }
')
exit $fail
```

## Compromise Assessment

### Step 1: Scan Every Lockfile

```sh
# Install once: https://github.com/google/osv-scanner/releases
osv-scanner scan source -r .

# Or per-lockfile:
osv-scanner scan -L pnpm-lock.yaml
osv-scanner scan -L package-lock.json
osv-scanner scan -L yarn.lock
```

For **globally-installed packages** there is no lockfile to scan.
Use the Python script in this repo, which walks the global `node_modules` tree and
queries OSV directly.
Zero third-party dependencies; runnable with `uv run` (preferred) or `python3`:

```sh
# After `npm install -g <anything>`, back-check the global tree:
uv run scripts/audit_npm.py
# or, without uv:
python3 scripts/audit_npm.py

# Check a specific package@version pair without a directory scan:
uv run scripts/audit_npm.py --packages chalk@5.6.1 debug@4.4.2
```

See [scripts/README.md](../scripts/README.md) for full usage, exit codes, and the
rationale for using a Python-stdlib script rather than a Node-based one.

### Step 2: Grep for Known IOCs from the Most Recent Named Attacks

The most relevant active npm attacks as of 2026-12-24 (older aged-out incidents such as
Nx, qix, and Shai-Hulud 1.0/2.0 are covered by `osv-scanner` and listed under Historical
Incidents in [`compromised-packages.md`](../compromised-packages.md)). Full
cross-ecosystem list is in [`compromised-packages.md`](../compromised-packages.md); this
is the npm quick-grep extract:

| Date | Name | Quick IOC Pattern |
| --- | --- | --- |
| 2026-11 | PolinRider | Multi-ecosystem DPRK-linked campaign (npm and Go); compromised maintainer repos with anti-dated commits, runtime loaders hidden in code/assets, blockchain C2; see [`compromised-packages.md`](../compromised-packages.md) and OSV |
| 2026-11 | `@wppconnect-team/wppconnect` | `@wppconnect-team/wppconnect@2.4.1`, `@wppconnect/server@2.10.82` (`MAL-2026-20044`, `MAL-2026-20043`). Fires on import/startup via legitimate GitHub Actions trusted publishing; exfils `.env` and WhatsApp session tokens |
| 2026-10-08 | `tensorlake` | `tensorlake@0.5.144` (Shai-Hulud / ChainDrop lineage). `preinstall` Bun loader; installs `gh-token-monitor` dead-man’s switch that executes `rm -rf ~/` on token revocation—**remove watcher before revoking tokens** |
| 2026-10 | `@subql/common` | `@subql/common@5.8.3`. Compromised GitHub Actions OIDC trusted-publishing workflow; install- and import-time infostealer and reverse shell resolved automatically via downstream `~`/`^` ranges |
| 2026-09 | `indexed-btree` | `indexed-btree` (all malicious versions; impersonated `sorted-btree`, ~2M weekly downloads). No install scripts—payload runs inside `BTree.prototype.set()` with Ethereum Sepolia EtherHiding C2 |
| 2026-08-04 | keyv / cacheable worm | `keyv@6.0.0`, `cacheable@2.5.1`, `cacheable-request@13.0.20`, `flat-cache@6.1.24`, `file-entry-cache@11.1.7`, `cache-manager@7.2.10`, `@cacheable/net@2.1.1`, `@thiennq/docs-viewer@1.6.2`. On-disk: `setup.mjs`, `Math_Symbol.js`, `math_init.js`, `bun-dl-*`. **Check for the `gh-token-monitor` watcher and remove it before revoking anything** (see Step 3) |
| 2026-06-03 | IronWorm | `weavedb-sdk`, `weavedb-lite`, `arnext`, `roidjs`, `zkjson`, `wao` and others from the `asteroiddao` account; on-disk `tools/setup` (~976 KB Rust ELF), `.github/scripts/precheck`, `q2.bpf.c` |
| 2026-06-01..04 | Miasma | `@redhat-cloud-services/frontend-components@7.7.2`/`7.7.3`/`7.7.5`, `@redhat-cloud-services/rbac-client@9.0.3`/`9.0.4`/`9.0.6`, `@redhat-cloud-services/insights-client@4.0.4`/`4.0.5`/`4.0.7`. Wave 2 hid execution in `binding.gyp` rather than a lifecycle script, so grep build files too |
| 2026-05-19 | TrapDoor | `crypto-credential-scanner`, `wallet-backup-verifier`, `llm-context-compressor`, `prompt-engineering-toolkit` and others; on-disk `trap-core.js` (48,485 bytes), marker `P-2024-001`, zero-width Unicode in `.cursorrules` / `CLAUDE.md` |
| 2026-05-19 | @antv (Mini Shai-Hulud) | `@antv/g@6.4.1`, `@antv/g@6.5.1`, `echarts-for-react@3.1.7`, `size-sensor@1.0.4`; full list via GitHub Advisory DB `type:malware` for the `atool` scope (e.g. `GHSA-6fr3-r6r6-h4h9`). Note: forged “verified” provenance, badge is not proof |
| 2026-05-18 | Megalodon / Tiledesk | `@tiledesk/tiledesk-server@2.18.6`, `2.18.7`, `2.18.9`, `2.18.10`, `2.18.11`, `2.18.12` (clean `2.18.5`); see [GHSA-5vfv-hpg7-77hj](https://github.com/advisories/GHSA-5vfv-hpg7-77hj) |
| 2026-05-14 | node-ipc | `node-ipc@9.1.6`, `node-ipc@9.2.3`, `node-ipc@12.0.1`. Fires at `require()`, not via install script, so `ignore-scripts` does not block it |
| 2026-05-11 | TanStack | `@tanstack/*` packages published 19:20-19:26 UTC; full list at [TanStack postmortem](https://tanstack.com/blog/npm-supply-chain-compromise-postmortem) |
| 2026-04-30 | Intercom and lightning | `intercom-client@7.0.4`, `intercom-client@7.0.5`, `lightning@2.6.2`, `lightning@2.6.3` |
| 2026-04-29 | SAP / `@cap-js/*` | `mbt@1.2.48`, `@cap-js/db-service@2.10.1`, `@cap-js/postgres@2.2.2`, `@cap-js/sqlite@2.2.2` |
| 2026-03-31 | Axios | `axios@1.14.1`, `axios@0.30.4` |

Prefer `osv-scanner` (Step 1) or `uv run scripts/audit_npm.py --packages <pkg@ver>` over
ad-hoc lockfile grepping.
Lockfile formats vary across versions—in particular, pnpm v9+ (`lockfileVersion: '9.0'`)
uses unquoted `pkg@ver:` keys under `packages:` and peer-suffixed keys under
`snapshots:`, so a regex built for older pnpm lockfiles can miss scoped or unquoted
entries. For a quick spot-check when `osv-scanner` is unavailable:

```sh
#!/usr/bin/env bash
# Usage: scan-iocs.sh /path/to/lockfile  ioc1@ver  ioc2@ver ...
# Prefer `osv-scanner` or `uv run scripts/audit_npm.py`; pnpm v9+ lockfiles use
# unquoted and peer-suffixed keys that simple regexes can miss.
LOCK="$1"; shift
for ioc in "$@"; do
  pkg="${ioc%@*}"; ver="${ioc##*@}"
  case "$LOCK" in
    *pnpm-lock.yaml)    grep -qE "(^|[[:space:]'/])${pkg}@${ver}[:'(/]" "$LOCK" && echo "HIT: $ioc" ;;
    *package-lock.json) grep -B1 "\"version\": \"${ver}\"" "$LOCK" | grep -q "\"node_modules/${pkg}\"" && echo "HIT: $ioc" ;;
    *yarn.lock)         grep -qE "^\"?${pkg}@${ver}\"?:" "$LOCK" && echo "HIT: $ioc" ;;
  esac
done
```

### Step 3: If You Have Hits

> [!WARNING]
> **Check for a revocation watcher before you rotate anything.** The 2026-08-04 keyv
> worm installed a dead-man’s switch that polls GitHub every 60 seconds and, on an HTTP
> 4xx indicating the stolen token was revoked, runs `eval` on an operator-supplied
> handler; the 2026-10-08 `tensorlake@0.5.144` payload proved this threat in the wild by
> executing `rm -rf ~/` on macOS/Linux (and wiping the user profile on Windows) when the
> token stopped working.
> For that payload class, the usual “rotate immediately” reflex is the trigger.
> Run the check in Step 3 below first; it is cheap and harmless when nothing is there.

Follow the eight steps in order.
Items marked “ecosystem-specific” describe what to do for npm; the same eight-step
outline appears in every per-ecosystem playbook so that incident response stays
consistent regardless of which registry was hit.

1. **Identify scope.** Affected machine(s), the exact command(s) and time window when
   the malicious version was installed.
   Get this before any cleanup; you will need it for credential rotation and incident
   reporting.

2. **Preserve evidence before cleanup.** Snapshot the install state:
   `cp -a $(npm root -g) /tmp/audit-snapshot-npm-global-$(date +%s)`, capture `~/.npmrc`
   / `~/.bash_history`, save `npm config list --json`, `gh api /user` output, and any
   active OSV-scanner output.
   Commit these into the private audit log before mutating anything.

3. **Remove revocation-triggered persistence, then rotate.** First check for the keyv
   worm’s watcher and remove it if present:

   ```sh
   python3 scripts/audit_workspace.py --only host .
   # Manual equivalent:
   ls -la ~/.config/gh-token-monitor/ ~/.local/bin/gh-token-monitor.sh 2>/dev/null
   launchctl list 2>/dev/null | grep -i gh-token-monitor                    # macOS
   systemctl --user list-unit-files 2>/dev/null | grep -i gh-token-monitor  # Linux
   ```

   Then **revoke** (not merely rotate) by category, working from a different clean
   machine: npm tokens (`npm token list`, then revoke); GitHub PAT and OAuth (Settings →
   Developer settings, and `gh api /user/runners` to look for persistence); cloud
   (`~/.aws/credentials`, `~/.config/gcloud/`, Azure CLI); Vault and Kubernetes service
   account tokens; SSH (`~/.ssh/*`); any env-var-stored API keys, including AI provider
   keys, which IronWorm swept explicitly.

4. **Check persistence mechanisms specific to this payload.** Shai-Hulud 2.0 registers a
   self-hosted GitHub runner literally named `SHA1HULUD`; check `gh api /user/runners`
   and `gh api /orgs/<org>/actions/runners`. qix / browser-hijack variants do not have
   persistence; worm variants do.
   Look at `~/.bash_history`, recent `crontab -l`, `launchctl list` (macOS), and
   `systemctl --user list-unit-files --state=enabled` (Linux).
   Since April 2026, also check the **repository** for autostart config the payload may
   have written (`.claude/settings.json`, `.codex/hooks.json`, `.vscode/tasks.json`,
   `.devcontainer/`), which re-executes when the folder is next opened even if
   `node_modules` is clean: `python3 scripts/audit_workspace.py .` and
   [`hardening-agent-workspaces.md`](hardening-agent-workspaces.md).

5. **Remove or downgrade the affected dependency.** Pin to the immediately-prior version
   in `package.json`, then `pnpm install --before=<date-of-known-good>` or `npm ci`
   against a clean lockfile.
   Commit.

6. **Regenerate lockfile from trusted sources.** Delete `node_modules/`, delete
   `package-lock.json` / `pnpm-lock.yaml`, run the install against the cool-off window
   in effect. Commit the regenerated lockfile.

7. **Re-run the scanner to confirm clean.** `osv-scanner scan -L pnpm-lock.yaml` (or
   `package-lock.json`) and `uv run scripts/audit_npm.py` if the hit was on a global
   tool. Exit 3 means `[MALICIOUS]` still present; treat 0 as the only acceptable
   post-clean state.

8. **Open a `supply-chain-audit-log.md` entry** using the template (see “Keeping a
   Supply Chain Audit Log” below and
   [`../supply-chain-audit-log-template.md`](../supply-chain-audit-log-template.md)).
   Record raw findings, analysis, every action with timestamps, and any pending
   follow-ups. Redact live credentials per the template’s Redaction Rules.

## Keeping a Supply Chain Audit Log

Every audit run leaves a record.
A consistent log lets a future reader (human or agent) reconstruct exactly what was
checked, what was found, how each finding was analysed, and what action was taken.
It also prevents an agent in a fresh session from re-deriving the same conclusions from
scratch.

### Where to Put It

Maintain a file named `supply-chain-audit-log.md` in one of two locations:

- **In each developer-tools repo** (recommended for personal hardening work): a single
  file per developer machine that tracks audits of that machine’s global tooling.
- **In a project repo** (recommended for shared-project audits): tracks audits of that
  project’s lockfiles.

Start from the [template](../supply-chain-audit-log-template.md) in this repository.
The template is committed; `supply-chain-audit-log.md` itself is gitignored at this
repo’s root because real audit logs typically contain machine-specific paths, package
versions tied to a single developer’s tooling, and similar details that should not be
redistributed.

### What to Record

Every audit run gets an entry.
Use the headings below, in order.
Keep empty sections (write “(none)”) rather than omitting them so the format stays
consistent across entries.

```
## YYYY-MM-DD—Short Title

### Context
(Machine state, hardening configuration, auditor)

### Scope
(What was scanned)

### Commands Run
(Verbatim, reproducible)

### Raw Findings
(Numbers and identifying details, before analysis)

### Analysis and Verdict
(One subsection per finding that needed thought; clear final call)

### Actions Taken
(What was done in response to findings, with timestamps)

### Pending Actions
(Outstanding follow-ups, with owner)

### Verdict (Summary)
(One paragraph summarising the audit outcome)
```

### Rules for Agents Updating the Log

1. **Append, do not rewrite.** New entries go at the top (reverse chronological).
   Earlier entries stay intact as historical record.
2. **Quote raw outputs.** Include exact command output snippets, not paraphrased
   summaries. Numbers must match the script output exactly.
3. **Document false positives explicitly.** When a hit turns out to be a false positive
   after analysis, the analysis path goes in `### Analysis and Verdict`. Do not silently
   drop the finding from `### Raw Findings`.
4. **Record every action with a timestamp.** Patches to scripts, version bumps,
   credential rotations—all in `### Actions Taken` with the time and outcome.
5. **Move incomplete items to `### Pending Actions`.** Empty `Pending Actions` is fine
   and explicit; missing section is not.

### When to Open a New Entry

- After every `audit_npm.py` run, or any `osv-scanner` run that surfaces hits.
- After installing or upgrading a globally-scoped npm tool (`npm install -g`,
  `pnpm add -g`).
- After receiving an attack disclosure from a Tier-2 feed (Aikido, StepSecurity, Unit
  42, Socket, Datadog Security Labs) that mentions a package family relevant to your
  installed tools.
- After remediation: revoking credentials, downgrading packages, removing tools.

## CI Enforcement

CI environments do not source user shell init.
Inject the variables explicitly.

### GitHub Actions

The `NPM_CONFIG_*` env block below targets **npm (11.10+ / 12+) and pnpm 10.x**. For
**pnpm 11 and 12**, commit the policy in `pnpm-workspace.yaml` (Step 1 box) and pass
`--frozen-lockfile`; pnpm 11 and 12 ignore `NPM_CONFIG_*`, so set `PNPM_CONFIG_*` names
instead if you must use env vars in CI.

```yaml
env:
  NPM_CONFIG_MIN_RELEASE_AGE: "14"          # npm 11.10+; for npm < 11.10 compute NPM_CONFIG_BEFORE instead
  NPM_CONFIG_IGNORE_SCRIPTS: "true"
  NPM_CONFIG_STRICT_ALLOW_SCRIPTS: "true"   # npm 12+; fail on unapproved scripts
  NPM_CONFIG_FROZEN_LOCKFILE: "true"        # pnpm 10.x; pnpm 11/12 use --frozen-lockfile
  NPM_CONFIG_MINIMUM_RELEASE_AGE: "20160"   # pnpm 10.x; pnpm 11/12 use pnpm-workspace.yaml
  NPM_CONFIG_STRICT_DEP_BUILDS: "true"      # pnpm 10.x; pnpm 11/12 read it from YAML
  # v2.7.1 released 2026-11-09 (>14 days old); v2.8.1 (2026-12-22) is inside the
  # 14-day cool-off window as of 2026-12-24.
  OSV_SCANNER_VERSION: "v2.7.1"
jobs:
  install:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - run: pnpm install --frozen-lockfile   # npm equivalent: `npm ci --strict-allow-scripts`
      - name: Install pinned osv-scanner
        run: |
          curl -fsSL -o /tmp/osv-scanner \
            "https://github.com/google/osv-scanner/releases/download/${OSV_SCANNER_VERSION}/osv-scanner_linux_amd64"
          chmod +x /tmp/osv-scanner
      - run: /tmp/osv-scanner scan -L pnpm-lock.yaml
```

**Note on scanner pinning.** The recipe pins `OSV_SCANNER_VERSION` instead of pulling
`@latest`. For production CI, pre-install osv-scanner into the runner image and verify
the binary checksum against the GitHub release.

Other CI: see
[research-npm-supply-chain-hardening.md](../research/research-npm-supply-chain-hardening.md#setup-ci-runners)
for GitLab, CircleCI, Buildkite, Jenkins.

## Subscribe-and-Watch Feeds

For early warning of new named attacks:

- [Aikido Intel](https://intel.aikido.dev)
- [StepSecurity Blog](https://www.stepsecurity.io/blog) (often the first public
  detector)
- [Unit 42 living doc](https://unit42.paloaltonetworks.com/monitoring-npm-supply-chain-attacks/)
- [Socket.dev](https://socket.dev/)
- [Datadog Security Labs](https://securitylabs.datadoghq.com/)

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
