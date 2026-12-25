# NPM Supply Chain Hardening

**Last updated:** 2026-12-24

**Author:** Joshua Levy (github.com/jlevy) with agent assistance

A working guide for locking down `npm`, `pnpm`, `yarn`, and `bun` on developer
workstations and CI runners against the 2025-2026 supply-chain attack wave.
Includes concrete configuration recipes, per-platform and per-shell setup,
indicator-of-compromise (IOC) feeds, and local scanning tools.

The doc has three parts:

1. **Background**: why this matters and the pattern these attacks share.
2. **Notable Exploits**: the named incidents from August 2025 through December 2026,
   pointing to [`../compromised-packages.md`](../compromised-packages.md) for full IOCs
   and detailing key mechanism shifts.
3. **Best Practices for Hardening**: copy-pasteable configuration for every major
   package manager, broken out by platform and shell.

A self-update section at the end describes when to refresh content and which
authoritative sources to verify against.

## Scope

**In scope:** developer-workstation and CI-runner hardening for the npm ecosystem.
Configuration of `npm` (11.10+ and npm 12 `12.2.3`, which blocks dependency lifecycle
scripts by default), `pnpm` (10.16+ through pnpm 11 and the pnpm 12 `12.30.1` Rust
rewrite), `yarn` classic (1.x), `yarn` berry (2.x+, with `npmMinimalAgeGate` in 4.10+
and `1d` default in 4.15+), and `bun` (1.3+). IOC feeds and local scanners.
Cross-platform: macOS, Linux (Debian/Ubuntu/RHEL family), Windows (PowerShell, cmd, Git
Bash, WSL).

**Out of scope:** server-side npm registry mirroring (Verdaccio, JFrog Artifactory,
Sonatype Nexus). Container image scanning.
Runtime SBOM tracking.
GitHub Actions and publish-pipeline hardening (cache poisoning, `pull_request_target`,
OIDC token theft, trusted/staged publishing, provenance verification) now have a
dedicated cross-ecosystem guide:
[`../guidelines/hardening-ci-cd.md`](../guidelines/hardening-ci-cd.md).
This doc covers those vectors only as attack-mechanism context.

* * *

# Part 1: Background

The npm ecosystem has been under sustained, accelerating supply-chain attack since
August 2025. Recent waves use self-replicating worms that, after a single
developer-credential phish, compromise hundreds of packages in hours via GitHub Actions
trust boundaries and trusted-publisher flows.
May 2026 alone saw four distinct npm incidents in nine days: **TanStack (2026-05-11)**,
the **node-ipc** credential stealer (2026-05-14), the **Megalodon** mass GitHub-repo
poisoning that reached `@tiledesk/tiledesk-server` (2026-05-18), and the **@antv Mini
Shai-Hulud worm (2026-05-19)**, which compromised 639 versions across 323 packages in a
~22-minute burst and was the first worm to forge valid Sigstore/SLSA provenance.

## What the Attacks Have in Common

Across every named incident in the 2025-2026 wave, the playbook collapses to three
primitives:

1. **Account takeover of a high-value maintainer.** Phishing (qix, via a fake
   `npmjs.help` 2FA-reset email), GitHub Actions exploitation (TanStack, via
   `pull_request_target` “Pwn Request” with cache poisoning and OIDC token theft from
   runner memory), or token theft from prior victims.
2. **Publication of malicious versions to packages the victim owns.** Frequently
   high-download libraries (`chalk` at ~50M weekly downloads, `axios` at ~70M,
   `@ctrl/tinycolor` at ~2.2M, `@tanstack/react-router` at ~12M).
3. **Credential exfiltration or runtime browser hijack.** Worm-pattern attacks
   (Shai-Hulud 1.0/2.0, SAP wave, TanStack) exfiltrate `~/.npmrc`, `~/.aws/`,
   `~/.config/gh`, and environment-variable secrets.
   Browser-hijack attacks (qix wave) hook `window.fetch`, `XMLHttpRequest`, and
   `window.ethereum.request` to rewrite cryptocurrency wallet addresses.

**Common lifetime:** malicious versions live for minutes to a few hours before
researchers detect them, the package is yanked or deprecated, and a clean version
replaces it. A 14-day rolling quarantine is disproportionately effective: by the time a
quarantined version becomes old enough to install, every named incident below has
already been remediated by the upstream maintainer or by npm.

## Why Standard Practices Are Not Enough

- **`npm audit` and `pnpm audit`** rely on GitHub Security Advisories, populated *after*
  malicious versions are detected.
  They tell you what to remove, not what to never install in the first place.
- **Lockfiles** pin to an exact version, including a malicious one if it was the latest
  when `pnpm install` ran.
- **`ignore-scripts` alone** defeats worm-class attacks but does nothing against
  browser-runtime hijack (qix).
  The full pattern needs multiple controls.
- **Project-local config** can override user-level config silently.
  For npm that means `./.npmrc`; for pnpm that means `pnpm-workspace.yaml` (and the
  limited `.npmrc` auth/registry settings).
  A third-party repo cloned from GitHub can ship a `before=` override or a
  scoped-registry redirect.
  Environment variables are the only layer that beats project-local config in both npm
  and pnpm precedence chains.

* * *

# Part 2: Notable Exploits to Be Aware Of

The cross-ecosystem table of named supply-chain incidents lives in
[`compromised-packages.md`](../compromised-packages.md).
Filter to `Ecosystem = npm` for the rows relevant to this guide.
New rows go there first; this section does not duplicate them.

**Reading the table:** if any `package@version` listed there appears in a lockfile, you
almost certainly need to (1) remove any host persistence first (see the
dead-man’s-switch note below), (2) rotate every credential reachable from any machine
that ran `pnpm install` while the malicious version was the latest, and (3) downgrade to
the immediately-prior version.
For example: `axios@1.14.0` not `1.14.1`, `debug@4.4.1` not `4.4.2`, `chalk@5.6.0` not
`5.6.1`.

**Trend line:** through April 2026, attacks were roughly monthly.
May through August 2026 accelerated sharply (TanStack, node-ipc, Megalodon/Tiledesk,
`@antv`, TrapDoor, Miasma, IronWorm, and keyv/cacheable), and **September through
December 2026** showed attackers adapting directly to npm 12’s default script block and
Trusted Publishing adoption:

- **Runtime method hooks with no install scripts (`indexed-btree`, September 2026):**
  mimicked `sorted-btree` with zero lifecycle hooks in `package.json`, hiding its loader
  inside `BTree.prototype.set()` and pulling stage-2 payloads via an Ethereum Sepolia
  smart contract—completely bypassing `ignore-scripts` and npm 12’s default
  `allowScripts` gate.
- **Trusted Publishing compromises (`@subql/common@5.8.3`, October 2026; WPPConnect
  `@wppconnect-team/wppconnect@2.4.1` and `@wppconnect/server@2.10.82`, November
  2026):** attackers tampered with source repositories and GitHub Actions publish
  workflows so the legitimate OIDC Trusted Publisher shipped malicious packages carrying
  valid provenance. WPPConnect also dropped install scripts entirely, triggering at
  runtime to exfiltrate `.env` secrets and active WhatsApp sessions.
- **Destructive revocation dead-man’s switch (`tensorlake@0.5.144`, October 2026):**
  ChainDrop / Shai-Hulud lineage compromise using Ethereum smart-contract C2 and a
  `gh-token-monitor` persistence watcher carrying an explicit `rm -rf ~/` home-directory
  wipe routine if the stolen GitHub token is revoked before removing persistence.
- **Cross-ecosystem blockchain C2 (`PolinRider`, November 2026):** DPRK-linked campaign
  spanning npm, Go modules, Packagist, and Chrome extensions using Git history
  rewriting, hidden VS Code task loaders, and decentralized C2 encoded in Ethereum,
  TRON, Aptos, and BSC transaction data.

See [`../compromised-packages.md`](../compromised-packages.md) for the complete active
watch list and per-version IOCs.
The 14-day release-age quarantine in Part 3 still neutralizes the fast-yanked class,
while publish-side and open-time controls live in
[`../guidelines/hardening-ci-cd.md`](../guidelines/hardening-ci-cd.md) and
[`../guidelines/hardening-agent-workspaces.md`](../guidelines/hardening-agent-workspaces.md).

## TanStack Attack: Mechanism and Indicators (2026-05-11)

The TanStack compromise is documented in unusual depth because the maintainer published
a detailed postmortem within hours and StepSecurity’s AI Package Analyst captured the
malware payload. Key facts to use as a current-cadence reference point and as a concrete
IOC source.

**Identifiers**

- GHSA: `GHSA-g7cv-rxg3-hmpx` (primary advisory; full 42-package list).
- CVE: `CVE-2026-45321`.
- CVSS: 9.6 (Critical).
- Patched: `@tanstack/react-router@1.169.9` (malicious versions were
  `1.169.5`-`1.169.8`); other packages similarly fixed.

**Attack mechanism (no npm credentials stolen)**

1. Attacker opened a PR against `TanStack/router` from a renamed fork.
   The PR triggered a `pull_request_target` workflow (`bundle-size.yml`) that ran
   attacker code with secrets in scope.
2. That run poisoned the shared GitHub Actions cache (used by the project’s pnpm store)
   across the fork↔base trust boundary.
3. The next legitimate release workflow (on push to main) loaded the poisoned cache and
   executed malware that read an OIDC token from the runner process via
   `/proc/<pid>/mem`.
4. The malware used the stolen OIDC token to publish 84 versions across 42 `@tanstack/*`
   packages between 19:20:39 and 19:26:14 UTC, bypassing the normal publish step.

**Payload (file-level IOCs)**

- `router_init.js`: ~2.3 MB obfuscated payload placed at package root, not in
  `package.json`’s `files` array.
  SHA-256: `ab4fcadaec49c03278063dd269ea5eef82d24f2124a8e15d7b90f2fa8601266c`.
- Injection mechanism: an `optionalDependencies` entry pointing to an orphan GitHub
  commit, e.g.
  `"@tanstack/setup": "github:tanstack/router#79ac49eedf774dd4b0cfa308722bc463cfe5885c"`.
  The orphan commit is reachable by SHA but not by any branch.
- Trigger: install-time lifecycle script (npm `install` lifecycle).

**Network IOCs (exfiltration over Session messenger / Oxen Privacy Tech Foundation
network)**

- Domains: `filev2.getsession.org`, `seed1.getsession.org`, `seed2.getsession.org`,
  `seed3.getsession.org`.
- TLS certificate pin observed:
  `CN=seed1.getsession.org, O=Oxen Privacy Tech Foundation`.
- Hard to block with traditional egress filters because the protocol is end-to-end
  encrypted. DNS-based block on `*.getsession.org` is the practical defense.

**Persistence and tampering IOCs**

- `.claude/settings.json`—a `SessionStart` hook entry, relevant to Claude Code users.
- `.vscode/tasks.json`—a `folderOpen` task, relevant to VSCode workspaces.
- systemd user service or LaunchAgent for ongoing GitHub-token monitoring.
- Dead-man’s-switch via an npm token literally named
  `IfYouRevokeThisTokenItWillWipeTheComputerOfTheOwner`—designed to discourage
  revocation.
- Commits authored as `claude@users.noreply.github.com` with message
  `chore: update dependencies`—fake “Claude Code” attribution.

**Cross-ecosystem propagation**

Stolen CI/CD tokens were used to publish malicious versions to other registries:

- npm: also hit `@mistralai/*` (separately from PyPI), UiPath, DraftLab, opensearch-js,
  Squawk.
- PyPI: `mistralai@2.4.6`, `guardrails-ai@0.10.1`. This is the first documented
  cross-ecosystem propagation in the campaign and motivates having a hardening guide per
  ecosystem (see
  [research-pypi-supply-chain-hardening.md](research-pypi-supply-chain-hardening.md)).

**What worked as detection**

StepSecurity’s AI Package Analyst surfaced the anomalous `optionalDependencies` pointing
to a non-registry GitHub URL. Socket’s pipeline executed the payload in a sandbox.
Both reported publicly within hours; npm Security yanked the tarballs server-side;
TanStack deprecated all 84 versions and rotated/purged their GitHub Actions caches.

## @antv Mini Shai-Hulud: Mechanism and Indicators (2026-05-19)

The @antv wave is the most significant npm worm since Shai-Hulud 2.0 and the first to
defeat provenance verification.
Microsoft Security and Socket published technical analyses within a day; npm took the
rare step of a mass credential reset.

**Scale and response**

- 639 malicious versions across 323 unique packages, published in a ~22-minute automated
  burst from the compromised `atool` maintainer account (which maintained 547 packages).
- Initial footholds were dormant packages (`jest-canvas-mock`, `size-sensor`) inactive
  for years, so a sudden new version with added lifecycle hooks was itself a tell.
- GitHub removed 640 packages and invalidated **61,274 npm granular access tokens** that
  had write permission and 2FA bypass, the largest npm credential reset to date.

**First forged Sigstore / SLSA provenance**

The worm called Fulcio and Rekor at runtime to mint a valid signing certificate and
transparency-log entry for every package it propagated to, so infected versions showed a
green “verified” provenance badge.
The lesson, now baked into the [CI/CD guide](../guidelines/hardening-ci-cd.md): a valid
attestation proves *which pipeline* built a package, not that the pipeline was honest.
Provenance is a signal, not a guarantee.

**Payload (file-level and behavioural IOCs)**

- ~499 KB obfuscated JS triggered via a `preinstall` hook; execution chain
  `node → shell → bun → payload`; exits immediately unless running on GitHub Actions on
  Linux.
- Scrapes secrets from the `Runner.Worker` process memory by locating the PID via
  `/proc` and grepping for `"...","isSecret":true` patterns, the same runner-memory
  technique as TanStack.
- Injects a sudoers rule (`runner ALL=(ALL) NOPASSWD:ALL`) and modifies `/etc/hosts`.
- Tertiary persistence/exfil: creates public repos with the reversed description
  `niagA oG eW ereH :duluH-iahS` (2,200+ observed).
- Payload SHA-256: `a68dd1e6a6e35ec3771e1f94fe796f55dfe65a2b94560516ff4ac189390dfa1c`
  and `fb5c97557230a27460fdab01fafcfabeaa49590bafd5b6ef30501aa9e0a51142`.
- C2: `t.m-kosche[.]com:443`.

**Representative package IOCs**

`@antv/g@6.4.1`, `@antv/g@6.5.1`, `echarts-for-react@3.1.7`, `size-sensor@1.0.4`. The
full list resolves via a GitHub Advisory Database search for `type:malware` across the
affected scope (e.g. `GHSA-6fr3-r6r6-h4h9` for `@antv/g`).

**node-ipc (2026-05-14): require()-time payload**

Worth noting alongside @antv because it breaks a common assumption.
`node-ipc@9.1.6`, `@9.2.3`, and `@12.0.1` carried an identical ~80 KB stealer appended
to the CommonJS bundle `node-ipc.cjs`. It runs on `require("node-ipc")`, **not** via an
install script, so `ignore-scripts=true` does not stop it.
The account was taken over by re-registering an expired email domain
(`atlantis-software.net`). Exfiltration was over DNS TXT queries to
`sh.azurestaticprovider.net`, which evades HTTP egress filters.
The defense here is the release-age quarantine (the bad versions were yanked within the
cool-off window) plus lockfile review, not `ignore-scripts`.

## keyv / cacheable Worm: Mechanism and Indicators (2026-08-04)

The keyv wave matters less for its scale than for three techniques that each defeat a
control this guide previously treated as sufficient.
Socket flagged `keyv@6.0.0` roughly six minutes after publication; SafeDep, Aikido, and
Wiz published concurrent analyses.

**Scale and response**

Counts differ across vendors because the registry changed faster than any single crawl:
SafeDep recorded 2,234 malicious versions across 444 packages between 09:35 and 13:18
UTC, Aikido at least 1,381 versions across 868 packages, and Socket 442 versions across
353 names. The worm crossed into nine unrelated organisations (`@ornikar`, `@deliveroo`,
`@servicetitan`, `@qlik`, `@onereach`, `@or-sdk`, `@arv-bedrock`, `@adminide-stack`) in
roughly half an hour, moving between orgs every two to seven minutes.
`keyv` alone carries ~127M weekly downloads.
The published `@keyv/*` adapters and the Keyv 5.x line were clean; npm restored earlier
releases as `latest` the same day.

**Technique 1: bring your own runtime**

Stage 1 is `setup.mjs`, a lightly obfuscated Node preinstall hook that detects platform
and architecture, downloads a standalone **Bun 1.3.13** binary from the official
`oven-sh/bun` GitHub releases URL without verification, and executes stage 2 under it.
Stage 2 (`Math_Symbol.js`, ~728 KB, polymorphic basE91 string encoding, modules
`[collector]`, `[dispatcher]`, `[provenance]`, `[publish]`) never runs under Node.

Two consequences. Detection keyed to Node process trees or to `node_modules` script
fields misses the payload entirely.
And “we do not use Bun” is not a control, because the package supplies its own copy.
The June 2026 Hades PyPI campaign used the same bring-your-own-Bun trick from a `.pth`
hook, which is the strongest evidence that this is a deliberate, portable evasion rather
than an implementation detail.

**Technique 2: revocation-triggered dead-man’s switch**

The payload writes a GitHub token and a handler string to
`~/.config/gh-token-monitor/{token,handler}` (mode 600) and installs a watcher at
`~/.local/bin/gh-token-monitor.sh`, persisted as a macOS LaunchAgent
(`com.user.gh-token-monitor`, `RunAtLoad` and `KeepAlive`) or a Linux systemd user
service with `loginctl enable-linger`. The watcher polls the GitHub API every 60
seconds. On an HTTP 4xx, meaning the stolen token has been revoked, it `eval`s the
operator-supplied handler string.
It self-clears after 24 hours.

This inverts standard incident response.
“Rotate credentials immediately” is the trigger condition.
The correct order is: isolate the host, remove the watcher and its unit file, then
revoke from a different clean machine.
The [agent-workspace guide](../guidelines/hardening-agent-workspaces.md) and the npm
playbook’s “If You Have Hits” both lead with this now.

**Technique 3: repository autostart hooks**

Beyond the npm tarball, the campaign wrote a `.claude/settings.json` `SessionStart` hook
and a `.vscode/tasks.json` task with `"runOn": "folderOpen"` into the repository, each
invoking the loader from the other tool’s directory.
Neither path requires `npm install`. Editor and agent defaults only partially blunt
this: VS Code blocks automatic tasks in an untrusted workspace, while **Claude Code’s
Workspace Trust prompt applies to interactive sessions only**—non-interactive headless
runs (`claude -p`) and SDK invocations skip the trust dialog and treat the directory as
trusted unless invoked with `--bare` or `--setting-sources user`. In addition, project
`.claude/settings.json` scalar keys override user `~/.claude/settings.json` (only
list-based permission rules merge across scopes; only managed settings outrank project
settings). Assert explicit user and managed restrictions rather than relying on
interactive trust prompts.
The poisoned files were still present on `main` at the reporting cutoff, so a fresh
clone alone did not clear them.

**Credential targets and exfiltration**

AWS instance metadata (`169.254.169.254/latest/`) and credential chains across regions,
GCP service-account keys, Azure client secrets, Vault tokens
(`/home/runner/.vault-token`, `/run/secrets/VAULT_TOKEN`), Kubernetes service-account
tokens (`/var/run/secrets/kubernetes.io/serviceaccount/token`), npm tokens via
`registry.npmjs.org/-/whoami` and `/-/npm/v1/tokens`, GitHub Actions OIDC and org/repo
secrets, plus TruffleHog-style regex sweeps for bearer tokens and private-key blocks.
Exfiltration goes out over two channels: a `GitHubSender` that creates repos via
`POST /user/repos` and commits via the GraphQL `createCommitOnBranch` mutation, and a
`DomainSender` that resolves destinations via DNS with health checks.
Payloads are AES-256-GCM encrypted (12-byte IV, 16-byte tag) under an embedded operator
public key.

**Propagation and provenance**

The worm enumerates the victim’s packages via `registry.npmjs.org/-/npm/v1/search`,
downloads each tarball, injects the same preinstall hook, recomputes integrity and
shasum fields, bumps the version, and publishes through
`npm OIDC token/exchange/package/`. It then generates DSSE attestation envelopes with
Fulcio certificates and Rekor transparency-log entries, so republished packages carry
provenance that verifies.

**File-level IOCs**

- `setup.mjs` (npm tarball variant), SHA-256
  `54dc7ea54a1317cca0e890a2770630cf7fa6c97813e0cb9d2caa93012b350668`
- `setup.mjs` (`.claude` / `.vscode` variant), SHA-256
  `fd3ca4007b225fdf8de7af4345a19179d5efa8c4bb9205f88cda806e5684b1eb`
- `Math_Symbol.js` / `math_init.js` (identical), SHA-256
  `9fc2570b7cef51c1b8df116d144d11ff4096357be7d2c4c6367cfc2509cf1bcc`
- Temp directories matching `bun-dl-*`; logs at `/tmp/gh-token-monitor.{out,err}.log`

**What actually would have stopped it**

The 14-day cool-off, and little else in the install-side toolkit.
`ignore-scripts` and npm 12’s default-off `allowScripts` block the preinstall path but
not the `.claude`/`.vscode` path.
Provenance verification passes.
A frozen lockfile helps only if it predates the campaign.

* * *

# Part 3: Best Practices for Hardening

## How NPM/PNPM Config Precedence Works

This is the single most important fact in the document, because the entire “override
project-local config” requirement depends on it.
npm and pnpm diverged in how they source settings; treat them separately.

### npm (Layered `.npmrc`)

```
HIGHEST PRIORITY  →  command-line flag (--before, --ignore-scripts, etc.)
                  →  environment variable (NPM_CONFIG_* or npm_config_*)
                  →  project ./.npmrc (the one in the repo you are cwd'd into)
                  →  user ~/.npmrc
                  →  global $PREFIX/etc/npmrc
LOWEST PRIORITY   →  npm builtin defaults
```

- Settings in `~/.npmrc` can be silently overridden by any project-local `.npmrc`,
  including ones that arrive via `git clone` of a third-party repo.
- Environment variables cannot be overridden by any `.npmrc` file.
  Only an explicit command-line flag beats them, and explicit flags are visible to the
  user running the command.
- `NPM_CONFIG_` is the documented prefix; both uppercase and lowercase (`npm_config_`)
  work. Dashes in the config name become underscores in the variable name
  (`minimum-release-age` becomes `NPM_CONFIG_MINIMUM_RELEASE_AGE`).

### pnpm (Workspace YAML and Limited `.npmrc`)

pnpm does **not** read most settings from `.npmrc`. As documented at `pnpm.io/settings`,
pnpm reads only auth and registry settings from `.npmrc`. All other settings
(hoistPattern, nodeLinker, install controls, build allowlists, and similar) come from:

```
HIGHEST PRIORITY  →  command-line flag
                  →  environment variable (see version note below)
                  →  project pnpm-workspace.yaml
                  →  global ~/.config/pnpm/config.yaml
LOWEST PRIORITY   →  pnpm builtin defaults
```

- **Env-var prefix changed in pnpm 11 (and preserved in pnpm 12).** pnpm 10.x reads
  `NPM_CONFIG_*` / `npm_config_*`. pnpm 11 (released 2026-04-28) **no longer reads
  `npm_config_*`**; its env prefix is `PNPM_CONFIG_*` / `pnpm_config_*` (e.g.
  `PNPM_CONFIG_MINIMUM_RELEASE_AGE`). The pnpm 12 Rust rewrite (`12.30.1`) preserves
  pnpm 11’s config layout, lockfile format, and `PNPM_CONFIG_*` prefix.
  See the [pnpm 11 release notes](https://pnpm.io/blog/releases/11.0). Documenting the
  policy in `pnpm-workspace.yaml` avoids the prefix-rename trap entirely.
- `.npmrc` governs auth (`_authToken`, `_auth`) and registry routing (`registry=`,
  `@scope:registry=`) for both npm and pnpm.
  Treat it as the auth/registry file, not the policy file.
- For pnpm, project-level policy (release age, frozen lockfile, `allowBuilds` build
  allowlist, etc.) lives in `pnpm-workspace.yaml` at the workspace root, not `.npmrc` and
  not `package.json`.

### Operational Conclusion

Environment variables are the cross-tool way to enforce process-level defaults, and they
beat any project-local config file, so they survive the “third-party repo ships a config
override” attack. Use the right prefix for the tool: `NPM_CONFIG_*` for npm and pnpm
10.x, `PNPM_CONFIG_*` for pnpm 11 and 12. For pnpm, the durable and reviewable source of
truth is `pnpm-workspace.yaml` (project) or `~/.config/pnpm/config.yaml` (global);
reserve `.npmrc` for auth/registry only.

## The Four-Control Hardening Pattern

Each control attacks a different stage of the kill chain.
Apply all four.

### Control 1: Rolling Release-Age Quarantine (`min-release-age` / `minimumReleaseAge`)

Every current npm-ecosystem package manager now supports a native rolling release-age
window that rejects package versions younger than a configured age without shell date
arithmetic:

- **npm 11.10+ and npm 12 (`12.2.3`):** `min-release-age` (units: **days**; default
  `null`, off). Set via `NPM_CONFIG_MIN_RELEASE_AGE=14` or
  `npm config set min-release-age 14 --location=user`. npm 12 also supports per-package
  exemptions with `min-release-age-exclude`.
- **pnpm 10.16–10.x:** `NPM_CONFIG_MINIMUM_RELEASE_AGE=20160` (units: **minutes**;
  `20160` = 14 days).
- **pnpm 11 and pnpm 12 (`12.30.1`):** `minimumReleaseAge: 20160` in
  `pnpm-workspace.yaml` (or `PNPM_CONFIG_MINIMUM_RELEASE_AGE=20160`; pnpm 11/12 ignores
  `NPM_CONFIG_*`). pnpm 11/12 defaults this to `1440` (1 day); raise it to `20160`.
  Exempt individual packages via `minimumReleaseAgeExclude` in `pnpm-workspace.yaml`
  only through the documented exception process.
- **Yarn Berry (4.10+):** `npmMinimalAgeGate: 20160` (minutes) in `.yarnrc.yml`.
  Defaults to `0` (disabled) on Yarn `4.10`–`4.14`, and **`1d` starting in Yarn
  `4.15+`** ([yarnpkg/berry#7135](https://github.com/yarnpkg/berry/pull/7135)).
  Per-package age-gate exemptions use `npmPreapprovedPackages` in `.yarnrc.yml`.
- **Bun (1.3+):** `minimumReleaseAge = 1209600` (units: **seconds**, or duration strings
  like `"14d"`) under `[install]` in `bunfig.toml`. Defaults to **`null` (off by
  default)**, so you must opt in explicitly.
  Global config lives at `$XDG_CONFIG_HOME/.bunfig.toml` or `~/.bunfig.toml` and is
  overridden by project-local `./bunfig.toml`; commit `./bunfig.toml` per repository as
  well. Exemptions use `minimumReleaseAgeExcludes`.

**Catches:** every fast-yanked attack.
Malicious versions are detected within minutes to hours and yanked, but they remain too
new to resolve for 14 days regardless.
Survives clock skew and does not drift if a shell stays open for days.

### Control 2: `NPM_CONFIG_BEFORE` (Legacy Fallback for npm `< 11.10`)

For **npm versions older than 11.10** (which lack `min-release-age`), fall back to
`NPM_CONFIG_BEFORE`, computed dynamically as “now minus 14 days” in ISO 8601 format.

- **Do not set both `NPM_CONFIG_BEFORE` and `NPM_CONFIG_MIN_RELEASE_AGE` at once** on
  npm: pick `NPM_CONFIG_MIN_RELEASE_AGE=14` on npm 11.10+ / 12, and keep
  `NPM_CONFIG_BEFORE` only on npm `< 11.10`.
- **Bypass per command (legacy):** `NPM_CONFIG_BEFORE= npm install`, or
  `npm install --before=2026-06-01T00:00:00Z` for an explicit date.

### Release-Age Controls: Name and Unit Cheat Sheet

The names and units differ across tools and across versions.
Pick the row for your tool and version, then set exactly one release-age control.

| Tool | Setting (env var or config key) | Unit | Default | Available in |
| --- | --- | --- | --- | --- |
| npm 11.10+ / 12 | `NPM_CONFIG_MIN_RELEASE_AGE` (`min-release-age`) | days (integer) | `null` (off) | npm 11.10+ |
| npm `< 11.10` (legacy) | `NPM_CONFIG_BEFORE` (`before`) | absolute ISO 8601 date | none | legacy fallback |
| pnpm 10.16–10.x | `NPM_CONFIG_MINIMUM_RELEASE_AGE` | minutes (integer) | none | pnpm 10.16–10.x |
| pnpm 11 / 12 (`12.30.1`) | `minimumReleaseAge` in `pnpm-workspace.yaml` (env: `PNPM_CONFIG_MINIMUM_RELEASE_AGE`) | minutes (integer) | `1440` (1 day) | pnpm 11+ |
| Yarn Berry 4.10+ | `npmMinimalAgeGate` in `.yarnrc.yml` | minutes or duration | `0` (`4.10`–`4.14`); `1d` (`4.15+`) | Yarn 4.10+ |
| Bun 1.3+ | `minimumReleaseAge` in `bunfig.toml` | seconds or duration | `null` (off) | Bun 1.3+ |

Rules:

- For **npm 11.10+ and npm 12**, use `NPM_CONFIG_MIN_RELEASE_AGE=14` and do **not** set
  `NPM_CONFIG_BEFORE` alongside it.
- For **pnpm 10.x**, `NPM_CONFIG_MINIMUM_RELEASE_AGE=20160` is the native control.
- For **pnpm 11 and 12**, the `NPM_CONFIG_*` names are not read at all.
  Set `minimumReleaseAge: 20160` in `pnpm-workspace.yaml` (or
  `PNPM_CONFIG_MINIMUM_RELEASE_AGE=20160`).
- On npm, the warning “Unknown env config ‘minimum-release-age’” is expected if you also
  export the pnpm 10.x spelling; npm still functions.
  Do not “fix” it by renaming the variable.

### Control 3: Lifecycle Script Blocking (`allowScripts` / `NPM_CONFIG_IGNORE_SCRIPTS`)

Blocks `preinstall`, `install`, `postinstall`, `prepublish`, and `prepare` scripts—and
implicit `node-gyp` builds—from executing arbitrary code during install.
This removes the primary exfiltration vector in worm-class attacks (Shai-Hulud 1.0/2.0,
SAP wave, TanStack, Miasma, keyv, Tensorlake).
Runtime payloads (`qix`, `node-ipc`, `indexed-btree`, WPPConnect) do not depend on
install scripts, which is why Control 1 remains necessary alongside script blocking.

- **npm 12 (`12.2.3`):** **blocks dependency lifecycle scripts and implicit `node-gyp`
  builds by default** via `package.json` `allowScripts` (managed with
  `npm approve-scripts` / `npm install-scripts`). npm 12 also defaults `allow-git` and
  `allow-remote` to `"none"`, blocking unreviewed git and remote-tarball dependencies
  unless `--allow-git` or `--allow-remote` is passed.
- **npm `< 12` and pnpm 10.x:** export `NPM_CONFIG_IGNORE_SCRIPTS=true` (keep it set on
  npm 12 too for defense in depth and cross-machine coverage).
- **pnpm 11 and 12:** default `strictDepBuilds: true` and allowlist trusted build
  scripts via the `allowBuilds` map in `pnpm-workspace.yaml`.
- **Yarn Berry:** set `enableScripts: false` (default in Yarn 4.14+) and allowlist
  specific packages via `dependenciesMeta.<pkg>.built: true` in `package.json`.
- **Caveat:** blocks legitimate postinstall users such as `lefthook`, `husky`,
  `esbuild`, `swc`, `sharp`, `canvas`, `node-gyp`-based packages, `puppeteer`,
  `playwright`, and `cypress`. See “Pinning Install Scripts” below for opt-in allowlist
  patterns.
- **Bypass per command:** `NPM_CONFIG_IGNORE_SCRIPTS=false pnpm install` inside a
  workspace you trust (or approve specific versioned entries via `npm approve-scripts` /
  `allowBuilds`). Knowingly opt out, never by default.

### Control 4: `NPM_CONFIG_FROZEN_LOCKFILE` (pnpm) or `npm ci` (npm)

pnpm refuses `pnpm install` if it would modify the lockfile.
Equivalent of `npm ci`. Forces every dependency change to be an explicit, intentional
human action.

- **Catches:** transitive-dep version drift if a sub-dep re-resolves to a brand-new bad
  version during a normal `install`.
- **Bypass:** `NPM_CONFIG_FROZEN_LOCKFILE=false pnpm add some-pkg` (or
  `pnpm add --no-frozen-lockfile some-pkg`) when intentionally adding or upgrading.
- **npm:** no environment variable for this.
  Use `npm ci` instead of `npm install` for non-mutating installs, and
  `npm install <pkg>` only when mutating.

## Per-Package-Manager Coverage Matrix

| Control | npm 12 (`12.2.3`) | pnpm 10.16–12 (`12.30.1`) | yarn 1.x (classic) | yarn 2+ (berry 4.10+) | bun (1.3+) |
| --- | :---: | :---: | :---: | :---: | :---: |
| Rolling release-age | ✓ `min-release-age` (11.10+; days; default `null`) | ✓ `minimumReleaseAge` (minutes; default `1440` in v11/v12) | ✗ | ✓ `npmMinimalAgeGate` (default `0` on `4.10`–`4.14`, `1d` on `4.15+`) | ✓ `minimumReleaseAge` in `bunfig.toml` (seconds; default `null` / OFF) |
| Age-gate per-package exemption | ✓ `min-release-age-exclude` | ✓ `minimumReleaseAgeExclude` in `pnpm-workspace.yaml` | ✗ | ✓ `npmPreapprovedPackages` in `.yarnrc.yml` | ✓ `minimumReleaseAgeExcludes` in `bunfig.toml` |
| Block install scripts | ✓ **blocked by default** in npm 12 (incl. implicit `node-gyp`); `ignore-scripts` on `< 12` | ✓ `ignoreScripts: true` / `strictDepBuilds: true` | ✓ (`--ignore-scripts` flag or rc) | ✓ `enableScripts: false` (default in 4.14+) | ✓ `--ignore-scripts` / `ignoreScripts = true` |
| Opt-in script allowlist | ✓ `allowScripts` in `package.json` (`npm approve-scripts` / `npm install-scripts`; `< 12`: none) | ✓ `allowBuilds` map in `pnpm-workspace.yaml` (v11/v12); `onlyBuiltDependencies` in `package.json` (10.x) | ✗ | ✓ `dependenciesMeta.<pkg>.built: true` in `package.json` (not `npmPreapprovedPackages`) | ✓ `trustedDependencies` array in `package.json` |
| Frozen lockfile | use `npm ci` | ✓ `--frozen-lockfile` / env var | `yarn install --frozen-lockfile` | `yarn install --immutable` | `bun install --frozen-lockfile` |
| Block git / remote URL deps | ✓ `allow-git` / `allow-remote` default `"none"` | explicit config | ✗ | explicit config | explicit config |

**Strategic takeaway:**

- **pnpm 11 and 12 (`12.30.1`, Rust rewrite)** deliver all four protections with
  security-by-default (`minimumReleaseAge` defaults to `1440` = 1 day, raise to `20160`;
  `strictDepBuilds: true`; `allowBuilds` map in `pnpm-workspace.yaml`); pnpm 12
  preserves v11’s config, lockfile format, and `PNPM_CONFIG_*` prefix.
- **npm 12 (`12.2.3`)** closed the script-execution gap: dependency lifecycle scripts
  and implicit `node-gyp` builds are blocked by default via `package.json`
  `allowScripts` (`npm approve-scripts` / `npm install-scripts`), and `allow-git` /
  `allow-remote` default to `"none"`. However, `min-release-age` still defaults to
  `null` (off), so you must opt in to `NPM_CONFIG_MIN_RELEASE_AGE=14`. (On npm `< 12`,
  there is no per-package script allowlist; use `NPM_CONFIG_IGNORE_SCRIPTS=true` and, on
  `< 11.10`, `NPM_CONFIG_BEFORE`.)
- **Yarn Berry (4.10+)** provides rolling release-age (`npmMinimalAgeGate`, defaulting
  to `0` on `4.10`–`4.14` and `1d` from `4.15+`), age-gate exemptions via
  `npmPreapprovedPackages`, script blocking (`enableScripts: false`), per-package script
  allowlisting via `dependenciesMeta.<pkg>.built: true` in `package.json`, and lockfile
  immutability.
- **Yarn classic (1.x)** has no rolling-window or date-pinned quarantine.
  Defense is limited to `ignore-scripts`, lockfile immutability, and external scanners.
- **Bun (1.3+)** supports `minimumReleaseAge` (in seconds, defaulting to **`null` /
  off**), `minimumReleaseAgeExcludes`, `trustedDependencies`, and `--ignore-scripts`.
  Global config lives at `$XDG_CONFIG_HOME/.bunfig.toml` or `~/.bunfig.toml` and is
  overridden by project `./bunfig.toml`, so commit `./bunfig.toml` per project as well.

**Recommendation for new projects:** prefer pnpm 11/12 or npm 12+ with explicit 14-day
release-age gating enabled.

## The Single Source-of-Truth Hardening Script

Create one file, `~/.npm-hardening.sh`, in POSIX shell syntax.
Source it from every shell init that matters.
The same file works on macOS, Linux, and WSL.

```sh
# ~/.npm-hardening.sh—POSIX sh; works in bash, zsh, dash, sh

# Rolling 14-day quarantine for npm 11.10+ and npm 12 (units: days).
export NPM_CONFIG_MIN_RELEASE_AGE=14

# Legacy fallback ONLY for npm < 11.10 (do NOT set alongside NPM_CONFIG_MIN_RELEASE_AGE):
# NPM_HARDENING_BEFORE="$(date -u -v-14d '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null \
#   || date -u -d '14 days ago' '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null)"
# [ -n "$NPM_HARDENING_BEFORE" ] && export NPM_CONFIG_BEFORE="$NPM_HARDENING_BEFORE"
# unset NPM_HARDENING_BEFORE

# pnpm 10.16-10.x native rolling check; 20160 = 14 days in minutes.
export NPM_CONFIG_MINIMUM_RELEASE_AGE=20160

# pnpm 11 and pnpm 12 (12.30.1) ignore NPM_CONFIG_* and use PNPM_CONFIG_* plus
# pnpm-workspace.yaml / ~/.config/pnpm/config.yaml.
export PNPM_CONFIG_MINIMUM_RELEASE_AGE=20160

# Defeat install scripts (default on npm 12; required on npm < 12 and pnpm 10.x).
export NPM_CONFIG_IGNORE_SCRIPTS=true

# pnpm 10.x only: refuse mutating installs. npm warns and ignores; harmless.
export NPM_CONFIG_FROZEN_LOCKFILE=true
```

The next several sections wire this file into each platform and shell.

## Setup: macOS

### zsh (macOS Default Since 10.15)

zsh on macOS reads `~/.zshenv` for every invocation: interactive, login, scripts,
subshells. Adding the sourcer there gives universal coverage.

```sh
# Append to ~/.zshenv
[ -r "$HOME/.npm-hardening.sh" ] && . "$HOME/.npm-hardening.sh"
```

If your `~/.zshenv` already loops over a directory of `.zsh` files, drop a one-line file
instead: `~/.zshenv.d/npm-hardening.zsh` containing the same source line.

### bash (Interactive)

```sh
# Append to ~/.bashrc
[ -r "$HOME/.npm-hardening.sh" ] && . "$HOME/.npm-hardening.sh"
```

### bash (Login)

macOS Terminal.app opens login shells by default.
iTerm2, VSCode, and most agent terminals open non-login shells.
Cover both by adding the sourcer to both `~/.bash_profile` (or `~/.profile`) and
`~/.bashrc`.

```sh
# Append to ~/.bash_profile or ~/.profile (whichever exists; create if neither)
[ -r "$HOME/.npm-hardening.sh" ] && . "$HOME/.npm-hardening.sh"
```

### fish

```fish
# Append to ~/.config/fish/conf.d/npm-hardening.fish
set -gx NPM_CONFIG_MIN_RELEASE_AGE 14
set -gx NPM_CONFIG_MINIMUM_RELEASE_AGE 20160
set -gx PNPM_CONFIG_MINIMUM_RELEASE_AGE 20160
set -gx NPM_CONFIG_IGNORE_SCRIPTS true
set -gx NPM_CONFIG_FROZEN_LOCKFILE true
# Legacy fallback ONLY for npm < 11.10 (remove NPM_CONFIG_MIN_RELEASE_AGE if using):
# set -gx NPM_CONFIG_BEFORE (date -u -v-14d '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null; or date -u -d '14 days ago' '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null)
```

fish does not source POSIX files cleanly, so reproduce the exports directly.
Files under `~/.config/fish/conf.d/` are auto-sourced.

### Verification (Any Shell on macOS)

```sh
npm config get min-release-age        # 14
npm config get ignore-scripts         # true
pnpm config get minimumReleaseAge     # 20160 (pnpm 11/12; pnpm 10.x: minimum-release-age)
pnpm config get ignore-scripts        # true
pnpm config get frozen-lockfile       # true
```

`npm` prints “Unknown env config ‘frozen-lockfile’ / ‘minimum-release-age’” warnings for
the pnpm 10.x spellings; npm still functions correctly.

## Setup: Linux (Debian/Ubuntu/Fedora/RHEL/Arch)

### bash (Interactive, Non-Login)

`~/.bashrc` is the workhorse on most distros and gets sourced by every interactive bash.

```sh
# Append to ~/.bashrc
[ -r "$HOME/.npm-hardening.sh" ] && . "$HOME/.npm-hardening.sh"
```

### bash (Login)

Useful for SSH sessions and terminal multiplexers that launch login shells.

```sh
# Append to ~/.bash_profile or ~/.profile (whichever exists)
[ -r "$HOME/.npm-hardening.sh" ] && . "$HOME/.npm-hardening.sh"
```

### zsh

```sh
# Append to ~/.zshenv
[ -r "$HOME/.npm-hardening.sh" ] && . "$HOME/.npm-hardening.sh"
```

### fish

Same recipe as macOS fish above.

### systemd User Environment (Linux-Specific)

The cleanest way to make the variables present in every process started by a user
session, including non-interactive children launched by GUI applications or systemd user
units, is `environment.d`:

```ini
# ~/.config/environment.d/npm-hardening.conf
NPM_CONFIG_MIN_RELEASE_AGE=14
NPM_CONFIG_MINIMUM_RELEASE_AGE=20160
PNPM_CONFIG_MINIMUM_RELEASE_AGE=20160
NPM_CONFIG_IGNORE_SCRIPTS=true
NPM_CONFIG_FROZEN_LOCKFILE=true
```

Because `NPM_CONFIG_MIN_RELEASE_AGE` and `minimumReleaseAge` are rolling durations
rather than static timestamps, `environment.d` needs no periodic refresh timer on npm
11.10+ / 12 or pnpm 10.16+. Only legacy npm `< 11.10` using `NPM_CONFIG_BEFORE` needs a
timer or cron job to recompute the cutoff date.

## Setup: Windows

### PowerShell 7 (pwsh)

Find your profile path with `$PROFILE` in PowerShell.
Common location: `C:\Users\<you>\Documents\PowerShell\Microsoft.PowerShell_profile.ps1`.
Create the file if it does not exist.

```powershell
# Append to $PROFILE
$env:NPM_CONFIG_MIN_RELEASE_AGE = "14"
$env:NPM_CONFIG_MINIMUM_RELEASE_AGE = "20160"
$env:PNPM_CONFIG_MINIMUM_RELEASE_AGE = "20160"
$env:NPM_CONFIG_IGNORE_SCRIPTS = "true"
$env:NPM_CONFIG_FROZEN_LOCKFILE = "true"
# Legacy fallback ONLY for npm < 11.10 (remove NPM_CONFIG_MIN_RELEASE_AGE if using):
# $env:NPM_CONFIG_BEFORE = (Get-Date).ToUniversalTime().AddDays(-14).ToString("yyyy-MM-ddTHH:mm:ssZ")
```

### PowerShell 5 (Windows PowerShell)

Profile path:
`C:\Users\<you>\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1`. Same body
as PS7.

### Persistent User-Wide (Survives Reboot, Visible to All Shells)

Setting the variables in the user’s registry hive makes them visible to cmd, PowerShell,
and any GUI-launched process the user starts:

```powershell
[Environment]::SetEnvironmentVariable("NPM_CONFIG_MIN_RELEASE_AGE", "14", "User")
[Environment]::SetEnvironmentVariable("NPM_CONFIG_MINIMUM_RELEASE_AGE", "20160", "User")
[Environment]::SetEnvironmentVariable("PNPM_CONFIG_MINIMUM_RELEASE_AGE", "20160", "User")
[Environment]::SetEnvironmentVariable("NPM_CONFIG_IGNORE_SCRIPTS", "true", "User")
[Environment]::SetEnvironmentVariable("NPM_CONFIG_FROZEN_LOCKFILE", "true", "User")
```

No scheduled Task Scheduler refresh is needed on npm 11.10+ / 12 or pnpm 10.16+; only
legacy npm `< 11.10` using `NPM_CONFIG_BEFORE` requires daily recomputation.

### cmd.exe

cmd is rarely used as a primary shell.
If you need it, the persistent registry-based approach above is the only path; cmd has
no init file equivalent to `.bashrc`. The `setx` command writes the same registry
entries:

```cmd
setx NPM_CONFIG_MIN_RELEASE_AGE 14
setx NPM_CONFIG_MINIMUM_RELEASE_AGE 20160
setx PNPM_CONFIG_MINIMUM_RELEASE_AGE 20160
setx NPM_CONFIG_IGNORE_SCRIPTS true
setx NPM_CONFIG_FROZEN_LOCKFILE true
```

Note: `setx` does not affect the current cmd session; open a new shell to pick up the
values.

### Git Bash

Git Bash reads POSIX init files at `~/.bashrc` and `~/.bash_profile`. Drop the same
`~/.npm-hardening.sh` into your Git Bash home directory (path resolves to something like
`C:\Users\<you>\.npm-hardening.sh`), then add the sourcer line to `~/.bashrc`:

```sh
[ -r "$HOME/.npm-hardening.sh" ] && . "$HOME/.npm-hardening.sh"
```

### WSL (Ubuntu, Debian, Fedora under Windows)

WSL behaves like Linux.
Follow the Linux recipes above.
The Windows-side environment variables do not automatically propagate into WSL by
default; configure WSL’s user environment independently.

## Setup: CI Runners

CI environments do not source user shell init, so inject `NPM_CONFIG_MIN_RELEASE_AGE=14`
(or `NPM_CONFIG_BEFORE` on legacy npm `< 11.10`), `NPM_CONFIG_IGNORE_SCRIPTS=true`, and
pnpm’s `pnpm-workspace.yaml` / `PNPM_CONFIG_MINIMUM_RELEASE_AGE=20160` explicitly into
the runner environment, run frozen-lockfile installs (`npm ci` /
`pnpm install --frozen-lockfile`), and scan lockfiles with a pinned `osv-scanner`
binary.
For the maintained GitHub Actions workflow and runner-pinning notes—applicable by
the same pattern to GitLab CI, CircleCI, Buildkite, and Jenkins—see
[`../guidelines/hardening-npm.md#ci-enforcement`](../guidelines/hardening-npm.md#ci-enforcement).

## Pinning Install Scripts (Opt-In Execution)

With lifecycle scripts blocked by default (npm 12, pnpm 11/12, Yarn 4.14+) or via
`ignore-scripts=true`, legitimate native tools still need opt-in execution.
Allow them narrowly per package rather than re-enabling scripts globally.

### npm 12 (`12.2.3+`): `allowScripts` in `package.json`

npm 12 blocks dependency lifecycle scripts and implicit `node-gyp` builds by default.
Manage per-package, version-pinned approvals via `npm approve-scripts` (alias for
`npm install-scripts approve`) and `npm install-scripts`:

```sh
npm install-scripts ls
npm install-scripts approve esbuild     # or: npm approve-scripts esbuild
npm rebuild
```

Approved entries are committed in root `package.json` under `"allowScripts"` (pinned to
exact versions such as `"esbuild@0.28.2": true`). npm 12 also defaults `allow-git` and
`allow-remote` to `"none"`, requiring `--allow-git` / `--allow-remote` for non-registry
dependencies.

**Legacy fallback (npm `< 12`):** older npm versions have no per-package script
allowlist. Install with `--ignore-scripts`, then invoke trusted setup binaries manually
(for example `lefthook install`).

### pnpm 11 and pnpm 12 (`12.30.1`): `allowBuilds` in `pnpm-workspace.yaml`

In pnpm 11 and the pnpm 12 Rust rewrite (`12.30.1`), `allowBuilds` is a boolean map in
**`pnpm-workspace.yaml`** (not `package.json`):

```yaml
# pnpm-workspace.yaml
allowBuilds:
  esbuild: true
  lefthook: true
  sharp: true
```

pnpm 12 preserves pnpm 11’s `pnpm-workspace.yaml` layout, lockfile format, and
`PNPM_CONFIG_*` environment variables.
When migrating from pnpm 10.x, convert `onlyBuiltDependencies` /
`neverBuiltDependencies` from `package.json` into the `allowBuilds` map in
`pnpm-workspace.yaml`.

### pnpm 10.x (Legacy): `onlyBuiltDependencies` in `package.json`

```json
{
  "pnpm": {
    "onlyBuiltDependencies": ["esbuild", "lefthook", "sharp"]
  }
}
```

### Yarn Berry: `dependenciesMeta` in `package.json`

With `enableScripts: false` (default in Yarn 4.14+), allowlist build scripts for
specific packages via `dependenciesMeta.<pkg>.built: true` in root `package.json` (do
**not** confuse this with `npmPreapprovedPackages` in `.yarnrc.yml`, which is Yarn’s
release-age exemption list):

```json
{
  "dependenciesMeta": {
    "esbuild": {
      "built": true
    }
  }
}
```

### Bun: `trustedDependencies` in `package.json`

```json
{
  "trustedDependencies": ["esbuild", "lefthook"]
}
```

## IOC Feeds

Use multiple feeds. Each has gaps; the union catches everything in practice.

### Tier 1: Free, Machine-Readable, Comprehensive

| Feed | Coverage | How to Consume | Update Lag |
| --- | --- | --- | --- |
| **OSV.dev** | All ecosystems including npm; malicious packages tagged with `MAL-*` IDs | REST: `POST https://api.osv.dev/v1/query`; bulk via `osv-scanner --download-offline-databases`; raw Git mirror at `github.com/google/osv.dev` | Minutes after upstream advisory |
| **GitHub Advisory Database (GHSA)** | Backs `npm audit`; npm plus several other ecosystems | `gh api graphql` for `securityAdvisories`; `npm audit` and `pnpm audit` for installed packages | Minutes; npm publishes here first |
| **deps.dev** (Google) | Dependency graph and vulnerability rollups | REST: `GET https://api.deps.dev/v3/systems/npm/packages/<name>` | Same as OSV (shares data) |

### Tier 2: Free Public Feeds with Attack-Specific Reporting

| Feed | Coverage | How to Consume |
| --- | --- | --- |
| **Aikido Intel** | Live tracker; novel-attack writeups; affected-package lists for every named campaign | Web at `aikido.dev/intel`; CLI `npm install -g @aikidosec/safe-chain` |
| **StepSecurity Blog** | Frequently the first public detector (detected TanStack within 20 minutes); publishes IOC tables | RSS at `stepsecurity.io/blog/feed` |
| **Socket.dev Advisories** | Per-package risk scoring; novel-attack tracking; sandboxed package execution | Free tier: web UI plus `socket.dev/npm/package/<name>`; CLI `npm install -g socket` |
| **Datadog Security Labs** | Worm-pattern analysis; deep technical posts | Blog: `securitylabs.datadoghq.com` |
| **Wiz Threat Intel** | Pre-built queries; some content gated | `threats.wiz.io` |
| **Unit 42 (Palo Alto)** | “Monitoring npm supply chain attacks” living doc, kept current | `unit42.paloaltonetworks.com/monitoring-npm-supply-chain-attacks` |
| **CISA Alerts** | US-CERT advisories for major incidents (Axios and Shai-Hulud got CISA writeups) | `cisa.gov/news-events/alerts` |

### Tier 3: Commercial (for SLAs or Private-Package Coverage)

- **Snyk Vulnerability DB**: comprehensive; paid above small-team tier.
- **Phylum**: built around supply-chain-attack use case specifically.
- **JFrog Xray**: fits if you are already on Artifactory.
- **Sonatype OSS Index**: free public read-only API; paid for advanced features.

### Curated Single-File IOC Dumps (Community)

For specific named campaigns, individual researchers publish JSON lists of exact
`package@version` pairs that can be grep’d against lockfiles directly:

- **Shai-Hulud 2.0**: `https://blog.ehsan.it/shai-hulud-v2-ioc.json`
  (community-maintained; cross-check with vendor lists).
- **TanStack (2026-05-11)**: see
  [tanstack.com postmortem](https://tanstack.com/blog/npm-supply-chain-compromise-postmortem)
  for the full 84-version list.

### Subscribe-and-Watch Playbook

1. Add the StepSecurity RSS and Aikido Intel pages to daily reading.
2. Run `osv-scanner` against every lockfile in CI on every PR.
3. Weekly:
   `gh api graphql -f query='query{securityAdvisories(ecosystem:NPM, publishedSince:"YYYY-MM-DD"){...}}'`
   piped to a Slack or email channel.

## Local Scanning Tools

The chain: snapshot what is installed, check against feeds, act.

### `osv-scanner` (Google, Free, Go Binary)

Recommended baseline.
Install prebuilt binaries from `github.com/google/osv-scanner/releases` for
macOS/Linux/Windows, or
`go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest`.

```bash
# scan a single project
osv-scanner scan -L pnpm-lock.yaml
osv-scanner scan -L package-lock.json

# scan recursively from cwd
osv-scanner scan source -r .

# offline mode (download DB once, scan in air-gapped env)
osv-scanner --offline --download-offline-databases ./osvdb
```

Supports `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, plus 16+ other ecosystems.
Output JSON with `--format json`.

### `npm audit` and `pnpm audit`

Backed by GHSA. Run after every lockfile change.

```bash
pnpm audit --audit-level=moderate
npm audit --audit-level=moderate
```

Caveat: surfaces vulnerabilities, not always *malicious* packages.
The distinction matters.
For pure supply-chain-attack detection, OSV is more direct.

### `socket` CLI

```bash
npm install -g socket
socket scan create .            # uploads manifest, returns risk report
socket npm install <pkg>        # wraps npm with pre-install supply-chain checks
```

Free tier covers public packages.
Strong on novel-attack detection because Socket executes packages in a sandbox.

### `aikido safe-chain`

```bash
npm install -g @aikidosec/safe-chain
safe-chain npm install <pkg>    # wrapper similar to socket
```

Free, opinionated toward blocking obviously-suspicious packages at install time.

### `npq` (npm-Quarantine, Community)

```bash
npm install -g npq
npq install some-package
```

Wraps `npm install` with basic supply-chain checks first.

### Manual Lockfile Grep Against a Known-Bad List

When a brand-new IOC list drops and you do not want to wait for `osv-scanner` to ingest
it, grep directly:

```bash
#!/usr/bin/env bash
# Usage: scan-iocs.sh /path/to/lockfile  ioc1@ver  ioc2@ver  ...
LOCK="$1"; shift
for ioc in "$@"; do
  pkg="${ioc%@*}"; ver="${ioc##*@}"
  case "$LOCK" in
    *pnpm-lock.yaml)
      grep -qE "['/]${pkg}@${ver}[:'(]" "$LOCK" && echo "HIT: $ioc" ;;
    *package-lock.json)
      grep -B1 "\"version\": \"${ver}\"" "$LOCK" \
        | grep -q "\"node_modules/${pkg}\"" && echo "HIT: $ioc" ;;
    *yarn.lock)
      grep -qE "^\"?${pkg}@${ver}\"?:" "$LOCK" && echo "HIT: $ioc" ;;
  esac
done
```

## Operational Checklist

### Initial Setup (Every Workstation)

- [ ] Create `~/.npm-hardening.sh` (or platform equivalent).
- [ ] Hook it from every shell init that matters: bash plus zsh, login plus non-login.
- [ ] Verify: `npm config get min-release-age`, `pnpm config get minimumReleaseAge`,
  `npm config get ignore-scripts`.
- [ ] Run `osv-scanner -r .` from each workspace root; investigate any hits.
- [ ] Rotate any plaintext `_authToken` in `~/.npmrc` to a read-only token
  (`npm token create --read-only`).

### Per-Project (When Adding or Removing Dependencies)

- [ ] To intentionally install a fresh package, prefer a per-package exclusion
  (`min-release-age-exclude`, `minimumReleaseAgeExclude`, `npmPreapprovedPackages`,
  `minimumReleaseAgeExcludes`) or a **surgical** install that does not relax the global
  gate: verify first
  (`npm view <pkg>@<version> _npmUser maintainers time.<version> dist.integrity dist.tarball`),
  then install from the `dist.tarball` URL (passing `--allow-remote` on npm 12) or a
  pinned git ref (passing `--allow-git` on npm 12). See
  [`../guidelines/hardening-npm.md`](../guidelines/hardening-npm.md) → “Step 4”. Only
  when no exclude, tarball, or git ref is usable, relax the quarantine inline for one
  command (never `export` it):
  `NPM_CONFIG_MIN_RELEASE_AGE=0 NPM_CONFIG_MINIMUM_RELEASE_AGE=0 PNPM_CONFIG_MINIMUM_RELEASE_AGE=0 pnpm add --no-frozen-lockfile <pkg>@<exact-version>`.
- [ ] After lockfile change, run `osv-scanner scan -L <new lockfile>`.
- [ ] Commit lockfile.

### Weekly

- [ ] Skim Aikido Intel, StepSecurity, and Unit 42 living doc for new named attacks.
  Add their IOC lists to a local `known-bad.txt` if relevant.
- [ ] If still running legacy npm `< 11.10` with `NPM_CONFIG_BEFORE`, refresh the date
  cutoff in long-lived shell sessions (rolling `NPM_CONFIG_MIN_RELEASE_AGE=14` needs no
  refresh).

### When a New Named Attack Drops

- [ ] Run the grep recipe against every lockfile in your workspace with that attack’s
  IOC list.
- [ ] If you have hits: **remove host persistence first** (`gh-token-monitor` watchers
  in keyv and Tensorlake trigger destructive handlers on token revocation), then revoke
  every npm, GitHub, and cloud token reachable from any machine that ran `pnpm install`
  while the malicious version was live.
  Check `~/.npmrc`, `~/.gitconfig`, `~/.aws/credentials`, `~/.config/gh/`, and repo
  `.claude/` / `.vscode/` configs for traces.
- [ ] Pin to the last known-good version in `package.json`. Run
  `pnpm install --before=<date-of-known-good>` (or install against the cool-off window).
  Commit.
- [ ] Subscribe to the affected project’s GitHub Security Advisories.

## Common Questions

**Why 14 days, and does it block legitimate security patches that landed in that
window?** Yes, by design.
14 days is the repo-wide default (see
[README, The Default Policy](../README.md#the-default-policy-a-14-day-cool-off)): most
malicious publishes are detected within 3-7 days, but the slowest-detected ones run
longer (the `ctx` PyPI takeover was live ~10 days), so 14 days covers the realistic tail
at near-zero cost on routine upgrades.
The trade-off is 14 days of delayed security patches versus the supply-chain-malware
exposure window. For a genuinely urgent CVE, take the documented
[exception](../README.md#the-exception-process): opt out per command, pin the exact
version, and log it.
`npm-check-updates --cooldown 14` enforces the same window at upgrade-decision time.

**How does this interact with Renovate or Dependabot?** Both have native equivalents,
and both operate at a different layer than the package manager.

- **Renovate:** `minimumReleaseAge: "14 days"` in `renovate.json`. No default; opt in.
  `internalChecksFilter` defaults to `strict`, so a branch is not created until the
  check passes.
- **Dependabot:** the `cooldown` block in `.github/dependabot.yml`, with `default-days`
  plus optional `semver-major-days` / `semver-minor-days` / `semver-patch-days` and
  `include` / `exclude` lists (150 entries each).
  **Since 2026-07-14 Dependabot applies a 3-day cooldown by default with no
  configuration.** It covers version updates only; security updates still open
  immediately, which is the behaviour you want.

Set a window in **both** layers.
They are not redundant, because they gate different events: the bot gates *when a pull
request is proposed*, and the package manager gates *what a resolution may install*. A
bot-only cooldown is bypassed by `npm install pkg@latest` typed by hand, by a CI job
that regenerates the lockfile, and by transitive dependencies the bot never proposes.
Renovate’s own docs recommend configuring it in both places; for npm it also passes
`--before=<date>` during lockfile updates to keep the two aligned.

**What about a private registry or npm Enterprise?** Mirror to Verdaccio, Artifactory,
or Nexus with a delay-replication policy (Artifactory has a “version-quarantine”
feature).
That moves the quarantine into the registry layer and protects the whole org at
once. Out of scope here, but the strongest org-level posture.

**My CI runs `npm ci` (or `pnpm install --frozen-lockfile`). Am I safe?** Only as safe
as your lockfile.
If a developer ran `pnpm add` on a fresh machine without the hardening,
a malicious version is now baked into the committed lockfile, and CI happily installs
it. Defense in depth: enforce hardening in CI too (set variables in the runner before
`pnpm install`), and run `osv-scanner` against the lockfile in a separate CI job that
blocks merge on findings.

**Does `ignore-scripts=true` break `npm install -g` for CLI tools?** Some, including
anything that uses postinstall to set up symlinks or download binaries.
Pattern: install global CLI tools with
`NPM_CONFIG_IGNORE_SCRIPTS=false npm install -g <vetted-tool>`; install everything else
with the default.

## Updating This Document

This is a living document.
The threat landscape changes on a weeks-to-months cadence; the protections (env-var
pattern, IOC feeds, scanner tools) change on a months-to-years cadence.
Maintain Part 2 (notable exploits) more aggressively than Parts 1 or 3.

Procedures, citation rules, and suggested agent prompts are in
[`self-update-instructions.md`](../self-update-instructions.md) → “Updating Research
Docs”.

* * *

## Sources

### Attack-Specific Writeups (2025-2026)

- [CISA: Widespread Supply Chain Compromise Impacting npm Ecosystem (Sep 23 2025)](https://www.cisa.gov/news-events/cybersecurity-advisories/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem)
- [Unit 42: Shai-Hulud Worm Compromises npm Ecosystem (updated 2025-11-26)](https://unit42.paloaltonetworks.com/npm-supply-chain-attack/)
- [Unit 42: npm Threat Landscape, living doc updated 2026-05-01](https://unit42.paloaltonetworks.com/monitoring-npm-supply-chain-attacks/)
- [StepSecurity: 20+ Popular NPM Packages Compromised (qix incident)](https://www.stepsecurity.io/blog/20-popular-npm-packages-compromised-chalk-debug-strip-ansi-color-convert-wrap-ansi)
- [Socket: npm Author Qix Compromised in Major Supply Chain Attack](https://socket.dev/blog/npm-author-qix-compromised-in-major-supply-chain-attack)
- [Sysdig: Shai-Hulud, the novel self-replicating worm infecting hundreds of NPM packages](https://www.sysdig.com/blog/shai-hulud-the-novel-self-replicating-worm-infecting-hundreds-of-npm-packages)
- [Datadog Security Labs: Shai-Hulud 2.0 npm worm analysis](https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/)
- [Wiz: Sha1-Hulud 2.0 Supply Chain Attack, 25K+ Repos Exposed](https://www.wiz.io/blog/shai-hulud-2-0-ongoing-supply-chain-attack)
- [Netskope: Shai-Hulud 2.0, Aggressive, Automated, Fast Spreading](https://www.netskope.com/blog/shai-hulud-2-0-aggressive-automated-one-of-fastest-spreading-npm-supply-chain-attacks-ever-observed)
- [Microsoft Security: Mitigating the Axios npm supply chain compromise (Apr 1 2026)](https://www.microsoft.com/en-us/security/blog/2026/04/01/mitigating-the-axios-npm-supply-chain-compromise/)
- [Google Cloud / Mandiant: DPRK Threat Actor Compromises Axios](https://cloud.google.com/blog/topics/threat-intelligence/north-korea-threat-actor-targets-axios-npm-package)
- [CISA: Supply Chain Compromise Impacts Axios Node Package Manager (Apr 20 2026)](https://www.cisa.gov/news-events/cybersecurity-advisories/2026/04/20/supply-chain-compromise-impacts-axios-node-package-manager)
- [The Hacker News: SAP-Related npm Packages Compromised (Apr 29 2026)](https://thehackernews.com/2026/04/sap-npm-packages-compromised-by-mini.html)
- [The Register: Ongoing supply chain attacks worm into SAP npm packages (Apr 30 2026)](https://www.theregister.com/2026/04/30/supply_chain_attacks_sap_npm_packages/)
- [TanStack Postmortem: npm supply-chain compromise (May 11 2026)](https://tanstack.com/blog/npm-supply-chain-compromise-postmortem)
- [StepSecurity: Mini Shai-Hulud Is Back, Self-Spreading Attack Hits npm](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem)
- [Aikido: Mini Shai-Hulud Is Back, npm Worm Hits 160+ Packages including Mistral and Tanstack](https://www.aikido.dev/blog/mini-shai-hulud-is-back-tanstack-compromised)
- [Wiz: Mini Shai-Hulud Strikes Again, TanStack and more npm Packages](https://www.wiz.io/blog/mini-shai-hulud-strikes-again-tanstack-more-npm-packages-compromised)
- [Snyk: TanStack npm Packages Hit by Mini Shai-Hulud](https://snyk.io/blog/tanstack-npm-packages-compromised/)
- [The Hacker News: Mini Shai-Hulud Worm Compromises TanStack, Mistral AI, Guardrails AI](https://thehackernews.com/2026/05/mini-shai-hulud-worm-compromises.html)
- [Socket: TanStack npm Packages Compromised in Mini Shai-Hulud](https://socket.dev/blog/tanstack-npm-packages-compromised-mini-shai-hulud-supply-chain-attack)
- [SafeDep: Mass Supply Chain Attack Hits TanStack, Mistral AI npm and PyPI Packages](https://safedep.io/mass-npm-supply-chain-attack-tanstack-mistral/)
- [Socket: node-ipc npm Package Infected with Credential Stealer (May 14 2026)](https://socket.dev/blog/node-ipc-package-compromised)
- [Datadog Security Labs: node-ipc DNS-exfiltration credential stealer](https://securitylabs.datadoghq.com/articles/node-ipc-npm-malware-analysis/)
- [SafeDep: Megalodon mass GitHub repo backdooring (Tiledesk, May 18 2026)](https://safedep.io/megalodon-mass-github-repo-backdooring-ci-workflows/)
- [Microsoft Security: Mini Shai-Hulud compromised @antv npm packages (May 20 2026)](https://www.microsoft.com/en-us/security/blog/2026/05/20/mini-shai-hulud-compromised-antv-npm-packages-enable-ci-cd-credential-theft/)
- [Socket: @antv packages compromised; npm invalidates 61,274 tokens](https://socket.dev/blog/npm-invalidates-tokens-mini-shai-hulud)
- [Endor Labs: Mini Shai-Hulud returns with fake Sigstore badges in the @antv attack](https://www.endorlabs.com/learn/mini-shai-hulud-returns-42-malicious-npm-packages-fake-sigstore-badges-in-antv-ecosystem-attack)
- [Bitwarden: Statement on the Checkmarx supply-chain incident (@bitwarden/cli, Apr 22 2026)](https://community.bitwarden.com/t/bitwarden-statement-on-checkmarx-supply-chain-incident/96127)
- [The Hacker News: Trivy compromise triggers self-spreading CanisterWorm across npm](https://thehackernews.com/2026/03/trivy-supply-chain-attack-triggers-self.html)
- [The Hacker News: TrapDoor cross-ecosystem supply-chain attack (May 2026)](https://thehackernews.com/2026/05/trapdoor-supply-chain-attack-spreads.html)
- [Phoenix Security: TrapDoor supply-chain AI poisoning across npm, PyPI, and crates.io (May 2026)](https://phoenix.security/trapdoor-supply-chain-ai-poisoning-npm-pypi-crates/)
- [Wiz: Miasma supply-chain attack targeting Red Hat npm packages (Jun 2026)](https://www.wiz.io/blog/miasma-supply-chain-attack-targeting-redhat-npm-packages)
- [Orca: Red Hat npm supply-chain attack (Miasma, Jun 2026)](https://orca.security/resources/blog/red-hat-npm-supply-chain-attack/)
- [StepSecurity: Miasma worm hits Microsoft Azure repos via AI coding agent hooks (Jun 2026)](https://www.stepsecurity.io/blog/miasma-worm-hits-microsoft-again-azure-functions-action-and-72-other-repositories-disabled-after-supply-chain-attack-targeting-ai-coding-agents)
- [JFrog Security Research: IronWorm, Shai-Hulud’s Rustier cousin (Jun 2026)](https://research.jfrog.com/post/iron-worm-shai-hulud-rustier-cousin/)
- [SafeDep: IronWorm threat-intel campaign profile (Jun 2026)](https://safedep.io/ti/campaigns/ironworm/)
- [Socket: Popular npm packages in the keyv and cacheable namespaces compromised (Aug 2026)](https://socket.dev/blog/popular-npm-packages-in-the-keyv-and-cacheable-namespaces-compromised-in-active-supply-chain)
- [SafeDep: keyv / ChainDrop npm supply-chain compromise (Aug 2026)](https://safedep.io/keyv-npm-supply-chain-compromise/)
- [Aikido: keyv and friends compromised in npm supply-chain attack (Aug 2026)](https://www.aikido.dev/blog/keyv-and-friends-compromised-in-npm-supply-chain-attack)
- [Wiz: keyv and cacheable npm supply-chain attack (Aug 2026)](https://www.wiz.io/blog/keyv-and-cacheable-npm-supply-chain-attack)
- [The Hacker News: Malicious npm package `indexed-btree` hid runtime loader behind B-tree method hooks (Sep 2026)](https://thehackernews.com/2026/09/malicious-npm-package-indexed-btree-hid.html)
- [Flatt Security: SubQuery `@subql/common` npm Trusted Publishing supply-chain attack (Oct 2026)](https://flatt.tech/research/posts/subql-common-npm-supply-chain-attack/)
- [Socket: Tensorlake npm compromise with revocation dead-man’s switch (Oct 2026)](https://socket.dev/blog/tensorlake-compromise)
- [SafeDep: Malicious WPPConnect release steals secrets and WhatsApp sessions (Nov 2026)](https://safedep.io/blog/malicious-wppconnect-release-steals-secrets-and-whatsapp-sessions)
- [Socket: PolinRider North Korea-linked multi-ecosystem supply-chain campaign (Nov 2026)](https://socket.dev/blog/polinrider-north-korea-linked-supply-chain-campaign-expands)

### Tools and Feeds

- [OSV.dev, Open Source Vulnerabilities database](https://osv.dev/)
- [OSV-Scanner on GitHub](https://github.com/google/osv-scanner)
- [pnpm settings reference (`minimumReleaseAge`, `allowBuilds`, `ignore-scripts`)](https://pnpm.io/settings)
- [npm v12 config docs (precedence, `min-release-age`, `allowScripts`, `allow-git`, `allow-remote`)](https://docs.npmjs.com/cli/v12/using-npm/config)
- [Socket, supply-chain risk platform](https://socket.dev/)
- [Aikido Intel feed](https://intel.aikido.dev)
- [Snyk Vulnerability Database](https://snyk.io/vuln/)
- [GitHub Advisory Database](https://github.com/advisories?query=type%3Areviewed+ecosystem%3Anpm)
- [deps.dev API](https://deps.dev/)
- [pnpm 11.0 release notes (`allowBuilds`, `minimumReleaseAge` default)](https://pnpm.io/blog/releases/11.0)
- [pnpm v10 to v11 migration guide](https://pnpm.io/migration)
- [Yarn `.yarnrc.yml` settings reference (`npmMinimalAgeGate`, `npmPreapprovedPackages`, `enableScripts`)](https://yarnpkg.com/configuration/yarnrc)
- [Yarn Berry PR #7135 (`npmMinimalAgeGate` default `1d` in Yarn 4.15+)](https://github.com/yarnpkg/berry/pull/7135)
- [npm CLI 11.10 min-release-age (Socket)](https://socket.dev/blog/npm-introduces-minimumreleaseage-and-bulk-oidc-configuration)
- [Bun trusted dependencies guide](https://bun.com/docs/guides/install/trusted)
- [npm Trusted Publishing (OIDC) docs](https://docs.npmjs.com/trusted-publishers/)
- [npm Staged Publishing docs (GA 2026-05-20, CLI 11.15+)](https://docs.npmjs.com/staged-publishing/)
- [GitHub changelog: staged publishing and new install-time controls for npm](https://github.blog/changelog/2026-05-22-staged-publishing-and-new-install-time-controls-for-npm/)
- [npm: verifying registry signatures / `npm audit signatures`](https://docs.npmjs.com/verifying-registry-signatures/)
- [Mondoo: npm Supply Chain Security in 2026 (per-manager comparison)](https://mondoo.com/blog/npm-supply-chain-security-package-manager-defenses-2026)
- [Aikido Endpoint launch (Apr 2026)](https://www.aikido.dev/blog/top-software-supply-chain-security-tools)

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
