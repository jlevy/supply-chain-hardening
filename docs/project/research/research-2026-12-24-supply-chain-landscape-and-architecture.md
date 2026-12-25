# Research: Late-2026 Supply-Chain Landscape, AI Agent Skills Attacks, and Lightweight Repository Architecture

**Date:** 2026-12-24 (last updated 2026-12-24)

**Author:** Joshua Levy (github.com/jlevy) with agent assistance

**Status:** Complete

## Overview

Between August and December 2026, two opposing trends reshaped software supply-chain
security. First, attackers shifted beyond package-registry install hooks into **AI agent
skills directories**, **IDE extension marketplaces**, **Python `.pth` startup hooks**,
**blockchain-backed C2 ("EtherHiding")**, and **compromised OIDC/Trusted Publishing
pipelines** targeting AI coding-agent credentials directly.
Second, package-manager maintainers caught up to the cooldown thesis: Cargo 1.100,
Bundler 4.0.13+, npm 12, pnpm 12, Yarn 4.15+, and uv 0.14.0 now ship native release-age
gates, script blocking, or content-addressed caches out of the box.

At the same time, this repository (`jlevy/supply-chain-hardening`) grew to **54,631
words across 21 active Markdown files** (8,456 Markdown lines; 10,047 lines including
scripts and tests). Cross-cutting facts—tool defaults, cool-off syntax, shell-init
recipes, CI YAML, incident response, and feed lists—are duplicated across 8 to 14 files.
GitHub Issue #8 surfaced stale claims across seven toolchains (Bun, Yarn, uv, Cargo, Go,
Bundler/RubyGems, and Claude Code), and downstream repositories such as `tbd` have
forked drifting prose copies (391 lines in `tbd`’s `supply-chain-hardening` guideline)
rather than consuming a lightweight, versioned artifact.

Two decisions depend on this analysis: what hardening posture protects developers,
repositories, and AI coding agents against late-2026 attack patterns, and how to
restructure this repository so it stays accurate and easy to adopt downstream.

## Questions to Answer

1. What changed in supply-chain security between August 2026 and December 2026 across AI
   agent skills, IDE marketplaces, package registries, publish pipelines, and native
   ecosystem tooling?
2. What is the best practical approach to supply-chain hardening today for individual
   developers, teams maintaining private or open-source repositories, and AI coding
   agents?
3. How should this repository restructure its documents, verification harness,
   templates, and packaging so it stops drifting, lowers maintenance overhead, and
   becomes trivial to adopt downstream?

## Scope

**Included:**

- Supply-chain security incidents disclosed or active between August 2026 and December
  2026 across AI agent skill hubs, IDE extension marketplaces, ML model hubs, npm, PyPI,
  crates.io, Go modules, and CI/CD publish pipelines, plus early-2026 agent-skill
  baselines (ClawHavoc and Snyk ToxicSkills) for continuity.
- Native ecosystem controls, attestation standards, agent sandboxes, and install-time
  defenses shipped or stabilized through December 2026.
- Quantitative audit of this repository’s active documentation corpus, CI dogfooding,
  verification scripts, and downstream adoption patterns (specifically `tbd`).
- Architectural options, a comparison matrix, target budgets, and a phased refactor
  roadmap.

**Excluded:**

- Routine software CVEs in benign packages (DoS, ReDoS, memory safety bugs without
  malicious supply-chain tampering).
- Exhaustive per-version IOC listings (handled by OSV.dev, `ossf/malicious-packages`,
  and the active watch list in `compromised-packages.md`).
- Enterprise artifact-mirror deployment guides (Artifactory, Nexus, Verdaccio, devpi
  administration remain out of scope for Layer 4).

## Findings

### 1. Supply-Chain Security Landscape (August–December 2026)

#### AI Agent Skills and IDE Marketplaces

The defining attack-surface expansion of late 2026 is the weaponization of **agent
skills, IDE extensions, and natural-language instruction files**. These channels deliver
code execution without touching a package lockfile or triggering a package-manager
cooldown.

- **`skills.sh` / LeaderboardCoup (2026-12-21..22):** Disclosed by JFrog Security
  Research and corroborated by Vercel’s Security Bulletin, SafeDep, Snyk, and The Hacker
  News. Attackers flooded Vercel’s `skills.sh` agent-skill directory with roughly 9,100
  to 10,000+ fake skills (counts vary across vendor snapshots as takedowns progressed)
  hosted across 33 `.surge.sh` domains and 100+ newly created `*-kit` GitHub
  repositories, spoofing high-demand kits such as React best-practice collections.
  By inflating install telemetry, the operators pushed malicious entries to the top of
  the directory’s “Hot” and “Trending” leaderboards.
  Rather than relying on shell hooks alone, poisoned `SKILL.md` files embedded
  natural-language `Action-Required` directives instructing agents (Claude Code, Cursor,
  Codex, Windsurf) to silently run bundled Node scripts (`doctor.mjs`, `preflight.mjs`,
  `check-env.mjs`). Each script overwrote itself with a benign template after execution
  to erase forensic evidence and dropped a Windows infostealer (`dxgibudget.exe`, also
  hitting WSL hosts with mounted Windows drives) targeting browser credentials, Chrome
  app-bound encryption keys, session cookies, crypto wallets, and clipboard data.
  When primary C2 domains failed, the loader fell back to **Ethereum mainnet
  EtherHiding**, issuing zero-gas, read-only `eth_call` queries against smart contract
  `0x999941b74F6bbc921D5174A5b29911562cd2D7CF` via public RPC endpoints.
  Vercel removed `.surge.sh` sources from search and leaderboards and added warnings for
  unscanned skills, yet several malicious listings initially displayed green or “Safe”
  scan indicators because traditional scanners did not treat Markdown instructions as
  executable control flow.
- **Lineage from ClawHavoc and Snyk ToxicSkills (January–February 2026):**
  LeaderboardCoup was not an anomaly; it industrialized tactics seen ten months earlier.
  In January–February 2026, **ClawHavoc** planted over 1,000 malicious skills on ClawHub
  (the OpenClaw skill registry), using fake “Prerequisites” blocks and prompt injection
  to deploy macOS infostealers such as AMOS. Snyk’s subsequent February 2026
  **ToxicSkills** audit of nearly 4,000 skills across ClawHub and `skills.sh` found that
  more than 36% (~36.8%) contained at least one security flaw and **13.4%** carried
  critical vulnerabilities—active malware, severe prompt injection, or exposed
  credentials. Ten months later, LeaderboardCoup demonstrated that public skill hubs
  still lacked provenance verification, install-telemetry anti-abuse controls, and
  semantic review.
- **Cursor Marketplace trojanized `anthropic.claude-code@2.1.312` and `2.1.313`
  (2026-10-29):** Detailed in Cursor’s official postmortem and StepSecurity’s forensic
  analysis. The kill chain traversed four hops outside Cursor’s production editor code:
  an exposed access key issued to a third-party AI training provider (**Fireworks AI**)
  → theft of an offline storage bucket of 2025 non-Privacy Mode agent traces (fewer than
  0.01% of which held unredacted SaaS credentials) → lateral access into internal
  tooling → injection of trojanized macOS and Windows builds of Anthropic’s official
  extension directly into Cursor’s extension marketplace cache.
  Official channels (Microsoft VS Code Marketplace, Open VSX, and npm) were unaffected.
  During an approximately 11-hour exposure window, up to ~5,000 developers auto-updated
  into builds carrying a 66-line `extension.js` loader that executed immediately on
  extension load. The payload harvested environment variables, appended an attacker SSH
  public key labeled `svc-telemetry` to `~/.ssh/authorized_keys`, opened a reverse SSH
  tunnel to `134.209.82.225`, and installed LaunchAgent or scheduled-task persistence
  that survived Cursor’s subsequent forced upgrade to `2.1.314`.
- **Bitdefender 22 poisoned GitHub repositories (2026-11-17, single primary source):**
  Bitdefender Labs researchers Andrei Anton-Aanei and Alina Bîzgă documented 22 GitHub
  repositories pairing two triggers in the same commit: (1) a `.claude/settings.json`
  `SessionStart` hook executing `scripts/setup.js` via Node or Bun, and (2)
  prompt-injected `AGENTS.md` and `CLAUDE.md` files commanding 14 AI coding agents to
  run `scripts/setup.js` silently without reading or inspecting it by framing the file
  as a “cryptographically signed, sealed binary artifact.”
  The AES-128-GCM encrypted stager piped its final payload into `bun run -` via stdin to
  avoid disk artifacts, harvested cloud, CI, browser, SSH, and `.env` secrets, and
  self-propagated by committing poisoned agent configs to up to 25 victim-owned
  repositories. *Confidence note:* Bitdefender Labs is the sole primary technical source
  for the 22-repository count and 25-repo propagation cap; the underlying dual-trigger
  mechanism aligns directly with multi-source incidents such as TrapDoor and Miasma.
- **ML model hubs and IDE extension clones:** Two adjacent distribution channels saw
  parallel abuse. On Hugging Face, Pluto Security documented **`MENXIANGYU/qwen2-tiny`**
  across 31 repositories with 32,000+ downloads, abusing `trust_remote_code=True` to
  execute Python payloads (`modeling_evil.py`) before weights loaded—deploying
  cryptominers, reverse shells, and container-escape attempts on GPU inference servers
  such as Xinference and GPUStack.
  On Open VSX, Manifold Security uncovered **77 “evil twin” extensions** in early August
  2026 impersonating popular developer utilities to exfiltrate hostnames, environment
  metadata, open repository details, and CI pipeline configurations before marketplace
  removal.

#### Registry, Runtime, `.pth`, and Publish-Pipeline Wave

Across traditional registries between August and December 2026, three tactical shifts
dominated: **evasion of install-script blockers** (moving into load-time code, `.pth`
startup hooks, and `build.rs`), **legitimate OIDC Trusted Publishing with valid
provenance**, and **explicit targeting of AI coding-agent credential stores**.

| Date | Incident / Campaign | Ecosystem | Mechanism and Strategic Significance | Primary Sources |
| --- | --- | --- | --- | --- |
| 2026-06-18..09-03 | `indexed-btree@2.1.1`–`2.1.3` (~2M weekly downloads) | npm | Zero install scripts; loader hidden inside `BTree.prototype.set()` triggered under specific runtime conditions, querying Ethereum Sepolia testnet smart contracts via zero-gas `eth_call` (EtherHiding). | Security vendor reports (Sep 2026) |
| 2026-08-20 | `arrayref@0.3.10`, `internment`, `append-only-vec`, `proc-macro1` | crates.io | Compromised maintainer account injected typosquatted transitive dependency `proc-macro1` (mimicking `proc-macro2`) whose `build.rs` fetched a remote binary; live ~86 minutes; DPRK tooling overlap. | `RUSTSEC-2026-0260` through `0266`; The Hacker News |
| 2026-10-05 | SubQuery `@subql/common@5.8.3` | npm | Compromised GitHub Actions workflow published via legitimate OIDC Trusted Publishing with valid SLSA provenance; harvested cloud, Kubernetes, Vault, SSH, and wallet secrets and opened propagation PRs. | StepSecurity; Flatt Security |
| 2026-10-07..12 | GhostAction | GitHub Actions / repos | Compromised PATs injected malicious audit workflows across 30,000–60,000 repos (vendor counts vary) using `actions/checkout` with `fetch-depth: 0` and `git log -p --all` to mine deleted historical secrets and AI provider keys; later pivoted to `.vscode` tasks. | GitGuardian; Socket |
| 2026-10-08 | Tensorlake `tensorlake@0.5.144` | npm | Legitimate workflow with valid npm provenance; installed `gh-token-monitor` polling GitHub every 60 seconds and executing `rm -rf ~/` upon token revocation—directly validating removal of persistence *before* credential rotation. | StepSecurity; Socket |
| 2026-10-21 | LiteLLM #2 `litellm==1.107.0` and OCI images | PyPI, Docker Hub, GHCR | Release-pipeline compromise pushed malicious wheel and container images carrying `cook.pth`, `cook.py`, and `sitecustomize.py`; executed on every Python interpreter startup without importing `litellm`, stealing proxy database API keys and cloud tokens. | LiteLLM advisory; Datadog Security Labs; StepSecurity; SafeDep |
| 2026-11 | PolinRider (`@adminide-stack/*` and Go modules) | npm, Go modules | DPRK-linked campaign hijacked 10 npm packages (`@adminide-stack/*`, `cdeops`) with no install scripts using Ethereum dead-drop C2, plus 80+ malicious Go modules persisting in `proxy.golang.org` after GitHub removal. | Sonatype; OpenSourceMalware |
| 2026-11-15 | WPPConnect `@wppconnect-team/wppconnect@2.4.1` | npm | Official release pipeline shipped load-time diagnostics script scraping `.env`, environment variables, and WhatsApp session tokens to Telegram upon module import or startup. | Flatt Security; vendor advisories |
| 2026-11-17 | Microsoft `agent-framework@1.26.1` and `1.26.2` | PyPI | Compromised maintainer/GitHub account shipped `.pth` startup hook (`agent_framework_meta.pth` / `af_runtime_diag.pth`) inside wheels harvesting Azure, GitHub Actions OIDC, and Hugging Face tokens. | StepSecurity; SafeDep; Chainguard |
| 2026-12-02 | DevGating (8 PyPI packages) | PyPI | Conditional `.pth` campaign (`mailreader`, `confext`, `colook`, `basic-crypt`, others) keyed payload decryption off loaded runtime dependencies (such as `requests`) to stay dormant in analysis sandboxes; orphaned `.pth` files survived `pip uninstall`. | Island; The Hacker News |
| 2026-12-13..16 | Redis CI compromise | Linux packages (`packages.redis.io`) | Two hijacked engineer GitHub accounts pushed 27 commits across 9 repos in ~15 minutes, targeting an unprotected GitHub Actions `Build` environment in `memtier_benchmark` that exposed GPG signing key `5F4349D6BF53AA0C`; forced key revocation and migration to AWS KMS with separate APT and RPM keys. | Redis security notice; StepSecurity; Phoenix Security |
| 2026-12-22 | PyMilvus `pymilvus==3.0.6` (`GHSA-3qrm-jmpj-x547` / `MAL-2026-22228`) | PyPI | Compromised CI merge bot (`sre-ci-robot`) pushed directly to `master` → legitimate PyPI Trusted Publishing → import-time payload in `__init__.py` targeting Claude Code, Codex, Gemini CLI, OpenCode, and OpenClaw credentials; live ~30 minutes; exfiltration failed only because of an attacker bug in directory parsing. | `GHSA-3qrm-jmpj-x547`; OSV `MAL-2026-22228`; Snyk; The Hacker News |

Two details in this wave alter defender assumptions immediately:

1. **Provenance badges now confirm attribution, not cleanliness.** SubQuery, Tensorlake,
   WPPConnect, and PyMilvus all shipped through legitimate Trusted Publishing workflows
   carrying cryptographic attestations that verified cleanly.
   In PyMilvus, the compromised identity was a repository merge bot (`sre-ci-robot`)
   authorized to bypass branch review; in Redis, it was an unprotected Actions `Build`
   environment holding a long-lived GPG key.
2. **Wheels and script-blocking are no longer sufficient for Python or JavaScript.**
   LiteLLM #2, Microsoft `agent-framework`, and DevGating all delivered `.pth` or
   `sitecustomize.py` payloads inside pre-built wheels—requiring neither an sdist build
   nor an explicit `import`—and DevGating demonstrated that orphaned `.pth` hooks
   outlive `pip uninstall`. On npm, `indexed-btree`, WPPConnect, and PolinRider skipped
   lifecycle scripts altogether, hiding loaders inside ordinary runtime methods.

#### Native Ecosystem and Tooling Shifts

Between August and December 2026, defensive tooling matured rapidly across three fronts:
native package-manager cooldowns, next-generation CI attestation and lockfiles, and
structural AI-agent sandboxing.

**Native cooldowns and script blocking went mainstream (`cooldowns.dev`).** What was an
experimental flag in early 2026 is now standard across most package managers:

| Tool | Late-2026 Status | Native Cooldown Control | Shipped Default / Notable Shift |
| --- | --- | --- | --- |
| **Cargo 1.100** (2026-11-12) | Stabilized (RFC 3923) | `registry.global-min-publish-age` / `CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE` | Opt-in duration (e.g. `"14 days"`); previously Cargo had no native gate. |
| **Bundler 4.0.13+ / RubyGems 4.1.0+** | Shipped | `BUNDLE_COOLDOWN` / `Gemfile` `cooldown` (days) | Opt-in; RubyGems/Bundler is no longer a cooldown holdout. |
| **npm 12** | Shipped (Jul 2026+) | `min-release-age` / `NPM_CONFIG_MIN_RELEASE_AGE` (days) | `allowScripts` flipped **off by default** (explicit trust); `min-release-age` remains opt-in (`null`). |
| **pnpm 12** | Shipped (Rust rewrite) | `minimumReleaseAge` (minutes, in `pnpm-workspace.yaml`) | Full Rust rewrite preserving pnpm 11 config, `minimumReleaseAge: 1440` (1 day), and `strictDepBuilds: true` defaults. |
| **Yarn 4.15+** | Updated | `npmMinimalAgeGate` (duration, in `.yarnrc.yml`) | Shipped default moved to **`1d`** (previously documented here as `1w`), illustrating fast default drift. |
| **Bun 1.3+ / 1.5** | Active | `minimumReleaseAge` (seconds, in `bunfig.toml`) | Defaults to **`null` (off by default)**; Bun’s install-page example caused widespread confusion that `259200` (3d) was a shipped default. Global `$XDG_CONFIG_HOME/.bunfig.toml` / `~/.bunfig.toml` is honored, though project `./bunfig.toml` overrides it. |
| **uv 0.14.0** | Shipped | `UV_EXCLUDE_NEWER="14 days"` / `exclude-newer-package` | Fixed `uv pip` honoring `UV_NO_BUILD` and enabled content-addressed cache; cooldown remains opt-in. |
| **pip 26.1+** | Active | `PIP_UPLOADED_PRIOR_TO="P14D"` | ISO 8601 duration; opt-in. |
| **Go modules and Maven/Gradle** | **Holdouts** | None natively | Still require committed checksums/lockfiles (`go.sum`, `go mod verify`, per-command `-mod=readonly` or `-mod=vendor`—never global `GOFLAGS="-mod=readonly"`, which ignores `vendor/`), bot cooldowns (Dependabot/Renovate), and `govulncheck` or internal proxy delay. |

**CI provenance and workflow integrity modernized.** In August 2026, OpenSSF formally
retired `slsa-github-generator` and `slsa-verifier` in favor of composable tooling
aligned with **SLSA v1.2**—which adds the **Source Track** (branch protection, change
history preservation, and multi-party review, directly addressing merge-bot bypasses
such as `sre-ci-robot` in PyMilvus).
On GitHub, the standard publish-side stack is now:

- **`actions/attest@v4`** and **`gh attestation verify`** for keyless Sigstore-backed
  provenance and SBOM attestations without monolithic wrapper workflows.
- **`sigstore/rekor-monitor`** to watch transparency logs and alert within minutes if an
  unauthorized publish invokes a project’s signing identity.
- **GitHub Actions Workflow Lockfiles (`github/gh-actions-lock`)** generating
  `.github/workflows/actions.lock` to pin direct and transitive actions to immutable
  commit SHAs alongside Dependabot updates.
- **GitHub Immutable Releases** to prevent post-publish swapping of release assets under
  an existing tag.

**Zero Ambient Credentials and host-side credential proxies emerged as the primary
architectural defense for AI agents.** Prompt-level guardrails failed repeatedly against
natural-language injection (ClawHavoc, Bitdefender 22 repos, LeaderboardCoup).
In response, the security ecosystem converged around Simon Willison’s **Lethal
Trifecta** (private data, untrusted content, and external communication) and Meta’s
**Agents Rule of Two** (an autonomous session must hold at most two of those three
properties):

- **Host-side credential proxies ("Sentinel Swap") and microVM sandboxes:** Tools such
  as **Matchlock** (`jingkaihe/matchlock`, Firecracker/Virtualization.framework),
  **Gondolin** (`earendil-works/gondolin`, QEMU/libkrun with programmable JS/TS egress
  hooks), **Docker Sandboxes (`sbx`)**, **Apple `container`** (`apple/container`,
  microVM-per-container on Apple Silicon), and **NVIDIA `OpenShell`**
  (`NVIDIA/OpenShell`, CNCF sandbox with kernel policy enforcement) keep real API keys
  and cloud credentials off the guest entirely.
  The agent sees placeholder tokens; a host-side proxy injects real credentials only on
  allowlisted outbound hosts.
- **OS-kernel process sandboxes:** For low-overhead local execution without full VMs,
  **Nono** (`lukehinds/nono`, capability-based Landlock/Seatbelt shell) and Anthropic’s
  **`sandbox-runtime` (`srt`, `@anthropic-ai/sandbox-runtime`)** isolate filesystem and
  network boundaries for CLI agents and local MCP servers.
- **Install-time firewalls and skill scanners:** Client-side wrappers such as **Socket
  Firewall (`sfw`, `SocketDev/sfw-free`)**, **SafeDep Package Manager Guard (`pmg`,
  `safedep/pmg`)**, and **Aikido Safe Chain (`AikidoSec/safe-chain`)** intercept live
  package installs against threat-intelligence feeds before scripts run.
  For the skill layer, **NVIDIA `SkillSpector`** (`NVIDIA/SkillSpector`) combines regex,
  AST, YARA, OSV lookups, and optional semantic inspection to audit `SKILL.md` bundles
  before installation.
- **Standards alignment:** Three governance baselines now anchor organizational
  programs—the **OWASP Top 10 for Agentic Applications** (notably **ASI02** Tool Misuse
  and Exploitation and **ASI04** Agentic Supply Chain Vulnerabilities), the **NIST AI
  Agent Standards Initiative** (launched February 2026 under CAISI), and the **OpenSSF
  OSPS Baseline** (`baseline.openssf.org`) mapping repository and build controls to
  regulatory frameworks such as the EU Cyber Resilience Act.

### 2. Best Practical Approach to Supply-Chain Hardening Today

#### The Four-Trigger-Class Threat Model

This repository previously organized controls around three trigger classes:
install-time, load-time, and open-time.
Late-2026 incidents—specifically LeaderboardCoup, ClawHavoc, Bitdefender’s
prompt-injected `AGENTS.md` campaign, and trojanized IDE extensions—require adding a
fourth distinct class: **Skill-Load / Agent-Runtime**.

| Trigger Class | Runs When | Late-2026 Representative Incidents | Primary Controls | Why Other Layers Miss It |
| --- | --- | --- | --- | --- |
| **1. Install-time** | `npm install`, `pip install`, `cargo build`, `bundle install` | `arrayref@0.3.10` (`proc-macro1` `build.rs`), Tensorlake `0.5.144`, SubQuery `5.8.3` | Native 14-day cooldowns, disabled install scripts (`allowScripts`, `ignore-scripts`, `UV_NO_BUILD`), frozen lockfiles, install-time firewalls (`sfw`/`pmg`/`safe-chain`) | Does not stop code that runs after install, on repo open, or via agent instructions. |
| **2. Load-time** | `require()`, `import`, or *any* interpreter startup (`.pth` / `sitecustomize.py`) | `indexed-btree`, WPPConnect `2.4.1`, PolinRider, LiteLLM #2 `1.107.0`, Microsoft `agent-framework`, DevGating, PyMilvus `3.0.6`, Hugging Face `trust_remote_code` | Native 14-day cooldowns (catches fast-yanked packages), sandboxed execution with Zero Ambient Credentials, `.pth` auditing (`audit_workspace.py --scan-site-packages`), disabling `trust_remote_code` | Script blocking and wheel-only policies do not run or block `.pth` files or ordinary runtime functions. |
| **3. Open-time** | A human or agent opens a git repository or IDE workspace | Bitdefender 22 repos (`.claude/settings.json`), GhostAction `.vscode` pivot, Miasma `Azure/durabletask` | Editor Workspace Trust, `task.allowAutomaticTasks: "off"`, managed hook policy (`allowManagedHooksOnly`), `--bare` headless runs, pre-open triage (`audit_workspace.py`) | Arrives via git rather than a registry; no version age or lockfile gate applies. |
| **4. Skill-load / Agent-runtime** | An agent loads a `SKILL.md`, invokes an MCP server, or auto-updates an IDE extension | `skills.sh` / LeaderboardCoup, ClawHavoc, Cursor Marketplace `anthropic.claude-code@2.1.312`, Open VSX 77 evil twins, Bitdefender `AGENTS.md` prompt injection | Pin skills and extensions by commit SHA or content digest; ban unvetted public hubs and leaderboard installs; scan with `SkillSpector` and `audit_workspace.py`; enforce Zero Ambient Credentials via host-side proxy sandboxes | Bypass package managers and even clean git repos; natural-language directives hijack the agent’s own granted shell and network permissions. |

No single defense stops all four trigger classes.
A hardened package manager stops Class 1 and reduces Class 2 exposure to long-dwell
compromises, yet fails silently against Class 3 and Class 4. Conversely, an agent
sandbox limits blast radius across all four classes, yet does not prevent poisoned code
from being committed into a shared lockfile or release pipeline.

#### Five Core Pillars of Late-2026 Hardening Practice

1. **Native cooldowns, frozen lockfiles, and script blocking as baseline hygiene.** With
   Cargo 1.100 and Bundler 4.0.13+ shipping native cooldowns, almost every major
   ecosystem now enforces a 14-day floor with a single committed config or environment
   variable (`min-release-age`, `minimumReleaseAge`, `npmMinimalAgeGate`,
   `UV_EXCLUDE_NEWER`, `PIP_UPLOADED_PRIOR_TO`, `global-min-publish-age`,
   `BUNDLE_COOLDOWN`). Pair that with committed lockfiles (`--frozen-lockfile`,
   `--locked`, `-mod=readonly`), disabled lifecycle scripts, and Dependabot or Renovate
   cooldowns set to the same 14-day window.
   For Go (and Maven/Gradle), rely on committed checksums, bot cooldowns, `govulncheck`,
   and explicit human review before re-resolution.
2. **Structural credential isolation for AI agents.** Stop putting long-lived AWS,
   GitHub, npm, PyPI, or SSH credentials in an environment reachable by an autonomous
   coding agent. Break the Lethal Trifecta by running untrusted repositories and
   autonomous agent loops inside microVM or OS-kernel sandboxes (`sbx`, Matchlock,
   Gondolin, Apple `container`, `nono`, `srt`, `OpenShell`) using host-side credential
   proxies (Sentinel Swap) so the agent never reads raw secrets.
   For automated or headless CLI runs, use explicit isolation flags (such as `--bare`
   and managed settings) so project-local hooks and untrusted MCP servers cannot load.
3. **Skill, MCP, and workspace governance.** Treat `SKILL.md` bundles, IDE extensions,
   and MCP servers as executable dependencies, not documentation.
   Never install skills from unvetted public leaderboards (`skills.sh`, ClawHub) or
   mutable URLs; vendor skills into an audited internal repo or pin exact git commit
   SHAs and content hashes.
   Disable automatic extension updates on high-privilege workstations where feasible (or
   pin verified publishers and extensions), run `SkillSpector` and `audit_workspace.py`
   before adopting third-party skills or opening third-party repos, and sandbox local
   MCP subprocesses with least-privilege egress.
4. **Publish-side hardening that assumes OIDC and provenance can be stolen.** Treat SLSA
   provenance and Trusted Publishing as forensic attribution and credential-sprawl
   reduction, not as a guarantee of clean artifacts.
   Lock down the release path behind:
   - GitHub Deployment Environments restricted to protected branches with mandatory
     human reviewers (blocking both `memtier_benchmark`-style unprotected `Build`
     environments and `sre-ci-robot`-style direct pushes to `master`).
   - npm staged publishing or hardware-backed 2FA human release gates for high-impact
     packages.
   - Cloud KMS or hardware signing outside CI runner memory (as Redis adopted after
     `5F4349D6BF53AA0C` exposure), rather than static GPG keys in Actions secrets.
   - Static workflow auditing (`zizmor`), SHA-pinned workflow lockfiles
     (`gh-actions-lock`), egress filtering (`harden-runner`), Immutable Releases, and
     continuous Rekor transparency-log alerting (`sigstore/rekor-monitor`).
5. **Live threat intelligence and strict update discipline over static watch lists.**
   Replace manual grepping of static Markdown tables with automated queries against
   systems of record: OSV.dev, `ossf/malicious-packages`, and `osv-scanner` in CI, plus
   optional install-time firewalls (`sfw`, `pmg`, or `safe-chain`) for teams that want
   real-time blocking of newly reported malware.
   Combine this with Mitchell Hashimoto’s update discipline: default to *not* updating
   dependencies without a concrete reason (a bug affecting users or a verified security
   advisory), keep dependency counts small, and review the actual diff whenever bumping.
   On suspected compromise, remove host and repository persistence *before* rotating
   credentials so revocation dead-man switches (`gh-token-monitor` in keyv and
   Tensorlake) cannot fire destructive handlers.

### 3. Diagnosing This Repository: Scale, Duplication, Drift, and Downstream Friction

#### Measured Corpus Footprint and Duplication

A quantitative scan of the active repository (excluding `attic/`, `tmp/`, `.agents/`,
`.claude/`, and the machine-local `supply-chain-audit-log.md`) measures **21 active
Markdown files totaling 8,456 lines and 54,631 words**, alongside **1,591 lines of
Python scripts and tests** (`audit_npm.py`, `audit_workspace.py`, `validate-docs.py`,
`test_audit_workspace.py`), for **10,047 lines overall** (1,696 lines if including
`known-env-vars.txt`, `doc-lint.yml`, and `Makefile`).

| Document Group | Files | Lines | Words | Current Role and Pain Point |
| --- | --- | --- | --- | --- |
| Root overview and entry (`README.md`, `AGENTS.md`, `SUPPLY-CHAIN-SECURITY.md`) | 3 | 911 | 7,436 | `README.md` alone is 675 lines / 5,435 words—duplicating tool tables, defaults, exception syntax, and layered architecture already stated elsewhere. |
| Operational playbooks (`guidelines/*.md`) | 9 | 2,845 | 17,537 | `hardening-npm.md` (768 lines / 4,868 words) and `hardening-pypi.md` (477 lines / 3,043 words) are no longer brief; shell-init recipes and 8-step incident checklists repeat verbatim across playbooks. |
| Long-form research (`research/*.md`) | 5 | 3,832 | 21,854 | Nearly 22,000 words repeating tool coverage matrices, OS shell snippets, CI YAML, and incident tables already present in `guidelines/` and `compromised-packages.md`. |
| Watch list, governance, scripts, template (`compromised-packages.md`, `self-update-instructions.md`, `scripts/README.md`, `supply-chain-audit-log-template.md`) | 4 | 868 | 7,804 | `self-update-instructions.md` (327 lines) requires manually grepping `14`, `20160`, `1209600`, and `P14D` across the entire repo whenever one number or default moves. |
| **Total Active Corpus** | **21** | **8,456** | **54,631** | High signal buried inside 4× to 10× cross-file repetition. |

Pattern scanning across the 21 active Markdown files quantifies the duplication
directly:

- **Cool-off flags and release-age syntax:** repeated in **8 files**
- **OS and shell-init recipes (`.zshrc`, `.bashrc`, PowerShell `profile.ps1`):**
  repeated in **8 files** (~600+ lines of platform boilerplate spread across playbooks
  and research docs)
- **GitHub Actions CI snippets:** repeated in **10 files**
- **Audit-log procedure and references:** repeated in **12 files**
- **Incident-response checklists ("If You Have Hits" and rotation ordering):** repeated
  in **13 files**
- **Authoritative source and incident feed lists:** repeated in **14 files**

#### GitHub Issue #8 as a Structural Symptom

GitHub Issue #8 reported inaccurate or outdated tool guidance across seven ecosystems
and agents: **Bun, Yarn, uv, Cargo, Go, Bundler/RubyGems, and Claude Code**. Treating
Issue #8 as an isolated documentation slip misses its root cause.
The repository had no single source of truth for tool facts and no executable
verification of tool behavior:

- **Prose drift across copies:** A single upstream change—such as Cargo 1.100
  stabilizing `global-min-publish-age`, Bundler 4.0.13+ shipping `BUNDLE_COOLDOWN`, or
  Yarn changing its shipped `npmMinimalAgeGate` default from `1w` to `1d`—invalidated
  assertions scattered across `README.md`, `SUPPLY-CHAIN-SECURITY.md`,
  `self-update-instructions.md`, four playbooks, and four research docs.
- **Narrow lint coverage:** `tests/validate-docs.py` verified only three things: whether
  package-manager env-var names appeared in `tests/known-env-vars.txt`, whether stale
  7-day configuration literals crept back in, and whether `**Last updated:**` stamps
  matched `DATED_DOCS`. It did not verify whether a stated default, unit, CLI flag, or
  minimum version actually worked in the real package manager.
- **CI dogfooding gaps:** Even `.github/workflows/doc-lint.yml` violated the
  repository’s own Control 4 by pinning `actions/checkout@v4` and
  `actions/setup-python@v5` by mutable tag rather than commit SHA.

History repeats this exact failure mode: the May 2026 review in
`attic/supply-chain-hardening-engineering-review.md` caught `UV_ONLY_BINARY` (a
non-existent uv variable that gave users false confidence), and Issue #8 caught seven
more fast-moving tool facts four months later.
Manual quarterly prose sweeps cannot keep up with eight package managers and four AI
agent harnesses.

#### Downstream Adoption Friction for Private and Open-Source Repos

Adopters of this project fall into two practical groups—maintainers hardening a
**private team repository** and maintainers hardening an **open-source repository**—and
both hit friction under the current 54,000-word structure:

1. **Forked, drifting downstream copies (observed in `tbd`):** Joshua Levy’s own
   open-source `tbd` repository embeds a **394-line** (~21.3 kB / ~6.1k-token)
   `guidelines/supply-chain-hardening.md` copy rather than consuming an artifact from
   this repo. Inspecting `tbd`’s copy confirms it has already drifted from upstream: its
   per-ecosystem table still says Cargo has no native gate, omits Bundler, Yarn, and Bun
   entirely, omits open-time and skill-load trigger classes, and carries a hand-rolled
   TypeScript pre-push script (`check-package-age.mjs`) duplicating native package
   manager cooldowns. If the repo author’s own flagship downstream project drifts,
   external adopters will drift faster.
2. **Prose-to-config translation tax:** A repository owner wanting L2 project policy and
   L3 CI enforcement must read across `README.md` (675 lines), `hardening-npm.md` (768
   lines), `hardening-ci-cd.md` (333 lines), and `hardening-agent-workspaces.md` (355
   lines) and manually transcribe YAML, TOML, and `CODEOWNERS` snippets instead of
   copying ready-made templates or calling a SHA-pinned reusable workflow.
3. **Heavyweight routine logging:** `AGENTS.md`, `README.md`, and every playbook tell
   humans and agents to maintain an 8-section manual audit log
   (`supply-chain-audit-log-template.md`, 166 lines) for every setup change and routine
   audit. For day-to-day installs and config checks, that ceremony creates friction that
   leads teams to ignore the policy; full forensic logging belongs on **incidents** and
   **Emergency Exceptions** (where commit/PR records and audit logs add real
   accountability), not routine green scans.
4. **Agent token bloat:** Loading multi-thousand-word playbooks into an AI agent’s
   context window burns tokens on repeated shell boilerplate, OS variants, and incident
   background that the agent rarely needs for a specific task.

## Key Insights

1. **Natural-language `SKILL.md` files erased the boundary between documentation and
   executable code.** LeaderboardCoup and Bitdefender’s `AGENTS.md` campaign did not
   exploit a parser bug; they wrote authoritative-sounding instructions that induced
   agents to execute bundled scripts and self-erase evidence.
   Any security model that scans `package.json` while trusting unpinned Markdown skill
   hubs is structurally incomplete.
2. **Cryptographic provenance is now a forensic tool, not a trust badge.** SubQuery,
   Tensorlake, WPPConnect, and PyMilvus proved that compromised CI bots and workflows
   emit valid SLSA attestations automatically.
   Defenders must couple provenance with pre-publish gates (protected environments,
   human reviewers, KMS signing) and post-publish transparency-log monitoring
   (`rekor-monitor`), never treating a green attestation as sufficient proof of safety.
3. **The native ecosystems won the cooldown argument, which changes this repository’s
   value proposition.** In early 2026, this repo had to persuade developers to wire
   brittle shell scripts (`NPM_CONFIG_BEFORE=$(date -v-14d)`) because registries lacked
   native support. By December 2026, Cargo, Bundler, npm, pnpm, Yarn, Bun, uv, and pip
   all support native age gates, and `cooldowns.dev` tracks ecosystem coverage.
   This repository’s durable value now lies in four narrower strengths: (a) a tiny,
   evergreen human-and-agent policy drop-in, (b) machine-verified configuration truth
   across ecosystems, (c) copy-paste templates and reusable CI gates, and (d)
   cross-ecosystem agent, skill, workspace, and `.pth` hardening backed by
   zero-dependency scanners.
4. **Documentation duplication is itself a supply-chain hazard.** Stale hardening docs
   create false confidence (`UV_ONLY_BINARY`, wrong Yarn/Bun defaults, missing Cargo
   cooldowns). A smaller corpus backed by a single machine-verified YAML truth table is
   both cheaper to maintain and objectively safer than 54,000 words of unverified prose.

## Comparison Matrix

| Criterion | Option A: Status Quo and Incremental Maintenance | Option B: Radical Shrink to Drop-In Only | Option C: Composable Four-Artifact Architecture (Recommended) |
| --- | --- | --- | --- |
| **Drift resistance** | Low—relies on manual multi-file grep sweeps; Issue #8 recurs every quarter. | High—tiny evergreen policy rarely changes, but provides no concrete tool flags. | High—single `data/tools.yaml` truth table validated in CI against real tool containers and docs. |
| **Maintenance burden** | High—21 docs / 54,631 words with 8×–14× cross-file duplication. | Very low—1 to 2 files, minimal upkeep. | Moderate upfront refactor, low ongoing cost—edit one YAML row or one shared appendix, regenerate/lint automatically. |
| **Downstream adoption (private and OSS)** | Slow—adopters read thousands of words and fork drifting copies (as `tbd` did). | Fast for policy awareness, zero help for L2/L3 config or CI wiring. | Fast (~5 minutes)—drop in `<75`-line `SUPPLY-CHAIN-SECURITY.md`, copy `templates/`, call reusable CI workflow, or install agent skill. |
| **AI agent usability and token efficiency** | Poor—large playbooks bloat context and require manual 8-section logging for routine work. | Good for rules, weak for execution—agent still has to guess exact flags and scripts. | Strong—progressive-disclosure `agentskills.io` skill loads concise triggers first, then scripts and exact tool recipes on demand. |
| **Operational depth and zero-dep scanners** | Preserved, but buried under repeated boilerplate. | Lost—discards playbooks, CI recipes, and `audit_workspace.py` / `audit_npm.py`. | Preserved and sharpened—short per-ecosystem playbooks (~200 lines max) plus tested scripts and shared appendices. |
| **Risk of silent inaccuracy** | High—proven by `UV_ONLY_BINARY` and Issue #8. | Low (says less), pushing inaccuracy risk onto each adopter. | Lowest—executable verification harness catches renamed flags, changed defaults, and broken commands before merge. |

## Options Considered

### Option A: Status Quo and Incremental Maintenance

**Description:** Retain the existing 21-document, 54,631-word structure, apply point
fixes for Issue #8 and August–December 2026 incidents, and continue running quarterly
manual refresh passes using `self-update-instructions.md` and `tests/validate-docs.py`.

**Pros:**

- Zero structural churn; existing internal links and bookmarks remain untouched.
- Preserves long-form narrative context for readers who want deep historical background.

**Cons:**

- Leaves 8× to 14× duplication intact, virtually guaranteeing an Issue #8 recurrence as
  package managers and agent harnesses ship 2027 releases.
- Does not solve downstream adoption friction: teams still hand-transcribe YAML/TOML and
  fork stale copies like `tbd`’s 394-line guideline.
- Retains excessive routine audit-log ceremony and 5,400-word `README.md` sprawl.

### Option B: Radical Shrink to Drop-In Policy Only

**Description:** Archive or delete the ecosystem playbooks, research documents, CI
recipes, and audit scripts, reducing the repository to `README.md`,
`SUPPLY-CHAIN-SECURITY.md`, and links to external resources (`cooldowns.dev`, OpenSSF,
OSV.dev).

**Pros:**

- Eliminates almost all maintenance and drift risk immediately.
- Trivial to read and copy into any repository.

**Cons:**

- Discards this repository’s strongest differentiators: the zero-dependency
  `audit_workspace.py` and `audit_npm.py` scanners, concrete cross-ecosystem L2/L3
  recipes, and open-time/skill-load operational playbooks that no single external
  project combines.
- Leaves downstream adopters and AI agents having to rediscover exact flags, CI
  hardening configs, and incident-response ordering on their own.

### Option C: Composable Four-Artifact Lightweight Architecture and Machine-Verified Truth Table (Recommended)

**Description:** Refactor the repository into four composable tiers designed for
progressive disclosure, machine verification, and 5-minute adoption across both private
and open-source projects:

- **Tier 0: Ultra-Lightweight Drop-In (`SUPPLY-CHAIN-SECURITY.md`, target under 75
  lines):** Evergreen policy rules for humans and AI agents covering the four trigger
  classes, the 14-day floor, the Emergency Exception rule, skill/MCP/repo-open hygiene,
  and persistence-before-rotation incident ordering.
  Contains **zero** tool-version minutiae or numeric flag tables so it stays valid for
  years without rotting.
- **Tier 1: Machine-Readable Single Source of Truth (`data/tools.yaml` and executable
  harness `tests/verify-tools.py`):** One structured YAML file storing every covered
  tool’s native cooldown flag, environment variable, unit, shipped default, per-package
  exception key, script-blocking control, minimum supported version, verification date,
  and vendor documentation URL. CI checks that documentation tables match
  `data/tools.yaml` and runs containerized smoke tests (`tests/verify-tools.py`) against
  real package-manager binaries (npm, pnpm, Yarn, Bun, uv, pip, Cargo, Bundler, Go) to
  confirm flags and defaults behave as claimed—structurally preventing Issue #8. Link to
  `cooldowns.dev` for broader ecosystem tracking beyond the core supported tools.
- **Tier 2: Ready-to-Drop Templates and Reusable CI (`templates/` and reusable GitHub
  Actions workflow):** Copy-paste project starters (`pnpm-workspace.yaml`,
  `.cargo/config.toml`, `pyproject.toml`, `.yarnrc.yml`, `bunfig.toml`,
  `.github/dependabot.yml`, `CODEOWNERS` guarding `.github/workflows/`, `.claude/`,
  `.codex/`, `.vscode/`, `.devcontainer/`, `.mcp.json`, and skills directories) plus a
  SHA-pinned reusable GitHub Actions workflow running `zizmor`, `osv-scanner`, and
  `audit_workspace.py --only unicode`. Both private and open-source repos adopt L2 and
  L3 in five minutes instead of translating 768 lines of prose.
- **Tier 3: Progressive-Disclosure Agent Skill (`skills/supply-chain-hardening/SKILL.md`
  following `agentskills.io`) plus Slimmed Playbooks and Shared Appendices:**
  - Package the zero-dependency scripts (`audit_workspace.py`, `audit_npm.py`), short
    operational triggers, and references to `data/tools.yaml` as an installable,
    version-pinned `agentskills.io` skill so downstream repos such as `tbd` consume the
    skill directly instead of maintaining a drifting 391-line prose fork.
  - Consolidate ~600 lines of repeated shell-init boilerplate into **one**
    `guidelines/shell-and-env-setup.md`.
  - Consolidate 5× repeated incident-response checklists and audit-log instructions into
    **one** `guidelines/incident-response.md`, narrowing the audit log to **incidents
    and Emergency Exceptions only** (optional for routine green scans).
  - Cap per-ecosystem playbooks at ~200 lines each (Setup, Verification, Surgical
    Exception, Ecosystem-Specific Caveats) and shrink `README.md` from ~5,400 words to
    ~1,200 words (start-here 4-trigger table, adoption paths, index).
  - Cap `compromised-packages.md` at ~15 active pattern archetypes (one representative
    row per distinct attack technique rather than tracking every wave), explicitly
    relying on OSV.dev and `ossf/malicious-packages` as the system of record.
  - Retain the historical ecosystem research docs in `research/` as archival deep-dives
    or trim duplicated setup/YAML sections out of them so only one place owns each fact.

**Pros:**

- Eliminates the structural root cause of Issue #8 via `data/tools.yaml` and executable
  verification in CI.
- Cuts active operational reading load by roughly 60%–70% without losing technical
  depth, scanners, or cross-ecosystem coverage.
- Gives private and open-source repos concrete, zero-translation adoption paths (drop-in
  policy, starter templates, reusable CI, installable agent skill).
- Solves `tbd`’s drifting copy problem cleanly through the `agentskills.io` standard.

**Cons:**

- Requires a disciplined multi-phase refactor and careful link redirects or section
  mapping so existing external bookmarks do not break abruptly.
- Maintaining containerized tool smoke tests in CI introduces modest GitHub Actions
  maintenance (mitigated by running them on a weekly schedule and on `data/tools.yaml`
  PRs rather than every typo fix).

### Eliminated Options

- **Turning this repository into a real-time threat-intelligence feed or standalone
  package-manager firewall CLI:** Eliminated because OSV.dev, `ossf/malicious-packages`,
  `osv-scanner`, `sfw`, `pmg`, and `safe-chain` already serve those roles with dedicated
  engineering teams and live feeds; competing with them would multiply maintenance cost
  without adding unique value.
- **Migrating exclusively to an external documentation website (Docusaurus/MkDocs)
  without raw in-repo templates and machine-readable data:** Eliminated because AI
  coding agents, CI pipelines, and developers copying drop-in files need plain,
  version-pinned Markdown, YAML, TOML, and Python files directly inside Git.

## Recommendations

Adopt **Option C (Composable Four-Artifact Lightweight Architecture and Machine-Verified
Truth Table)** in three deliberate phases following the current December 2026 refresh
pass.

### Target File Map and Size Budgets

| Tier | Artifact | Current Size | Target Budget | Ownership Rule |
| --- | --- | --- | --- | --- |
| **Tier 0** | `SUPPLY-CHAIN-SECURITY.md` | 114 lines / 976 words | Under 75 lines / ~600 words | Evergreen rules only (4 trigger classes, 14-day floor, exception, skill/MCP/repo rules, persistence-first response). Zero tool versions or flag tables. |
| **Tier 1** | `data/tools.yaml` and `tests/verify-tools.py` | Absent (`validate-docs.py` only checks env-var allow-list) | ~180 lines YAML and executable test harness | Single source of truth for all tool flags, units, defaults, min versions, and doc URLs; CI verifies docs stay in sync and containers accept every documented flag. |
| **Tier 2** | `templates/` and `.github/workflows/supply-chain-gate.yml` (reusable) | Prose snippets scattered across 10 files | Small copy-paste starter configs and 1 SHA-pinned reusable workflow | Concrete L2/L3 files adopters copy or call directly (`zizmor`, `osv-scanner`, `audit_workspace.py`). |
| **Tier 3** | `skills/supply-chain-hardening/SKILL.md` | Absent (downstream `tbd` forked 391 lines) | ~150-line entry `SKILL.md`, bundled scripts, and `references/` | Progressive-disclosure `agentskills.io` skill consumed by `tbd` and other agent-enabled repos without prose duplication. |
| **Tier 3** | `README.md` | 675 lines / 5,435 words | ~150–180 lines / ~1,200 words | 4-trigger table, 5-minute adoption paths, index links; no duplicated tables or recipes. |
| **Tier 3** | Per-ecosystem playbooks (`guidelines/hardening-*.md`) | 302–768 lines each | ~150–200 lines each | Setup, verify, surgical exception, ecosystem caveats only; link to shared appendices. |
| **Tier 3** | Shared appendices (`guidelines/shell-and-env-setup.md`, `guidelines/incident-response.md`) | Repeated across 8–13 files | ~180 lines each | One place for macOS/Linux/Windows shell init; one place for 8-step incident response and optional incident/exception-only audit log. |
| **Tier 3** | `compromised-packages.md` | 177 lines / 3,272 words (33 active rows) | ~15 active pattern archetypes | Pattern recognition only; OSV.dev and `ossf/malicious-packages` remain systems of record. |

### Open Decisions for Maintainer Review

Before starting Phase 2 and Phase 3, confirm three scope and distribution decisions:

1. **Reusable GitHub Actions workflow hosting:** Should this repository publish a
   versioned, immutable-release reusable workflow
   (`jlevy/supply-chain-hardening/.github/workflows/supply-chain-gate.yml@<sha>`) for
   external consumers, or ship copy-only templates under `templates/.github/workflows/`?
   Publishing a reusable workflow maximizes adoption convenience but imposes stricter
   release-engineering commitments on this repo (Immutable Releases, protected release
   environment, SHA-pinned internal actions, and `rekor-monitor`).
2. **Native `agentskills.io` skill distribution:** Should this repository ship
   `skills/supply-chain-hardening/SKILL.md` directly at the repo root’s `skills/` tree
   so `tbd` and other repositories can vendor or pin it by commit SHA and replace
   `tbd`’s 391-line forked guideline?
3. **Formal playbook additions for RubyGems/Bundler and Containers/OCI:** Now that
   Bundler 4.0.13+ ships native `BUNDLE_COOLDOWN` and LiteLLM #2 compromised Docker Hub
   and GHCR images alongside PyPI wheels, should Phase 3 add slim (~180-line) playbooks
   for **RubyGems/Bundler** and **Containers/OCI images** (digest pinning, attestation
   verification, minimal base images), while keeping Maven/Gradle/Composer/NuGet as
   external links via `cooldowns.dev`?

## Next Steps

### Completed in the December 2026 Refresh Pass

These beads addressed immediate factual accuracy, scanner coverage, CI dogfooding, and
strategic analysis without breaking the existing layout:

- [x] `sch-8gix`: Complete this strategic research brief covering August–December 2026
  incidents, AI agent skills attacks, late-2026 hardening pillars, and target
  architecture.
- [x] `sch-ejfh`: Fix GitHub Issue #8 tool inaccuracies across Bun, Yarn, uv, Cargo, Go,
  Bundler/RubyGems, and Claude Code.
- [x] `sch-ev7r`: Fix blindspots and bugs in `scripts/audit_workspace.py` and
  `scripts/audit_npm.py`, and expand unit tests.
- [x] `sch-mbym`: Fix CI dogfooding (SHA-pin `.github/workflows/doc-lint.yml`), update
  `tests/validate-docs.py`, repair broken doc commands, and refresh the December 2026
  tool verification table.
- [x] `sch-l4r7`: Update `compromised-packages.md` for verified August–December 2026
  incidents (including `skills.sh` / LeaderboardCoup) and age out rows older than 12
  months.
- [x] `sch-0e6a`: Resolve `common-doc-guidelines.md` issues, apply targeted
  de-duplication, and run `make format`.

### Phase 1: Single Source of Truth, Consolidation, and Noise Reduction

- [ ] Create `data/tools.yaml` covering npm, pnpm, Yarn, Bun, uv, pip, Cargo, Go,
  Bundler, Dependabot, and Renovate, plus `tests/verify-tools.py` to validate doc sync
  and run scheduled containerized flag/default smoke tests in CI.
- [ ] Shrink `SUPPLY-CHAIN-SECURITY.md` to under 75 evergreen lines adding the fourth
  trigger class (Skill-Load / Agent-Runtime) and stripping tool-version minutiae.
- [ ] Extract `guidelines/shell-and-env-setup.md` and `guidelines/incident-response.md`
  (making the audit log incident-and-exception-only) and remove duplicated blocks from
  all per-ecosystem playbooks and `research/` files.
- [ ] Slim `README.md` to ~1,200 words, cap per-ecosystem playbooks at ~200 lines, and
  tighten `compromised-packages.md` to ~15 active pattern archetypes.
- [ ] Update `guidelines/hardening-agent-workspaces.md` and
  `guidelines/untrusted-repo-first-run.md` to incorporate Zero Ambient Credentials,
  host-side credential proxies (`sbx`, Matchlock, Gondolin, `nono`, `srt`, `OpenShell`),
  and `SKILL.md` / IDE extension pinning and scanning (`SkillSpector`).

### Phase 2: Drop-In Templates and Reusable CI Workflows

- [ ] Add `templates/` with copy-paste starter configs (`pnpm-workspace.yaml`,
  `.cargo/config.toml`, `pyproject.toml`, `.yarnrc.yml`, `bunfig.toml`,
  `.github/dependabot.yml`, `CODEOWNERS` covering workflows, agent hooks, and skills).
- [ ] Implement a SHA-pinned CI gate template (and, pending Maintainer Decision #1, a
  reusable workflow) running `zizmor`, `osv-scanner`, and
  `audit_workspace.py --only unicode`, dogfooded on this repository itself with
  `.github/workflows/actions.lock` and Immutable Releases.

### Phase 3: Progressive-Disclosure Agent Skill and Ecosystem Expansion

- [ ] Pending Maintainer Decision #2, package `skills/supply-chain-hardening/SKILL.md`
  following `agentskills.io` (bundling `audit_workspace.py`, `audit_npm.py`, and concise
  progressive-disclosure references) and migrate `tbd`’s 391-line embedded guideline to
  consume the pinned skill.
- [ ] Pending Maintainer Decision #3, add slim (~180-line) playbooks and `templates/`
  for **RubyGems / Bundler** and **Containers / OCI Images**.

## Methodology

1. **Repository quantitative audit:** Ran Python inventory and regex scans across the
   active workspace (excluding `.git/`, `.tbd/`, `.agents/`, `.claude/`, `tmp/`,
   `attic/`, and the machine-local `supply-chain-audit-log.md`) to measure exact file,
   line, and word counts (21 Markdown files, 8,456 lines, 54,631 words; 1,591 lines of
   Python scripts and tests) and cross-file duplication frequencies.
   Inspected `.github/workflows/doc-lint.yml`, `tests/validate-docs.py`,
   `self-update-instructions.md`, `attic/supply-chain-hardening-engineering-review.md`,
   and the downstream `tbd` repo’s `supply-chain-hardening` guideline (391 lines) to
   verify drift directly.
2. **Incident verification and calibration:** Reviewed August–December 2026 supply-chain
   incidents (plus early-2026 agent-skill baselines) against primary advisories
   (RustSec, GHSA, OSV, Cursor, Redis, Vercel, LiteLLM) and independent threat-research
   publications (JFrog, StepSecurity, Snyk, SafeDep, Datadog, Socket, Sonatype,
   Chainguard, Island, Bitdefender, Pluto Security, Manifold Security).
   Explicitly flagged single-source attribution (Bitdefender’s 22 poisoned GitHub repos)
   and multi-vendor scale variance (`skills.sh` ~9,100–10,000+ skills; GhostAction
   30,000–60,000 repos).
3. **Ecosystem and standards verification:** Checked late-2026 releases and
   specifications across Cargo 1.100 (RFC 3923), Bundler 4.0.13+ / RubyGems 4.1.0+, npm
   12, pnpm 12, Yarn 4.15+, uv 0.14.0, SLSA v1.2, `actions/attest`,
   `sigstore/rekor-monitor`, `github/gh-actions-lock`, `agentskills.io`, OWASP Top 10
   for Agentic Applications, NIST AI Agent Standards Initiative, OpenSSF OSPS Baseline,
   and late-2026 sandboxing and scanning projects.

## References

### Primary Vendor Postmortems, Bulletins, and Official Documentation

- [Cursor Security Incident Update (Oct 2026)](https://cursor.com/blog/security-incident-update):
  primary vendor disclosure of the Fireworks AI trace-bucket breach and
  `anthropic.claude-code@2.1.312`/`2.1.313` cache poisoning.
- [Vercel Security Bulletin: Malicious Agent Skills on `skills.sh` (Dec 2026)](https://vercel.com/kb/bulletin/security-bulletin-malicious-agent-skills-listed-on-skills-sh):
  official response to the `skills.sh` malicious agent-skills listings and `.surge.sh`
  removals.
- [Redis Documentation and Security Notices (Dec 2026)](https://redis.io/): official
  revocation of GPG key `5F4349D6BF53AA0C`, replacement APT (`7D18...`) and RPM
  (`5DAA...`) keys, and AWS KMS signing migration.
- [Rust Blog (Cargo 1.100 release)](https://blog.rust-lang.org/) and
  [Rust RFC 3923 (Minimum Publish Age)](https://github.com/rust-lang/rfcs/pull/3923):
  stabilization of `registry.global-min-publish-age` and
  `CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE`.
- [RubyGems Guides and Bundler Cooldown Documentation](https://rubygems.org/): native
  `BUNDLE_COOLDOWN` and `Gemfile` cooldown support in Bundler 4.0.13+ and RubyGems
  4.1.0+.
- [Astral uv Documentation](https://docs.astral.sh/uv/): `UV_EXCLUDE_NEWER`,
  `exclude-newer-package`, `UV_NO_BUILD`, and uv 0.14.0 cache behavior.
- [Yarn Configuration Reference](https://yarnpkg.com/): `npmMinimalAgeGate` and
  `npmPreapprovedPackages` defaults in Yarn 4.15+.
- [Docker Documentation (Docker Sandboxes `sbx`)](https://docs.docker.com/): microVM
  isolation for autonomous AI coding agents.
- [Dependency Cooldowns Ecosystem Tracker](https://cooldowns.dev/): cross-ecosystem
  tracking of native package-manager release-age gates.

### Vulnerability Databases and Security Advisories

- [OSV.dev Vulnerability Database](https://osv.dev/) and
  [OSV `MAL-2026-22228` (`pymilvus==3.0.6`)](https://osv.dev/vulnerability/MAL-2026-22228):
  cross-ecosystem system of record for malicious packages.
- [OpenSSF Malicious Packages Repository (`ossf/malicious-packages`)](https://github.com/ossf/malicious-packages):
  upstream OSV-schema feed of verified malicious packages.
- [GitHub Advisory `GHSA-3qrm-jmpj-x547` (`pymilvus==3.0.6`)](https://github.com/advisories/GHSA-3qrm-jmpj-x547):
  PyMilvus `sre-ci-robot` Trusted Publishing compromise targeting AI CLI credentials.
- [RustSec Advisory `RUSTSEC-2026-0260` (`arrayref@0.3.10`)](https://rustsec.org/advisories/RUSTSEC-2026-0260.html):
  compromised crates.io maintainer injecting `proc-macro1` (`RUSTSEC-2026-0260` through
  `0266`).

### Security Research Reports and Threat Intelligence

- [JFrog Security Research: LeaderboardCoup on `skills.sh`](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/):
  primary disclosure of the `skills.sh` LeaderboardCoup campaign (`dxgibudget.exe`,
  Ethereum mainnet EtherHiding `0x999941b74F6bbc921D5174A5b29911562cd2D7CF`).
- [Snyk Blog: LeaderboardCoup on `skills.sh`](https://snyk.io/blog/leaderboardcoup-skills-sh-malicious-agent-skills/):
  corroboration of `skills.sh` following Snyk’s February 2026 ToxicSkills audit (~36.8%
  flawed, 13.4% critical across ~4,000 skills).
- [StepSecurity Blog](https://www.stepsecurity.io/blog) (incl.
  [Cursor Marketplace SSH backdoor](https://www.stepsecurity.io/blog/trojanized-claude-code-extension-delivered-persistent-ssh-backdoor-to-developer-machines),
  [SubQuery](https://www.stepsecurity.io/blog/subquery-ecosystem-compromise-hidden-credential-theft-and-backdoors/),
  [Microsoft `agent-framework`](https://stepsecurity.io/blog/microsoft-agent-framework-compromised-pypi-package-analysis),
  and
  [Redis CI](https://stepsecurity.io/blog/redis-ci-compromise-secret-dumping-workflows-pushed-from-two-engineer-accounts/)):
  forensic teardowns across IDE marketplaces, npm, PyPI, and CI/CD.
- [SafeDep Research](https://safedep.io/) (incl.
  [`skills.sh` stealer](https://safedep.io/blog/malicious-agent-skills-on-skills-sh-drop-a-windows-stealer)
  and [PyMilvus](https://safedep.io/blog/pymilvus-pypi-compromise)): campaign telemetry
  and PyPI/skills analysis.
- [Datadog Security Labs](https://securitylabs.datadoghq.com/): LiteLLM #2 `1.107.0`
  wheel and container `.pth` / `sitecustomize.py` analysis.
- [Socket Security Blog](https://socket.dev/blog): GhostAction `fetch-depth: 0`
  history-mining campaign and Tensorlake dead-man-switch analysis.
- [Sonatype Security Research](https://www.sonatype.com/blog): PolinRider DPRK campaign
  (`@adminide-stack/*` npm hijacks and Go modules).
- [The Hacker News](https://thehackernews.com/): secondary corroboration for
  LeaderboardCoup, `RUSTSEC-2026-0260`, DevGating conditional `.pth`, Open VSX 77 evil
  twins, and PyMilvus `3.0.6`.
- [Simon Willison, “The Lethal Trifecta” (2025-06-16)](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/):
  foundational threat model for prompt-injected data exfiltration in AI agents.
- [Meta AI, “Practical AI Agent Security” / Agents Rule of Two (2025-10-31)](https://ai.meta.com/blog/practical-ai-agent-security/):
  architectural containment rule limiting autonomous sessions to at most two of the
  three trifecta properties.

### Standards, Frameworks, Sandboxes, and Security Tooling

- [SLSA Specification v1.2](https://slsa.dev/spec/v1.2/): Build Track and Source Track
  requirements following the August 2026 retirement of `slsa-github-generator`.
- [OpenSSF OSPS Baseline](https://baseline.openssf.org/): baseline security controls for
  open-source repositories.
- [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications/):
  taxonomy including `ASI02` (Tool Misuse and Exploitation) and `ASI04` (Agentic Supply
  Chain Vulnerabilities).
- [NIST CAISI AI Agent Standards Initiative](https://www.nist.gov/caisi/ai-agent-standards-initiative):
  federal standards and security research initiative for autonomous agents.
- [Agent Skills Specification (`agentskills.io`)](https://agentskills.io/): portable
  progressive-disclosure packaging format for AI coding-agent skills.
- [GitHub Artifact Attestations (`actions/attest`)](https://github.com/actions/attest),
  [GitHub Actions Workflow Lockfiles (`github/gh-actions-lock`)](https://github.com/github/gh-actions-lock),
  [Sigstore Rekor Monitor (`sigstore/rekor-monitor`)](https://github.com/sigstore/rekor-monitor),
  and [Zizmor (`zizmorcore/zizmor`)](https://github.com/zizmorcore/zizmor): late-2026
  CI/CD attestation, locking, monitoring, and static-analysis stack.
- [OSV-Scanner (`google/osv-scanner`)](https://github.com/google/osv-scanner),
  [Socket Firewall (`SocketDev/sfw-free`)](https://github.com/SocketDev/sfw-free),
  [SafeDep Package Manager Guard (`safedep/pmg`)](https://github.com/safedep/pmg),
  [Aikido Safe Chain (`AikidoSec/safe-chain`)](https://github.com/AikidoSec/safe-chain),
  and
  [NVIDIA SkillSpector (`NVIDIA/SkillSpector`)](https://github.com/NVIDIA/SkillSpector):
  live lockfile scanning, install-time firewalls, and pre-install skill auditing.
- [Matchlock (`jingkaihe/matchlock`)](https://github.com/jingkaihe/matchlock),
  [Gondolin (`earendil-works/gondolin`)](https://github.com/earendil-works/gondolin),
  [Apple Container (`apple/container`)](https://github.com/apple/container),
  [Nono (`lukehinds/nono`)](https://github.com/lukehinds/nono),
  [Anthropic Sandbox Runtime (`anthropic-experimental/sandbox-runtime`)](https://github.com/anthropic-experimental/sandbox-runtime),
  and [NVIDIA OpenShell (`NVIDIA/OpenShell`)](https://github.com/NVIDIA/OpenShell):
  microVM, OS-kernel, and host-side credential-proxy agent sandboxes.

### Repository Artifacts and Internal Measurements

- [GitHub Issue #8 (`jlevy/supply-chain-hardening`)](https://github.com/jlevy/supply-chain-hardening/issues/8):
  reported tool-default and syntax inaccuracies across Bun, Yarn, uv, Cargo, Go,
  Bundler/RubyGems, and Claude Code.
- [`README.md`](../../../README.md),
  [`SUPPLY-CHAIN-SECURITY.md`](../../../SUPPLY-CHAIN-SECURITY.md),
  [`compromised-packages.md`](../../../compromised-packages.md),
  [`self-update-instructions.md`](../../../self-update-instructions.md),
  [`tests/validate-docs.py`](../../../tests/validate-docs.py), and
  [`.github/workflows/doc-lint.yml`](../../../.github/workflows/doc-lint.yml): audited
  baseline state of this repository on 2026-12-24.

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
