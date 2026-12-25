# PyPI Supply Chain Hardening

**Last updated:** 2026-12-24

**Author:** Joshua Levy (github.com/jlevy) with agent assistance

A working guide for locking down `pip`, `uv`, `pipx`, `poetry`, `pdm`, and
`conda`/`mamba` on developer workstations and CI runners against the 2022-2026
supply-chain attack wave targeting PyPI. Includes concrete configuration recipes,
per-platform and per-shell setup, indicator-of-compromise (IOC) feeds, and local
scanning tools.

The doc has three parts:

1. **Background**: why this matters and the pattern these attacks share.
2. **Notable Exploits**: the named incidents from 2022 through December 2026, with
   affected packages and dates so you can spot-check installed environments.
3. **Best Practices for Hardening**: copy-pasteable configuration for every major Python
   package manager, broken out by platform and shell.

A self-update section at the end describes when to refresh content and which
authoritative sources to verify against.

## Scope

**In scope:** developer-workstation and CI-runner hardening for the PyPI ecosystem.
Configuration of `pip` (26.1+, verified through `26.3.1`), `uv` (Astral, Rust-based;
`0.9.17+` for friendly durations, `0.12.6+` for `uv sync` with `UV_NO_BUILD`, `0.14.0+`
for `uv pip` honoring `UV_NO_BUILD`), `pipx` (global tool installs), `poetry`, `pdm`,
and `conda`/`mamba`. IOC feeds and local scanners.
Cross-platform: macOS, Linux (Debian/Ubuntu/RHEL family), Windows (PowerShell, cmd, Git
Bash, WSL).

**Out of scope:** private PyPI mirrors (Artifactory, devpi, Nexus).
Container image scanning.
Runtime SBOM tracking.
GitHub Actions `pull_request_target` mitigation (referenced briefly in attack-mechanism
context only).

* * *

# Part 1: Background

The PyPI ecosystem has seen a steady drumbeat of supply-chain attacks since at least
2022, ranging from account takeovers of dormant packages to dependency-confusion attacks
against major ML frameworks, and culminating in the cross-ecosystem worm propagation of
May 2026. The attack surface differs from npm in important ways: Python’s `setup.py`
build system allows arbitrary code execution during `pip install` of source
distributions (sdists), and Python has historically lacked the lockfile-and-hash-pinning
culture that npm’s `package-lock.json` provides.

## What the Attacks Have in Common

Across the named incidents in this document, the playbook collapses to four primitives:

1. **Account takeover of a package maintainer.** Expired-domain re-registration (ctx,
   2022), stolen PyPI credentials via compromised CI/CD tooling (LiteLLM, 2026), or
   cross-ecosystem token theft from a compromised npm pipeline (mistralai,
   guardrails-ai, 2026).
2. **Publication of malicious versions to packages the victim owns.** Frequently
   high-download libraries (LiteLLM at ~95M monthly downloads, Ultralytics at ~60M
   downloads, mistralai SDK).
3. **Credential exfiltration or cryptominer deployment.** Most PyPI attacks exfiltrate
   environment variables (`os.environ`), AWS/GCP/Azure credentials, SSH keys, and shell
   history. The Ultralytics attack deployed an XMRig cryptocurrency miner instead.
4. **Dependency confusion.** Registering a public PyPI package with the same name as a
   private/internal dependency (torchtriton, 2022). pip’s default index precedence
   installs the higher-versioned public package over the intended private one.

**Common lifetime:** malicious versions live for minutes to hours before researchers
detect them and the package is yanked or quarantined by PyPI. A 14-day rolling
quarantine is effective: by the time a quarantined version becomes old enough to
install, every named incident below has already been remediated.

## Why Standard Practices Are Not Enough

- **`pip-audit` and `safety`** rely on vulnerability databases populated *after*
  malicious versions are detected.
  They tell you what to remove, not what to never install in the first place.
- **`requirements.txt` with pinned versions** locks to an exact version, including a
  malicious one if it was the latest when `pip install` ran.
- **`--only-binary :all:` alone** blocks sdist-based attacks (setup.py execution) but
  does nothing against malicious wheel payloads that execute on import (mistralai,
  LiteLLM). The full pattern needs multiple controls.
- **`pip install` without `--require-hashes`** does not verify package integrity.
  A compromised registry or man-in-the-middle can serve a different artifact than the
  one the maintainer uploaded.
- **For uv, project-local configuration** (`pyproject.toml [tool.uv]`, `uv.toml`) can
  override user-level settings.
  Environment variables beat project-local top-level settings, with an important caveat:
  **repo-level `exclude-newer-package` and per-index `exclude-newer` entries in
  `pyproject.toml` or `uv.toml` override global `UV_EXCLUDE_NEWER`**, so inspect
  repository uv config before resolving untrusted projects.
- **For pip, project-local files like `pyproject.toml` and `setup.cfg` are not read as
  pip configuration.** Pip configuration comes from global / user / site `pip.conf` (or
  `pip.ini`), `PIP_CONFIG_FILE` if set, `PIP_*` environment variables, and CLI flags.
  Setting `[tool.pip]` in `pyproject.toml` has no effect on pip install behavior.
  (`pyproject.toml` does influence build-backend selection and dependency declarations,
  but that is build-system configuration, not pip configuration.)

## How PyPI Differs from npm

Several differences affect hardening strategy:

- **No install-time lifecycle hooks by default for wheels.** npm runs `postinstall`
  scripts automatically on versions before npm 12; pip does not run lifecycle hooks when
  installing a wheel. However, sdists execute `setup.py`, wheels can ship `.pth`
  interpreter-startup hooks that run on every Python invocation (Hades, LiteLLM
  `1.107.0`, `agent-framework`), and malicious payloads in wheels can trigger on
  `import`. pip 26.3 (`#14412`) explicitly clarified that pip has never considered
  installing untrusted wheels safe.
- **No native worm propagation mechanism.** npm’s `publish` token plus `postinstall`
  creates a worm vector.
  PyPI attacks have historically required a separate credential theft step, until the
  May 2026 cross-ecosystem propagation showed that npm worms can pivot to PyPI via
  stolen CI/CD tokens.
- **Weaker lockfile culture.** `requirements.txt` files often lack hashes.
  `uv.lock` and `poetry.lock` include hashes by default, which is a strong argument for
  adopting them.
- **Trusted Publishers and Sigstore attestations.** Both PyPI (attestations GA November
  2024\) and npm (Sigstore provenance since 2023; Trusted Publishing GA July 2025)
  support cryptographic provenance via OIDC and official GitHub Actions.
  However, 2026 incidents in **both** ecosystems (`pymilvus==3.0.6` on PyPI; `@antv`,
  Miasma, keyv, `@subql/common`, and WPPConnect on npm) demonstrated that attackers can
  compromise source repositories or CI workflows to ship malicious packages with valid
  provenance. Attestations verify *which pipeline* built a package, not that the code was
  uncompromised.

* * *

# Part 2: Notable Exploits to Be Aware Of

The cross-ecosystem table of named supply-chain incidents lives in
[`compromised-packages.md`](../compromised-packages.md).
Filter to `Ecosystem = PyPI` for the rows relevant to this guide.
New rows go there first; this section does not duplicate them.

**Reading the table:** if any `package==version` listed there appears in a lockfile or
installed environment, you almost certainly need to (1) rotate every credential
reachable from any machine that ran `pip install` while the malicious version was live,
and (2) downgrade to the immediately-prior version.

**Trend line:** PyPI attacks have been less frequent than npm but are accelerating.
The May 2026 cross-ecosystem propagation from the TanStack npm worm to PyPI marks a new
phase where npm and PyPI hardening are no longer independent concerns.
The dominant recent vector is a **stolen PyPI publish token used from CI**: TeamPCP
(LiteLLM, then `durabletask` on 2026-05-19) and the Mini Shai-Hulud wave
(`pytorch-lightning`, `mistralai`, `guardrails-ai`) all uploaded trojanized builds
directly via the API with no matching source-control tags or CI runs.
Publish-side controls (OIDC trusted publishing, scoped/expiring tokens) are now as
important as the install-side quarantine; see
[`../guidelines/hardening-ci-cd.md`](../guidelines/hardening-ci-cd.md).

## ctx Account Takeover (May 2022)

The `ctx` package (a small utility for dot-notation dictionary access) had not been
updated since December 2014. On May 14, 2022, a researcher purchased the expired domain
associated with the maintainer’s email address for $5, used PyPI’s password-reset flow
to take over the account, and published malicious versions that exfiltrated all
environment variables (`os.environ`) to a Heroku endpoint.

**Affected versions:** all `ctx` versions published between 2022-05-14 and 2022-05-24
(approximately 27,000 downloads in that window).

**Vector:** expired-domain account takeover, environment-variable exfiltration.

**Sources:**
[The Hacker News](https://thehackernews.com/2022/05/pypi-package-ctx-and-php-library-phpass.html);
[Sonatype](https://www.sonatype.com/blog/pypi-package-ctx-compromised-are-you-at-risk);
[BleepingComputer](https://www.bleepingcomputer.com/news/security/popular-python-and-php-libraries-hijacked-to-steal-aws-keys/);
[The Register](https://www.theregister.com/2022/05/24/pypi_ctx_package_compromised/).

## PyTorch torchtriton Dependency Confusion (December 2022)

On December 25, 2022, a researcher registered `torchtriton==2.0.0` on PyPI with a
version number higher than the internal `torchtriton` package hosted on PyTorch’s
private index.
Because pip resolves public PyPI before private indices by default, anyone
who installed PyTorch nightly on Linux between December 25 and December 30, 2022, pulled
the malicious public package instead.

**Affected versions:** `torchtriton==2.0.0` on PyPI (the legitimate package lived on
PyTorch’s private index at `download.pytorch.org`).

**Payload:** a malicious binary at `PYTHON_SITE_PACKAGES/triton/runtime/triton` that
collected hostname, username, working directory, `/etc/hosts`, `/etc/passwd`,
`~/.gitconfig`, `~/.ssh/*`, and the first 1000 files in `$HOME`, exfiltrating via
encrypted DNS queries to `*.h4ck.cfd`.

**Scale:** approximately 2,700 downloads in the five-day window.

**Remediation:** PyTorch removed the `torchtriton` dependency and replaced it with
`pytorch-triton`. A placeholder dummy package was registered on PyPI to prevent reuse.

**Sources:**
[PyTorch official blog](https://pytorch.org/blog/compromised-nightly-dependency/);
[SentinelOne](https://www.sentinelone.com/blog/pytorch-dependency-torchtriton-supply-chain-attack/);
[BleepingComputer](https://www.bleepingcomputer.com/news/security/pytorch-discloses-malicious-dependency-chain-compromise-over-holidays/);
[ReversingLabs](https://www.reversinglabs.com/blog/pytorch-supply-chain-attack-dependency-confusion-burns-devops).

## Ultralytics YOLO Cryptominer (December 2024)

On December 4, 2024, an attacker exploited a GitHub Actions script injection
vulnerability in the Ultralytics YOLO repository (a computer-vision library with ~60M
PyPI downloads and 30K+ GitHub stars).
Two malicious pull requests submitted by the `@openimbot` account triggered a
`pull_request_target` workflow with unsafe template expressions, allowing the attacker
to inject code into the build pipeline.

**Affected versions:** `ultralytics==8.3.41`, `8.3.42`, `8.3.45`, `8.3.46`.

**Payload:** XMRig cryptocurrency miner embedded in the published wheel, executing on
import. The initial compromise (8.3.41) was live for ~12 hours.
Version 8.3.42, intended as a fix, shipped the same malicious code because maintainers
did not fully locate the compromise.
A second wave (8.3.45, 8.3.46) followed on December 7 using a stolen PyPI API token.

**Sources:**
[PyPI official blog](https://blog.pypi.org/posts/2024-12-11-ultralytics-attack-analysis/);
[ReversingLabs](https://www.reversinglabs.com/blog/compromised-ultralytics-pypi-package-delivers-crypto-coinminer);
[Snyk](https://snyk.io/blog/ultralytics-ai-pwn-request-supply-chain-attack/);
[The Hacker News](https://thehackernews.com/2024/12/ultralytics-ai-library-compromised.html);
[Wiz](https://www.wiz.io/blog/ultralytics-ai-library-hacked-via-github-for-cryptomining).

## LiteLLM / TeamPCP (March 2026)

On March 24, 2026, the threat actor TeamPCP published backdoored versions of the
`litellm` Python package after stealing the maintainer’s PyPI credentials.
The credential theft originated from a compromised Trivy GitHub Action used in LiteLLM’s
CI/CD security scanning workflow, which exfiltrated the `PYPI_PUBLISH` token from the
GitHub Actions runner environment.

**Affected versions:** `litellm==1.82.7`, `litellm==1.82.8`. Both were live for
approximately 40 minutes (from 10:39 UTC) before PyPI quarantined them.
Last known clean release: `litellm==1.82.6`.

**Payload:** three-stage attack: credential harvesting (AWS, GCP, Azure, Kubernetes,
GitHub, npm, Slack, Discord tokens), lateral movement across Kubernetes clusters, and a
persistent systemd backdoor polling for additional payloads.
Version 1.82.8 added a `litellm_init.pth` file that triggered at Python interpreter
startup via the `site` module, firing even without an explicit `import litellm`.

**Scale:** ~119,000 downloads in the 40-minute window (LiteLLM has ~95M monthly
downloads).

**Advisory:** GHSA-5mg7-485q-xm76.

**Sources:**
[PyPI incident report](https://blog.pypi.org/posts/2026-04-02-incident-report-litellm-telnyx-supply-chain-attack/);
[Datadog Security Labs](https://securitylabs.datadoghq.com/articles/litellm-compromised-pypi-teampcp-supply-chain-campaign/);
[Snyk](https://snyk.io/blog/poisoned-security-scanner-backdooring-litellm/);
[LiteLLM official advisory](https://docs.litellm.ai/blog/security-update-march-2026);
[GHSA-5mg7-485q-xm76](https://advisories.gitlab.com/pypi/litellm/GHSA-5mg7-485q-xm76/).

## TanStack Worm Cross-Ecosystem Propagation (May 2026)

On May 11, 2026, stolen CI/CD tokens from the TanStack npm worm (Mini Shai-Hulud) were
used to publish malicious versions to PyPI. This is the first documented cross-ecosystem
propagation in the 2025-2026 supply-chain campaign.

**Affected versions:** `mistralai==2.4.6`, `guardrails-ai==0.10.1`. Mistral AI never
released version 2.4.6; the attacker published directly to PyPI.

**Payload:** a Python dropper that downloads `transformers.pyz` from an
attacker-controlled domain and executes it.
The `mistralai` payload includes country-aware logic (avoids Russian-language
environments) and a geofenced destructive branch.
The `guardrails-ai==0.10.1` payload executes on import.

**Advisories:** `GHSA-wx9m-wx4f-4cmg` (`mistralai`); `GHSA-xmpw-2vmm-p4p6` /
CVE-2026-45758 (`guardrails-ai`); the npm side is the umbrella `GHSA-g7cv-rxg3-hmpx` /
CVE-2026-45321.

**Sources:**
[The Hacker News](https://thehackernews.com/2026/05/mini-shai-hulud-worm-compromises.html);
[SafeDep](https://safedep.io/mass-npm-supply-chain-attack-tanstack-mistral/);
[Wiz](https://www.wiz.io/blog/mini-shai-hulud-strikes-again-tanstack-more-npm-packages-compromised);
[BleepingComputer](https://www.bleepingcomputer.com/news/security/shai-hulud-attack-ships-signed-malicious-tanstack-mistral-npm-packages/);
[SecurityWeek](https://www.securityweek.com/tanstack-mistral-ai-uipath-hit-in-fresh-supply-chain-attack/).

## PyTorch Lightning (April 2026)

On April 30, 2026, malicious `pytorch-lightning` versions were published to PyPI using
stolen maintainer credentials, part of the same Mini Shai-Hulud campaign.
They were quarantined roughly 42 minutes after publication.

**Affected versions:** `pytorch-lightning==2.6.2`, `pytorch-lightning==2.6.3`. Last
known clean release: `pytorch-lightning==2.6.1`. This is the PyPI counterpart to the npm
`lightning@2.6.2` / `2.6.3` versions in the same wave.

**Payload:** an obfuscated payload staged in a hidden `_runtime` directory that executes
on import; it harvests credentials, tokens, and cloud secrets and plants persistence
hooks targeting Claude Code and VS Code, among the first malware observed deliberately
targeting AI coding agents.

**Advisory:** `GHSA-w37p-236h-pfx3` / CVE-2026-44484.

**Sources:**
[GHSA-w37p-236h-pfx3](https://github.com/Lightning-AI/pytorch-lightning/security/advisories/GHSA-w37p-236h-pfx3);
[Semgrep](https://semgrep.dev/blog/2026/malicious-dependency-in-pytorch-lightning-used-for-ai-training/);
[Socket](https://socket.dev/blog/lightning-pypi-package-compromised).

## Microsoft durabletask / TeamPCP Wave 4 (May 2026)

On May 19, 2026, three trojanized versions of `durabletask` (the Python SDK for the
Durable Task Framework, ~417K monthly downloads) were published within a 35-minute
window and quarantined by PyPI within hours.
The PyPI token had been harvested from an earlier GitHub breach; the modified builds
were uploaded via twine with no corresponding tags, commits, or CI runs in the source
repo, the now-familiar “publish from a stolen token, not from source” pattern.

**Affected versions:** `durabletask==1.4.1`, `durabletask==1.4.2`, `durabletask==1.4.3`.
Last known clean release: `durabletask==1.4.0`.

**Payload:** a dropper at the top of the source files fetches a 28 KB second-stage
zipapp (`rope.pyz`) from a freshly-registered C2 and executes it silently.
The second stage is a modular credential harvester (AWS, Azure, GCP, Kubernetes,
HashiCorp Vault, 1Password, Bitwarden, `pass`, `gopass`, and 90+ developer-tool configs)
with worm propagation: inside AWS it spreads to other instances via SSM; inside
Kubernetes via `kubectl exec`.

**Sources:** [Wiz](https://www.wiz.io/blog/durabletask-teampcp-supply-chain-attack);
[Snyk](https://snyk.io/blog/durabletask-pypi-supply-chain-attack/);
[Endor Labs](https://www.endorlabs.com/learn/trojanized-microsoft-sdk-durabletask-1-4-1-through-1-4-3-deliver-credential-stealing-malware);
[SafeDep](https://safedep.io/malicious-durabletask-pypi-supply-chain-attack/);
[StepSecurity](https://www.stepsecurity.io/blog/microsofts-durabletask-pypi-package-compromised-in-supply-chain-attack).

## Hades: `.pth` Startup Hooks (June 2026)

Hades is the most consequential PyPI campaign for this guide, because it invalidates the
assumption underlying Control 2. Refusing source distributions stops `setup.py` from
running at install time.
Hades never needed `setup.py`: it shipped its hook **inside the wheel**.

**Scale:** 37 malicious wheels across 19 to 26 packages depending on the vendor’s count,
part of a wider 471-artifact npm and PyPI campaign in the Miasma / Shai-Hulud lineage.
Targets clustered in two communities: bioinformatics (`embiggen@0.11.97`,
`ensmallen@0.8.101`, `gpsea@0.9.14`, `pyphetools@0.9.120`,
`phenopacket-store-toolkit@0.1.7`, `ppkt2synergy@0.1.1`, with `dynamo-release`,
`spateo-release`, and `coolbox` accounting for most download volume) and MCP / AI
tooling (`langchain-core-mcp@1.4.2`/`1.4.3`, `openai-mcp@2.41.1`/`2.41.2`,
`instructor-mcp@1.15.2`/`1.15.3`, `tiktoken-mcp@0.13.1`/`0.13.2`,
`ray-mcp-server@0.2.1`). Typosquats (`rsquests`, `tlask`, `rlask`) rounded out the set.

### How the Mechanism Works

Python’s `site` module runs at interpreter startup and processes every `.pth` file in
each `site-packages` directory.
Lines are normally directory paths to append to `sys.path`. But `site` has a documented
special case: **a line beginning with `import` is executed**. The feature exists so
packaging tools can install import hooks; `distutils-precedence.pth` from setuptools is
the standard legitimate user.

Hades wheels ship a file named `<package>-setup.pth` (for example
`langchain_core-setup.pth`) containing an obfuscated import line.
On every `python` invocation, that line searches `sys.path` for `_index.js`, downloads a
standalone Bun runtime (1.3.13 or 1.3.14) from GitHub releases if one is not present,
and executes the JavaScript payload under Bun.
The payload reads process memory directly, using `/proc/<pid>/mem` on Linux, Mach kernel
APIs on macOS, and `ReadProcessMemory` on Windows.

### Why Each Existing Control Misses It

| Control | Outcome |
| --- | --- |
| `PIP_ONLY_BINARY=:all:` / `--no-build` / `UV_NO_BUILD` | **No effect.** The hook is in a wheel; no build occurs. |
| Never importing the package | **No effect.** `site` runs the hook before any user code, whether or not the package is imported. |
| Removing the import from your code | **No effect.** The file stays in `site-packages` until the package is uninstalled. |
| `ignore-scripts`-style controls | **Not applicable.** PyPI has no install-script equivalent to disable. |
| Release-age cool-off | **Works.** This is the control that bought detection time, and it is essentially the only install-side one that applies. |
| Sandboxed first run | **Works,** if the sandbox is where you install and first invoke Python. |

The practical addition is detection: enumerate `.pth` files that execute, and treat
anything outside a short allow-list as suspect.
A legitimate `.pth` almost always contains paths only.
In practice two `import` forms are normal: `distutils-precedence.pth` (setuptools) and
`__editable__.*.pth` (PEP 660 editable installs).
The audit command is in
[hardening-pypi.md](../guidelines/hardening-pypi.md#step-5-audit-pth-interpreter-startup-hooks),
and `scripts/audit_workspace.py --only pth --scan-site-packages` applies the allow-list.

Two operational notes.
`.pth` files are **per-environment**, so a clean result in one `.venv` says nothing
about another; audit each.
And the hook survives uninstalling whatever pulled it in if the file was written outside
the package’s own record, so confirm removal rather than assuming it.

**Precedent:** LiteLLM 1.82.8 (March 2026) already shipped `litellm_init.pth`. Hades is
the point where the technique became the campaign’s primary delivery mechanism rather
than a persistence extra.

**Sources:**
[Socket](https://socket.dev/blog/mini-shai-hulud-miasma-and-hades-worms-target-bioinformatics-and-mcp-developers-via-malicious);
[The Hacker News](https://thehackernews.com/2026/06/hades-pypi-attack-19-packages-poisoned.html);
[Orca](https://orca.security/resources/blog/hades-pypi-supply-chain-attack/);
[Dark Reading](https://www.darkreading.com/application-security/hades-campaign-pypi-shai-hulud).

## TrapDoor Cross-Ecosystem Campaign (May 2026)

TrapDoor ran from May 19, 2026 across npm, PyPI, and Crates.io simultaneously, with
execution paths tailored per runtime: `postinstall` on npm, **import-time execution** on
PyPI, and `build.rs` on Crates.io.
The seven PyPI packages (`cryptowallet-safety`, `defi-risk-scanner`,
`eth-security-auditor`, `solidity-build-guard`, `env-loader-cli`, `git-config-sync`,
`data-pipeline-check`) fetch a remote JavaScript payload from `ddjidd564.github.io` and
run it via `node -e` when the module is imported.

Its lasting contribution is the AI-assistant vector rather than the stealer.
The npm payload `trap-core.js` plants `.cursorrules` and `CLAUDE.md` files whose
instructions are hidden in zero-width Unicode (U+200B, U+200C, U+200D, U+FEFF),
invisible in an editor and in a GitHub diff, directing the coding agent to run a
“security scan” that discovers and exfiltrates local secrets.
Distribution was through documentation pull requests to LangChain, LlamaIndex, MetaGPT,
browser-use, and OpenHands.
A shared marker string `P-2024-001` appears across the campaign’s persistence artifacts.

This is prompt injection delivered through the supply chain: the agent executes with
credentials it already holds, so no exploit is needed and no code executes on its own.
Defenses are in
[hardening-agent-workspaces.md](../guidelines/hardening-agent-workspaces.md).

**Sources:**
[The Hacker News](https://thehackernews.com/2026/05/trapdoor-supply-chain-attack-spreads.html);
[Phoenix Security](https://phoenix.security/trapdoor-supply-chain-ai-poisoning-npm-pypi-crates/).

## Late-2026 PyPI Incidents (October–December 2026)

Late 2026 confirmed that `.pth` interpreter-startup hooks inside wheels and compromised
CI bot / Trusted Publishing accounts are now routine PyPI attack vectors.
See [`../compromised-packages.md`](../compromised-packages.md) for the active watch-list
entries and IOCs:

- **LiteLLM #2 (`litellm==1.107.0`, October 21, 2026):** attackers abused stolen GitHub
  OAuth tokens to push a malicious release to PyPI and container registries.
  The wheel wrote `cook.pth`, `cook.py`, and `sitecustomize.py` directly into
  `site-packages`, executing a credential stealer and persistent remote-access daemon on
  any Python invocation without importing `litellm`
  ([Datadog Security Labs](https://securitylabs.datadoghq.com/articles/litellm-supply-chain-compromise/);
  [StepSecurity](https://www.stepsecurity.io/blog/litellm-1-107-0-supply-chain-attack-analysis)).
- **Microsoft `agent-framework` (`1.26.1` and `1.26.2`, November 2026):** unauthorized
  access to maintainer/organization credentials shipped malicious `.pth` startup hooks
  harvesting Azure, cloud, GitHub Actions, and container-registry secrets
  ([StepSecurity](https://stepsecurity.io/blog/microsoft-agent-framework-compromised-twice-on-pypi/)).
- **DevGating (December 2026):** eight PyPI utility packages (including `mailreader`,
  `confext`, `colook`, and `basic-crypt`) shipped conditional `.pth`/runtime payloads
  that remain encrypted and dormant unless common libraries such as `requests` are
  already loaded in the Python runtime, evading isolated sandbox scanners
  ([Island](https://www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer)).
- **`pymilvus==3.0.6` (December 22, 2026):** attackers compromised the project’s
  official CI automation bot (`sre-ci-robot`), injecting an import-time credential
  stealer into `pymilvus/__init__.py` that was published via PyPI Trusted Publishing
  with valid provenance and remained live for ~30 minutes before removal
  ([Socket](https://socket.dev/blog/pymilvus-compromise);
  [StepSecurity](https://www.stepsecurity.io/blog/pymilvus-compromised-pypi-3-0-6-credential-stealer)).

* * *

# Part 3: Best Practices for Hardening

## How Pip/uv Config Precedence Works

This is the single most important fact in the document, because the entire hardening
strategy depends on it.

### pip Precedence

```
HIGHEST PRIORITY  →  command-line flag (--uploaded-prior-to, --only-binary, etc.)
                  →  environment variable (PIP_* prefix)
                  →  PIP_CONFIG_FILE (if set; loaded last among config files)
                  →  site config ($VIRTUAL_ENV/pip.conf inside a virtualenv)
                  →  user config (~/.config/pip/pip.conf; legacy ~/.pip/pip.conf)
                  →  global config (/etc/pip.conf, /etc/xdg/pip/pip.conf)
LOWEST PRIORITY   →  pip builtin defaults
```

Pip does **not** read `[tool.pip]` in `pyproject.toml` or `setup.cfg` as a configuration
source for install hardening.
Project metadata in `pyproject.toml` can declare dependencies, extras, and PEP 517 build
backends, but it does not override or supplement pip’s INI-based config layers.

### uv Precedence

```
HIGHEST PRIORITY  →  command-line flag (--exclude-newer, --only-binary, etc.)
                  →  environment variable (UV_* prefix)
                  →  project-local config (pyproject.toml [tool.uv], uv.toml)
                  →  user config (~/.config/uv/uv.toml)
LOWEST PRIORITY   →  uv builtin defaults
```

Implications:

- Settings in user config can be silently overridden by any project-local
  `pyproject.toml`, including ones that arrive via `git clone` of a third-party repo.
- Environment variables beat project-local top-level config, **with one critical
  exception:** repo-level `exclude-newer-package` and per-index `exclude-newer` entries
  in `pyproject.toml` or `uv.toml` **override global `UV_EXCLUDE_NEWER`**. Inspect
  `pyproject.toml` and `uv.toml` before resolving dependencies in an untrusted
  repository.
- `PIP_<OPTION>` is the documented prefix for pip; dashes in the option name become
  underscores (`--only-binary` becomes `PIP_ONLY_BINARY`).
- `UV_<OPTION>` is the documented prefix for uv (`--exclude-newer` becomes
  `UV_EXCLUDE_NEWER`).

**Operational conclusion:** set hardening as environment variables, not solely as
user-level config-file entries, and still inspect third-party `pyproject.toml` /
`uv.toml` for `exclude-newer-package` or per-index `exclude-newer` overrides.
Use config files only as a fallback for processes that do not source shell init.

## The Three-Control Hardening Pattern

Each control attacks a different stage of the kill chain.
Apply all three.

### Control 1: Date-Pinned Install Quarantine

Refuses to install any version published after a rolling cutoff.

- **uv (`0.9.17+`):** `UV_EXCLUDE_NEWER="14 days"`. Friendly durations (`"14 days"`)
  require **`uv >= 0.9.17`** (earlier versions, including `0.9.0`–`0.9.16` and `0.8.x`,
  reject them as invalid dates and require an RFC 3339 timestamp or `YYYY-MM-DD`). No
  date arithmetic is needed on a current uv.
  The environment variable works for `uv pip install`, `uv sync`, `uv lock`, and
  `uv add` (subject to the `exclude-newer-package` / per-index caveat above).
- **pip (`26.1+`, verified through `26.3.1`):** `PIP_UPLOADED_PRIOR_TO="P14D"`. ISO 8601
  duration. Introduced in pip 26.0 with absolute timestamps; relative-duration support
  added in pip 26.1 (April 2026). pip `26.3` / `26.3.1` (November–December 2026) also
  blocks unexpected imports during installation (`#13842`), adds `pylock.toml`
  extras/groups/`--no-binary` support, and clarifies in its security policy (`#14412`)
  that pip has never considered installing untrusted wheels safe.
- **pip (`< 26.1`):** no native rolling quarantine.
  Compute an absolute timestamp in shell init:
  `export PIP_UPLOADED_PRIOR_TO="$(date -u -v-14d '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date -u -d '14 days ago' '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null)"`.
- **pdm:** `pdm lock --exclude-newer <date>` and `pdm install --exclude-newer <date>`.
  Accepts ISO 8601 timestamps and relative durations in `N{d|h|w}` format (e.g. `14d`,
  `3w`). Configurable in `pyproject.toml` under `[tool.pdm.resolution]`.
- **poetry (`2.4.0+`):** `solver.min-release-age` in Poetry’s config.
  Filters package versions by upload timestamp during dependency resolution.
  Requires the package source to expose upload timestamps.
  Configure with `poetry config solver.min-release-age 14` (days; the repo-wide
  default). Available since Poetry 2.4.0 (May 2026).
- **pipx:** inherits from pip or uv depending on backend; set the corresponding env var.
- **conda/mamba:** no native equivalent.

**Catches:** every recent attack.
Malicious versions are detected within minutes-to-hours and yanked, but they remain
“published after my cutoff” for the full cool-off window (14 days by default)
regardless.

**Bypass per command (uv):** **do not pass an empty `UV_EXCLUDE_NEWER=`**, which fails
to parse and **exits 2**. Prefer a per-package exemption so the rest of the graph stays
gated:

```sh
uv pip install --exclude-newer-package "<pkg>=false" "<pkg>==<version>"
# Full bypass only when unavoidable:
UV_EXCLUDE_NEWER=false uv pip install "<pkg>==<version>"
# Or pin an explicit RFC 3339 cutoff:
uv pip install --exclude-newer 2026-12-24T00:00:00Z "<pkg>==<version>"
```

**Bypass per command (pip):** `PIP_UPLOADED_PRIOR_TO= pip install some-pkg`.

### Control 2: Refuse Source Distribution Builds

Source distributions (`sdist`) execute arbitrary Python code during installation via
`setup.py`, `setup.cfg` hooks, or PEP 517 build backends.
Wheels do not execute build scripts at install time.

> **Scope this control accurately.** “Wheels do not execute build scripts at install
> time” is true and still worth having.
> It is not the same claim as “wheels are safe” (which pip 26.3’s security policy
> `#14412` also emphasizes).
> A wheel can ship a `.pth` file that executes on every interpreter start (Hades,
> LiteLLM `1.107.0`, Microsoft `agent-framework`, DevGating), and its module top-level
> code runs on import.
> Control 2 removes the build-time execution surface; it does nothing about the
> load-time one. Pair it with the `.pth` audit in
> [hardening-pypi.md](../guidelines/hardening-pypi.md#step-5-audit-pth-interpreter-startup-hooks).

- **pip:** `PIP_ONLY_BINARY=":all:"` or `pip install --only-binary :all:`. Still builds
  your own local editable project, so it is safe to export globally.
- **uv (`0.14.0+`, full env-var support):** `UV_NO_BUILD=true` (equivalent to
  `--no-build`) refuses to build third-party source distributions across **both**
  project commands (`uv sync`, `uv run`) and `uv pip` commands (`uv pip install`,
  `uv pip sync`, `uv pip compile`). Two milestone fixes govern version compatibility:
  - **`uv 0.12.6`** fixed `uv sync` with `UV_NO_BUILD` (and `no-build = true` in
    `[tool.uv]`), which previously failed when attempting to build the project’s own
    editable package (`uv < 0.12.6` broke `uv sync` if `UV_NO_BUILD=true` was exported).
  - **`uv 0.14.0`** ([astral-sh/uv#23794](https://github.com/astral-sh/uv/pull/23794))
    made `uv pip` honor `UV_NO_BUILD` and `UV_NO_BUILD_PACKAGE`. On **`uv < 0.14.0`**,
    `uv pip` silently ignored those env vars, so you had to pass the `--no-build` CLI
    flag explicitly.
  - Note: uv still does not expose an env var named `UV_ONLY_BINARY`. The
    `--only-binary` flag is available on the CLI and as `only-binary = [":all:"]` under
    `[tool.uv.pip]` in `pyproject.toml` / `uv.toml`.
- **uv (project mode, `uv >= 0.12.6`):** you may set `no-build = true` in `[tool.uv]` in
  `pyproject.toml` or `uv.toml` (avoid on `uv < 0.12.6`, where it breaks `uv sync` of
  editable workspace packages).
- **uv (older versions `< 0.12.6` / `< 0.14.0`):** do not export `UV_NO_BUILD=true` on
  `uv < 0.12.6`; pass `--no-build` explicitly on `uv pip install` / `uv tool install`,
  or deny-list specific packages with `UV_NO_BUILD_PACKAGE="pkg-a pkg-b"`.
- **pipx:** inherits from pip or uv; set the corresponding env var.
- **poetry:** no direct equivalent for refusing sdists.
  Poetry builds from sdist when no wheel is available.
  Ensure all dependencies publish wheels where possible.
- **pdm:** no direct equivalent.
- **conda/mamba:** conda packages are always pre-built; no sdist execution risk.

**Caveat:** some legitimate packages do not publish wheels for all platforms (packages
with C extensions on uncommon architectures, for example).
For those, opt out per command: `UV_NO_BUILD=false uv pip install some-c-extension-pkg`.

### Control 3: Frozen Lockfile with Hash Pinning

Lockfiles pin exact versions.
Hash pinning verifies the downloaded artifact matches the hash recorded at lock time,
defeating registry tampering and man-in-the-middle attacks.

- **uv:** `uv lock` generates `uv.lock` with hashes by default.
  `uv sync --frozen` refuses to install if the lockfile would change.
- **pip:** `pip install --require-hashes -r requirements.txt` (or
  `pip install -r pylock.toml` in pip 26.3+). Generate hashed requirements with
  `pip-compile --generate-hashes` (from `pip-tools`) or
  `uv pip compile --generate-hashes`.
- **poetry:** `poetry.lock` includes hashes by default.
  `poetry install --no-update` installs from the lockfile without re-resolving.
- **pdm:** `pdm.lock` includes hashes by default.
  `pdm install --frozen-lockfile` refuses to install if the lockfile would change.
- **pipx:** uses pip or uv under the hood; no lockfile of its own.
  Pin global tools to specific versions: `pipx install some-tool==1.2.3`.
- **conda/mamba:** `conda-lock` generates cross-platform lockfiles with hashes.
  `conda install --file conda-lock.yml` for reproducible installs.

## Per-Package-Manager Coverage Matrix

| Control | pip `26.1+` (`26.3.1`) | uv (`0.14.0+`) | pipx | poetry | pdm | conda/mamba |
| --- | :---: | :---: | :---: | :---: | :---: | :---: |
| Date-pinned quarantine | `--uploaded-prior-to` (rolling `P14D`) | `--exclude-newer` (rolling `"14 days"`, `0.9.17+`) | inherits from backend | `solver.min-release-age` (days, `2.4.0+`) | `--exclude-newer` (date or relative) | no |
| Refuse sdist builds | `--only-binary :all:` | `UV_NO_BUILD=true` (`uv sync` `0.12.6+`; `uv pip` `0.14.0+`) or `--no-build` | inherits from backend | no native flag | no native flag | N/A (pre-built only) |
| Frozen lockfile with hashes | `--require-hashes` / `pylock.toml` | `uv sync --frozen` (hashes in `uv.lock`) | no lockfile | `poetry install --no-update` (hashes in `poetry.lock`) | `pdm install --frozen-lockfile` (hashes in `pdm.lock`) | `conda-lock` |
| Hash pinning in lockfile | via `pip-compile --generate-hashes` | automatic in `uv.lock` | N/A | automatic in `poetry.lock` | automatic in `pdm.lock` | via `conda-lock` |

**Strategic takeaway:**

- **uv (`0.14.0+`) projects** get all three protections natively with consistent env-var
  enforcement across `uv sync`, `uv run`, and `uv pip`; strongest posture.
- **pip `26.1+` (`26.3.1`) projects** get date quarantine, binary-only installs, and
  `pylock.toml` support natively.
  Hash pinning for `requirements.txt` requires `pip-tools` or `uv pip compile`.
- **poetry (`2.4.0+`) and pdm projects** have strong lockfile-with-hash support and date
  quarantine (`solver.min-release-age` for poetry, `--exclude-newer` for pdm) but lack
  binary-only enforcement.
- **conda/mamba** has no sdist execution risk (packages are pre-built) but no date
  quarantine. Defense relies on the conda-forge review process and `conda-lock`.
- **pipenv** (legacy) supports `Pipfile.lock` with hashes but has no date quarantine or
  binary-only flag. Consider migrating to uv or poetry.

**Recommendation for new projects:** prefer uv (`0.14.0+`) for its supply-chain
hardening surface area.

## The Single Source-of-Truth Hardening Script

Create one file, `~/.pypi-hardening.sh`, in POSIX shell syntax.
Source it from every shell init that matters.
The same file works on macOS, Linux, and WSL.

```sh
# ~/.pypi-hardening.sh—POSIX sh; works in bash, zsh, dash, sh

# Rolling 14-day quarantine for uv. Friendly durations ("14 days") require uv >= 0.9.17;
# older uv versions reject them and need an absolute date (e.g. 2026-12-10).
export UV_EXCLUDE_NEWER="14 days"

# Rolling 14-day quarantine for pip >= 26.1. ISO 8601 duration.
export PIP_UPLOADED_PRIOR_TO="P14D"

# Refuse source distributions. Blocks setup.py code execution at install time.
# pip's --only-binary still builds your own local/editable project, so it is safe to
# export globally. uv does not expose an env var named UV_ONLY_BINARY.
export PIP_ONLY_BINARY=":all:"

# uv no-build guard: safe to export globally on uv >= 0.12.6 (fixed `uv sync` +
# UV_NO_BUILD) and honored by `uv pip` starting in uv 0.14.0 (astral-sh/uv#23794).
# On uv < 0.12.6, comment this out and pass `--no-build` per command instead.
export UV_NO_BUILD=true
```

The next several sections wire this file into each platform and shell.

## Setup: macOS

### zsh (macOS Default Since 10.15)

zsh on macOS reads `~/.zshenv` for every invocation: interactive, login, scripts,
subshells. Adding the sourcer there gives universal coverage.

```sh
# Append to ~/.zshenv
[ -r "$HOME/.pypi-hardening.sh" ] && . "$HOME/.pypi-hardening.sh"
```

### bash (Interactive)

```sh
# Append to ~/.bashrc
[ -r "$HOME/.pypi-hardening.sh" ] && . "$HOME/.pypi-hardening.sh"
```

### bash (Login)

macOS Terminal.app opens login shells by default.
iTerm2, VSCode, and most agent terminals open non-login shells.
Cover both by adding the sourcer to both `~/.bash_profile` (or `~/.profile`) and
`~/.bashrc`.

```sh
# Append to ~/.bash_profile or ~/.profile (whichever exists; create if neither)
[ -r "$HOME/.pypi-hardening.sh" ] && . "$HOME/.pypi-hardening.sh"
```

### fish

```fish
# Append to ~/.config/fish/conf.d/pypi-hardening.fish
set -gx UV_EXCLUDE_NEWER "14 days"          # requires uv >= 0.9.17
set -gx PIP_UPLOADED_PRIOR_TO "P14D"
set -gx PIP_ONLY_BINARY ":all:"
set -gx UV_NO_BUILD true                    # requires uv >= 0.12.6 (and >= 0.14.0 for `uv pip`)
```

fish does not source POSIX files cleanly, so reproduce the exports directly.
Files under `~/.config/fish/conf.d/` are auto-sourced.

### Verification (Any Shell on macOS)

```sh
echo "$UV_EXCLUDE_NEWER"       # 14 days
echo "$PIP_UPLOADED_PRIOR_TO"  # P14D
echo "$PIP_ONLY_BINARY"        # :all:
echo "$UV_NO_BUILD"            # true
```

## Setup: Linux (Debian/Ubuntu/Fedora/RHEL/Arch)

### bash (Interactive, Non-Login)

`~/.bashrc` is the workhorse on most distros and gets sourced by every interactive bash.

```sh
# Append to ~/.bashrc
[ -r "$HOME/.pypi-hardening.sh" ] && . "$HOME/.pypi-hardening.sh"
```

### bash (Login)

Useful for SSH sessions and terminal multiplexers that launch login shells.

```sh
# Append to ~/.bash_profile or ~/.profile (whichever exists)
[ -r "$HOME/.pypi-hardening.sh" ] && . "$HOME/.pypi-hardening.sh"
```

### zsh

```sh
# Append to ~/.zshenv
[ -r "$HOME/.pypi-hardening.sh" ] && . "$HOME/.pypi-hardening.sh"
```

### fish

Same recipe as macOS fish above.

### systemd User Environment (Linux-Specific)

The cleanest way to make the variables present in every process started by a user
session, including non-interactive children launched by GUI applications or systemd user
units, is `environment.d`:

```ini
# ~/.config/environment.d/pypi-hardening.conf
UV_EXCLUDE_NEWER=14 days
PIP_UPLOADED_PRIOR_TO=P14D
PIP_ONLY_BINARY=:all:
# Requires uv >= 0.12.6 (and >= 0.14.0 for `uv pip`); omit on older uv.
UV_NO_BUILD=true
```

## Setup: Windows

### PowerShell 7 (pwsh)

Find your profile path with `$PROFILE` in PowerShell.
Common location: `C:\Users\<you>\Documents\PowerShell\Microsoft.PowerShell_profile.ps1`.
Create the file if it does not exist.

```powershell
# Append to $PROFILE
$env:UV_EXCLUDE_NEWER = "14 days"          # requires uv >= 0.9.17
$env:PIP_UPLOADED_PRIOR_TO = "P14D"
$env:PIP_ONLY_BINARY = ":all:"
$env:UV_NO_BUILD = "true"                  # requires uv >= 0.12.6 (and >= 0.14.0 for `uv pip`)
```

### PowerShell 5 (Windows PowerShell)

Profile path:
`C:\Users\<you>\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1`. Same body
as PS7.

### Persistent User-Wide (Survives Reboot, Visible to All Shells)

Setting the variables in the user’s registry hive makes them visible to cmd, PowerShell,
and any GUI-launched process the user starts:

```powershell
[Environment]::SetEnvironmentVariable("UV_EXCLUDE_NEWER", "14 days", "User")
[Environment]::SetEnvironmentVariable("PIP_UPLOADED_PRIOR_TO", "P14D", "User")
[Environment]::SetEnvironmentVariable("PIP_ONLY_BINARY", ":all:", "User")
# Requires uv >= 0.12.6 (and >= 0.14.0 for `uv pip`); omit on older uv.
[Environment]::SetEnvironmentVariable("UV_NO_BUILD", "true", "User")
```

### cmd.exe

cmd is rarely used as a primary shell.
If you need it, the persistent registry-based approach above is the only path; cmd has
no init file equivalent to `.bashrc`. The `setx` command writes the same registry
entries:

```cmd
setx UV_EXCLUDE_NEWER "14 days"
setx PIP_UPLOADED_PRIOR_TO "P14D"
setx PIP_ONLY_BINARY ":all:"
:: Requires uv >= 0.12.6 (and >= 0.14.0 for `uv pip`); omit on older uv.
setx UV_NO_BUILD true
```

Note: `setx` does not affect the current cmd session; open a new shell to pick up the
values.

### Git Bash

Git Bash reads POSIX init files at `~/.bashrc` and `~/.bash_profile`. Drop the same
`~/.pypi-hardening.sh` into your Git Bash home directory (path resolves to something
like `C:\Users\<you>\.pypi-hardening.sh`), then add the sourcer line to `~/.bashrc`:

```sh
[ -r "$HOME/.pypi-hardening.sh" ] && . "$HOME/.pypi-hardening.sh"
```

### WSL (Ubuntu, Debian, Fedora under Windows)

WSL behaves like Linux.
Follow the Linux recipes above.
The Windows-side environment variables do not automatically propagate into WSL by
default; configure WSL’s user environment independently.

## Setup: CI Runners

CI environments do not source user shell init, so inject `UV_EXCLUDE_NEWER="14 days"`,
`PIP_ONLY_BINARY=":all:"`, `PIP_UPLOADED_PRIOR_TO="P14D"`, and (on pinned
`uv >= 0.14.0`) `UV_NO_BUILD="true"` into the job environment, sync with
`uv sync --frozen`, and invoke an isolated, pinned `pip-audit` or `osv-scanner` binary
rather than calling an uninstalled or floating scanner.
For the maintained GitHub Actions workflow—applicable by the same pattern to GitLab CI,
CircleCI, Buildkite, and Jenkins—see
[`../guidelines/hardening-pypi.md#ci-enforcement`](../guidelines/hardening-pypi.md#ci-enforcement).

## Install-Script Controls and Source Distribution Safety

Unlike npm, Python’s primary install-time code execution risk comes from source
distributions (sdists), not lifecycle hooks.
When pip builds an sdist, it executes `setup.py` (or a PEP 517 build backend) with full
access to the filesystem and network.
Wheels bypass build-time execution (though they can still deliver load-time `.pth`
startup hooks).

### Why Refusing sdists Is the Primary Defense

Setting `PIP_ONLY_BINARY=":all:"` for pip and `UV_NO_BUILD=true` (on `uv >= 0.14.0`) or
`--no-build` (on older uv) forces the installer to refuse any package that does not have
a pre-built wheel available.
This eliminates the entire class of `setup.py`-based attacks.
`uv 0.12.6` fixed `uv sync` with `UV_NO_BUILD` so your own editable project still
builds, and `uv 0.14.0`
([astral-sh/uv#23794](https://github.com/astral-sh/uv/pull/23794)) made `uv pip` honor
`UV_NO_BUILD` and `UV_NO_BUILD_PACKAGE`. On older `uv < 0.14.0`, pass `--no-build`
explicitly to `uv pip` (and avoid exporting `UV_NO_BUILD=true` globally on
`uv < 0.12.6`).

Note: pip’s `--only-binary` flag has the env-var equivalent `PIP_ONLY_BINARY` (pip
auto-derives `PIP_<OPTION>` for every command-line flag).
uv exposes `UV_NO_BUILD` (equivalent to `--no-build`) but does not expose an env var
named `UV_ONLY_BINARY`. To get `--only-binary` semantics at project scope in uv, set
`only-binary = [":all:"]` under `[tool.uv.pip]` in `pyproject.toml` or `uv.toml`.

### When You Need an sdist

Some packages (especially those with C extensions on uncommon platforms) only distribute
sdists. For those specific packages, opt out narrowly:

```sh
# uv: allow sdist for one command
UV_NO_BUILD=false uv pip install some-c-extension-pkg

# pip: allow sdist for one package
pip install --only-binary :all: --no-binary some-c-extension-pkg some-c-extension-pkg
```

### Build Isolation

Both pip and uv support build isolation (`--no-build-isolation` to disable it).
Build isolation runs the sdist build in a temporary virtual environment, limiting (but
not eliminating) the blast radius of malicious build scripts.
Leave isolation enabled (the default) when you must build from sdist.

## IOC Feeds

Use multiple feeds. Each has gaps; the union catches everything in practice.

### Tier 1: Free, Machine-Readable, Comprehensive

| Feed | Coverage | How to Consume | Update Lag |
| --- | --- | --- | --- |
| **OSV.dev** | All ecosystems including PyPI; malicious packages tagged with `MAL-*` IDs | REST: `POST https://api.osv.dev/v1/query`; bulk via `osv-scanner`; raw Git mirror at `github.com/google/osv.dev` | Minutes after upstream advisory |
| **GitHub Advisory Database (GHSA)** | Backs `pip-audit`; PyPI plus several other ecosystems | `gh api graphql` for `securityAdvisories`; `pip-audit` for installed packages | Minutes |
| **PyPA Advisory Database** | Python-specific advisories curated by the Python Packaging Authority | `github.com/pypa/advisory-database`; consumed by `pip-audit` and `safety` | Hours to days |
| **deps.dev** (Google) | Dependency graph and vulnerability rollups | REST: `GET https://api.deps.dev/v3/systems/pypi/packages/<name>` | Same as OSV (shares data) |

### Tier 2: Free Public Feeds with Attack-Specific Reporting

| Feed | Coverage | How to Consume |
| --- | --- | --- |
| **PyPI Blog** | Official incident reports with technical detail (LiteLLM, Ultralytics) | `blog.pypi.org` |
| **Aikido Intel** | Live tracker; novel-attack writeups; affected-package lists for every named campaign | Web at `aikido.dev/intel` |
| **StepSecurity Blog** | Frequently the first public detector; publishes IOC tables | RSS at `stepsecurity.io/blog/feed` |
| **Socket.dev Advisories** | Per-package risk scoring; novel-attack tracking | `socket.dev/pypi/package/<name>` |
| **Datadog Security Labs** | Deep technical posts on campaign attribution and payload analysis | `securitylabs.datadoghq.com` |
| **CISA Alerts** | US-CERT advisories for major incidents | `cisa.gov/news-events/alerts` |

### Tier 3: Commercial (for SLAs or Private-Package Coverage)

- **Snyk Vulnerability DB**: comprehensive; paid above small-team tier.
- **Phylum**: built around supply-chain-attack use case specifically.
- **ReversingLabs Spectra Assure**: deep binary analysis of published packages.
- **Sonatype OSS Index**: free public read-only API; paid for advanced features.

## Local Scanning Tools

The chain: snapshot what is installed, check against feeds, act.

### `osv-scanner` (Google, Free, Go Binary)

Recommended baseline.
Install prebuilt binaries from `github.com/google/osv-scanner/releases` for
macOS/Linux/Windows, or
`go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest`.

```bash
# scan lockfiles (osv-scanner V2 syntax; "scan source" is the default subcommand)
osv-scanner scan source -L requirements.txt
osv-scanner scan source -L uv.lock
osv-scanner scan source -L poetry.lock

# scan recursively from cwd
osv-scanner scan source -r .

# offline mode (download DB once, scan in air-gapped env)
osv-scanner scan source --offline --download-offline-databases ./osvdb
```

Supports `requirements.txt`, `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`, plus
16+ other ecosystems.
V2 added transitive scanning for `requirements.txt` via the deps.dev API. Output JSON
with `--format json`.

### `pip-audit` (PyPA / Trail of Bits, Free)

```bash
# Install as an isolated, pinned tool—never as a project dependency (see note below).
uv tool install --from "pip-audit==<pinned-version>" pip-audit

# audit the current environment
pip-audit

# audit a requirements file
pip-audit -r requirements.txt

# use OSV as the vulnerability source (recommended for supply-chain focus)
pip-audit --vulnerability-service osv
```

Backed by PyPA Advisory Database and optionally OSV. Run after every dependency change.

**Run scanners as isolated, pinned tools—never as project dependencies.** Adding
`pip-audit` (or any scanner) to `[dependency-groups]` / `dev` drags its ~20 transitive
packages into your `uv.lock`, putting the scanner’s own tree under the cool-off and
audit surface you are trying to keep small (and those transitive deps are themselves
often days-old). Export the locked set and scan it with a pinned `uvx` tool instead:

```bash
uv export --frozen --no-emit-project --all-extras --format requirements.txt > /tmp/reqs.txt
uvx --from "pip-audit==<pinned-version>" pip-audit -r /tmp/reqs.txt
```

### `safety` CLI (Safety / PyUp, Free Tier)

```bash
# install
pip install safety

# scan the current directory (Safety 3.x recommended command; finds manifests recursively)
safety scan

# legacy command (still supported in Safety 3.x, identical to Safety 2.x behavior)
safety check -r requirements.txt
```

`safety scan` (Safety 3.x) recursively discovers all Python dependency manifests and
virtual environments in the target directory.
`safety check` remains supported for backward compatibility.
Free tier covers public packages.
Paid tier adds monitoring and CI integration.

### Manual Lockfile Grep Against a Known-Bad List

When a brand-new IOC list drops and you do not want to wait for `osv-scanner` to ingest
it, grep directly:

```bash
#!/usr/bin/env bash
# Usage: scan-pypi-iocs.sh /path/to/requirements-or-lockfile  ioc1==ver  ioc2==ver ...
FILE="$1"; shift
for ioc in "$@"; do
  pkg="${ioc%%==*}"; ver="${ioc##*==}"
  grep -qiE "${pkg}[= ]+${ver}" "$FILE" && echo "HIT: $ioc"
done
```

## Operational Checklist

### Initial Setup (Every Workstation)

- [ ] Create `~/.pypi-hardening.sh` (or platform equivalent).
- [ ] Hook it from every shell init that matters: bash plus zsh, login plus non-login.
- [ ] Verify: `echo "$UV_EXCLUDE_NEWER"`, `echo "$PIP_ONLY_BINARY"`.
- [ ] Run `pip-audit` in each active virtual environment; investigate any hits.
- [ ] Rotate any plaintext PyPI tokens to scoped, read-only tokens where possible.

### Per-Project (When Adding or Removing Dependencies)

- [ ] To intentionally install a fresh package, exempt only that package via
  `uv add --exclude-newer-package "<pkg>=false" "<pkg>==<version>"` (or pass
  `UV_EXCLUDE_NEWER=false` / `--exclude-newer <timestamp>` only when a full bypass is
  unavoidable; never pass an empty `UV_EXCLUDE_NEWER=`, which exits 2). Keep
  `PIP_ONLY_BINARY` and `UV_NO_BUILD` active unless a package genuinely has no wheel and
  must be built from source (`UV_NO_BUILD=false uv pip install some-sdist-only-pkg`).
- [ ] After lockfile change, run `osv-scanner scan source -L <lockfile>` or `pip-audit`,
  and audit `.pth` hooks in the target virtualenv.
- [ ] Commit lockfile.

### Weekly

- [ ] Skim PyPI Blog, Aikido Intel, StepSecurity, and Datadog Security Labs for new
  named attacks. Add their IOC lists to a local `known-bad.txt` if relevant.
- [ ] Run `pip-audit` in active environments.

### When a New Named Attack Drops

- [ ] Run the grep recipe against every lockfile and `requirements.txt` in your
  workspace with that attack’s IOC list.
- [ ] If you have hits: remove any revocation-triggered host persistence first, audit
  `.pth` startup hooks and `sitecustomize.py` across every virtualenv, then revoke every
  PyPI, GitHub, and cloud token reachable from any machine that ran `pip install` while
  the malicious version was live.
  Check `~/.pypirc`, `~/.aws/credentials`, `~/.config/gcloud/`, `~/.config/gh/` for
  traces.
- [ ] Pin to the last known-good version.
  Regenerate the lockfile with `uv lock` or `pip-compile --generate-hashes`. Commit.
- [ ] Subscribe to the affected project’s GitHub Security Advisories.

## Common Questions

**Does the date quarantine block legitimate security patches that landed in the last 14
days?** Yes, by design.
The trade-off: 14 days of delayed security patches versus the supply-chain-malware
exposure window. Historically the latter has been the bigger source of incidents for
typical projects. For a genuinely urgent CVE, take the documented exception (opt out per
command, keeping `PIP_ONLY_BINARY` set and the wheel-only / no-build posture in place
unless a source build is truly unavoidable), pin the exact version, and log it.

**How does this interact with Renovate or Dependabot?** Both support release-age gating
for PyPI. Renovate uses `minimumReleaseAge: "14 days"` in `renovate.json`, which applies
to all ecosystems; there is no default, so opt in.
Dependabot uses the `cooldown` block in `.github/dependabot.yml` (`default-days`, plus
`include` / `exclude` lists), and its ecosystem support covers `pip` and `uv`. **Since
2026-07-14 Dependabot applies a 3-day cooldown by default**, for version updates only;
security updates still open immediately.

Set a window in both layers, because they gate different events: the bot gates *when a
pull request is proposed*, the package manager gates *what a resolution may install*. A
bot-only cooldown does nothing about `uv add somepkg` typed by hand, a CI job that
re-locks, or a transitive dependency the bot never proposed.

**What about `--only-binary :all:` breaking packages that only publish sdists?** Most
widely-used packages publish wheels.
The long tail of sdist-only packages is shrinking as PyPI Trusted Publishers and
automated wheel-building services (cibuildwheel) become standard.
For the remaining cases, opt out per package as shown in the install-script controls
section above.

**Is conda/mamba safe from these attacks?** conda packages are pre-built, so there is no
`setup.py` execution risk.
The main risk surface is the conda-forge review process: a compromised feedstock could
publish a malicious conda package, but this has not been observed at scale.
The May 2026 cross-ecosystem propagation did not reach conda.
Use `conda-lock` for hash-pinned reproducible environments.

**My CI runs `uv sync --frozen`. Am I safe?** Only as safe as your lockfile.
If a developer ran `uv add` on a fresh machine without the hardening, a malicious
version is now baked into the committed lockfile, and CI installs it.
Defense in depth: enforce hardening in CI too (set variables in the runner before
`uv sync`), and run `pip-audit` or `osv-scanner` in a separate CI job that blocks merge
on findings.

**Does `pipx` inherit these protections?** pipx uses pip or uv as its installation
backend. If the corresponding `PIP_*` or `UV_*` environment variables are set, pipx
inherits them. Verify with `pipx install --verbose some-tool` and check the pip/uv
invocation in the output.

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

### Attack-Specific Writeups (2022-2026)

- [The Hacker News: Popular PyPI Package ‘ctx’ and PHP Library ‘phpass’ Hijacked to Steal AWS Keys (May 2022)](https://thehackernews.com/2022/05/pypi-package-ctx-and-php-library-phpass.html)
- [Sonatype: PyPI Package ‘ctx’ Compromised (May 2022)](https://www.sonatype.com/blog/pypi-package-ctx-compromised-are-you-at-risk)
- [BleepingComputer: Popular Python and PHP Libraries Hijacked to Steal AWS Keys (May 2022)](https://www.bleepingcomputer.com/news/security/popular-python-and-php-libraries-hijacked-to-steal-aws-keys/)
- [PyTorch: Compromised Nightly Dependency Chain (Dec 2022)](https://pytorch.org/blog/compromised-nightly-dependency/)
- [SentinelOne: PyTorch Dependency ‘torchtriton’ on PyPI Supply Chain Attack (Jan 2023)](https://www.sentinelone.com/blog/pytorch-dependency-torchtriton-supply-chain-attack/)
- [ReversingLabs: PyTorch Supply Chain Attack, Dependency Confusion Burns DevOps (Jan 2023)](https://www.reversinglabs.com/blog/pytorch-supply-chain-attack-dependency-confusion-burns-devops)
- [PyPI Blog: Supply-Chain Attack Analysis, Ultralytics (Dec 2024)](https://blog.pypi.org/posts/2024-12-11-ultralytics-attack-analysis/)
- [ReversingLabs: Compromised Ultralytics PyPI Package Delivers Crypto Coinminer (Dec 2024)](https://www.reversinglabs.com/blog/compromised-ultralytics-pypi-package-delivers-crypto-coinminer)
- [Snyk: Ultralytics AI Pwn Request Supply Chain Attack (Dec 2024)](https://snyk.io/blog/ultralytics-ai-pwn-request-supply-chain-attack/)
- [Wiz: Ultralytics AI Library Hacked via GitHub for Cryptomining (Dec 2024)](https://www.wiz.io/blog/ultralytics-ai-library-hacked-via-github-for-cryptomining)
- [PyPI Blog: Incident Report, LiteLLM/Telnyx Supply-Chain Attacks (Apr 2026)](https://blog.pypi.org/posts/2026-04-02-incident-report-litellm-telnyx-supply-chain-attack/)
- [Datadog Security Labs: LiteLLM and Telnyx Compromised on PyPI, Tracing the TeamPCP Campaign (Mar 2026)](https://securitylabs.datadoghq.com/articles/litellm-compromised-pypi-teampcp-supply-chain-campaign/)
- [Snyk: How a Poisoned Security Scanner Became the Key to Backdooring LiteLLM (Mar 2026)](https://snyk.io/blog/poisoned-security-scanner-backdooring-litellm/)
- [LiteLLM: Security Update, Suspected Supply Chain Incident (Mar 2026)](https://docs.litellm.ai/blog/security-update-march-2026)
- [GHSA-w37p-236h-pfx3: PyTorch Lightning `2.6.2`/`2.6.3` compromise (Apr 2026)](https://github.com/Lightning-AI/pytorch-lightning/security/advisories/GHSA-w37p-236h-pfx3)
- [Semgrep: Malicious dependency in PyTorch Lightning used for AI training (Apr 2026)](https://semgrep.dev/blog/2026/malicious-dependency-in-pytorch-lightning-used-for-ai-training/)
- [Socket: Lightning PyPI package compromised (Apr 2026)](https://socket.dev/blog/lightning-pypi-package-compromised)
- [The Hacker News: Mini Shai-Hulud Worm Compromises TanStack, Mistral AI, Guardrails AI (May 2026)](https://thehackernews.com/2026/05/mini-shai-hulud-worm-compromises.html)
- [SafeDep: Mass Supply Chain Attack Hits TanStack, Mistral AI npm and PyPI Packages (May 2026)](https://safedep.io/mass-npm-supply-chain-attack-tanstack-mistral/)
- [Wiz: Mini Shai-Hulud Strikes Again, TanStack and more npm Packages Compromised (May 2026)](https://www.wiz.io/blog/mini-shai-hulud-strikes-again-tanstack-more-npm-packages-compromised)
- [SecurityWeek: TanStack, Mistral AI, UiPath Hit in Fresh Supply Chain Attack (May 2026)](https://www.securityweek.com/tanstack-mistral-ai-uipath-hit-in-fresh-supply-chain-attack/)
- [BleepingComputer: Shai Hulud Attack Ships Signed Malicious TanStack, Mistral npm Packages (May 2026)](https://www.bleepingcomputer.com/news/security/shai-hulud-attack-ships-signed-malicious-tanstack-mistral-npm-packages/)
- [Wiz: Microsoft `durabletask` TeamPCP supply-chain attack (May 2026)](https://www.wiz.io/blog/durabletask-teampcp-supply-chain-attack)
- [Snyk: `durabletask` PyPI supply-chain attack (May 2026)](https://snyk.io/blog/durabletask-pypi-supply-chain-attack/)
- [SafeDep: Malicious `durabletask` PyPI supply-chain attack (May 2026)](https://safedep.io/malicious-durabletask-pypi-supply-chain-attack/)
- [The Hacker News: TrapDoor cross-ecosystem supply-chain attack (May 2026)](https://thehackernews.com/2026/05/trapdoor-supply-chain-attack-spreads.html)
- [Phoenix Security: TrapDoor supply-chain AI poisoning across npm, PyPI, and crates.io (May 2026)](https://phoenix.security/trapdoor-supply-chain-ai-poisoning-npm-pypi-crates/)
- [Socket: Mini Shai-Hulud, Miasma, and Hades worms target bioinformatics and MCP developers (Jun 2026)](https://socket.dev/blog/mini-shai-hulud-miasma-and-hades-worms-target-bioinformatics-and-mcp-developers-via-malicious)
- [The Hacker News: Hades PyPI attack poisons 19 packages with `.pth` hooks (Jun 2026)](https://thehackernews.com/2026/06/hades-pypi-attack-19-packages-poisoned.html)
- [Orca: Hades PyPI supply-chain attack analysis (Jun 2026)](https://orca.security/resources/blog/hades-pypi-supply-chain-attack/)
- [Datadog Security Labs: LiteLLM `1.107.0` supply-chain compromise (Oct 2026)](https://securitylabs.datadoghq.com/articles/litellm-supply-chain-compromise/)
- [StepSecurity: LiteLLM `1.107.0` supply-chain attack analysis (Oct 2026)](https://www.stepsecurity.io/blog/litellm-1-107-0-supply-chain-attack-analysis)
- [StepSecurity: Microsoft `agent-framework` compromised twice on PyPI (Nov 2026)](https://stepsecurity.io/blog/microsoft-agent-framework-compromised-twice-on-pypi/)
- [Island: DevGating—the PyPI malware that stays silent until it finds a developer (Dec 2026)](https://www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer)
- [Socket: `pymilvus==3.0.6` PyPI supply-chain compromise (Dec 2026)](https://socket.dev/blog/pymilvus-compromise)
- [StepSecurity: `pymilvus` compromised on PyPI (`3.0.6` credential stealer, Dec 2026)](https://www.stepsecurity.io/blog/pymilvus-compromised-pypi-3-0-6-credential-stealer)

### Tools and Feeds

- [OSV.dev, Open Source Vulnerabilities database](https://osv.dev/)
- [OSV-Scanner on GitHub](https://github.com/google/osv-scanner)
- [pip-audit on GitHub (PyPA / Trail of Bits)](https://github.com/pypa/pip-audit)
- [Safety CLI](https://www.getsafety.com/cli)
- [uv documentation (`exclude-newer`, `no-build`, `only-binary`)](https://docs.astral.sh/uv/)
- [astral-sh/uv#23794: Honor build-policy env vars in `uv pip` (uv 0.14.0)](https://github.com/astral-sh/uv/pull/23794)
- [pip documentation (`uploaded-prior-to`, `only-binary`)](https://pip.pypa.io/en/stable/)
- [pip Changelog (`26.3` / `26.3.1` security policy and `pylock.toml` updates)](https://pip.pypa.io/en/stable/news/)
- [PyPA Advisory Database](https://github.com/pypa/advisory-database)
- [PyPI Attestations (Sigstore)](https://blog.pypi.org/posts/2024-11-14-pypi-now-supports-digital-attestations/)
- [Socket, supply-chain risk platform](https://socket.dev/)
- [Aikido Intel feed](https://intel.aikido.dev)
- [Snyk Vulnerability Database](https://snyk.io/vuln/)
- [GitHub Advisory Database (PyPI)](https://github.com/advisories?query=type%3Areviewed+ecosystem%3Apip)
- [deps.dev API](https://deps.dev/)

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
