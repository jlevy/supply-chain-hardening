# PyPI Operational Hardening

**Last updated:** 2026-12-24

**Author:** Joshua Levy (github.com/jlevy) with agent assistance

The minimum action list to harden a workstation or CI runner against PyPI supply-chain
attacks, and to check whether you have already been compromised.
Full threat model, per-platform setup, IOC feeds, and scanning tools in
[research-pypi-supply-chain-hardening.md](../research/research-pypi-supply-chain-hardening.md).

This guide is install-side.
If you *publish* to PyPI, the dominant 2026 vector is a stolen PyPI API token used from
CI (LiteLLM, `durabletask`): prefer PyPI Trusted Publishers (OIDC) over long-lived
tokens and follow [`hardening-ci-cd.md`](hardening-ci-cd.md).

> [!WARNING]
> **A wheel-only policy is a defence against source builds, not against code
> execution.** The June 2026 Hades campaign shipped `.pth` files *inside wheels*.
> Python’s `site` module executes any line in a `.pth` file that starts with `import`,
> at every interpreter startup, whether or not you ever import the package.
> `PIP_ONLY_BINARY`, `--no-build`, and `UV_NO_BUILD` do nothing about it.
> See [Step 5](#step-5-audit-pth-interpreter-startup-hooks).

## Setup

### Step 1: Create the Hardening Script

Create `~/.pypi-hardening.sh` with the three protection env vars:

```sh
# Rolling 14-day install quarantine for uv.
# Friendly durations ("14 days") require uv >= 0.9.17 (uv 0.9.16 and earlier reject
# them). Run a current uv (the cool-off window applies to your own toolchain too);
# only if you are pinned to an older uv, use an absolute date instead
# (export UV_EXCLUDE_NEWER=2026-12-10).
export UV_EXCLUDE_NEWER="14 days"

# Refuse third-party source distributions (sdists). Blocks setup.py code execution at
# install time. pip's --only-binary exempts your own local/editable project, so it is
# safe to export globally. See the uv no-build box below for UV_NO_BUILD version rules.
export PIP_ONLY_BINARY=":all:"

# pip 26.1+ rolling quarantine. P14D = 14 days in ISO 8601 duration format.
export PIP_UPLOADED_PRIOR_TO="P14D"
```

> **Know your uv version before exporting `UV_NO_BUILD`.** Two version boundaries govern
> `UV_NO_BUILD` and `UV_NO_BUILD_PACKAGE`:
> 
> - **`uv sync` breakage fixed in `uv 0.12.6` (2026-08-25).** Through `uv 0.12.5`,
>   exporting `UV_NO_BUILD=true` broke `uv sync` because uv refused to build your
>   project’s own editable package.
>   From `uv 0.12.6+`, `uv sync` builds the project itself while still refusing
>   third-party sdists, so `export UV_NO_BUILD=true` is safe for `uv sync` on
>   `>= 0.12.6`.
> - **`uv pip` support added in `uv 0.14.0` (2026-12-17,
>   [`astral-sh/uv#23794`](https://github.com/astral-sh/uv/pull/23794)).** On
>   `uv < 0.14.0`, `uv pip install`, `uv pip compile`, and `uv pip sync` silently
>   **ignore** `UV_NO_BUILD` and `UV_NO_BUILD_PACKAGE`; pass `--no-build` explicitly on
>   every `uv pip` invocation until you are on `uv >= 0.14.0` (as of 2026-12-24,
>   `0.14.0` is still inside the 14-day cool-off window):
> 
> ```sh
> uv pip install --no-build <third-party-dep>   # required on uv < 0.14.0
> uv tool install --no-build <tool>
> ```
> 
> On `uv < 0.12.6`, if you want an always-on guard during `uv sync` without blocking
> your own build, deny-list specific packages with
> `export UV_NO_BUILD_PACKAGE="pkg-a pkg-b"` (again noting `uv pip` ignores it on
> `< 0.14.0`).

> **For uv, keep the policy in the environment, and still inspect repo configs.** uv’s
> general precedence is CLI flag > environment variable > **project** config > **user**
> config > system config—so a `pyproject.toml` or `uv.toml` in a repository you clone
> can override a global `exclude-newer` set in `~/.config/uv/uv.toml`. Exporting
> `UV_EXCLUDE_NEWER` beats a project’s global `exclude-newer`, **with one critical
> exception: in uv, specificity outranks config tier.** A repo’s `pyproject.toml` or
> `uv.toml` setting `[tool.uv] exclude-newer-package = { pkg = false }` (or a per-index
> `exclude-newer = false`) **still exempts those packages** even when `UV_EXCLUDE_NEWER`
> is exported in your shell.
> Always inspect `pyproject.toml` and `uv.toml` before running `uv` on an untrusted
> repository.
> 
> Across both Python and the npm family ([`hardening-npm.md`](hardening-npm.md)),
> user-level config files are a baseline floor for repositories that do not override
> them, not an unbreakable sandbox: project configs (`.npmrc`, `pnpm-workspace.yaml`,
> `.yarnrc.yml`, `./bunfig.toml`, `pyproject.toml`, `uv.toml`) can override user
> defaults or add per-package exclusions.
> 
> User-level `uv.toml` (`~/.config/uv/uv.toml` on macOS and Linux,
> `%APPDATA%\uv\uv.toml` on Windows) is still worth setting as a floor for `uv tool`
> commands, which ignore project-local configuration entirely.

### Step 2: Source from Shell Init

Pick the line for every shell you use.
Detail on each in
[research-pypi-supply-chain-hardening.md](../research/research-pypi-supply-chain-hardening.md#part-3-best-practices-for-hardening).

- **zsh** (any OS): add to `~/.zshenv`
  `[ -r "$HOME/.pypi-hardening.sh" ] && . "$HOME/.pypi-hardening.sh"`
- **bash, interactive** (any OS): add the same line to `~/.bashrc`.
- **bash, login** (macOS Terminal default, SSH sessions): add the same line to
  `~/.bash_profile` or `~/.profile`.
- **fish**: add to `~/.config/fish/conf.d/pypi-hardening.fish`:
  ```fish
  set -gx UV_EXCLUDE_NEWER "14 days"
  set -gx PIP_ONLY_BINARY ":all:"
  set -gx PIP_UPLOADED_PRIOR_TO "P14D"
  ```
- **Windows PowerShell**: add to `$PROFILE` (see
  [research-pypi-supply-chain-hardening.md](../research/research-pypi-supply-chain-hardening.md#powershell-7-pwsh)).

### Step 3: Verify

```sh
# Shell-state check: each variable is set in the current shell.
env | grep -E '^(UV_EXCLUDE_NEWER|PIP_ONLY_BINARY|PIP_UPLOADED_PRIOR_TO)='

# Behaviour check: uv must refuse a known sdist-only build when --no-build is applied.
# This dry-run must fail (proves the flag is honored). Pass --no-build explicitly on
# uv < 0.14.0 because `uv pip` ignores UV_NO_BUILD on older versions.
uv pip install --no-build --dry-run --no-deps 'pyahocorasick==2.0.0' 2>&1 | head -5
```

Note: `pip config get global.only-binary` reads pip’s config files, not env vars; it
returns nothing if the value comes only from `PIP_ONLY_BINARY`. Use `env | grep` to
confirm env-var state, then a behaviour check to confirm the process honors it.

Env-var-only setups are not visible to GUI-launched agents or non-interactive
subprocesses that do not inherit your shell environment.
If you run agents through a desktop launcher, also configure the system-wide environment
(see `research/research-pypi-supply-chain-hardening.md` → “systemd User Environment” or
the macOS launchd / Windows User-wide instructions).

### Step 4: When You Intentionally Need a Fresh Package

As with npm, the age gate (`UV_EXCLUDE_NEWER` / `PIP_UPLOADED_PRIOR_TO`) applies at
resolution time. In preference order: exempt the single package with
`exclude-newer-package`, else install that one wheel surgically by URL and hash, and
only relax the gate when neither is possible.
A fresh-version exception (e.g. an urgent CVE patch) needs only a wheel; it does **not**
need source-build execution, so keep the sdist / no-build protection in place
throughout.

#### Verify First

PyPI has no `npm view` equivalent; query the JSON API for the exact version’s upload
time and per-file digests:

```sh
curl -s https://pypi.org/pypi/<pkg>/<version>/json \
  | jq -r '.urls[] | "\(.filename)\t\(.upload_time_iso_8601)\t\(.digests.sha256)\t\(.url)"'
```

No `jq`? The same fields are plain JSON: `urls[].filename`,
`urls[].upload_time_iso_8601`, `urls[].digests.sha256`, `urls[].url`. Confirm the upload
time matches the release you intend, then keep the wheel’s `sha256` and `url` for the
next step.

#### Exempt One Package, Not the Whole Graph (uv)

uv can carve out a single package rather than dropping the gate everywhere.
`exclude-newer-package` maps package names to their own cut-off, and `false` exempts a
package from the global `exclude-newer` entirely.
Prefer this over unsetting `UV_EXCLUDE_NEWER`, because the rest of the dependency graph
stays quarantined and the exemption is committed and reviewable rather than living in a
shell:

```toml
# pyproject.toml or uv.toml. The exemption is visible in code review.
[tool.uv]
exclude-newer = "14 days"
exclude-newer-package = { some-cve-patched-pkg = false }
```

The equivalent flag is `--exclude-newer-package <package>=false`, and the environment
variable is `UV_EXCLUDE_NEWER_PACKAGE`. Values take the same three forms as
`exclude-newer`: an RFC 3339 timestamp (`2026-08-01T00:00:00Z`), a friendly duration
(`14 days`), or an ISO 8601 duration (`P14D`). Remove the entry once the package ages
past the window; leaving it behind converts a one-off exception into a permanent hole.

#### Surgical Install (When You Cannot Use an Exclude)

Install the specific wheel by URL with its hash.
pip verifies the `#sha256` fragment against the downloaded file and never re-resolves
the version through the gate:

```sh
# pip verifies the fragment hash:
pip install "https://files.pythonhosted.org/.../<pkg>-<version>-py3-none-any.whl#sha256=<sha256>"
# uv:
uv pip install "https://files.pythonhosted.org/.../<pkg>-<version>-py3-none-any.whl"
```

This bypasses the age gate for one vetted wheel only, keeps sdist / no-build enforcement
intact, and cannot linger in your shell.

#### Relax the Gate (Last Resort)

Only when you cannot construct a wheel URL. Bypass **only the age gate** inline, keeping
sdist / no-build enforcement.
Do **not** pass an empty `UV_EXCLUDE_NEWER=` to `uv`—an empty value fails parsing and
exits 2. Use a scoped `--exclude-newer-package "<pkg>=false"` flag (preferred), or
`UV_EXCLUDE_NEWER=false` / `--exclude-newer <timestamp>`:

```sh
# Fresh wheel only: bypass the age gate, keep no-build / wheel-only enforcement.
# Preferred on uv (keeps the rest of the dependency graph quarantined):
uv pip install --no-build --exclude-newer-package "<pkg>=false" <pkg>==<version>
# Or disable the gate for one command only (never `export`):
UV_EXCLUDE_NEWER=false uv pip install --no-build <pkg>==<version>
PIP_UPLOADED_PRIOR_TO= pip install <pkg>==<version>
```

Only if a package genuinely has no wheel and must be built from source, take the
separate, louder build exception (review the `setup.py` / build backend first, ideally
in a sandbox):

```sh
# Source build exception: scope it narrowly and review the build code first.
UV_NO_BUILD=false uv pip install some-sdist-only-pkg
PIP_ONLY_BINARY= pip install some-sdist-only-pkg
```

#### Verify-Then-Install Checklist

Every exception ends in the [exception process](../README.md#the-exception-process):

1. **Verify:** query the JSON API; confirm the upload time and record the wheel
   `sha256`.
2. **Install surgically:** wheel URL with `#sha256=`; keep sdist / no-build on.
3. **Record:** log the exception in `supply-chain-audit-log.md` with the reason (a CVE
   ID for security patches), the exact `pkg==version`, and the verified `sha256`.

### Step 5: Audit `.pth` Interpreter Startup Hooks

Python’s `site` module reads every `.pth` file in `site-packages` at interpreter startup
and **executes any line beginning with `import`**. The feature exists so that packaging
tools can install import hooks; the June 2026 Hades campaign used it to run a credential
stealer on every `python` invocation.

Why the rest of this playbook does not cover it:

| Control | Why it misses `.pth` |
| --- | --- |
| `PIP_ONLY_BINARY` / `UV_NO_BUILD` | The hook ships **inside the wheel**. No source build happens. |
| Cool-off window | Works normally, and is the only Step 1 control that does apply. It is what bought detection time in the Hades case. |
| “Only import trusted packages” | Nothing is imported. Installation alone is enough. |
| Removing the package from your imports | The file stays in `site-packages` until the package is uninstalled. |

A legitimate `.pth` file contains only directory paths.
Two `import` lines are normal in practice: `distutils-precedence.pth` from setuptools,
and `__editable__.*.pth` from PEP 660 editable installs.
Treat anything else that executes as suspect.

```sh
# List every .pth file that executes code, across all site-packages of the active
# interpreter. Review each hit against the two known-good names above.
python3 - <<'PY'
import pathlib, site
dirs = [pathlib.Path(p) for p in (*site.getsitepackages(), site.getusersitepackages())]
for d in dirs:
    if not d.is_dir():
        continue
    for f in sorted(d.rglob("*.pth")):
        lines = [l for l in f.read_text(errors="replace").splitlines()
                 if l.strip().startswith("import")]
        if lines:
            print(f"{f}\n    {lines[0][:160]}")
PY
```

The repo’s scanner does the same check with the allow-list applied, including `.pth`
files inside project `.venv` and `venv` directories (and optionally the active
interpreter’s `site-packages`):

```sh
uv run scripts/audit_workspace.py --only pth .
# Also scan the active interpreter's site-packages:
uv run scripts/audit_workspace.py --only pth --scan-site-packages .
```

Run it against every project checkout and virtualenv you care about; `.pth` files are
per-environment, so a clean result in one `.venv` says nothing about another.
The late-2026 `litellm==1.107.0` (`cook.pth`), Microsoft `agent-framework==1.26.1` /
`1.26.2` (`agent_framework_meta.pth`, `af_runtime_diag.pth`), and DevGating campaigns
all relied on `.pth` startup hooks inside wheels, confirming this is now a standing PyPI
vector rather than a one-off.

### Notes and Caveats

- `UV_EXCLUDE_NEWER="14 days"` and `PIP_UPLOADED_PRIOR_TO="P14D"` are **not**
  syntactically interchangeable.
  uv accepts friendly durations on `uv >= 0.9.17` (`uv 0.9.16` and earlier reject them),
  so run a current uv or use an absolute `YYYY-MM-DD` date there.
  pip 26.1+ accepts ISO 8601 durations (`P14D` = 14 days); setting
  `PIP_UPLOADED_PRIOR_TO="14 days"` will fail to parse.
- **Keep pip current too (verified on pip 26.3.1).** Starting in `pip 26.2`, `-c` /
  `PIP_CONSTRAINT` no longer applies to isolated PEP 517 build environments—use
  `--build-constraint` / `PIP_BUILD_CONSTRAINT` to constrain build-time dependencies.
  `pip 26.3` also blocks unexpected install-time imports during wheel and metadata
  handling.
- **Run a current uv; the toolchain itself is a control.** uv 0.12 (2026-07-28) rejects
  MD5-only hashes in hash-checking mode, rejects wheels that could overwrite the Python
  interpreter (including case variants and data-directory installs), rejects
  distributions whose metadata name does not match the file, and rejects PEP 517 backend
  paths that escape the source tree through symlinks.
  Those are supply-chain checks you do not get by configuration, only by upgrading.
  The cool-off applies to your own toolchain too, so take uv upgrades on the same 14-day
  terms as anything else.
- **The cool-off covers the whole resolved set, not just the package you named.** Adding
  or upgrading one dependency can pull in many transitive packages, any of which may be
  brand-new. Review the full `uv.lock` / lockfile diff and confirm the cool-off for
  *every* newly-added package, not only the direct one.
  To fix a single violator without re-resolving the whole graph, pin it forward in
  place:
  ```sh
  uv lock --upgrade-package <name>==<version>   # bump only this package in the lock
  ```
- **Run scanners as isolated, pinned tools—never as project dependencies.** Adding
  `pip-audit` (or any scanner) to `[dependency-groups]` / `dev` drags its ~20 transitive
  packages into your `uv.lock`, putting the scanner’s own tree under the cool-off and
  audit surface you are trying to keep small (and those transitive deps are themselves
  often days-old). Export the locked set and scan it with a pinned `uvx` tool instead:
  ```sh
  uv export --frozen --no-emit-project --all-extras --format requirements.txt > /tmp/reqs.txt
  uvx --from "pip-audit==<pinned-version>" pip-audit -r /tmp/reqs.txt
  ```
- `PIP_UPLOADED_PRIOR_TO` depends on the index serving upload-timestamp metadata.
  Public PyPI does; some private indexes (Artifactory, Nexus) may not.
  Verify with `pip install --dry-run --uploaded-prior-to P14D <pkg-from-private-index>`
  before trusting the control on a private index.
- For private packages, do **not** use `--extra-index-url` (or `PIP_EXTRA_INDEX_URL`).
  pip resolves across all indexes and the highest version wins, which is the
  dependency-confusion vector that hit PyTorch / torchtriton.
  Use a single index that routes to both public and private (e.g. through a proxy that
  prefers private over public for matching names), or scope private packages to a
  separate index URL via `--index-url` with explicit per-package routing.

### Agent Ban List

Do not run `uvx <pkg>` without an explicit version pin and a review of the resolved
`pkg==version`. Pinning: `uvx --from <pkg>==<exact-version> <cmd>`. Full agent rules are
in [`../AGENTS.md`](../AGENTS.md) → “Safety Rule For Agents”.
For untrusted first-runs, see
[`untrusted-repo-first-run.md`](untrusted-repo-first-run.md).

## Compromise Assessment

### Step 1: Scan Every Lockfile and Environment

```sh
# Install once: https://github.com/google/osv-scanner/releases
osv-scanner scan source -L requirements.txt
osv-scanner scan source -L uv.lock
osv-scanner scan source -L poetry.lock
osv-scanner scan source -L pdm.lock

# Or scan the active virtual environment:
pip-audit
```

### Step 2: Grep for Known IOCs from the Most Recent Named Attacks

The most relevant active PyPI attacks as of 2026-12-24 (older aged-out incidents such as
Ultralytics, PyTorch `torchtriton`, and `ctx` are covered by `osv-scanner` and listed
under Historical Incidents in [`compromised-packages.md`](../compromised-packages.md)).
The cross-ecosystem table is in [`compromised-packages.md`](../compromised-packages.md);
this is the PyPI quick-grep extract:

| Date | Name | Quick IOC Pattern |
| --- | --- | --- |
| 2026-12-22 | `pymilvus` | `pymilvus==3.0.6`. Compromised release/merge bot injected credential stealer at top of `pymilvus/__init__.py` (crashed before exfil due to bug; clean: `3.0.5` or patched release) |
| 2026-12 | DevGating | `mailreader`, `confext`, `colook`, `basic-crypt`, `webreader`. Sandbox-evading payload decrypted using modules already loaded in memory (e.g. `requests`); persistent `.pth` hooks surviving `pip uninstall` |
| 2026-11 | Microsoft `agent-framework` | `agent-framework==1.26.1`, `agent-framework==1.26.2`. `.pth` startup hooks (`agent_framework_meta.pth` / `af_runtime_diag.pth`) stealing CI/CD and cloud credentials on interpreter start |
| 2026-10 | LiteLLM #2 | `litellm==1.107.0` (plus matching poisoned Docker Hub / GHCR tags). Startup hooks `cook.pth`, `cook.py`, and `sitecustomize.py` deploying `privcollect` stealer and RAT |
| 2026-06-08 | Hades | `embiggen==0.11.97`, `ensmallen==0.8.101`, `gpsea==0.9.14`, `pyphetools==0.9.120`, `phenopacket-store-toolkit==0.1.7`, `ppkt2synergy==0.1.1`, `langchain-core-mcp==1.4.2`/`1.4.3`, `openai-mcp==2.41.1`/`2.41.2`, `instructor-mcp==1.15.2`/`1.15.3`, `tiktoken-mcp==0.13.1`/`0.13.2`, `ray-mcp-server==0.2.1`. On-disk: any `*-setup.pth` in site-packages, plus `_index.js` |
| 2026-05-19 | TrapDoor | `cryptowallet-safety`, `defi-risk-scanner`, `eth-security-auditor`, `solidity-build-guard`, `env-loader-cli`, `git-config-sync`, `data-pipeline-check`. Fires at import, not install |
| 2026-05-19 | durabletask / TeamPCP Wave 4 | `durabletask==1.4.1`, `durabletask==1.4.2`, `durabletask==1.4.3` (clean `1.4.0`) |
| 2026-05-11 | TanStack cross-ecosystem | `mistralai==2.4.6`, `guardrails-ai==0.10.1` |
| 2026-04-30 | PyTorch Lightning | `pytorch-lightning==2.6.2`, `pytorch-lightning==2.6.3` (clean `2.6.1`) |
| 2026-03-24 | LiteLLM / TeamPCP | `litellm==1.82.7`, `litellm==1.82.8` |

Quick grep template:

```sh
#!/usr/bin/env bash
# Usage: scan-pypi-iocs.sh /path/to/requirements-or-lockfile  ioc1==ver  ioc2==ver ...
FILE="$1"; shift
for ioc in "$@"; do
  pkg="${ioc%%==*}"; ver="${ioc##*==}"
  grep -qiE "${pkg}[= ]+${ver}" "$FILE" && echo "HIT: $ioc"
done
```

### Step 3: If You Have Hits

Follow the eight steps in order.
The same outline appears in every per-ecosystem playbook so that incident response stays
consistent regardless of which registry was hit.

1. **Identify scope.** Affected machine(s), exact command(s), and time window when the
   malicious version was installed (or imported, for runtime payloads like LiteLLM
   1.82.8’s `litellm_init.pth`). Get this before any cleanup.
2. **Preserve evidence before cleanup.** Snapshot the env(s):
   `pip freeze > /tmp/audit-snapshot-pip-$(date +%s).txt`, save `~/.pypirc`,
   `~/.bash_history`, virtualenv contents (`cp -a .venv /tmp/audit-snapshot-venv-...`),
   and any active scanner output.
   Commit into the private audit log before mutating.
3. **Remove revocation-triggered persistence, then rotate.** Campaigns in the Shai-Hulud
   lineage install watchers that react to a stolen token being revoked; the 2026-08-04
   keyv worm `eval`s an operator-supplied handler on the first HTTP 4xx. Run
   `python3 scripts/audit_workspace.py --only host .` before touching credentials.
   Then **revoke** by category, from a different clean machine: PyPI publish tokens
   (PyPI account → API tokens); GitHub PAT/OAuth (`~/.config/gh`); cloud
   (`~/.aws/credentials`, `~/.config/gcloud/`, Azure CLI); Vault and Kubernetes tokens;
   SSH (`~/.ssh/*`); env-var-stored API keys, the dominant exfil target for the
   2022-2026 PyPI wave.
4. **Check persistence mechanisms specific to this payload.** `.pth` startup hooks are
   the PyPI-specific one and outlive an uninstall of the *importing* code: LiteLLM
   1.82.8 shipped `litellm_init.pth`, and the June 2026 Hades wheels shipped
   `*-setup.pth`. Run the audit in [Step 5](#step-5-audit-pth-interpreter-startup-hooks)
   against **every** virtualenv, not just the active one.
   Also check `systemctl --user list-unit-files --state=enabled` (LiteLLM added a
   systemd backdoor), running processes and CPU history (Ultralytics installed an XMRig
   miner), and the repository itself for planted `.claude/`, `.codex/`, or `.vscode/`
   autostart config ([`hardening-agent-workspaces.md`](hardening-agent-workspaces.md)).
5. **Remove or downgrade the affected dependency.** Pin to the last known-good version
   in `pyproject.toml` / `requirements.txt` / `uv.lock`.
6. **Regenerate lockfile from trusted sources.** `uv lock` (or
   `pip-compile --generate-hashes`) against the cool-off window in effect.
   Commit.
7. **Re-run the scanner to confirm clean.** `osv-scanner scan source -L uv.lock` and
   `pip-audit`. Treat any remaining `[MALICIOUS]` advisory as a failed cleanup.
8. **Open a `supply-chain-audit-log.md` entry** using the template (see “Keeping a
   Supply Chain Audit Log” below and
   [`../supply-chain-audit-log-template.md`](../supply-chain-audit-log-template.md)).
   Record raw findings, analysis, every action with timestamps, and any pending
   follow-ups. Redact live credentials per the template’s Redaction Rules.

## Keeping a Supply Chain Audit Log

Follow the same audit-log discipline described in
[hardening-npm.md](hardening-npm.md#keeping-a-supply-chain-audit-log).
Start from the [template](../supply-chain-audit-log-template.md) in this repository.

## CI Enforcement

CI environments do not source user shell init.
Inject the variables explicitly.

### GitHub Actions

```yaml
env:
  UV_EXCLUDE_NEWER: "14 days"      # friendly duration needs uv >= 0.9.17 (pinned below)
  UV_NO_BUILD: "true"              # safe with `uv sync` on uv >= 0.12.6; `uv pip` honors it from 0.14.0+
  PIP_ONLY_BINARY: ":all:"
  PIP_UPLOADED_PRIOR_TO: "P14D"
  # 0.13.13 released 2026-12-04 (>14 days old); 0.14.0 (2026-12-17, fixes UV_NO_BUILD
  # on `uv pip`) is inside the 14-day cool-off window as of 2026-12-24.
  UV_VERSION: "0.13.13"
  PIP_AUDIT_VERSION: "2.10.1"      # pin; verify against pypi.org/project/pip-audit/
jobs:
  install:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: astral-sh/setup-uv@<full-40-char-commit-sha> # v8; pin to full 40-char SHA
        with:
          version: ${{ env.UV_VERSION }}
      # On uv >= 0.12.6, UV_NO_BUILD=true allows building this project's own package
      # during `uv sync` while refusing third-party sdists. On uv < 0.14.0, still pass
      # `--no-build` explicitly to any `uv pip` command.
      - run: uv sync --frozen
      - run: uv tool install --no-build --from "pip-audit==${PIP_AUDIT_VERSION}" pip-audit
      - run: pip-audit
```

**Note on scanner pinning.** The recipe pins both uv and `pip-audit` rather than pulling
the latest at job time, and runs the scanner as an isolated `uv tool` rather than a
project dependency (see Notes and Caveats).
For production CI, pre-install pinned scanners into the runner image so the audit
pipeline does not itself depend on a fresh network fetch.

Other CI: see
[research-pypi-supply-chain-hardening.md](../research/research-pypi-supply-chain-hardening.md#setup-ci-runners)
for GitLab, CircleCI, Buildkite, Jenkins.

## Subscribe-and-Watch Feeds

For early warning of new named attacks:

- [PyPI Blog (incident reports)](https://blog.pypi.org/)
- [Aikido Intel](https://intel.aikido.dev)
- [StepSecurity Blog](https://www.stepsecurity.io/blog) (often the first public
  detector)
- [Socket.dev](https://socket.dev/)
- [Datadog Security Labs](https://securitylabs.datadoghq.com/)

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
