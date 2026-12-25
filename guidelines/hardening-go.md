# Go Modules Operational Hardening

**Last updated:** 2026-12-24

**Author:** Joshua Levy (github.com/jlevy) with agent assistance

The minimum action list to harden a workstation or CI runner against Go module
supply-chain attacks, and to check whether you have already been compromised.
Full threat model, incident timeline, and scanning-tool comparisons in
[research-go-supply-chain-hardening.md](../research/research-go-supply-chain-hardening.md).

## Setup

### Step 0: Keep the Go Toolchain Current

Use Go **1.27.5 or 1.26.12 (or later)**, which include the December 8, 2026 security
releases (6 standard-library CVEs) as well as the earlier fix for **CVE-2026-42501**
(fixed in Go 1.25.10 / 1.26.3), where a malicious module proxy could bypass the public
checksum database (`sum.golang.org`) for selected modules and toolchains.
If you used an untrusted `GOPROXY` between the introduction of the affected behaviour
and your upgrade, regenerate `go.sum` from trusted sources and run `go mod verify`
afterward:

```sh
go version                       # confirm >= 1.27.5 or >= 1.26.12
go env -w GOPROXY=https://proxy.golang.org,direct   # default public proxy
go mod tidy                      # regenerate go.sum entries from the trusted proxy
go mod verify                    # checksum check against go.sum
```

For high-security environments that should never auto-download toolchains, also set
`GOTOOLCHAIN=local` (Step 1 below).
That is defense-in-depth; it is **not** a substitute for upgrading to a fixed Go
release.

Full background and the upstream issue: see
[research-go-supply-chain-hardening.md → CVE-2026-42501](../research/research-go-supply-chain-hardening.md#part-1-background).

### Step 1: Create the Hardening Script

Create `~/.go-hardening.sh` with the protection env vars:

```sh
# Use the default public proxy and checksum database.
# Stating them explicitly prevents accidental override by project-level env files.
export GOPROXY="https://proxy.golang.org,direct"
export GOSUMDB="sum.golang.org"
export GONOSUMDB=""

# Do NOT export GOFLAGS="-mod=readonly" globally if you work with vendored repos.
# Go 1.14+ already defaults to -mod=readonly when no vendor/ directory exists and
# to -mod=vendor when vendor/ exists. Exporting GOFLAGS="-mod=readonly" globally
# forces Go to IGNORE vendor/, causing vendored repos to fail offline or silently
# download modules from the network instead of using vendored code.
# Pass -mod=readonly (or -mod=vendor) explicitly per project or in CI instead.

# Force Go to build strictly from the repository's committed vendor/ directory
# (ignoring the module cache and network). Uncomment only for vendored repos or
# air-gapped environments:
# export GOFLAGS="-mod=vendor"

# Strict-mode option: refuse automatic toolchain downloads (do not let go.mod's
# `toolchain` directive trigger a download). Defense-in-depth on top of Step 0's
# upgrade. Leave commented unless you have a controlled toolchain distribution.
# export GOTOOLCHAIN=local
```

### Step 2: Source from Shell Init

Pick the line for every shell you use.
Detail on each in
[research-go-supply-chain-hardening.md](../research/research-go-supply-chain-hardening.md#part-3-best-practices-for-hardening).

- **zsh** (any OS): add to `~/.zshenv`
  `[ -r "$HOME/.go-hardening.sh" ] && . "$HOME/.go-hardening.sh"`
- **bash, interactive** (any OS): add the same line to `~/.bashrc`.
- **bash, login** (macOS Terminal default, SSH sessions): add the same line to
  `~/.bash_profile` or `~/.profile`.
- **fish**: add to `~/.config/fish/conf.d/go-hardening.fish`:
  ```fish
  set -gx GOPROXY "https://proxy.golang.org,direct"
  set -gx GOSUMDB "sum.golang.org"
  set -gx GONOSUMDB ""
  # Do not set GOFLAGS "-mod=readonly" globally if you work with vendored repos;
  # Go 1.14+ defaults to -mod=readonly without vendor/ and -mod=vendor with vendor/.
  ```
- **Windows PowerShell**: add to `$PROFILE` (see
  [research-go-supply-chain-hardening.md](../research/research-go-supply-chain-hardening.md#powershell-7-pwsh)).

### Step 3: Verify

```sh
# Shell-state check: every variable is set in the current shell.
env | grep -E '^GO(PROXY|SUMDB|NOSUMDB|FLAGS|TOOLCHAIN)='

# Tool view: go reports the values it will actually use (merges shell env with
# Go's persisted config from `go env -w`). If these differ from the shell view
# above, `go env -w` has written a config that overrides your shell init.
go env GOPROXY      # https://proxy.golang.org,direct
go env GOSUMDB      # sum.golang.org
go env GONOSUMDB    # (empty)
go env GOFLAGS      # (empty unless intentionally set for a vendored-only env)
go mod verify       # all modules verified
```

### Step 4: When You Intentionally Modify Dependencies

With Go’s default module mode (no global `GOFLAGS="-mod=readonly"`), `go get` and
`go mod tidy` work directly while `go build` and `go test` remain read-only.
If you *do* have `GOFLAGS` set in your environment (for example `-mod=vendor`), clear it
inline for the command—do **not** pass `-mod=mod` to `go get` or `go mod tidy`, because
neither subcommand accepts `-mod` and both exit 2 with
`flag provided but not defined: -mod`:

```sh
# Standard (when GOFLAGS has no -mod=...):
go get github.com/some/module@v1.2.3
go mod tidy

# When GOFLAGS is set (clears GOFLAGS for this single command only):
GOFLAGS="" go get github.com/some/module@v1.2.3
GOFLAGS="" go mod tidy
```

#### Verify a Specific Version Before Adding It

Go’s integrity story is the checksum database, not a release-age gate, so the surgical
exception is to pin one reviewed version and confirm it verifies.
Before adding a new version, check that it is recorded in the public checksum DB and
that the download verifies against `go.sum`:

```sh
go list -m -versions <module>                                # available versions
curl -s "https://sum.golang.org/lookup/<module>@v<version>"  # checksum-DB record (h1: hash)
GOFLAGS="" go get <module>@v<version> && go mod verify       # pin, then re-check go.sum
```

For a module you maintain, pin the reviewed tag (`<module>@v<version>`); the proxy
serves that tag’s commit and the checksum DB records its hash.
Log the change in `supply-chain-audit-log.md` per the
[exception process](../README.md#the-exception-process): the reason, the exact
`module@version`, and the verified `go.sum` hash.

### Source-Policy Checks

Two patterns in `go.mod` and the workspace warrant routine review:

- **Unexpected `replace` and `exclude` directives.** `replace` can swap a public module
  for a local path or a different fork; that is exactly how an attacker with PR access
  can redirect a sensitive import.
  Grep `go.mod` and `go.work` for `^replace ` and `^exclude ` and verify each entry is
  intentional.
- **Overly broad `GOPRIVATE` / `GONOSUMCHECK` / `GONOSUMDB`.** A wildcard like
  `GOPRIVATE=*` disables checksum-database verification for every module, not just
  internal ones. Always narrow to specific module prefixes (e.g.
  `GOPRIVATE=github.com/your-org/*`). Audit with:

```sh
go env GOPRIVATE GONOSUMCHECK GONOSUMDB
git grep -nE '^(replace|exclude) ' -- '*.mod' '*.work'
```

- **`go.work` files.** A `go.work` file overrides module resolution for a multi-module
  workspace. Verify each `use` entry is a path you control.
  A hostile PR can add a `use ../malicious-fork` directive that hijacks every module
  reference.

## Compromise Assessment

### Step 1: Verify Module Integrity

```sh
# Check that on-disk modules match go.sum checksums.
go mod verify

# Check for drift: would go mod tidy change anything?
# Requires Go 1.23+. Non-zero exit if go.mod or go.sum would change.
go mod tidy -diff
```

### Step 2: Scan for Known Vulnerabilities

```sh
# Install once (pinned; avoid @latest):
# go install golang.org/x/vuln/cmd/govulncheck@v1.1.4
# Call-graph-aware: reports only reachable vulns.
govulncheck ./...

# Alternative, module-level scan (no call-graph analysis):
# Install once: https://github.com/google/osv-scanner/releases
osv-scanner scan source --lockfile=go.mod
```

### Step 3: Grep for Known IOCs from Recent Named Attacks

The most relevant active Go module attacks as of 2026-12-24 (older aged-out incidents
such as BoltDB, hypert/layout, fake `x/crypto` [2025-02], disk-wiper modules, and
MongoDB `qmgo` are covered by `govulncheck` / `osv-scanner` and listed under Historical
Incidents in [`compromised-packages.md`](../compromised-packages.md)). The
cross-ecosystem table is in [`compromised-packages.md`](../compromised-packages.md);
this is the Go quick-grep extract:

| Date | Name | Quick IOC Pattern |
| --- | --- | --- |
| 2026-11 | PolinRider (Go wave) | 80+ malicious Go modules in the DPRK-linked multi-ecosystem campaign (runtime loaders with blockchain C2); see [`compromised-packages.md`](../compromised-packages.md) and OSV |
| 2026-05 | `BufferZoneCorp` sleeper modules | `github.com/BufferZoneCorp/*` (`MAL-2026-3620`–`MAL-2026-3629`), 9 Go modules impersonating `go-retryablehttp`, `go-envconfig`, and peers; tampers with `GOPROXY` / `go.sum` and plants SSH keys; cached on `proxy.golang.org` |
| 2026-05 (reported) | `shopsprint/decimal` typosquat | `github.com/shopsprint/decimal` (typosquat of `shopspring/decimal`); `v1.3.3` backdoored, still served by `proxy.golang.org` |

Quick grep template:

```sh
#!/usr/bin/env bash
# Usage: scan-go-iocs.sh /path/to/go.mod  ioc1  ioc2 ...
MOD="$1"; shift
for ioc in "$@"; do
  grep -q "$ioc" "$MOD" && echo "HIT: $ioc in $MOD"
done
```

### Step 4: If You Have Hits

Follow the eight steps in order.
The same outline appears in every per-ecosystem playbook so that incident response stays
consistent regardless of which registry was hit.

1. **Identify scope.** Affected machine(s), exact `go build|test|run|install` command(s)
   and time window. For tests in particular, malicious test files run on every
   `go test ./...`.
2. **Preserve evidence before cleanup.** Snapshot the module cache:
   `cp -a $(go env GOMODCACHE) /tmp/audit-snapshot-gomod-$(date +%s)`, save `~/.netrc`,
   the offending `go.mod` / `go.sum` / `go.work`, and shell history.
3. **Rotate tokens by category.** GitHub PAT/OAuth (`~/.config/gh`); SSH (`~/.ssh/*`);
   cloud (`~/.aws/credentials`, `~/.config/gcloud/`, Azure CLI); env-var API keys.
   Go modules execute on `go test` and on `go run`; assume any secret reachable from
   those processes was potentially exfiltrated.
4. **Check persistence mechanisms specific to this payload.** `BufferZoneCorp` modules
   tamper with `GOPROXY` / `go.sum` and plant SSH keys; earlier Go campaigns such as the
   2025 Rekoobe backdoor (fake `x/crypto`) also installed SSH backdoors on Linux, so
   check `~/.ssh/authorized_keys`, `/etc/ssh/sshd_config`, `go env GOPROXY`, and unusual
   listening ports (`ss -lntp`). The 2025 disk-wiper modules execute
   `dd if=/dev/zero of=/dev/sda`; on a non-wiped system, look for the wiper script in
   `/tmp` and recent unsuccessful execution attempts in audit logs.
   Always check `cron`, `systemctl --user list-unit-files --state=enabled`, and
   `launchctl list` on macOS.
5. **Remove or downgrade the affected dependency.** Replace the malicious module path
   with the legitimate one in `go.mod` (and any `go.work`). Run `go mod tidy` to clean
   up `go.sum`.
6. **Regenerate lockfile from trusted sources.** Force fresh checksums:
   `GOPROXY=https://proxy.golang.org,direct go mod download -x` to ensure modules come
   from the trusted public proxy, then `go mod verify`.
7. **Re-run the scanner to confirm clean.** `govulncheck ./...` and
   `osv-scanner scan source --lockfile=go.mod`. Treat any remaining `[MALICIOUS]`
   advisory as a failed cleanup.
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
Inject the variables explicitly, and pass `-mod=readonly` (for non-vendored repos) or
`-mod=vendor` (for vendored repos) on the build and test commands rather than exporting
a blanket `GOFLAGS="-mod=readonly"`.

### GitHub Actions

```yaml
env:
  GOPROXY: "https://proxy.golang.org,direct"
  GOSUMDB: "sum.golang.org"
  GONOSUMDB: ""
  GOVULNCHECK_VERSION: "v1.1.4"
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: actions/setup-go@<full-40-char-commit-sha> # v5; pin to full 40-char SHA
        with:
          go-version-file: go.mod
      - run: go mod verify
      - run: go mod tidy -diff
      # Use -mod=readonly for non-vendored repos; substitute -mod=vendor if vendor/ is committed.
      - run: go build -mod=readonly ./...
      - run: go test -mod=readonly ./...
      - run: go install "golang.org/x/vuln/cmd/govulncheck@$GOVULNCHECK_VERSION"
      - run: govulncheck ./...
```

### GitLab CI

```yaml
variables:
  GOPROXY: "https://proxy.golang.org,direct"
  GOSUMDB: "sum.golang.org"
  GONOSUMDB: ""
  GOVULNCHECK_VERSION: "v1.1.4"
build:
  script:
    - go mod verify
    - go mod tidy -diff
    # Use -mod=readonly for non-vendored repos; substitute -mod=vendor if vendor/ is committed.
    - go build -mod=readonly ./...
    - go test -mod=readonly ./...
    - go install "golang.org/x/vuln/cmd/govulncheck@$GOVULNCHECK_VERSION"
    - govulncheck ./...
```

**Note on scanner pinning.** Pinning `GOVULNCHECK_VERSION` (rather than `@latest`)
prevents an attack on the audit pipeline itself.
For production CI, pre-install `govulncheck` into the runner image so it does not
download on every job.

## Subscribe-and-Watch Feeds

For early warning of new named attacks:

- [Go Vulnerability Database](https://pkg.go.dev/vuln/) (official, curated by the Go
  security team)
- [OSV.dev Go ecosystem](https://osv.dev/list?ecosystem=Go)
- [Socket.dev](https://socket.dev/)
- [Aikido Intel](https://intel.aikido.dev)
- [StepSecurity Blog](https://www.stepsecurity.io/blog)
- [Datadog Security Labs](https://securitylabs.datadoghq.com/)

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
