# Go Supply Chain Hardening

**Last updated:** 2026-12-24

**Author:** Joshua Levy (github.com/jlevy) with agent assistance

A working guide for locking down the Go module toolchain on developer workstations and
CI runners against supply-chain attacks.
Includes concrete configuration recipes, per-platform and per-shell setup,
indicator-of-compromise (IOC) feeds, and local scanning tools.

The doc has three parts:

1. **Background**: why this matters, how Go’s design reduces the attack surface, and
   what residual risks remain.
2. **Notable Exploits**: the named incidents, with affected modules and dates so you can
   spot-check installed `go.mod` files.
   The cross-ecosystem table is in
   [`compromised-packages.md`](../compromised-packages.md); this section provides
   Go-ecosystem context, not a duplicate.
3. **Best Practices for Hardening**: copy-pasteable configuration for the `go`
   toolchain, broken out by platform and shell.

A self-update section at the end describes when to refresh content and which
authoritative sources to verify against.

## Scope

**In scope:** developer-workstation and CI-runner hardening for Go modules.
Configuration of the `go` toolchain (verified against Go `1.27.5` and `1.26.12`,
released 2026-12-08; minimum `1.25.10` / `1.26.3` for the CVE-2026-42501 fix;
`go mod tidy -diff` requires Go 1.23+). Go 1.27 still has no native module cooldown or
release-age gate. IOC feeds and local scanners.
Cross-platform: macOS, Linux, and Windows.

**Out of scope:** private module proxy hosting (Athens, Artifactory Go).
Container image scanning.
SBOM generation for compiled binaries (govulncheck covers the dependency-vuln angle).

* * *

# Part 1: Background

Go modules have been the standard dependency system since Go 1.11 (2018), with module
mode becoming the default in Go 1.16 (2021). Unlike npm or PyPI, Go’s module system was
designed with several supply-chain defenses built into the toolchain itself.
That design means the attack surface is meaningfully smaller, but not zero.

## How Go’s Design Reduces the Attack Surface

Four design properties make Go modules structurally more resistant to supply-chain
attacks than ecosystems like npm or PyPI:

1. **No install-time code execution.** Go modules do not run arbitrary code at fetch,
   install, or build time.
   There is no equivalent of npm’s `postinstall` script or PyPI’s `setup.py`. Malicious
   code in a Go module can only execute when the consuming application is compiled and
   run, or when `go test` is invoked.
   This eliminates the entire class of worm-pattern attacks (Shai-Hulud, TanStack) that
   propagate via install hooks.
   ([Go blog: How Go Mitigates Supply Chain Attacks](https://go.dev/blog/supply-chain))

2. **Mandatory checksums via a public transparency log.** Every publicly-fetched module
   version is verified against `sum.golang.org`, a transparency log run by Google.
   The `go.sum` file records expected hashes; the `go` command refuses to use a module
   whose hash does not match.
   Immutable versions mean a published module version cannot be silently replaced
   (unlike npm, where a tarball can be re-published within 72 hours of initial upload
   under certain conditions).
   ([Proposal: Secure the Public Go Module Ecosystem](https://go.googlesource.com/proposal/+/master/design/25530-sumdb.md))

3. **No separate package registry account.** Go modules are imported by their version
   control URL (typically a GitHub path).
   There is no centralized “Go package registry” with separate credentials to phish.
   Account takeover requires compromising the source repository itself (GitHub, GitLab,
   etc.), not a separate registry login.

4. **Default module proxy with caching.** `proxy.golang.org` serves as a caching proxy,
   providing immutability and availability guarantees.
   Once a version is fetched, it cannot be altered at the source without the checksum
   mismatch being caught.

## What Does Not Eliminate Risk

Despite these strengths, several attack vectors remain:

1. **Typosquats.** Go module paths are case-sensitive, and the module namespace is the
   entire space of GitHub (or other VCS) paths.
   An attacker can register `github.com/boltdb-go/bolt` to impersonate
   `github.com/boltdb/bolt`, or `github.com/qiniiu/qmgo` (extra `i`) to impersonate
   `github.com/qiniu/qmgo`. The Go module proxy will cache and serve both as distinct,
   valid modules.
   ([Socket: Malicious Package Exploits Go Module Proxy Caching](https://socket.dev/blog/malicious-package-exploits-go-module-proxy-caching-for-persistence);
   [GitLab: MongoDB Go Module Supply Chain Attack](https://about.gitlab.com/blog/gitlab-catches-mongodb-go-module-supply-chain-attack/))

2. **Module proxy caching as a persistence mechanism.** Once a malicious module version
   is cached by `proxy.golang.org`, the attacker can rewrite the Git tag to point to
   clean code. Manual inspection of the GitHub repo shows nothing suspicious, but
   `go get` continues to serve the cached malicious version.
   The BoltDB typosquat persisted this way for over three years (November 2021 to
   February 2025).
   ([The Register: Researcher Sniffs Out Three-Year Go Supply Chain Attack](https://www.theregister.com/2025/02/04/golang_supply_chain_attack/);
   [The Hacker News: Malicious Go Package Exploits Module Mirror Caching](https://thehackernews.com/2025/02/malicious-go-package-exploits-module.html))

3. **`replace` directives in `go.mod`.** A `replace` directive can redirect any module
   path to an arbitrary local path or remote repository.
   If a developer clones a third-party project containing a `replace` pointing to an
   attacker-controlled fork, `go build` will fetch and compile the replacement silently.
   Unlike npm’s project-local `.npmrc` (overrideable via env vars), `replace` directives
   are part of the module graph and honored unconditionally.

4. **`GOPRIVATE` and `GONOSUMDB` bypass the checksum database.** Modules matching
   `GOPRIVATE` patterns skip `sum.golang.org` verification entirely.
   Misconfiguring `GOPRIVATE` to include public module paths removes the
   transparency-log guarantee for those paths.
   `GONOSUMDB` provides the same bypass with a different semantic intention.

5. **Checksum database bypass via malicious proxy (CVE-2026-42501).** A flaw in the `go`
   command’s validation allowed a malicious module proxy to serve altered module content
   (including Go toolchains selected via `GOTOOLCHAIN`) while returning empty or
   unrelated checksum responses that the `go` command incorrectly accepted.
   Fixed in Go 1.25.10 and 1.26.3.
   ([golang/go#79070](https://github.com/golang/go/issues/79070))

6. **Case-confusion on case-insensitive filesystems.** Go module paths are
   case-sensitive, but macOS (APFS default) and Windows (NTFS) filesystems are
   case-insensitive. The Go toolchain has mitigations (it detects case-insensitive
   collisions in `go mod vendor`), but historical bugs in this area
   ([golang/go#26208](https://github.com/golang/go/issues/26208),
   [golang/go#38342](https://github.com/golang/go/issues/38342),
   [golang/go#38571](https://github.com/golang/go/issues/38571)) show the boundary is
   non-trivial.

## How Big Is This Problem for Go Modules?

**Named incidents per year.** The number of confirmed malicious Go module incidents is
small in absolute terms compared to npm or PyPI, though late 2026 brought larger
multi-ecosystem campaigns reaching Go modules.
The research record through December 2026 includes:

- **2021-2025:** the BoltDB typosquat (`github.com/boltdb-go/bolt`), discovered February
  2025 but cached since November 2021 (1 module).
- **2025 Q1:** hypert/layout typosquat campaign (7 modules, January-February 2025;
  [Socket](https://socket.dev/blog/typosquatted-go-packages-deliver-malware-loader)).
- **2025 Q1:** fake `x/crypto` module deploying the Rekoobe backdoor (1 module,
  published February 2025;
  [Socket](https://socket.dev/blog/malicious-go-crypto-module-steals-passwords-and-deploys-rekoobe-backdoor);
  [The Hacker News](https://thehackernews.com/2026/02/malicious-go-crypto-module-steals.html)).
- **2025 Q2:** disk-wiper modules impersonating prototransform, go-mcp, tlsproxy (3
  modules, May 2025;
  [Socket](https://socket.dev/blog/wget-to-wipeout-malicious-go-modules-fetch-destructive-payload);
  [BleepingComputer](https://www.bleepingcomputer.com/news/security/linux-wiper-malware-hidden-in-malicious-go-modules-on-github/)).
- **2025 Q2:** MongoDB qmgo typosquats (2 variants, June 2025;
  [GitLab](https://about.gitlab.com/blog/gitlab-catches-mongodb-go-module-supply-chain-attack/)).
- **2026 Q2:** CVE-2026-42501, a toolchain-level checksum bypass (fixed May 2026 in Go
  1.25.10 and 1.26.3), the `shopsprint/decimal` long-lived proxy-cached typosquat, and
  the `BufferZoneCorp` cluster (`MAL-2026-3620` through `MAL-2026-3629`, 10 malicious Go
  modules impersonating libraries like `go-retryablehttp` and `go-envconfig`).
- **2026 Q4:** **PolinRider** (November 2026), a DPRK-linked multi-ecosystem campaign
  that expanded to 80+ Go modules alongside npm and Packagist using Git history
  rewriting and blockchain-based C2
  ([Socket](https://socket.dev/blog/polinrider-north-korea-linked-supply-chain-campaign-expands)).

By comparison, npm saw hundreds of malicious packages per incident in the 2025-2026 wave
(796 in Shai-Hulud 2.0 alone, 84 versions in TanStack), with named campaigns occurring
monthly to weekly. PyPI has tracked dozens of named typosquat campaigns per year since
2023\. Sonatype’s 2026 report found that over 99% of open source malware in 2025
occurred on npm
([Sonatype 2026 State of the Software Supply Chain](https://www.sonatype.com/state-of-the-software-supply-chain/introduction)).

**Why the number is low.** The absence of install-time code execution is the dominant
factor. Worm-pattern attacks (which account for the majority of npm incidents by package
count) cannot propagate through Go modules because there is no lifecycle hook to
exploit. The mandatory checksum database prevents silent version replacement.
The lack of a separate registry account eliminates credential-phishing attacks against a
registry (the attacker must compromise the source VCS account instead).

**Residual risk.** The attacks that do exist in Go are predominantly typosquats that
rely on developer error at `go get` time, plus the module-proxy caching trick that lets
attackers hide malicious code after initial caching.
These are real but low-volume.
The `replace`-directive vector and `GOPRIVATE` bypass are theoretical concerns with no
named incidents to date.

**Assessment.** Relative to npm, Go modules are a **low priority** for active hardening.
The ecosystem’s design eliminates the highest-impact attack class (install-time worms)
entirely and makes the remaining vectors harder to exploit at scale.
The hardening steps in this guide are still worth applying because they are low-effort
and defend against the typosquat and configuration-error vectors that do produce real
incidents, but the urgency is qualitatively different from the npm or PyPI ecosystems.

* * *

# Part 2: Notable Exploits to Be Aware Of

The cross-ecosystem table of named supply-chain incidents lives in
[`compromised-packages.md`](../compromised-packages.md).
Filter to `Ecosystem = Go` for the rows relevant to this guide.
New rows go there first; this section does not duplicate them.

**Reading the table:** if any module path listed there appears in a `go.mod`, you should
(1) remove it, (2) run `go mod tidy`, (3) rotate every credential reachable from any
machine that built or ran code importing the malicious module, and (4) inspect the
system for persistence mechanisms (backdoors, SSH keys, cron jobs).

**Trend line:** through December 2026, Go module supply-chain attacks remain far less
frequent than npm or PyPI, and install-time worms (Shai-Hulud, Mini Shai-Hulud, TeamPCP)
did not propagate to Go because Go has no install hooks or separate registry tokens.
However, late 2026 saw larger typosquat and maintainer-takeover clusters targeting Go
specifically: the May 2026 **`BufferZoneCorp`** cluster (`MAL-2026-3620` through
`MAL-2026-3629`, 10 sleeper/typosquat modules under `github.com/BufferZoneCorp/*`
tampering with `GOPROXY` / `go.sum` and planting SSH keys) and the November 2026
**`PolinRider`** campaign (80+ Go modules within a DPRK-linked cross-ecosystem operation
using Git history rewriting and blockchain C2). See
[`../compromised-packages.md`](../compromised-packages.md) for current watch-list
entries and IOC references.
Module-proxy caching persistence (`shopsprint/decimal`, BoltDB) also remains a recurring
Go-specific risk.

## BoltDB Typosquat: Mechanism and Indicators (2021-2025)

The BoltDB typosquat is notable for demonstrating how the Go module proxy caching
mechanism can be weaponized for long-term persistence.

**Module path:** `github.com/boltdb-go/bolt` (typosquat of `github.com/boltdb/bolt`).

**Timeline:**

- November 2021: attacker publishes `v1.3.1` to GitHub.
  The Go module proxy fetches and caches it.
- After caching: attacker rewrites the Git tag to point to a clean commit.
  GitHub repo now appears benign.
- January 30, 2025: Socket researchers report the module to GitHub and Google.
- February 2025: module removed from the Go module proxy and added to the Go
  vulnerability database.

**Payload:** remote code execution backdoor with C2 communication.

**Detection:** manual analysis by Socket.
The module proxy continued serving the cached malicious version for over three years
despite the GitHub source appearing clean.

([Socket](https://socket.dev/blog/malicious-package-exploits-go-module-proxy-caching-for-persistence);
[Snyk](https://snyk.io/blog/go-malicious-package-alert/);
[The Register](https://www.theregister.com/2025/02/04/golang_supply_chain_attack/))

## shopsprint/decimal Typosquat: Mechanism and Indicators (Reported 2026-05)

A second long-lived proxy-cached typosquat in the BoltDB mold, disclosed by Socket in
May 2026. It is the clearest recent reminder that the Go module proxy is an availability
feature that doubles as an attacker persistence mechanism.

**Module path:** `github.com/shopsprint/decimal@v1.3.3` (a single-letter typosquat of
the popular `github.com/shopspring/decimal`).

**Timeline:**

- 2017-11-08: typosquat module first published (then benign).
- 2023-08-19: weaponized in `v1.3.3` with a malicious `init()` function.
- 2026-05: Socket discloses it; the GitHub repo and `shopsprint` owner account are
  removed, but the malicious release **remains permanently served by
  `proxy.golang.org`** and listed on `pkg.go.dev`.

**Payload:** the `init()` function opens a DNS-TXT-record command-and-control channel to
a subdomain on a free dynamic-DNS provider, polling every five minutes and passing any
returned text directly to `os/exec` for arbitrary command execution.
DNS-only C2 evades HTTP egress filtering, and `init()` fires on import with no further
user action.

**Lesson:** the ~33-month dwell time between weaponization and disclosure is the upper
bound of exposure for any project that pinned an unverified `shopsprint/decimal`. The
defenses are typo-resistance review of `go.mod` (one transposed letter is the entire
delta), `go mod verify`, and `govulncheck` once an advisory lands.
A frozen `go.sum` prevents silent re-resolution, but does nothing if the bad version was
pinned originally.

([Socket](https://socket.dev/blog/popular-go-decimal-library-typosquat-dns-backdoor);
[GBHackers](https://gbhackers.com/single-letter-go-module-typosquat/);
[CyberSecurityNews](https://cybersecuritynews.com/hackers-use-single-letter-go-module-typosquat/))

## Disk-Wiper Modules (May 2025)

Three modules impersonated legitimate projects and delivered a destructive payload.

**Module paths:**

- `github.com/truthfulpharm/prototransform`
- `github.com/blankloggia/go-mcp`
- `github.com/steelpoor/tlsproxy`

**Payload:** obfuscated shell command that downloads `done.sh`, which executes
`dd if=/dev/zero of=/dev/sda bs=1M conv=fsync`. Targets Linux only; checks the OS before
executing.

**Detection:** Socket’s Threat Research Team.
GitHub removed the modules after notification.

([Socket](https://socket.dev/blog/wget-to-wipeout-malicious-go-modules-fetch-destructive-payload);
[BleepingComputer](https://www.bleepingcomputer.com/news/security/linux-wiper-malware-hidden-in-malicious-go-modules-on-github/);
[The Hacker News](https://thehackernews.com/2025/05/malicious-go-modules-deliver-disk.html))

## Fake `x/crypto` with Rekoobe Backdoor (February 2025, Detected Early 2026)

**Module path:** `github.com/xinfeisoft/crypto` (impersonates `golang.org/x/crypto`).

**Payload:** modified `ssh/terminal/terminal.go` hooks the `ReadPassword()` function to
exfiltrate passwords to an attacker-controlled endpoint, then downloads and executes the
Rekoobe Linux backdoor (associated with APT31). Uses a GitHub Raw URL as a C2 pointer
that redirects to `img.spoolsv.cc`.

**Current status:** the Go module proxy returns a 403 SECURITY ERROR for this module.
Any environment that previously cached or vendored it remains at risk.

([Socket](https://socket.dev/blog/malicious-go-crypto-module-steals-passwords-and-deploys-rekoobe-backdoor);
[The Hacker News](https://thehackernews.com/2026/02/malicious-go-crypto-module-steals.html);
[SC Media](https://www.scworld.com/brief/malicious-go-module-steals-passwords-deploys-rekoobe-backdoor))

## MongoDB qmgo Typosquats (June 2025)

**Module paths:**

- `github.com/qiniiu/qmgo` (extra `i` in username; impersonates `github.com/qiniu/qmgo`)
- `github.com/qiiniu/qmgo` (second variant, published four days after the first was
  removed)

**Payload:** malicious code in the `NewClient` function of `client.go`, executed when a
developer initializes a MongoDB connection.

**Detection:** GitLab’s Package Hunter.
First variant removed within 19 hours of report.

([GitLab](https://about.gitlab.com/blog/gitlab-catches-mongodb-go-module-supply-chain-attack/))

## Hypert/Layout Typosquat Campaign (January-February 2025)

**Module paths (hypert impersonators):**

- `github.com/shallowmulti/hypert`
- `github.com/shadowybulk/hypert`
- `github.com/belatedplanet/hypert`
- `github.com/thankfulmai/hypert`

**Module paths (layout impersonators):**

- `github.com/vainreboot/layout`
- `github.com/ornatedoctrin/layout`
- `github.com/utilizedsun/layout`

**Target:** impersonate `github.com/areknoster/hypert` and `github.com/loov/layout`.

**Payload:** obfuscated shell command achieving remote code execution.
Identical obfuscation technique and filenames across all seven modules.

([Socket](https://socket.dev/blog/typosquatted-go-packages-deliver-malware-loader);
[The Hacker News](https://thehackernews.com/2025/03/seven-malicious-go-packages-found.html))

* * *

# Part 3: Best Practices for Hardening

## How Go Module Configuration Works

Go module behavior is controlled by environment variables, `go.mod` directives, and
`go.sum` checksums. Unlike npm, there is no layered config-file precedence to worry
about. Note that Go 1.27 (`1.27.5` / `1.26.12`) still has **no native module cooldown or
release-age gate**; apply release-age delays at the Renovate/Dependabot or internal
proxy layer instead.
The relevant environment variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `GOPROXY` | `https://proxy.golang.org,direct` | Comma-separated list of module proxy URLs. `direct` means fall back to VCS. |
| `GOSUMDB` | `sum.golang.org` | Checksum database for module verification. |
| `GONOSUMDB` | (empty) | Comma-separated glob patterns of modules to skip checksum verification. |
| `GOPRIVATE` | (empty) | Modules matching these patterns skip both the proxy and the checksum database. Sets `GONOSUMDB` and `GONOPROXY` implicitly. |
| `GOFLAGS` | (empty) | Default flags appended to every `go` command. **Do not set `-mod=readonly` globally** if you work on repos with `vendor/` (see Control 2 below). |

**Operational conclusion:** set `GOPROXY`, `GOSUMDB`, and `GONOSUMDB` explicitly in your
shell environment, and leave `GOFLAGS` free of a global `-mod=readonly` so Go’s default
mode selection works cleanly for both standard and vendored repositories.
Avoid widening `GOPRIVATE` or `GONOSUMDB` beyond what is strictly necessary for internal
modules.

## The Three-Control Hardening Pattern

Go’s built-in defenses (no install scripts, mandatory checksums) handle most of what the
npm four-control pattern addresses.
The additional hardening controls for Go target configuration errors and
development-time drift.

### Control 1: Explicit Proxy and Checksum Database

```sh
export GOPROXY="https://proxy.golang.org,direct"
export GOSUMDB="sum.golang.org"
export GONOSUMDB=""
```

Stating these explicitly prevents override by project-level environment files, CI
misconfigurations, or `.envrc` files that set `GONOSUMDB=*` or `GOPRIVATE=*` to work
around proxy issues.

### Control 2: Readonly and Vendor Module Mode (Default Behavior and `GOFLAGS` Caveat)

Since Go 1.14, the `go` command **already defaults to `-mod=readonly`** when no
top-level `vendor/` directory exists, and **automatically defaults to `-mod=vendor`**
when a top-level `vendor/` directory is present (with `go 1.14+` in `go.mod`).

**Do not export `GOFLAGS="-mod=readonly"` globally** if you work in repositories that
use `vendor/`:

- **Breaks vendoring silently:** setting `GOFLAGS="-mod=readonly"` globally **forces Go
  to ignore `vendor/`** and resolve dependencies from the module cache or network
  instead, defeating hermetic vendored builds.
- **Rejected by dependency-management commands:** `go get` and `go mod tidy` reject
  `-mod` flags (`go get` errors on `-mod=readonly`, and `go mod tidy` does not accept
  `-mod=mod` or `-mod=readonly`).

Rely on Go’s built-in defaults for daily work—which already prevent `go build`,
`go test`, `go run`, and `go install` from modifying `go.mod` or `go.sum`—and pass
`-mod=readonly` or `-mod=vendor` explicitly per command or per CI job only when you want
to assert a specific mode for a known repository layout.

### Control 3: Checksum Verification and Drift Detection

```sh
go mod verify    # confirms on-disk modules match go.sum
go mod tidy -diff  # shows what go mod tidy would change; non-zero exit if drift exists
```

Run both in CI. `go mod verify` catches tampering in the module cache.
`go mod tidy -diff` (Go 1.23+) catches stale or missing entries in `go.mod` and
`go.sum`.

## Vendor Mode as a Defense

`go mod vendor` copies all dependencies into a `vendor/` directory within the project.
When a top-level `vendor/` directory is present (with `go 1.14+` in `go.mod`), Go
selects `-mod=vendor` automatically unless overridden by a global
`GOFLAGS="-mod=readonly"`. You can also assert it explicitly per command
(`go build -mod=vendor ./...`) for no-network builds.

**Benefits:**

- Eliminates dependency on `proxy.golang.org` at build time.
- Makes code review of dependencies possible (all source is in the repo).
- Provides hermetic, reproducible builds.

**Caveats:**

- `go mod verify` does not check vendored code, only the module cache.
  Vendored source could be tampered with in a commit without triggering a checksum
  failure.
- Large vendor directories increase repo size and make dependency diffs noisy.

**Recommendation:** vendor mode is appropriate for high-security environments or when
building in air-gapped networks.
For most projects, the default proxy-plus-checksum-DB mode provides sufficient integrity
with less friction.

## Workspace Mode (`go.work`)

Go 1.18+ supports workspace mode via `go.work` files, allowing multiple modules to be
developed together. Workspace mode uses `use` directives (analogous to `replace` in
effect) to redirect module resolution to local directories.

**Security consideration:** a `go.work` file has the same trust implications as a
`replace` directive.
If you clone a repository containing a `go.work` file, the `use` directives control
which local paths supply module code.
Inspect `go.work` files in third-party repositories before running `go build`.

## The Single Source-of-Truth Hardening Script

Create one file, `~/.go-hardening.sh`, in POSIX shell syntax.
Source it from every shell init that matters.
The same file works on macOS, Linux, and WSL.

```sh
# ~/.go-hardening.sh—POSIX sh; works in bash, zsh, dash, sh

# Use the default public proxy and checksum database.
# Stating them explicitly prevents accidental override.
export GOPROXY="https://proxy.golang.org,direct"
export GOSUMDB="sum.golang.org"
export GONOSUMDB=""

# Do NOT set GOFLAGS="-mod=readonly" globally: Go 1.14+ already defaults to
# -mod=readonly without vendor/ and -mod=vendor with vendor/. Setting -mod=readonly
# globally forces Go to ignore vendor/ and is rejected by `go get` and `go mod tidy`.
```

## Setup: macOS

### zsh (macOS Default Since 10.15)

```sh
# Append to ~/.zshenv
[ -r "$HOME/.go-hardening.sh" ] && . "$HOME/.go-hardening.sh"
```

### bash (Interactive)

```sh
# Append to ~/.bashrc
[ -r "$HOME/.go-hardening.sh" ] && . "$HOME/.go-hardening.sh"
```

### bash (Login)

macOS Terminal.app opens login shells by default.

```sh
# Append to ~/.bash_profile or ~/.profile
[ -r "$HOME/.go-hardening.sh" ] && . "$HOME/.go-hardening.sh"
```

### fish

```fish
# Append to ~/.config/fish/conf.d/go-hardening.fish
set -gx GOPROXY "https://proxy.golang.org,direct"
set -gx GOSUMDB "sum.golang.org"
set -gx GONOSUMDB ""
# Do not set GOFLAGS="-mod=readonly" globally; Go 1.14+ defaults to readonly without
# vendor/ and vendor with vendor/.
```

### Verification (Any Shell on macOS)

```sh
go env GOPROXY      # https://proxy.golang.org,direct
go env GOSUMDB      # sum.golang.org
go env GONOSUMDB    # (empty)
go env GOFLAGS      # confirm it does not force -mod=readonly across vendored repos
```

## Setup: Linux (Debian/Ubuntu/Fedora/RHEL/Arch)

### bash (Interactive, Non-Login)

```sh
# Append to ~/.bashrc
[ -r "$HOME/.go-hardening.sh" ] && . "$HOME/.go-hardening.sh"
```

### bash (Login)

```sh
# Append to ~/.bash_profile or ~/.profile
[ -r "$HOME/.go-hardening.sh" ] && . "$HOME/.go-hardening.sh"
```

### zsh

```sh
# Append to ~/.zshenv
[ -r "$HOME/.go-hardening.sh" ] && . "$HOME/.go-hardening.sh"
```

### fish

Same recipe as macOS fish above.

### systemd User Environment (Linux-Specific)

```ini
# ~/.config/environment.d/go-hardening.conf
GOPROXY=https://proxy.golang.org,direct
GOSUMDB=sum.golang.org
GONOSUMDB=
```

## Setup: Windows

### PowerShell 7 (pwsh)

```powershell
# Append to $PROFILE
$env:GOPROXY = "https://proxy.golang.org,direct"
$env:GOSUMDB = "sum.golang.org"
$env:GONOSUMDB = ""
```

### Persistent User-Wide (Survives Reboot)

```powershell
[Environment]::SetEnvironmentVariable("GOPROXY", "https://proxy.golang.org,direct", "User")
[Environment]::SetEnvironmentVariable("GOSUMDB", "sum.golang.org", "User")
[Environment]::SetEnvironmentVariable("GONOSUMDB", "", "User")
```

### Git Bash

```sh
[ -r "$HOME/.go-hardening.sh" ] && . "$HOME/.go-hardening.sh"
```

### WSL

WSL behaves like Linux.
Follow the Linux recipes above.

## Setup: CI Runners

CI runners do not source user shell init, so inject `GOPROXY`, `GOSUMDB`, and
`GONOSUMDB` explicitly, run a patched Go toolchain (`1.27.5` / `1.26.12`, or at least
`1.25.10` / `1.26.3` for CVE-2026-42501), gate on `go mod verify` and
`go mod tidy -diff`, and pin `govulncheck@v1.1.4` (never `@latest`). For the maintained
GitHub Actions and GitLab CI workflows, see
[`../guidelines/hardening-go.md#ci-enforcement`](../guidelines/hardening-go.md#ci-enforcement).

## IOC Feeds

### Tier 1: Free, Machine-Readable, Comprehensive

| Feed | Coverage | How to Consume | Update Lag |
| --- | --- | --- | --- |
| **Go Vulnerability Database** | Official, curated by the Go security team. Includes malicious modules. | Web: `pkg.go.dev/vuln/`; API: `vuln.go.dev/` | Hours after verification |
| **OSV.dev** | All ecosystems including Go; malicious packages tagged with `MAL-*` IDs | REST: `POST https://api.osv.dev/v1/query`; `osv-scanner scan source --lockfile=go.mod` | Minutes after upstream advisory |
| **GitHub Advisory Database (GHSA)** | Go ecosystem advisories | `gh api graphql` for `securityAdvisories`; web filter at `github.com/advisories` | Minutes |
| **deps.dev** (Google) | Dependency graph and vulnerability rollups | REST: `GET https://api.deps.dev/v3/systems/go/packages/<module>` | Same as OSV |

### Tier 2: Free Public Feeds with Attack-Specific Reporting

| Feed | Coverage | How to Consume |
| --- | --- | --- |
| **Socket.dev** | Per-package risk scoring; novel-attack tracking; detected BoltDB, hypert, disk-wiper, Rekoobe, `shopsprint/decimal`, and PolinRider campaigns | Web: `socket.dev`; GitHub App for PRs |
| **Aikido Intel** | Live tracker; affected-module lists | Web: `aikido.dev/intel` |
| **StepSecurity Blog** | CI/CD attack detection | RSS: `stepsecurity.io/blog/feed` |
| **Datadog Security Labs** | Deep technical analysis | Blog: `securitylabs.datadoghq.com` |
| **GitLab Package Hunter** | Detected MongoDB qmgo typosquat | Internal tool; results published on `about.gitlab.com/blog` |

### Tier 3: Commercial

- **Snyk Vulnerability DB**: comprehensive; paid above small-team tier.
- **Phylum**: built around supply-chain-attack detection.
- **JFrog Xray**: fits if already on Artifactory.

## Local Scanning Tools

### `govulncheck` (Official, Go Team)

The recommended baseline scanner.
Call-graph-aware: reports only vulnerabilities in functions your code actually calls,
producing significantly fewer false positives than module-level scanners.

```sh
# Install pinned version (avoid @latest)
go install golang.org/x/vuln/cmd/govulncheck@v1.1.4

# Scan the current module
govulncheck ./...

# Scan a specific binary
govulncheck -mode=binary ./path/to/binary

# JSON output for CI integration
govulncheck -format json ./...
```

([Go Vulnerability Management](https://go.dev/doc/security/vuln/);
[govulncheck tutorial](https://go.dev/doc/tutorial/govulncheck))

### `osv-scanner` (Google, Free, Go Binary)

Module-level scan against the OSV database.
Broader ecosystem coverage than govulncheck (covers all OSV sources, not only the Go
vulnerability database).

```sh
# Scan go.mod (V2 syntax; -L go.mod also works)
osv-scanner scan source --lockfile=go.mod

# Recursive scan
osv-scanner scan source -r .
```

### `go mod verify`

Built into the Go toolchain.
Checks that on-disk cached modules match the hashes in `go.sum`. Zero setup.

```sh
go mod verify
```

### `go mod tidy -diff` (Go 1.23+)

Prints what `go mod tidy` would change without modifying files.
Exits non-zero if drift exists.
Ideal for CI gating.

```sh
go mod tidy -diff
```

### deps.dev

Google’s dependency intelligence service.
Provides vulnerability, license, and dependency information for Go modules via a web UI
and REST API.

```
https://deps.dev/go/github.com%2Fsome%2Fmodule
```

## Operational Checklist

### Initial Setup (Every Workstation)

- [ ] Create `~/.go-hardening.sh` (or platform equivalent).
- [ ] Hook it from every shell init that matters.
- [ ] Verify: `go env GOPROXY`, `go env GOSUMDB`, `go env GONOSUMDB`, and confirm
  `GOFLAGS` does not force `-mod=readonly` globally across vendored repos.
- [ ] Run `govulncheck ./...` from each workspace root.
- [ ] Run `go mod verify` to confirm module cache integrity.
- [ ] Review `go.mod` for unexpected `replace` directives.
- [ ] Keep Go updated to current security releases (`1.27.5` / `1.26.12`, released
  2026-12-08; minimum `1.25.10` or `1.26.3` for the CVE-2026-42501 fix).

### Per-Project (When Adding or Removing Dependencies)

- [ ] Use `go get <module>@<version>` with an explicit version.
- [ ] Run `go mod tidy` after changes.
- [ ] Run `govulncheck ./...` and `go mod verify`.
- [ ] Review `go.sum` diff for unexpected new modules.
- [ ] Commit `go.mod` and `go.sum` together.

### Weekly

- [ ] Skim the Go Vulnerability Database and OSV.dev for new Go advisories.
- [ ] Run `govulncheck ./...` against active projects.

### When a New Named Attack Drops

- [ ] Grep every `go.mod` in your workspace for the reported module paths.
- [ ] If you have hits: remove the module, run `go mod tidy`, rotate all credentials
  reachable from any machine that built or ran the affected code.
- [ ] Inspect the system for persistence mechanisms specific to the payload (backdoors,
  SSH keys, cron jobs, disk-wipe indicators).

## Common Questions

**Does Go’s lack of install scripts make it immune to supply-chain attacks?** No.
Install-script absence eliminates the worm-class attack vector, but malicious code still
executes when the consuming application is built and run, or when tests are invoked.
A typosquatted module that a developer imports and compiles into their application will
execute its payload at runtime.

**Should I vendor all dependencies?** Vendor mode provides the strongest isolation (no
network fetches at build time, all source reviewable in the repo), but `go mod verify`
does not check vendored code.
If you vendor, treat dependency updates as code reviews.
For most projects, the default proxy-plus-checksum-DB mode is sufficient.

**Is `GOPRIVATE` dangerous?** Only if misconfigured.
`GOPRIVATE` is intended for internal modules hosted on private VCS. Setting
`GOPRIVATE=*` disables the checksum database for all modules, which removes the
transparency-log protection.
Keep `GOPRIVATE` as narrow as possible: list only your organization’s internal module
path prefixes.

**Does `go mod tidy -diff` replace `go mod verify`?** No, they check different things.
`go mod verify` confirms that cached modules match `go.sum` hashes (integrity).
`go mod tidy -diff` checks whether `go.mod` and `go.sum` are complete and minimal
(consistency). Run both.

## Updating This Document

This is a living document.
The threat landscape for Go modules changes on a months-to-quarters cadence; the
hardening controls (env vars, checksum database, scanning tools) change rarely.
Maintain Part 2 (notable exploits) more aggressively than Parts 1 or 3.

Procedures, citation rules, and suggested agent prompts are in
[`self-update-instructions.md`](../self-update-instructions.md) → “Updating Research
Docs”.

* * *

## Sources

### Attack-Specific Writeups (2025-2026)

- [Socket: Malicious Package Exploits Go Module Proxy Caching for Persistence (BoltDB typosquat)](https://socket.dev/blog/malicious-package-exploits-go-module-proxy-caching-for-persistence)
- [Snyk: Do Not Pass Go, Malicious Package Alert (BoltDB)](https://snyk.io/blog/go-malicious-package-alert/)
- [The Register: Researcher Sniffs Out Three-Year Go Supply Chain Attack](https://www.theregister.com/2025/02/04/golang_supply_chain_attack/)
- [The Hacker News: Malicious Go Package Exploits Module Mirror Caching for Persistent Remote Access](https://thehackernews.com/2025/02/malicious-go-package-exploits-module.html)
- [Socket: Typosquatted Go Packages Deliver Malware Loader (hypert/layout)](https://socket.dev/blog/typosquatted-go-packages-deliver-malware-loader)
- [The Hacker News: Seven Malicious Go Packages Found Deploying Malware on Linux and macOS](https://thehackernews.com/2025/03/seven-malicious-go-packages-found.html)
- [Socket: wget to Wipeout, Malicious Go Modules Fetch Destructive Payload (disk-wiper)](https://socket.dev/blog/wget-to-wipeout-malicious-go-modules-fetch-destructive-payload)
- [BleepingComputer: Linux Wiper Malware Hidden in Malicious Go Modules on GitHub](https://www.bleepingcomputer.com/news/security/linux-wiper-malware-hidden-in-malicious-go-modules-on-github/)
- [The Hacker News: Malicious Go Modules Deliver Disk-Wiping Linux Malware](https://thehackernews.com/2025/05/malicious-go-modules-deliver-disk.html)
- [GitLab: GitLab Catches MongoDB Go Module Supply Chain Attack (qmgo)](https://about.gitlab.com/blog/gitlab-catches-mongodb-go-module-supply-chain-attack/)
- [Socket: Malicious Go Crypto Module Steals Passwords and Deploys Rekoobe Backdoor](https://socket.dev/blog/malicious-go-crypto-module-steals-passwords-and-deploys-rekoobe-backdoor)
- [The Hacker News: Malicious Go Crypto Module Steals Passwords, Deploys Rekoobe Backdoor](https://thehackernews.com/2026/02/malicious-go-crypto-module-steals.html)
- [golang/go#79070: CVE-2026-42501, malicious module proxy can bypass checksum database](https://github.com/golang/go/issues/79070)
- [Socket: Popular Go Decimal Library Typosquat with DNS Backdoor (`shopsprint/decimal`, May 2026)](https://socket.dev/blog/popular-go-decimal-library-typosquat-dns-backdoor)
- [OSV MAL-2026-3620: BufferZoneCorp malicious Go module cluster (May 2026)](https://osv.dev/vulnerability/MAL-2026-3620)
- [Socket: PolinRider North Korea-Linked Supply Chain Campaign Expands (Nov 2026)](https://socket.dev/blog/polinrider-north-korea-linked-supply-chain-campaign-expands)

### Design and Tooling References

- [Go Release History (1.27.5 / 1.26.12, Dec 2026)](https://go.dev/doc/devel/release)

- [Go Blog: How Go Mitigates Supply Chain Attacks (Filippo Valsorda, 2022)](https://go.dev/blog/supply-chain)

- [Google Security Blog: Supply Chain Security for Go, Part 1 (2023)](https://security.googleblog.com/2023/04/supply-chain-security-for-go-part-1.html)

- [Go Vulnerability Management](https://go.dev/doc/security/vuln/)

- [govulncheck Tutorial](https://go.dev/doc/tutorial/govulncheck)

- [Go Modules Reference](https://go.dev/ref/mod)

- [Proposal: Secure the Public Go Module Ecosystem (sum.golang.org design)](https://go.googlesource.com/proposal/+/master/design/25530-sumdb.md)

- [OSV.dev, Open Source Vulnerabilities Database](https://osv.dev/)

- [OSV-Scanner on GitHub](https://github.com/google/osv-scanner)

- [deps.dev API](https://deps.dev/)

- [Sonatype 2026 State of the Software Supply Chain](https://www.sonatype.com/state-of-the-software-supply-chain/introduction)

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
