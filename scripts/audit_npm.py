#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
#
# audit_npm.py
#
# Audit installed npm packages against the OSV vulnerability database.
#
# Default target is the global node_modules ($(npm root -g)). The primary use
# case: after `npm install -g <pkg>`, verify nothing in the transitive
# dependency tree matches a known malicious-version advisory.
#
# This script is deliberately written in Python (stdlib only) rather than
# Node.js so the audit tool does not ride on the same supply chain it audits.
#
# Run with one of:
#     uv run scripts/audit_npm.py [args...]     # preferred: hermetic Python
#     python3 scripts/audit_npm.py [args...]    # fallback: system Python
#
# Zero third-party dependencies. PEP 723 inline metadata above declares this
# explicitly; uv enforces it.
#
# Documentation: ./README.md
# Upstream API:  https://google.github.io/osv.dev/api/
#
# Exit codes:
#     0  no OSV-matched vulnerabilities found
#     1  one or more ordinary CVE advisories found (no MAL-* IDs or aliases)
#     2  error (network failure, invalid arguments, missing target)
#     3  one or more malicious-package advisories found (MAL-* ID or alias)
#
# Exit 3 is reserved for the strictest signal: OSV's dedicated malicious-package
# corpus matched something installed. CI jobs should typically fail-loud on 3 and
# may want to treat 1 differently from 3 in alerting.

from __future__ import annotations

import argparse
import http.client
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns"
BATCH_SIZE = 1000  # OSV /querybatch supports large batches; 1000 is conservative
FETCH_TIMEOUT_SECONDS = 30
HTTP_RETRY_ATTEMPTS = 4         # initial try plus 3 retries
HTTP_RETRY_INITIAL_DELAY = 1.0  # seconds; doubles per retry (1s, 2s, 4s)
RETRYABLE_HTTP_STATUSES = frozenset({408, 429, 500, 502, 503, 504})
TRANSIENT_HTTP_ERRORS = (
    urllib.error.URLError,
    OSError,
    http.client.HTTPException,
    json.JSONDecodeError,
    UnicodeDecodeError,
)


class OsvResponseError(Exception):
    """Raised when an OSV API response violates expected schema or cardinality."""


# ---------------------------------------------------------------------------
# Data shapes
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Package:
    """A single installed package@version pair."""
    name: str
    version: str
    path: str | None = None  # filesystem path; None for --packages input


@dataclass
class Hit:
    """A scanned package whose version matches one or more OSV advisories."""
    name: str
    version: str
    vulns: list[dict[str, Any]] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Package discovery
# ---------------------------------------------------------------------------

def resolve_global_node_modules() -> Path:
    """Return the path reported by `npm root -g`."""
    result = subprocess.run(
        ["npm", "root", "-g"],
        capture_output=True,
        text=True,
        check=True,
    )
    raw_out = result.stdout.strip()
    if not raw_out:
        raise ValueError("`npm root -g` returned an empty path")
    return Path(raw_out)


def _safe_is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError as err:
        print(f"Warning: skipping inaccessible path {path}: {err}", file=sys.stderr)
        return False


def _safe_is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError as err:
        print(f"Warning: skipping inaccessible path {path}: {err}", file=sys.stderr)
        return False


def walk_node_modules(root: Path) -> list[Package]:
    """
    Walk a node_modules tree and collect (name, version) from every
    package.json. Handles scoped packages, nested node_modules, unhoisted
    pnpm virtual store entries (node_modules/.pnpm/<entry>/node_modules/),
    and circular symlinks. Malformed package.json files are silently skipped.
    """
    found: list[Package] = []
    visited: set[tuple[int, int]] = set()
    stack: list[Path] = [root]

    def mark_visited(path: Path) -> bool:
        try:
            st = os.stat(path)
        except OSError as err:
            print(f"Warning: skipping inaccessible path {path}: {err}", file=sys.stderr)
            return False
        key = (st.st_dev, st.st_ino)
        if key in visited:
            return False
        visited.add(key)
        return True

    if not mark_visited(root):
        return found

    while stack:
        directory = stack.pop()
        try:
            entries = sorted(directory.iterdir())
        except OSError as err:
            print(f"Warning: skipping inaccessible directory {directory}: {err}", file=sys.stderr)
            continue
        for entry in entries:
            if not _safe_is_dir(entry):
                continue
            # pnpm virtual store: recurse into .pnpm/<entry>/node_modules/
            # (and .pnpm/node_modules/ if present) so unhoisted transitive
            # dependencies are scanned.
            if entry.name == ".pnpm":
                if not mark_visited(entry):
                    continue
                try:
                    pnpm_entries = sorted(entry.iterdir())
                except OSError as err:
                    print(
                        f"Warning: skipping inaccessible directory {entry}: {err}",
                        file=sys.stderr,
                    )
                    continue
                for pnpm_entry in pnpm_entries:
                    if not _safe_is_dir(pnpm_entry):
                        continue
                    if pnpm_entry.name == "node_modules":
                        if mark_visited(pnpm_entry):
                            stack.append(pnpm_entry)
                        continue
                    pnpm_nm = pnpm_entry / "node_modules"
                    if _safe_is_dir(pnpm_nm) and mark_visited(pnpm_nm):
                        stack.append(pnpm_nm)
                continue
            # Scoped namespace directory: recurse one level to find packages.
            if entry.name.startswith("@"):
                if mark_visited(entry):
                    stack.append(entry)
                continue
            if not mark_visited(entry):
                continue
            pkg_json = entry / "package.json"
            if _safe_is_file(pkg_json):
                pkg = read_package_json(pkg_json)
                if pkg is not None:
                    found.append(Package(pkg["name"], pkg["version"], str(entry)))
            nested = entry / "node_modules"
            if _safe_is_dir(nested) and mark_visited(nested):
                stack.append(nested)
    return found


def read_package_json(path: Path) -> dict[str, str] | None:
    """Return {name, version} if both fields are non-empty strings, else None."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    name = data.get("name")
    version = data.get("version")
    if isinstance(name, str) and isinstance(version, str) and name and version:
        return {"name": name, "version": version}
    return None


def parse_package_specs(specs: list[str]) -> list[Package]:
    """
    Parse "pkg@ver" or "@scope/pkg@ver" strings into Package objects. The
    separator is the LAST '@' so scoped names parse correctly.
    """
    out: list[Package] = []
    for spec in specs:
        at = spec.rfind("@")
        if at <= 0 or at == len(spec) - 1:
            raise ValueError(f"Invalid package spec (expected pkg@ver): {spec}")
        name = spec[:at]
        version = spec[at + 1:]
        if not name.strip() or not version.strip():
            raise ValueError(f"Invalid package spec (expected pkg@ver): {spec}")
        out.append(Package(name, version))
    return out


def dedupe_packages(packages: list[Package]) -> list[Package]:
    """Drop duplicate (name, version) pairs while preserving order."""
    seen: set[tuple[str, str]] = set()
    out: list[Package] = []
    for p in packages:
        key = (p.name, p.version)
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


# ---------------------------------------------------------------------------
# OSV queries
# ---------------------------------------------------------------------------

def _request_with_retry(request: urllib.request.Request) -> dict[str, Any]:
    """
    Issue an HTTP request with bounded exponential backoff on transient failures.
    Retries on 408/429/5xx HTTP statuses and on URLError, TimeoutError,
    HTTPException, or truncated JSON responses. Other 4xx are returned
    immediately by raising.
    """
    delay = HTTP_RETRY_INITIAL_DELAY
    last_err: Exception | None = None
    for attempt in range(HTTP_RETRY_ATTEMPTS):
        try:
            with urllib.request.urlopen(request, timeout=FETCH_TIMEOUT_SECONDS) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            last_err = err
            if err.code not in RETRYABLE_HTTP_STATUSES:
                raise
        except TRANSIENT_HTTP_ERRORS as err:
            last_err = err
        if attempt < HTTP_RETRY_ATTEMPTS - 1:
            time.sleep(delay)
            delay *= 2
    assert last_err is not None
    raise last_err


def http_post_json(url: str, body: dict[str, Any]) -> dict[str, Any]:
    """POST a JSON body and return the parsed JSON response. Retries on transient errors."""
    payload = json.dumps(body).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=payload,
        headers={"content-type": "application/json"},
        method="POST",
    )
    return _request_with_retry(request)


def http_get_json(url: str) -> dict[str, Any]:
    """GET a JSON resource and return the parsed JSON response. Retries on transient errors."""
    request = urllib.request.Request(url, method="GET")
    return _request_with_retry(request)


def batch_query_osv(packages: list[Package]) -> list[list[str]]:
    """
    Submit packages to OSV /v1/querybatch in chunks of BATCH_SIZE. Returns a
    list aligned to the input order; each element is the list of OSV
    vulnerability IDs for that package (empty list if no matches).
    """
    ids_by_query: list[list[str]] = []
    for start in range(0, len(packages), BATCH_SIZE):
        chunk = packages[start:start + BATCH_SIZE]
        body = {
            "queries": [
                {
                    "package": {"name": p.name, "ecosystem": "npm"},
                    "version": p.version,
                }
                for p in chunk
            ]
        }
        data = http_post_json(OSV_BATCH_URL, body)
        if not isinstance(data, dict):
            raise OsvResponseError("OSV /querybatch response is not a JSON object")
        if data.get("next_page_token"):
            raise OsvResponseError(
                "OSV /querybatch returned an unsupported top-level next_page_token"
            )
        results = data.get("results")
        if not isinstance(results, list):
            raise OsvResponseError("OSV /querybatch response missing 'results' list")
        if len(results) != len(chunk):
            raise OsvResponseError(
                f"OSV /querybatch returned {len(results)} result(s) for {len(chunk)} query(ies)"
            )
        for idx, result in enumerate(results):
            if not isinstance(result, dict):
                raise OsvResponseError(
                    f"OSV /querybatch result[{idx}] is not a JSON object"
                )
            if result.get("next_page_token"):
                raise OsvResponseError(
                    f"OSV /querybatch result[{idx}] returned unsupported next_page_token"
                )
            vulns = result.get("vulns")
            if vulns is None:
                ids_by_query.append([])
                continue
            if not isinstance(vulns, list):
                raise OsvResponseError(
                    f"OSV /querybatch result[{idx}].vulns is not a list"
                )
            entry_ids: list[str] = []
            for v in vulns:
                if not isinstance(v, dict) or not isinstance(v.get("id"), str) or not v["id"]:
                    raise OsvResponseError(
                        f"OSV /querybatch result[{idx}] contains malformed vuln entry"
                    )
                entry_ids.append(v["id"])
            ids_by_query.append(entry_ids)
    return ids_by_query


def fetch_vuln_details(ids: list[str]) -> dict[str, dict[str, Any]]:
    """Fetch full advisory data for each OSV ID. Failures recorded inline."""
    details: dict[str, dict[str, Any]] = {}
    for vid in ids:
        try:
            detail = http_get_json(f"{OSV_VULN_URL}/{vid}")
            if not isinstance(detail, dict):
                details[vid] = {
                    "id": vid,
                    "error": "OSV /vulns response is not a JSON object",
                }
            else:
                details[vid] = detail
        except TRANSIENT_HTTP_ERRORS as err:
            details[vid] = {"id": vid, "error": str(err)}
    return details


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def is_malicious(vuln: dict[str, Any]) -> bool:
    """
    Return True only for advisories from OSV's dedicated malicious-package
    corpus: primary IDs prefixed `MAL-`, or advisories (such as `GHSA-*`)
    carrying a `MAL-*` entry in `aliases`.

    Pitfall: do not broaden this to a summary-text check ('malicious' substring
    or similar). CVE summaries legitimately describe malicious actors as part
    of the threat model (e.g. "denial of service via a malicious FTP server"
    or "Malicious WebSocket length overflow"), and matching on those produces
    high-confidence-looking false positives.
    """
    vid = vuln.get("id")
    if isinstance(vid, str) and vid.startswith("MAL-"):
        return True
    aliases = vuln.get("aliases")
    if isinstance(aliases, list):
        return any(isinstance(a, str) and a.startswith("MAL-") for a in aliases)
    return False


def advisory_affects_version(vuln: dict[str, Any], name: str, version: str) -> bool:
    """
    Verify that an OSV advisory actually applies to (name, version).

    Why this exists: OSV's /v1/querybatch endpoint can over-match when an
    advisory has both an explicit `versions` list and a permissive `ranges`
    SEMVER (e.g. {events: [{introduced: 0}]} with no `fixed` event). The
    `versions` list, when non-empty on an `affected` entry, is the canonical
    narrow set of affected versions for that entry.

    Evaluated per `affected` entry for (name, "npm"):
      - If no matching `affected` entry exists, trust OSV's batch match.
      - An entry with a non-empty `versions` list matches iff `version` is in it.
      - An entry with no `versions` list (or an empty `"versions": []`) is
        range-based, so trust OSV's batch match rather than suppressing it.

    Returns False only when every matching `affected` entry has a non-empty
    explicit `versions` list and none contains `version`.
    """
    affected_list = vuln.get("affected") or []
    if not isinstance(affected_list, list):
        return True
    matching_entries = [
        affected
        for affected in affected_list
        if isinstance(affected, dict)
        and (affected.get("package") or {}).get("name") == name
        and (affected.get("package") or {}).get("ecosystem") == "npm"
    ]
    if not matching_entries:
        return True
    for affected in matching_entries:
        versions = affected.get("versions")
        if isinstance(versions, list) and len(versions) > 0:
            if version in versions:
                return True
        else:
            return True
    return False


def severity_of(vuln: dict[str, Any]) -> str:
    severity = vuln.get("severity") or []
    if severity and isinstance(severity, list) and severity[0].get("score"):
        return severity[0]["score"]
    return (vuln.get("database_specific") or {}).get("severity") or "unspecified"


def format_text_report(hits: list[Hit], scanned: int, target: str) -> str:
    lines: list[str] = []
    lines.append(f"Scanned {scanned} unique package@version pair(s) from {target}.")
    lines.append("")
    if not hits:
        lines.append("OK: no OSV-known vulnerabilities found.")
        return "\n".join(lines)

    malicious_count = sum(1 for h in hits if any(is_malicious(v) for v in h.vulns))
    if malicious_count:
        lines.append(
            f"ALERT: {malicious_count} package(s) match malicious-package advisories."
        )
    lines.append(f"Found {len(hits)} package version(s) with OSV-known issues:")
    lines.append("")
    for hit in hits:
        marker = "MALICIOUS" if any(is_malicious(v) for v in hit.vulns) else "advisory"
        lines.append(f"[{marker}] {hit.name}@{hit.version}")
        for v in hit.vulns:
            if "error" in v:
                lines.append(
                    f"    - {v.get('id')}: (detail fetch failed: {v['error']}; "
                    "aliases/MAL-* status unverified)"
                )
                continue
            lines.append(f"    - {v.get('id')}: {v.get('summary') or '(no summary)'}")
            lines.append(f"      severity: {severity_of(v)}")
            refs = v.get("references") or []
            if refs and isinstance(refs[0], dict) and refs[0].get("url"):
                lines.append(f"      ref: {refs[0]['url']}")
        lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="audit_npm.py",
        description=(
            "Audit installed npm packages against the OSV vulnerability database. "
            "Default target is the global node_modules ($(npm root -g))."
        ),
        epilog=(
            "Examples:\n"
            "  uv run scripts/audit_npm.py\n"
            "  uv run scripts/audit_npm.py --node-modules ./node_modules\n"
            "  uv run scripts/audit_npm.py --packages chalk@5.6.1 debug@4.4.2\n"
            "  uv run scripts/audit_npm.py --json > audit.json\n\n"
            "Exit codes: 0 clean, 1 CVE hits, 2 error, 3 malicious-package hits."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    target = parser.add_mutually_exclusive_group()
    target.add_argument(
        "--global",
        dest="use_global",
        action="store_true",
        help="Scan the global node_modules ($(npm root -g)). This is the default.",
    )
    target.add_argument(
        "--node-modules",
        metavar="PATH",
        help="Scan a specific node_modules directory.",
    )
    target.add_argument(
        "--packages",
        nargs="+",
        metavar="PKG@VER",
        help="Check specific package@version pairs (no directory scan).",
    )
    parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Emit machine-readable JSON instead of text.",
    )
    return parser


def main(argv: list[str]) -> int:
    args = build_arg_parser().parse_args(argv)

    # Build the package list and a human-readable description of the source.
    try:
        if args.packages:
            packages = parse_package_specs(args.packages)
            target_description = f"--packages ({len(packages)} input)"
        else:
            root = (
                Path(args.node_modules).resolve()
                if args.node_modules
                else resolve_global_node_modules()
            )
            if not _safe_is_dir(root):
                print(f"node_modules not found: {root}", file=sys.stderr)
                return 2
            packages = walk_node_modules(root)
            target_description = str(root)
    except (ValueError, subprocess.CalledProcessError, FileNotFoundError, OSError) as err:
        print(f"Input error: {err}", file=sys.stderr)
        return 2

    packages = dedupe_packages(packages)

    if not args.as_json:
        print(
            f"Scanning {len(packages)} unique package(s) against OSV...",
            file=sys.stderr,
        )

    try:
        ids_by_query = batch_query_osv(packages)
    except (*TRANSIENT_HTTP_ERRORS, OsvResponseError) as err:
        print(f"OSV /querybatch failed: {err}", file=sys.stderr)
        return 2

    all_ids: list[str] = []
    seen_ids: set[str] = set()
    for ids in ids_by_query:
        for vid in ids:
            if vid not in seen_ids:
                seen_ids.add(vid)
                all_ids.append(vid)

    details: dict[str, dict[str, Any]] = {}
    if all_ids:
        if not args.as_json:
            print(
                f"Fetching details for {len(all_ids)} OSV advisorie(s)...",
                file=sys.stderr,
            )
        details = fetch_vuln_details(all_ids)
        failed_details = [vid for vid, d in details.items() if "error" in d]
        if failed_details:
            print(
                f"WARNING: failed to fetch full OSV details for {len(failed_details)} "
                f"advisory(ies) ({', '.join(failed_details)}); MAL-* alias classification "
                "may be incomplete.",
                file=sys.stderr,
            )

    hits: list[Hit] = []
    for pkg, ids in zip(packages, ids_by_query, strict=True):
        if not ids:
            continue
        kept_vulns: list[dict[str, Any]] = []
        for vid in ids:
            vuln = details.get(vid, {"id": vid})
            # If detail fetch failed, keep the bare ID rather than silently
            # dropping. Otherwise, only keep matches that genuinely apply to
            # the installed version (filters out OSV advisories with overly
            # broad SEMVER ranges that contradict their own `versions` list).
            if "error" in vuln or advisory_affects_version(vuln, pkg.name, pkg.version):
                kept_vulns.append(vuln)
        if kept_vulns:
            hits.append(Hit(name=pkg.name, version=pkg.version, vulns=kept_vulns))

    if args.as_json:
        json.dump(
            {
                "scanned": len(packages),
                "target": target_description,
                "hits": [
                    {"name": h.name, "version": h.version, "vulns": h.vulns}
                    for h in hits
                ],
            },
            sys.stdout,
            indent=2,
        )
        sys.stdout.write("\n")
    else:
        print(format_text_report(hits, len(packages), target_description))

    if not hits:
        return 0
    has_malicious = any(any(is_malicious(v) for v in h.vulns) for h in hits)
    return 3 if has_malicious else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
