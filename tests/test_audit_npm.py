#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
#
# test_audit_npm.py
#
# Behavioural tests for scripts/audit_npm.py using synthetic node_modules trees
# and mocked OSV HTTP responses (zero live network calls).
#
# Covers:
#   - parse_package_specs (unscoped, scoped, empty/missing version rejected)
#   - walk_node_modules (normal, scoped, nested, unhoisted .pnpm virtual store,
#     circular symlink loop protection, malformed package.json skipped)
#   - is_malicious (direct MAL-*, GHSA-* with MAL-* alias, non-malicious CVE
#     containing the word "malicious" in summary)
#   - advisory_affects_version (explicit versions list, empty versions list
#     does not suppress range match, per-affected-entry evaluation)
#   - Retry and error handling for TimeoutError, http.client.HTTPException,
#     retryable 5xx, non-retryable 4xx, and clean exit 2 without tracebacks
#   - CLI prog/help text references audit_npm.py (not audit-npm.py)
#
# Run with:
#     python3 tests/test_audit_npm.py
#
# Exit codes: 0 all tests passed, 1 one or more failures.

from __future__ import annotations

import contextlib
import http.client
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import urllib.error
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "audit_npm.py"

FAILURES: list[str] = []


def load_module():
    spec = importlib.util.spec_from_file_location("audit_npm", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["audit_npm"] = mod
    spec.loader.exec_module(mod)
    return mod


def check(name: str, condition: bool, detail: str = "") -> None:
    if condition:
        print(f"  ok: {name}")
    else:
        FAILURES.append(name)
        print(f"  FAIL: {name}" + (f" ({detail})" if detail else ""))


class FakeHTTPResponse:
    def __init__(self, payload: dict) -> None:
        self._data = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._data

    def __enter__(self) -> FakeHTTPResponse:
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        return False


def write_pkg(directory: Path, name: str, version: str) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "package.json").write_text(
        json.dumps({"name": name, "version": version}),
        encoding="utf-8",
    )


def test_parse_package_specs(mod) -> None:
    parsed = mod.parse_package_specs(["chalk@5.6.1", "@scope/pkg@1.2.3-beta.1"])
    check(
        "parse_package_specs parses unscoped and scoped specs",
        [(p.name, p.version) for p in parsed]
        == [("chalk", "5.6.1"), ("@scope/pkg", "1.2.3-beta.1")],
        str(parsed),
    )

    for bad in ("chalk", "@scope/pkg", "foo@", "@scope/pkg@", "@1.0.0", "", "foo@   "):
        raised = False
        try:
            mod.parse_package_specs([bad])
        except ValueError:
            raised = True
        check(f"parse_package_specs rejects {bad!r}", raised)


def test_walk_node_modules(mod, base: Path) -> None:
    nm = base / "node_modules"
    write_pkg(nm / "chalk", "chalk", "5.6.1")
    write_pkg(nm / "@scope" / "lib", "@scope/lib", "2.0.0")
    write_pkg(nm / "chalk" / "node_modules" / "nested-dep", "nested-dep", "0.9.0")

    # Malformed package.json should be skipped cleanly.
    (nm / "broken").mkdir(parents=True)
    (nm / "broken" / "package.json").write_text("{not valid json", encoding="utf-8")

    # Non-dict JSON root ([]) and invalid UTF-8 package.json should be skipped cleanly.
    (nm / "array-pkg").mkdir(parents=True)
    (nm / "array-pkg" / "package.json").write_text("[]\n", encoding="utf-8")
    (nm / "binary-pkg").mkdir(parents=True)
    (nm / "binary-pkg" / "package.json").write_bytes(b"\xff\xfe\x80\x81not-utf8")

    # Unhoisted pnpm virtual store packages (unscoped and scoped).
    write_pkg(
        nm / ".pnpm" / "hidden-dep@3.1.4" / "node_modules" / "hidden-dep",
        "hidden-dep",
        "3.1.4",
    )
    write_pkg(
        nm / ".pnpm" / "@acme+inner@4.0.0" / "node_modules" / "@acme" / "inner",
        "@acme/inner",
        "4.0.0",
    )
    # Hoisted virtual store .pnpm/node_modules/ entry.
    write_pkg(
        nm / ".pnpm" / "node_modules" / "hoisted-pnpm-dep",
        "hoisted-pnpm-dep",
        "1.0.0",
    )

    # Circular symlinks that would loop forever without (st_dev, st_ino) tracking.
    loop_a = nm / "loop-a"
    write_pkg(loop_a, "loop-a", "1.0.0")
    (loop_a / "node_modules").mkdir(parents=True)
    os.symlink(loop_a, loop_a / "node_modules" / "self-cycle")
    os.symlink(nm, loop_a / "node_modules" / "root-cycle")

    pkgs = mod.walk_node_modules(nm)
    pairs = {(p.name, p.version) for p in pkgs}
    expected = {
        ("chalk", "5.6.1"),
        ("@scope/lib", "2.0.0"),
        ("nested-dep", "0.9.0"),
        ("hidden-dep", "3.1.4"),
        ("@acme/inner", "4.0.0"),
        ("hoisted-pnpm-dep", "1.0.0"),
        ("loop-a", "1.0.0"),
    }
    check(
        "walk_node_modules discovers normal, scoped, nested, .pnpm, and survives circular symlinks",
        pairs == expected,
        f"got={sorted(pairs)} expected={sorted(expected)}",
    )


def test_is_malicious(mod) -> None:
    check("is_malicious True for direct MAL-* ID", mod.is_malicious({"id": "MAL-2025-46969"}))
    check(
        "is_malicious True for GHSA-* with MAL-* alias",
        mod.is_malicious(
            {
                "id": "GHSA-aaaa-bbbb-cccc",
                "aliases": ["CVE-2026-99999", "MAL-2026-12345"],
                "summary": "Compromised release",
            }
        ),
    )
    check(
        "is_malicious False for ordinary CVE with 'malicious' in summary",
        not mod.is_malicious(
            {
                "id": "GHSA-1111-2222-3333",
                "aliases": ["CVE-2025-0001"],
                "summary": "Denial of service via a malicious FTP server",
            }
        ),
    )
    check(
        "is_malicious handles aliases=None safely",
        not mod.is_malicious({"id": "GHSA-0000-0000-0000", "aliases": None}),
    )


def test_advisory_affects_version(mod) -> None:
    explicit_vuln = {
        "id": "MAL-1",
        "affected": [
            {
                "package": {"name": "chalk", "ecosystem": "npm"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}],
                "versions": ["5.6.1"],
            }
        ],
    }
    check(
        "advisory_affects_version matches version in explicit versions list",
        mod.advisory_affects_version(explicit_vuln, "chalk", "5.6.1"),
    )
    check(
        "advisory_affects_version rejects version absent from explicit versions list",
        not mod.advisory_affects_version(explicit_vuln, "chalk", "5.6.0"),
    )

    empty_versions_vuln = {
        "id": "GHSA-empty",
        "affected": [
            {
                "package": {"name": "foo", "ecosystem": "npm"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.5.0"}]}],
                "versions": [],
            }
        ],
    }
    check(
        "advisory_affects_version: empty versions=[] does NOT suppress range match",
        mod.advisory_affects_version(empty_versions_vuln, "foo", "1.2.0"),
    )

    mixed_entries_vuln = {
        "id": "GHSA-mixed",
        "affected": [
            {
                "package": {"name": "bar", "ecosystem": "npm"},
                "versions": ["1.0.0"],
            },
            {
                "package": {"name": "bar", "ecosystem": "npm"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "2.0.0"}, {"fixed": "2.3.0"}]}],
            },
        ],
    }
    check(
        "advisory_affects_version: versions list on entry 1 does not suppress range-only entry 2",
        mod.advisory_affects_version(mixed_entries_vuln, "bar", "2.1.0"),
    )

    two_explicit_vuln = {
        "id": "GHSA-two",
        "affected": [
            {"package": {"name": "baz", "ecosystem": "npm"}, "versions": ["1.0.0"]},
            {"package": {"name": "baz", "ecosystem": "npm"}, "versions": ["2.0.0"]},
        ],
    }
    check(
        "advisory_affects_version: matches second explicit entry",
        mod.advisory_affects_version(two_explicit_vuln, "baz", "2.0.0"),
    )
    check(
        "advisory_affects_version: rejects version absent from all explicit entries",
        not mod.advisory_affects_version(two_explicit_vuln, "baz", "3.0.0"),
    )
    check(
        "advisory_affects_version: handles affected=None without crashing",
        mod.advisory_affects_version({"id": "GHSA-null", "affected": None}, "baz", "1.0.0"),
    )


def test_retry_and_error_handling(mod) -> None:
    # Transient TimeoutError followed by HTTPException followed by success.
    attempts = {"n": 0}

    def flaky_urlopen(request, timeout=None):
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise TimeoutError("timed out")
        if attempts["n"] == 2:
            raise http.client.RemoteDisconnected("remote closed")
        return FakeHTTPResponse({"ok": True})

    with mock.patch.object(mod.urllib.request, "urlopen", side_effect=flaky_urlopen), \
         mock.patch.object(mod.time, "sleep") as sleep_mock:
        res = mod.http_get_json("https://api.osv.dev/v1/vulns/TEST")
    check(
        "retry recovers after TimeoutError and HTTPException",
        res == {"ok": True} and attempts["n"] == 3 and sleep_mock.call_count == 2,
        f"res={res} attempts={attempts['n']} sleeps={sleep_mock.call_count}",
    )

    # Non-retryable HTTP 400 raises immediately without sleeping.
    bad_req = urllib.error.HTTPError(
        "https://api.osv.dev/v1/querybatch", 400, "Bad Request", {}, None
    )
    with mock.patch.object(mod.urllib.request, "urlopen", side_effect=bad_req) as open_mock, \
         mock.patch.object(mod.time, "sleep") as sleep_mock:
        raised_400 = False
        try:
            mod.http_get_json("https://api.osv.dev/v1/vulns/BAD")
        except urllib.error.HTTPError as err:
            raised_400 = err.code == 400
    check(
        "non-retryable HTTP 400 fails immediately without retries",
        raised_400 and open_mock.call_count == 1 and sleep_mock.call_count == 0,
        f"calls={open_mock.call_count} sleeps={sleep_mock.call_count}",
    )

    # Exhausted TimeoutError / HTTPException / ConnectionResetError / UnicodeDecodeError exits 2 cleanly from main().
    for exc_name, exc in (
        ("TimeoutError", TimeoutError("read timed out")),
        ("HTTPException", http.client.BadStatusLine("bad line")),
        ("ConnectionResetError", ConnectionResetError("connection reset by peer")),
        ("UnicodeDecodeError", UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid byte")),
    ):
        stderr = io.StringIO()
        stdout = io.StringIO()
        with mock.patch.object(mod.urllib.request, "urlopen", side_effect=exc) as open_mock, \
             mock.patch.object(mod.time, "sleep") as sleep_mock, \
             contextlib.redirect_stdout(stdout), \
             contextlib.redirect_stderr(stderr):
            code = mod.main(["--packages", "chalk@5.6.1"])
        check(
            f"main() retries and exits 2 cleanly on exhausted {exc_name}",
            code == 2
            and "OSV /querybatch failed:" in stderr.getvalue()
            and open_mock.call_count == mod.HTTP_RETRY_ATTEMPTS
            and sleep_mock.call_count == mod.HTTP_RETRY_ATTEMPTS - 1,
            f"code={code} calls={open_mock.call_count} sleeps={sleep_mock.call_count} stderr={stderr.getvalue()!r}",
        )

    # Malformed / truncated / paginated OSV /querybatch responses must exit 2 (never false-clean 0).
    for case_name, bad_payload in (
        ("missing results ({})", {}),
        ("short results list", {"results": [{}]}),
        ("non-dict result entry", {"results": ["bad", {}]}),
        ("unsupported next_page_token", {"results": [{"vulns": [], "next_page_token": "tok"}, {}]}),
    ):
        stderr = io.StringIO()
        stdout = io.StringIO()
        with mock.patch.object(
            mod.urllib.request,
            "urlopen",
            return_value=FakeHTTPResponse(bad_payload),
        ), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = mod.main(["--packages", "chalk@5.6.1", "debug@4.4.2"])
        check(
            f"main() exits 2 on malformed /querybatch response: {case_name}",
            code == 2 and "OSV /querybatch failed:" in stderr.getvalue(),
            f"code={code} stderr={stderr.getvalue()!r}",
        )

    # Empty `npm root -g` stdout must exit 2 instead of scanning '.'.
    empty_proc = subprocess.CompletedProcess(["npm", "root", "-g"], 0, stdout="   \n", stderr="")
    stderr = io.StringIO()
    with mock.patch.object(mod.subprocess, "run", return_value=empty_proc), \
         contextlib.redirect_stderr(stderr):
        code_empty = mod.main([])
    check(
        "main() exits 2 when `npm root -g` returns empty stdout",
        code_empty == 2 and "empty path" in stderr.getvalue(),
        f"code={code_empty} stderr={stderr.getvalue()!r}",
    )

    # Failed vuln detail fetch surfaces error in text report and warns on stderr.
    def fail_detail_urlopen(request, timeout=None):
        if request.full_url == mod.OSV_BATCH_URL:
            return FakeHTTPResponse({"results": [{"vulns": [{"id": "GHSA-fail-0001-0001"}]}]})
        raise ConnectionResetError("reset during detail fetch")

    stdout = io.StringIO()
    stderr = io.StringIO()
    with mock.patch.object(mod.urllib.request, "urlopen", side_effect=fail_detail_urlopen), \
         mock.patch.object(mod.time, "sleep"), \
         contextlib.redirect_stdout(stdout), \
         contextlib.redirect_stderr(stderr):
        code_fd = mod.main(["--packages", "chalk@5.6.1"])
    check(
        "failed detail fetch surfaces error in text report and warns on stderr",
        code_fd == 1
        and "detail fetch failed:" in stdout.getvalue()
        and "WARNING: failed to fetch full OSV details" in stderr.getvalue(),
        f"code={code_fd} stdout={stdout.getvalue()!r} stderr={stderr.getvalue()!r}",
    )


def test_cli_and_end_to_end(mod, base: Path) -> None:
    help_text = mod.build_arg_parser().format_help()
    check(
        "CLI help uses audit_npm.py (not audit-npm.py)",
        "audit_npm.py" in help_text and "audit-npm.py" not in help_text,
        help_text,
    )

    # Invalid empty version exits 2 cleanly.
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        code_bad = mod.main(["--packages", "foo@"])
    check("main() exits 2 on empty version spec foo@", code_bad == 2, f"code={code_bad}")

    # End-to-end: GHSA advisory with MAL-* alias in unhoisted .pnpm dir exits 3.
    nm = base / "e2e-pnpm" / "node_modules"
    write_pkg(nm / ".pnpm" / "evil@1.0.0" / "node_modules" / "evil", "evil", "1.0.0")
    write_pkg(nm / "safe", "safe", "2.0.0")

    def mock_urlopen(request, timeout=None):
        if request.full_url == mod.OSV_BATCH_URL:
            body = json.loads(request.data.decode("utf-8"))
            results = []
            for q in body["queries"]:
                if q["package"]["name"] == "evil":
                    results.append({"vulns": [{"id": "GHSA-evil-0001-0001"}]})
                else:
                    results.append({})
            return FakeHTTPResponse({"results": results})
        if request.full_url.endswith("/GHSA-evil-0001-0001"):
            return FakeHTTPResponse(
                {
                    "id": "GHSA-evil-0001-0001",
                    "aliases": ["MAL-2026-99999"],
                    "summary": "Trojanized npm release",
                    "affected": [
                        {
                            "package": {"name": "evil", "ecosystem": "npm"},
                            "versions": ["1.0.0"],
                        }
                    ],
                }
            )
        raise AssertionError(f"Unexpected URL: {request.full_url}")

    stdout = io.StringIO()
    stderr = io.StringIO()
    with mock.patch.object(mod.urllib.request, "urlopen", side_effect=mock_urlopen), \
         contextlib.redirect_stdout(stdout), \
         contextlib.redirect_stderr(stderr):
        code_mal = mod.main(["--node-modules", str(nm), "--json"])
    payload = json.loads(stdout.getvalue())
    check(
        "main() exits 3 for GHSA advisory with MAL-* alias in .pnpm",
        code_mal == 3 and len(payload["hits"]) == 1 and payload["hits"][0]["name"] == "evil",
        f"code={code_mal} payload={payload}",
    )


def main() -> int:
    mod = load_module()
    with tempfile.TemporaryDirectory(prefix="audit-npm-test-") as tmp:
        base = Path(tmp)
        test_parse_package_specs(mod)
        test_walk_node_modules(mod, base)
        test_is_malicious(mod)
        test_advisory_affects_version(mod)
        test_retry_and_error_handling(mod)
        test_cli_and_end_to_end(mod, base)

    if FAILURES:
        print(f"\ntest_audit_npm.py: FAIL ({len(FAILURES)} failing)", file=sys.stderr)
        return 1
    print("\ntest_audit_npm.py: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
