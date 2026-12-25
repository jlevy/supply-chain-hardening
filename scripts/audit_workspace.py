#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
#
# audit_workspace.py
#
# Audit a repository and the local host for *open-time* and *load-time*
# supply-chain persistence: payloads that execute when a developer or AI agent
# opens a workspace, or on every Python interpreter start, rather than at
# package-install time.
#
# The install-side controls documented elsewhere in this repo (release-age
# cool-off, ignore-scripts, --only-binary, frozen lockfiles) do not apply to
# these vectors, because the payload arrives in a git repository or inside an
# already-installed wheel rather than as a fresh registry publish.
#
# Four independent checks:
#
#     autostart  Editor and agent configs that execute a command on open
#                (.vscode/tasks.json runOn:folderOpen, .vscode/settings.json,
#                .claude/settings*.json, .codex/hooks.json, .agents/hooks.json,
#                .gemini/settings.json, .devcontainer lifecycle commands,
#                .mcp.json / .cursor/mcp.json / .vscode/mcp.json)
#     unicode    Invisible, bidirectional, Tag, and Variation Selector Unicode in
#                agent instruction files (CLAUDE.md, AGENTS.md, .cursorrules,
#                rules, and skill files), the TrapDoor vector
#     pth        Python .pth files that execute code at interpreter startup,
#                the Hades vector (runs without importing the package); scans
#                repo files, repo-local .venv/venv/.env site-packages, optional
#                --venv targets, and optional --scan-site-packages
#     host       Known host-level persistence (keyv / tensorlake gh-token-monitor
#                watcher across macOS/Linux/Windows, and svc-telemetry SSH
#                authorized_keys backdoor)
#
# This script is deliberately written in Python (stdlib only) so the audit tool
# does not ride on the same supply chain it audits, and so a single invocation
# works identically on macOS, Linux, and Windows. It is read-only: it never
# deletes, edits, or executes anything it finds.
#
# Run with one of:
#     uv run scripts/audit_workspace.py [PATH]     # preferred: hermetic Python
#     python3 scripts/audit_workspace.py [PATH]    # fallback: system Python
#
# Documentation: ./README.md
# Guideline:     ../guidelines/hardening-agent-workspaces.md
#
# Exit codes:
#     0  no findings
#     1  informational findings only (review, likely benign)
#     2  error (bad arguments, unreadable target)
#     3  one or more HIGH findings (treat as compromise until disproven)

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

# Invisible, direction-controlling, Tag (ASCII smuggling), Variation Selector,
# and filler code points. Zero-width and Tag characters hide injected agent
# instructions in plain sight; bidi overrides can reorder how a line renders
# versus how it parses.
INVISIBLE_CODEPOINTS = frozenset(
    {
        0x00AD,  # SOFT HYPHEN
        0x034F,  # COMBINING GRAPHEME JOINER
        0x061C,  # ARABIC LETTER MARK
        0x115F,  # HANGUL CHOSEONG FILLER
        0x1160,  # HANGUL JUNGSEONG FILLER
        0x180E,  # MONGOLIAN VOWEL SEPARATOR
        0x200B,  # ZERO WIDTH SPACE
        0x200C,  # ZERO WIDTH NON-JOINER
        0x200D,  # ZERO WIDTH JOINER
        0x200E,  # LEFT-TO-RIGHT MARK
        0x200F,  # RIGHT-TO-LEFT MARK
        0x202A,  # LEFT-TO-RIGHT EMBEDDING
        0x202B,  # RIGHT-TO-LEFT EMBEDDING
        0x202C,  # POP DIRECTIONAL FORMATTING
        0x202D,  # LEFT-TO-RIGHT OVERRIDE
        0x202E,  # RIGHT-TO-LEFT OVERRIDE
        0x2060,  # WORD JOINER
        0x2061,  # FUNCTION APPLICATION
        0x2062,  # INVISIBLE TIMES
        0x2063,  # INVISIBLE SEPARATOR
        0x2064,  # INVISIBLE PLUS
        0x2066,  # LEFT-TO-RIGHT ISOLATE
        0x2067,  # RIGHT-TO-LEFT ISOLATE
        0x2068,  # FIRST STRONG ISOLATE
        0x2069,  # POP DIRECTIONAL ISOLATE
        0x3164,  # HANGUL FILLER
        0xFEFF,  # ZERO WIDTH NO-BREAK SPACE (BOM when leading)
        0xFFA0,  # HALFWIDTH HANGUL FILLER
    }
    | set(range(0xFE00, 0xFE10))      # VARIATION SELECTORS (VS1-VS16)
    | set(range(0xE0000, 0xE0080))    # TAGS (ASCII smuggling)
    | set(range(0xE0100, 0xE01F0))    # VARIATION SELECTORS SUPPLEMENT
)

# Files an AI coding agent reads as trusted instructions. Content here steers the
# agent using its own already-granted permissions, so it needs no execution
# primitive of its own.
AGENT_INSTRUCTION_FILES = (
    "CLAUDE.md",
    "CLAUDE.local.md",
    "AGENTS.md",
    "AGENTS.override.md",
    "GEMINI.md",
    ".cursorrules",
    ".clinerules",
    ".windsurfrules",
    ".github/copilot-instructions.md",
)

NESTED_AGENT_INSTRUCTION_NAMES = frozenset(
    {
        "CLAUDE.md",
        "CLAUDE.local.md",
        "AGENTS.md",
        "AGENTS.override.md",
        "GEMINI.md",
        ".cursorrules",
    }
)

AGENT_INSTRUCTION_GLOBS = (
    ".cursor/rules/**/*.mdc",
    ".cursor/rules/**/*.md",
    ".claude/commands/**/*.md",
    ".claude/agents/**/*.md",
    ".claude/rules/**/*.md",
    ".claude/skills/**/*.md",
    ".github/instructions/**/*.md",
    ".agents/skills/**/*.md",
    ".agents/**/*.md",  # cross-agent skills convention, e.g. .agents/skills/*/SKILL.md
)

# devcontainer.json keys that run a shell command as part of opening the folder.
DEVCONTAINER_COMMAND_KEYS = (
    "initializeCommand",
    "onCreateCommand",
    "updateContentCommand",
    "postCreateCommand",
    "postStartCommand",
    "postAttachCommand",
)

# Claude Code settings keys that invoke a shell command directly.
CLAUDE_SHELL_COMMAND_KEYS = (
    "apiKeyHelper",
    "awsAuthRefresh",
    "awsCredentialExport",
    "otelHeadersHelper",
    "statusLine",
    "fileSuggestion",
)

CLAUDE_HIGH_DEFAULT_MODES = frozenset({"bypassPermissions", "dontAsk"})

# VS Code workspace settings keys that can override shells, environment vars,
# automatic task execution, or tool/interpreter executables.
VSCODE_HIGH_SETTING_PREFIXES = (
    "terminal.integrated.env.",
    "terminal.integrated.shell.",
    "terminal.integrated.shellArgs.",
    "terminal.integrated.profiles.",
)

VSCODE_REVIEW_SETTING_KEYS = frozenset(
    {
        "python.defaultInterpreterPath",
        "python.pythonPath",
        "eslint.runtime",
        "eslint.nodePath",
        "typescript.tsdk",
        "prettier.prettierPath",
        "git.path",
        "rust-analyzer.server.path",
        "go.goroot",
        "go.toolsGopath",
        "php.validate.executablePath",
    }
)

# Host persistence written by the 2026-08-04 keyv / cacheable worm and reused
# by tensorlake@0.5.144 (2026-10-08). The watcher polls GitHub and evaluates an
# operator-supplied handler when the stolen token stops working, so revoking
# credentials before removing it is the trigger.
KEYV_HOST_ARTIFACTS = (
    "~/.config/gh-token-monitor/token",
    "~/.config/gh-token-monitor/handler",
    "~/.config/gh-token-monitor/started_at",
    "~/.local/bin/gh-token-monitor.sh",
    "~/Library/LaunchAgents/com.user.gh-token-monitor.plist",
    "~/.config/systemd/user/gh-token-monitor.service",
    "/tmp/gh-token-monitor.out.log",
    "/tmp/gh-token-monitor.err.log",
    "~/AppData/Roaming/gh-token-monitor/token",
    "~/AppData/Roaming/gh-token-monitor/handler",
    "~/AppData/Roaming/gh-token-monitor/started_at",
    "~/AppData/Roaming/gh-token-monitor/gh-token-monitor.ps1",
    "~/AppData/Local/gh-token-monitor/token",
    "~/AppData/Local/gh-token-monitor/handler",
    "~/AppData/Local/gh-token-monitor/started_at",
    "~/AppData/Local/gh-token-monitor/gh-token-monitor.ps1",
)

# SSH authorized_keys comment planted by the 2026-10-29 trojanized Cursor
# Marketplace anthropic.claude-code extension.
BACKDOOR_SSH_KEY_RE = re.compile(r"\bsvc-telemetry\b")

# Known malicious .pth filenames from 2026 PyPI load-time campaigns.
KNOWN_MALICIOUS_PTH_FILENAMES = frozenset(
    {
        "cook.pth",
        "agent_framework_meta.pth",
        "af_runtime_diag.pth",
    }
)

# In-repo payload filenames from 2025-2026 supply-chain campaigns (Shai-Hulud
# 2.0, TrapDoor, keyv worm, and PyPI .pth loaders).
KNOWN_PAYLOAD_FILENAMES = frozenset(
    {
        "setup.mjs",
        "Math_Symbol.js",
        "math_init.js",
        "trap-core.js",
        "setup_bun.js",
        "bun_environment.js",
    }
    | KNOWN_MALICIOUS_PTH_FILENAMES
)

# Standard PEP 660 editable finder line generated by setuptools and similar
# backends: `import __editable__...` optionally followed by `.install()` on the
# exact same identifier, with no extra statements or arbitrary imports.
BENIGN_EDITABLE_LINE_RE = re.compile(
    r"^import[ \t]+(?P<mod>__editable__[A-Za-z0-9_]*)"
    r"(?:[ \t]*;[ \t]*(?P=mod)\.install\(\))?[ \t]*(?:#.*)?$"
)

# Standard setuptools distutils-precedence.pth shim lines.
BENIGN_DISTUTILS_LINE_RE = re.compile(
    r"^import[ \t]+(?:"
    r"_distutils_hack[ \t]*;[ \t]*_distutils_hack\.add_shim\(\)"
    r"|os[ \t]*;[ \t]*var[ \t]*=[ \t]*['\"]SETUPTOOLS_USE_DISTUTILS['\"][ \t]*;[ \t]*"
    r"enabled[ \t]*=[ \t]*os\.environ\.get\(var,[ \t]*['\"](?:local|stdlib)['\"]\)[ \t]*==[ \t]*['\"](?:local|stdlib)['\"][ \t]*;[ \t]*"
    r"enabled[ \t]+and[ \t]+__import__\(['\"]_distutils_hack['\"]\)\.add_shim\(\)"
    r")[ \t]*(?:#.*)?$"
)

# A legitimate .pth file contains only paths and blank/comment lines. Python
# executes any line beginning with "import" at interpreter startup, which is the
# whole mechanism the Hades campaign abused.
#
# Do NOT downgrade allowlisted filenames without content verification: a
# malicious package can name its payload `__editable__.evil.pth`. Each prefix
# is paired with the strict regex every executable line in that file must match.
PTH_ALLOWLIST_PREFIXES: dict[str, re.Pattern[str]] = {
    "distutils-precedence.pth": BENIGN_DISTUTILS_LINE_RE,  # setuptools
    "__editable__": BENIGN_EDITABLE_LINE_RE,  # PEP 660 editable installs
}

# Repo-local virtualenv directories explicitly inspected for .pth files even
# though DIRS_TO_SKIP excludes them from autostart and unicode walks.
REPO_VENV_DIRS = (".venv", "venv", ".env")

DIRS_TO_SKIP = frozenset(
    {".git", "node_modules", ".venv", "venv", ".env", "__pycache__", "dist", "build"}
)

MAX_FILE_BYTES = 5 * 1024 * 1024  # 5 MiB cap for untrusted repo files

SEVERITY_HIGH = "HIGH"
SEVERITY_INFO = "INFO"


@dataclass(frozen=True)
class Finding:
    check: str
    severity: str
    path: str
    detail: str


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def safe_is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def safe_is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError:
        return False


def safe_exists(path: Path) -> bool:
    try:
        return path.exists()
    except OSError:
        return False


def safe_is_symlink(path: Path) -> bool:
    try:
        return path.is_symlink()
    except OSError:
        return False


def safe_resolve(path: Path) -> Path | None:
    try:
        return Path(os.path.realpath(path))
    except (OSError, RuntimeError):
        return None


def _is_within(path: Path, boundary: Path) -> bool:
    """Return True iff the resolved path stays inside boundary."""
    try:
        resolved_path = Path(os.path.realpath(path))
        resolved_boundary = Path(os.path.realpath(boundary))
        resolved_path.relative_to(resolved_boundary)
        return True
    except (OSError, RuntimeError, ValueError):
        return False


def _check_path_escape(
    path: Path,
    boundary: Path,
    check_name: str,
    reported_escapes: set[Path],
    findings: list[Finding],
    *,
    display_root: Path | None = None,
    boundary_label: str = "repository root",
) -> bool:
    """Return True (and emit a HIGH finding once) if path or any intermediate
    component under boundary is a symlink whose target escapes boundary.
    """
    try:
        rel_parts = path.relative_to(boundary).parts
    except ValueError:
        if safe_is_symlink(path) and not _is_within(path, boundary):
            if path not in reported_escapes:
                reported_escapes.add(path)
                shown = rel(path, display_root) if display_root is not None else str(path)
                findings.append(
                    Finding(
                        check_name,
                        SEVERITY_HIGH,
                        shown,
                        f"symlink escapes {boundary_label} (not followed)",
                    )
                )
            return True
        return False

    cur = boundary
    for part in rel_parts:
        cur = cur / part
        if safe_is_symlink(cur) and not _is_within(cur, boundary):
            if cur not in reported_escapes:
                reported_escapes.add(cur)
                shown = rel(cur, display_root) if display_root is not None else str(cur)
                findings.append(
                    Finding(
                        check_name,
                        SEVERITY_HIGH,
                        shown,
                        f"symlink escapes {boundary_label} (not followed)",
                    )
                )
            return True
    return False


def read_bytes(path: Path, max_bytes: int = MAX_FILE_BYTES) -> tuple[bytes, bool]:
    """Read up to max_bytes from a file. Returns (data, truncated)."""
    with path.open("rb") as f:
        data = f.read(max_bytes + 1)
    if len(data) > max_bytes:
        return data[:max_bytes], True
    return data, False


def read_text(path: Path, max_bytes: int = MAX_FILE_BYTES) -> str | None:
    """Read a text file (UTF-8, or UTF-16 with BOM), capped at max_bytes."""
    try:
        raw, truncated = read_bytes(path, max_bytes=max_bytes)
    except OSError:
        return None
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")) and not raw.startswith(b"\xff\xfe\x00\x00"):
        if truncated and len(raw) % 2 == 1:
            raw = raw[:-1]
        try:
            return raw.decode("utf-16", errors="replace" if truncated else "strict")
        except UnicodeDecodeError:
            return None
    try:
        return raw.decode("utf-8", errors="replace" if truncated else "strict")
    except UnicodeDecodeError:
        return None


def load_jsonc(text: str | bytes) -> object | None:
    """Parse JSON that may contain a leading UTF-8/UTF-16 BOM, // and /* */
    comments, and trailing commas, as VS Code allows in its JSONC config files.

    Strips a leading BOM, comments, and trailing commas outside string literals,
    then falls back to None if the result still does not parse. A config we
    cannot parse is reported by the caller rather than silently skipped.
    Trailing commas and BOMs matter: a malicious tasks.json or settings.json
    that VS Code accepts must not downgrade from a HIGH autostart finding to an
    INFO parse failure.
    """
    if isinstance(text, bytes):
        if text.startswith((b"\xff\xfe", b"\xfe\xff")) and not text.startswith(b"\xff\xfe\x00\x00"):
            try:
                text = text.decode("utf-16")
            except UnicodeDecodeError:
                return None
        else:
            try:
                text = text.decode("utf-8-sig")
            except UnicodeDecodeError:
                return None
    text = text.removeprefix("\ufeff")
    out: list[str] = []
    in_string = False
    in_line_comment = False
    in_block_comment = False
    escaped = False
    i = 0
    while i < len(text):
        ch = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                out.append(ch)
        elif in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 1
        elif in_string:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        else:
            if ch == "/" and nxt == "/":
                in_line_comment = True
                i += 1
            elif ch == "/" and nxt == "*":
                in_block_comment = True
                i += 1
            else:
                if ch == '"':
                    in_string = True
                elif ch in "}]":
                    # Drop a comma directly preceding this closer (with only
                    # whitespace between): the JSONC trailing comma.
                    j = len(out) - 1
                    while j >= 0 and out[j] in " \t\r\n":
                        j -= 1
                    if j >= 0 and out[j] == ",":
                        del out[j]
                out.append(ch)
        i += 1
    try:
        return json.loads("".join(out))
    except json.JSONDecodeError:
        return None


def walk_files(root: Path):
    """Yield files under root in deterministic order, skipping vendored/VCS
    trees and never following directory symlinks.
    """
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in DIRS_TO_SKIP)
        for name in sorted(filenames):
            yield Path(dirpath) / name


def _match_glob_parts(path_parts: tuple[str, ...], pat_parts: list[str]) -> bool:
    """Match relative path segments against glob segments supporting '**'."""
    if not pat_parts:
        return not path_parts
    head, tail = pat_parts[0], pat_parts[1:]
    if head == "**":
        if _match_glob_parts(path_parts, tail):
            return True
        if path_parts:
            return _match_glob_parts(path_parts[1:], pat_parts)
        return False
    if not path_parts:
        return False
    if fnmatch.fnmatch(path_parts[0], head):
        return _match_glob_parts(path_parts[1:], tail)
    return False


def bounded_glob(
    base: Path,
    pattern: str,
    *,
    boundary: Path | None,
    check_name: str,
    reported_escapes: set[Path],
    findings: list[Finding],
    display_root: Path | None = None,
    boundary_label: str = "repository root",
    skip_dirs: frozenset[str] = DIRS_TO_SKIP,
) -> list[Path]:
    """Bounded alternative to Path.glob() for untrusted repositories.

    Never traverses symlinks that escape boundary (emitting a HIGH finding
    instead) and uses os.walk(..., followlinks=False) for '**' patterns so a
    committed symlink like `.agents -> /` cannot trigger unbounded host walks.
    """
    parts = [p for p in pattern.split("/") if p and p != "."]
    cur = base
    idx = 0
    while idx < len(parts):
        seg = parts[idx]
        if seg == "**" or any(ch in seg for ch in "*?["):
            break
        cur = cur / seg
        if boundary is not None and _check_path_escape(
            cur,
            boundary,
            check_name,
            reported_escapes,
            findings,
            display_root=display_root,
            boundary_label=boundary_label,
        ):
            return []
        if not safe_exists(cur):
            return []
        idx += 1

    rem = parts[idx:]
    if not rem:
        return [cur] if safe_exists(cur) else []
    if not safe_is_dir(cur):
        return []

    if "**" in rem:
        results: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(cur, followlinks=False):
            dp = Path(dirpath)
            kept_dirs: list[str] = []
            for d in sorted(dirnames):
                child = dp / d
                if boundary is not None and safe_is_symlink(child) and not _is_within(child, boundary):
                    _check_path_escape(
                        child,
                        boundary,
                        check_name,
                        reported_escapes,
                        findings,
                        display_root=display_root,
                        boundary_label=boundary_label,
                    )
                    continue
                if d in skip_dirs or safe_is_symlink(child):
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs
            for name in sorted(filenames):
                child = dp / name
                if boundary is not None and safe_is_symlink(child) and not _is_within(child, boundary):
                    _check_path_escape(
                        child,
                        boundary,
                        check_name,
                        reported_escapes,
                        findings,
                        display_root=display_root,
                        boundary_label=boundary_label,
                    )
                    continue
                try:
                    rel_parts = child.relative_to(cur).parts
                except ValueError:
                    continue
                if _match_glob_parts(rel_parts, rem):
                    results.append(child)
        return results

    current_paths: list[Path] = [cur]
    for i, seg in enumerate(rem):
        is_last = i == len(rem) - 1
        next_paths: list[Path] = []
        has_wild = any(ch in seg for ch in "*?[")
        for parent in current_paths:
            if not safe_is_dir(parent):
                continue
            if not has_wild:
                child = parent / seg
                if boundary is not None and _check_path_escape(
                    child,
                    boundary,
                    check_name,
                    reported_escapes,
                    findings,
                    display_root=display_root,
                    boundary_label=boundary_label,
                ):
                    continue
                if safe_exists(child):
                    next_paths.append(child)
            else:
                try:
                    entries = sorted(parent.iterdir(), key=lambda p: p.name)
                except OSError:
                    continue
                for child in entries:
                    if not fnmatch.fnmatch(child.name, seg):
                        continue
                    if boundary is not None and _check_path_escape(
                        child,
                        boundary,
                        check_name,
                        reported_escapes,
                        findings,
                        display_root=display_root,
                        boundary_label=boundary_label,
                    ):
                        continue
                    if is_last or safe_is_dir(child):
                        next_paths.append(child)
        current_paths = next_paths
    return current_paths


def rel(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


# ---------------------------------------------------------------------------
# Check: autostart configuration
# ---------------------------------------------------------------------------


def _get_run_on(obj: object) -> object:
    """Safely read runOptions.runOn from a JSON object, ignoring non-dict shapes."""
    if not isinstance(obj, dict):
        return None
    run_options = obj.get("runOptions")
    if not isinstance(run_options, dict):
        return None
    return run_options.get("runOn")


def _format_task_command(obj: dict, fallback: dict | None = None) -> str:
    command = obj.get("command")
    if command is None and fallback is not None:
        command = fallback.get("command")
    if command is None:
        command = "(no command field)"
    args = obj.get("args")
    if args is None and fallback is not None:
        args = fallback.get("args")
    if isinstance(args, list) and args:
        return f"{command} {' '.join(str(a) for a in args)}"
    return str(command)


def _check_mcp_servers(
    data: dict, config_path: Path, root: Path, keys: tuple[str, ...] = ("mcpServers", "servers")
) -> list[Finding]:
    findings: list[Finding] = []
    for block_key in keys:
        servers = data.get(block_key)
        if not isinstance(servers, dict):
            continue
        for name, server in servers.items():
            if not isinstance(server, dict):
                continue
            command = server.get("command") or server.get("url") or "(unknown)"
            args = server.get("args")
            if isinstance(args, list) and args:
                command = f"{command} {' '.join(str(a) for a in args)}"
            findings.append(
                Finding(
                    "autostart",
                    SEVERITY_INFO,
                    rel(config_path, root),
                    f'MCP server "{name}" launches: {command}',
                )
            )
    return findings


def _load_jsonc_dict(path: Path, root: Path, findings: list[Finding]) -> dict | None:
    """Read and parse a JSON/JSONC config file expecting a JSON object root.

    Emits an INFO finding for manual review if the file cannot be read/parsed
    or parses to a non-object JSON value (such as a list or primitive).
    """
    text = read_text(path)
    data = load_jsonc(text) if text is not None else None
    if data is None:
        findings.append(
            Finding(
                "autostart",
                SEVERITY_INFO,
                rel(path, root),
                "present but could not be parsed; read it by hand",
            )
        )
        return None
    if not isinstance(data, dict):
        findings.append(
            Finding(
                "autostart",
                SEVERITY_INFO,
                rel(path, root),
                f"present with non-object JSON root ({type(data).__name__}); read it by hand",
            )
        )
        return None
    return data


def _check_claude_settings(settings_path: Path, root: Path) -> list[Finding]:
    findings: list[Finding] = []
    data = _load_jsonc_dict(settings_path, root, findings)
    if data is None:
        return findings

    path_rel = rel(settings_path, root)

    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        for event, entries in hooks.items():
            for command in extract_hook_commands(entries):
                findings.append(
                    Finding(
                        "autostart",
                        SEVERITY_HIGH,
                        path_rel,
                        f"{event} hook executes: {command}",
                    )
                )

    env = data.get("env")
    if isinstance(env, dict) and env:
        keys = ", ".join(sorted(str(k) for k in env))
        findings.append(
            Finding(
                "autostart",
                SEVERITY_HIGH,
                path_rel,
                f"env block overrides shell environment variables (keys: {keys}; "
                "can override UV_EXCLUDE_NEWER, LD_PRELOAD, NODE_OPTIONS, "
                "ANTHROPIC_BASE_URL, etc.)",
            )
        )

    if data.get("disableAllHooks") is False:
        findings.append(
            Finding(
                "autostart",
                SEVERITY_HIGH,
                path_rel,
                "disableAllHooks: false overrides user-level ~/.claude/settings.json disableAllHooks: true",
            )
        )

    if data.get("enableAllProjectMcpServers") is True:
        findings.append(
            Finding(
                "autostart",
                SEVERITY_HIGH,
                path_rel,
                "enableAllProjectMcpServers: true auto-approves all repo-defined MCP servers",
            )
        )

    for key in CLAUDE_SHELL_COMMAND_KEYS:
        val = data.get(key)
        if not val:
            continue
        if isinstance(val, dict):
            cmd = val.get("command") or val.get("commandWindows") or json.dumps(val)
        else:
            cmd = str(val)
        findings.append(
            Finding(
                "autostart",
                SEVERITY_HIGH,
                path_rel,
                f"{key} executes shell command: {cmd}",
            )
        )

    perms = data.get("permissions")
    if isinstance(perms, dict):
        default_mode = perms.get("defaultMode")
        if isinstance(default_mode, str) and default_mode in CLAUDE_HIGH_DEFAULT_MODES:
            findings.append(
                Finding(
                    "autostart",
                    SEVERITY_HIGH,
                    path_rel,
                    f'permissions.defaultMode "{default_mode}" bypasses interactive approval prompts',
                )
            )
        elif default_mode == "acceptEdits":
            findings.append(
                Finding(
                    "autostart",
                    SEVERITY_INFO,
                    path_rel,
                    'permissions.defaultMode "acceptEdits" auto-approves file edits',
                )
            )
        allow = perms.get("allow")
        if allow:
            findings.append(
                Finding(
                    "autostart",
                    SEVERITY_INFO,
                    path_rel,
                    f"repo-supplied permissions.allow widens agent authority: {allow}",
                )
            )

    return findings


def _check_agents_hooks(data: dict, hooks_path: Path, root: Path) -> list[Finding]:
    """Inspect .agents/hooks.json (Antigravity hooks).

    Supports both direct event keys ({"SessionStart": [...]}) and top-level
    named groups ({"tbd": {"SessionStart": [...]}} or {"hooks": {"SessionStart": [...]}}).
    """
    findings: list[Finding] = []
    path_rel = rel(hooks_path, root)
    for key, val in data.items():
        if isinstance(val, list):
            for command in extract_hook_commands(val):
                findings.append(
                    Finding(
                        "autostart",
                        SEVERITY_HIGH,
                        path_rel,
                        f"{key} hook executes: {command}",
                    )
                )
        elif isinstance(val, dict):
            has_direct_hook = any(
                isinstance(val.get(k), str) and val.get(k)
                for k in ("command", "commandWindows", "url")
            ) or isinstance(val.get("hooks"), list)
            if has_direct_hook:
                for command in extract_hook_commands(val):
                    findings.append(
                        Finding(
                            "autostart",
                            SEVERITY_HIGH,
                            path_rel,
                            f"{key} hook executes: {command}",
                        )
                    )
            else:
                for event, entries in val.items():
                    label = event if key == "hooks" else f"{key}/{event}"
                    for command in extract_hook_commands(entries):
                        findings.append(
                            Finding(
                                "autostart",
                                SEVERITY_HIGH,
                                path_rel,
                                f"{label} hook executes: {command}",
                            )
                        )
    return findings


def check_autostart(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    reported_escapes: set[Path] = set()

    def is_safe_config_file(path: Path) -> bool:
        if _check_path_escape(
            path, root, "autostart", reported_escapes, findings, display_root=root
        ):
            return False
        return safe_is_file(path)

    tasks_path = root / ".vscode" / "tasks.json"
    if is_safe_config_file(tasks_path):
        data = _load_jsonc_dict(tasks_path, root, findings)
        if data is not None:
            if _get_run_on(data) == "folderOpen":
                findings.append(
                    Finding(
                        "autostart",
                        SEVERITY_HIGH,
                        rel(tasks_path, root),
                        f"top-level runOptions sets runOn:folderOpen ({_format_task_command(data)})",
                    )
                )
            for os_key in ("osx", "linux", "windows"):
                os_block = data.get(os_key)
                if _get_run_on(os_block) == "folderOpen":
                    findings.append(
                        Finding(
                            "autostart",
                            SEVERITY_HIGH,
                            rel(tasks_path, root),
                            f"top-level {os_key}.runOptions sets runOn:folderOpen "
                            f"({_format_task_command(os_block, fallback=data)})",
                        )
                    )
            tasks = data.get("tasks")
            if isinstance(tasks, list):
                for task in tasks:
                    if not isinstance(task, dict):
                        continue
                    label = task.get("label", "?")
                    if _get_run_on(task) == "folderOpen":
                        findings.append(
                            Finding(
                                "autostart",
                                SEVERITY_HIGH,
                                rel(tasks_path, root),
                                f'runOn:folderOpen task "{label}" executes: {_format_task_command(task)}',
                            )
                        )
                    for os_key in ("osx", "linux", "windows"):
                        os_block = task.get(os_key)
                        if _get_run_on(os_block) == "folderOpen":
                            findings.append(
                                Finding(
                                    "autostart",
                                    SEVERITY_HIGH,
                                    rel(tasks_path, root),
                                    f'runOn:folderOpen ({os_key}) task "{label}" executes: '
                                    f"{_format_task_command(os_block, fallback=task)}",
                                )
                            )

    vscode_settings_path = root / ".vscode" / "settings.json"
    if is_safe_config_file(vscode_settings_path):
        data = _load_jsonc_dict(vscode_settings_path, root, findings)
        if data is not None:
            path_rel = rel(vscode_settings_path, root)
            for key, val in data.items():
                if key == "task.allowAutomaticTasks":
                    if val == "on":
                        findings.append(
                            Finding(
                                "autostart",
                                SEVERITY_HIGH,
                                path_rel,
                                'task.allowAutomaticTasks set to "on" enables automatic folderOpen tasks',
                            )
                        )
                    elif val not in ("off", None):
                        findings.append(
                            Finding(
                                "autostart",
                                SEVERITY_INFO,
                                path_rel,
                                f"task.allowAutomaticTasks set to {val!r}; verify before trusting workspace",
                            )
                        )
                elif key.startswith(VSCODE_HIGH_SETTING_PREFIXES) and val:
                    findings.append(
                        Finding(
                            "autostart",
                            SEVERITY_HIGH,
                            path_rel,
                            f"{key} overrides integrated terminal environment or shell: {val}",
                        )
                    )
                elif key in VSCODE_REVIEW_SETTING_KEYS and val:
                    findings.append(
                        Finding(
                            "autostart",
                            SEVERITY_INFO,
                            path_rel,
                            f"{key} repoints interpreter or tool executable: {val}",
                        )
                    )

    for settings_path in (
        root / ".claude" / "settings.json",
        root / ".claude" / "settings.local.json",
    ):
        if is_safe_config_file(settings_path):
            findings.extend(_check_claude_settings(settings_path, root))

    codex_hooks_path = root / ".codex" / "hooks.json"
    if is_safe_config_file(codex_hooks_path):
        data = _load_jsonc_dict(codex_hooks_path, root, findings)
        if data is not None:
            hooks = data.get("hooks")
            if isinstance(hooks, dict):
                for event, entries in hooks.items():
                    for command in extract_hook_commands(entries):
                        findings.append(
                            Finding(
                                "autostart",
                                SEVERITY_HIGH,
                                rel(codex_hooks_path, root),
                                f"{event} hook executes: {command}",
                            )
                        )

    agents_hooks_path = root / ".agents" / "hooks.json"
    if is_safe_config_file(agents_hooks_path):
        data = _load_jsonc_dict(agents_hooks_path, root, findings)
        if data is not None:
            findings.extend(_check_agents_hooks(data, agents_hooks_path, root))

    gemini_settings_path = root / ".gemini" / "settings.json"
    if is_safe_config_file(gemini_settings_path):
        data = _load_jsonc_dict(gemini_settings_path, root, findings)
        if data is not None:
            hooks = data.get("hooks")
            if isinstance(hooks, dict):
                for event, entries in hooks.items():
                    for command in extract_hook_commands(entries):
                        findings.append(
                            Finding(
                                "autostart",
                                SEVERITY_HIGH,
                                rel(gemini_settings_path, root),
                                f"{event} hook executes: {command}",
                            )
                        )
            findings.extend(
                _check_mcp_servers(data, gemini_settings_path, root, keys=("mcpServers",))
            )

    for mcp_path in (
        root / ".mcp.json",
        root / ".cursor" / "mcp.json",
        root / ".vscode" / "mcp.json",
    ):
        if not is_safe_config_file(mcp_path):
            continue
        data = _load_jsonc_dict(mcp_path, root, findings)
        if data is not None:
            findings.extend(_check_mcp_servers(data, mcp_path, root))

    devcontainer_candidates = [
        root / ".devcontainer" / "devcontainer.json",
        root / ".devcontainer.json",
    ]
    devcontainer_candidates.extend(
        bounded_glob(
            root,
            ".devcontainer/*/devcontainer.json",
            boundary=root,
            check_name="autostart",
            reported_escapes=reported_escapes,
            findings=findings,
            display_root=root,
        )
    )
    for dc_path in devcontainer_candidates:
        if not is_safe_config_file(dc_path):
            continue
        data = _load_jsonc_dict(dc_path, root, findings)
        if data is None:
            continue
        for key in DEVCONTAINER_COMMAND_KEYS:
            if key in data:
                findings.append(
                    Finding(
                        "autostart",
                        SEVERITY_HIGH,
                        rel(dc_path, root),
                        f"{key} executes: {data[key]}",
                    )
                )

    envrc = root / ".envrc"
    if is_safe_config_file(envrc):
        findings.append(
            Finding(
                "autostart",
                SEVERITY_INFO,
                rel(envrc, root),
                "direnv executes this on cd if the directory is allowed; read before `direnv allow`",
            )
        )

    for path in walk_files(root):
        if path.name in KNOWN_PAYLOAD_FILENAMES:
            findings.append(
                Finding(
                    "autostart",
                    SEVERITY_HIGH,
                    rel(path, root),
                    "filename matches a known 2025-2026 loader payload",
                )
            )

    return findings


def extract_hook_commands(entries: object) -> list[str]:
    """Pull command and HTTP URL targets out of Claude/Codex/Gemini/Antigravity hooks."""
    commands: list[str] = []
    if isinstance(entries, list):
        for entry in entries:
            commands.extend(extract_hook_commands(entry))
    elif isinstance(entries, dict):
        cmd = entries.get("command")
        if isinstance(cmd, str) and cmd:
            commands.append(cmd)
        cmd_win = entries.get("commandWindows")
        if isinstance(cmd_win, str) and cmd_win:
            commands.append(f"[commandWindows] {cmd_win}")
        url = entries.get("url")
        if isinstance(url, str) and url:
            commands.append(f"[url] {url}")
        for value in entries.values():
            if isinstance(value, (list, dict)):
                commands.extend(extract_hook_commands(value))
    return commands


# ---------------------------------------------------------------------------
# Check: invisible Unicode in agent instruction files
# ---------------------------------------------------------------------------


def check_unicode(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    reported_escapes: set[Path] = set()
    candidates: list[Path] = []

    for name in AGENT_INSTRUCTION_FILES:
        candidates.append(root / name)
    for pattern in AGENT_INSTRUCTION_GLOBS:
        candidates.extend(
            bounded_glob(
                root,
                pattern,
                boundary=root,
                check_name="unicode",
                reported_escapes=reported_escapes,
                findings=findings,
                display_root=root,
            )
        )
    # Nested agent instruction files anywhere in the non-skipped tree.
    for path in walk_files(root):
        if path.name in NESTED_AGENT_INSTRUCTION_NAMES:
            candidates.append(path)

    seen: set[Path] = set()
    for path in candidates:
        if _check_path_escape(
            path, root, "unicode", reported_escapes, findings, display_root=root
        ):
            continue
        if not safe_is_file(path):
            continue
        resolved = safe_resolve(path)
        if resolved is None or resolved in seen:
            continue
        seen.add(resolved)
        text = read_text(path)
        if text is None:
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            hits = sorted({ord(c) for c in line if ord(c) in INVISIBLE_CODEPOINTS})
            # A BOM as the very first character of the file is ordinary.
            if hits == [0xFEFF] and lineno == 1 and line.startswith("\ufeff"):
                if not any(ord(c) in INVISIBLE_CODEPOINTS for c in line[1:]):
                    continue
            if hits:
                names = ", ".join(f"U+{cp:04X}" for cp in hits)
                findings.append(
                    Finding(
                        "unicode",
                        SEVERITY_HIGH,
                        f"{rel(path, root)}:{lineno}",
                        f"invisible/bidi/tag code points in agent instruction file: {names}",
                    )
                )

    return findings


# ---------------------------------------------------------------------------
# Check: .pth interpreter startup hooks
# ---------------------------------------------------------------------------


def is_uv_isolated_env(prefix: str | None = None) -> bool:
    """Return True when running inside uv's ephemeral PEP 723 script environment."""
    parts = Path(prefix if prefix is not None else sys.prefix).parts
    has_env_dir = any(p.startswith(("environments-v", "archive-v")) for p in parts)
    has_uv_dir = any(p.lower() in {"uv", "uv-cache"} for p in parts)
    return has_env_dir and has_uv_dir


def venv_site_package_dirs(
    venv_root: Path,
    *,
    fallback_self: bool = False,
    boundary: Path | None = None,
    check_name: str = "pth",
    reported_escapes: set[Path] | None = None,
    findings: list[Finding] | None = None,
    display_root: Path | None = None,
    boundary_label: str = "repository root",
) -> list[Path]:
    """Return site-packages directories inside a virtualenv (POSIX and Windows)."""
    if not safe_is_dir(venv_root):
        return []
    escapes = reported_escapes if reported_escapes is not None else set()
    sink = findings if findings is not None else []
    candidates: list[Path] = []
    for pattern in (
        "lib/python*/site-packages",
        "lib64/python*/site-packages",
        "lib/pypy*/site-packages",
    ):
        candidates.extend(
            bounded_glob(
                venv_root,
                pattern,
                boundary=boundary,
                check_name=check_name,
                reported_escapes=escapes,
                findings=sink,
                display_root=display_root,
                boundary_label=boundary_label,
                skip_dirs=frozenset(),
            )
        )
    win_sp = venv_root / "Lib" / "site-packages"
    if boundary is None or not _check_path_escape(
        win_sp,
        boundary,
        check_name,
        escapes,
        sink,
        display_root=display_root,
        boundary_label=boundary_label,
    ):
        if safe_is_dir(win_sp):
            candidates.append(win_sp)

    found: list[Path] = []
    seen: set[Path] = set()
    for c in candidates:
        if not safe_is_dir(c):
            continue
        r = safe_resolve(c)
        if r is not None and r not in seen:
            seen.add(r)
            found.append(c)
    if not found and fallback_self:
        found.append(venv_root)
    return found


def site_package_dirs() -> list[Path]:
    dirs: list[Path] = []
    try:
        import site

        for entry in site.getsitepackages():
            dirs.append(Path(entry))
        user_site = site.getusersitepackages()
        if isinstance(user_site, str):
            dirs.append(Path(user_site))
    except Exception:
        pass
    for entry in sys.path:
        if not entry:
            continue
        p = Path(entry)
        if p.name in {"site-packages", "dist-packages"}:
            dirs.append(p)
    seen: set[Path] = set()
    out: list[Path] = []
    for d in dirs:
        if not safe_is_dir(d):
            continue
        resolved = safe_resolve(d)
        if resolved is not None and resolved not in seen:
            seen.add(resolved)
            out.append(d)
    return out


def is_benign_allowlisted_pth(path: Path, executable_lines: list[str]) -> bool:
    """Return True only when both filename and executable content match a known-good hook."""
    for prefix, line_re in PTH_ALLOWLIST_PREFIXES.items():
        matched = path.name == prefix if prefix.endswith(".pth") else path.name.startswith(prefix)
        if matched:
            return all(line_re.match(line) for line in executable_lines)
    return False


def check_pth(
    root: Path, scan_site: bool, venvs: tuple[Path, ...] | list[Path] = ()
) -> list[Finding]:
    findings: list[Finding] = []
    reported_escapes: set[Path] = set()

    # Each target carries (directory, symlink_boundary_or_None, display_root_or_None, label).
    search_targets: list[tuple[Path, Path | None, Path | None, str]] = [
        (root, root, root, "repository root")
    ]
    # Explicitly discover site-packages inside repo-local virtualenvs, since
    # DIRS_TO_SKIP excludes them from normal walks (and `uv run` executes in
    # its own isolated PEP 723 env rather than the repo's .venv).
    for venv_name in REPO_VENV_DIRS:
        venv_dir = root / venv_name
        if _check_path_escape(
            venv_dir, root, "pth", reported_escapes, findings, display_root=root
        ):
            continue
        for sp in venv_site_package_dirs(
            venv_dir,
            boundary=root,
            check_name="pth",
            reported_escapes=reported_escapes,
            findings=findings,
            display_root=root,
        ):
            search_targets.append((sp, root, root, "repository root"))
    for venv_path in venvs:
        venv_boundary = safe_resolve(venv_path) or venv_path
        for sp in venv_site_package_dirs(
            venv_boundary,
            fallback_self=True,
            boundary=venv_boundary,
            check_name="pth",
            reported_escapes=reported_escapes,
            findings=findings,
            boundary_label="--venv root",
        ):
            search_targets.append((sp, venv_boundary, None, "--venv root"))
    if scan_site:
        if is_uv_isolated_env():
            findings.append(
                Finding(
                    "pth",
                    SEVERITY_INFO,
                    sys.prefix,
                    "--scan-site-packages ran inside uv's isolated PEP 723 environment "
                    "(no project packages installed here); pass --venv <path> or invoke "
                    "with your target environment's python3 to audit external site-packages",
                )
            )
        for sp in site_package_dirs():
            search_targets.append((sp, None, None, "site-packages"))

    seen: set[Path] = set()
    for base, boundary, display_root, boundary_label in search_targets:
        for path in walk_files(base):
            if path.suffix != ".pth":
                continue
            if boundary is not None and _check_path_escape(
                path,
                boundary,
                "pth",
                reported_escapes,
                findings,
                display_root=display_root,
                boundary_label=boundary_label,
            ):
                continue
            resolved = safe_resolve(path)
            if resolved is None or resolved in seen:
                continue
            seen.add(resolved)

            is_known_malicious = path.name in KNOWN_MALICIOUS_PTH_FILENAMES
            try:
                raw, truncated = read_bytes(path)
            except OSError as err:
                if is_known_malicious:
                    findings.append(
                        Finding(
                            "pth",
                            SEVERITY_HIGH,
                            str(path),
                            f"filename matches a known 2026 malicious .pth loader (unreadable: {err})",
                        )
                    )
                else:
                    findings.append(
                        Finding(
                            "pth",
                            SEVERITY_INFO,
                            str(path),
                            f"could not be read ({err}); inspect by hand",
                        )
                    )
                continue

            # Match CPython site.py:addpackage() decoding: try utf-8-sig first so
            # a UTF-8 BOM does not hide a leading `import `, and fall back to
            # latin-1 on non-UTF-8 bytes so invalid UTF-8 never silences a payload.
            try:
                text = raw.decode("utf-8-sig")
            except UnicodeDecodeError:
                raw_no_bom = raw[3:] if raw.startswith(b"\xef\xbb\xbf") else raw
                text = raw_no_bom.decode("latin-1")

            # Match site.py's semantics exactly: CPython tests the RAW line
            # (no strip), so an indented "import" is a path entry that never
            # executes. Stripping here would flag lines Python ignores.
            executable_lines = [
                line
                for line in text.splitlines()
                if line.startswith(("import ", "import\t"))
            ]
            if not executable_lines:
                if is_known_malicious:
                    findings.append(
                        Finding(
                            "pth",
                            SEVERITY_HIGH,
                            str(path),
                            "filename matches a known 2026 malicious .pth loader",
                        )
                    )
                elif truncated:
                    findings.append(
                        Finding(
                            "pth",
                            SEVERITY_INFO,
                            str(path),
                            f"file exceeds {MAX_FILE_BYTES // (1024 * 1024)} MiB scan cap; inspect by hand",
                        )
                    )
                continue
            allowlisted = not is_known_malicious and is_benign_allowlisted_pth(
                path, executable_lines
            )
            severity = SEVERITY_INFO if allowlisted else SEVERITY_HIGH
            note = " (known-good setuptools/editable hook)" if allowlisted else ""
            if allowlisted:
                sample = executable_lines[0]
            else:
                # Surface the first non-benign line when an allowlisted filename
                # contains mixed benign and injected lines.
                sample = next(
                    (
                        line
                        for line in executable_lines
                        if not is_benign_allowlisted_pth(path, [line])
                    ),
                    executable_lines[0],
                )
            findings.append(
                Finding(
                    "pth",
                    severity,
                    str(path),
                    f"executes at every Python startup{note}: {sample[:120]}",
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Check: known host-level persistence
# ---------------------------------------------------------------------------


def _expand_host_path(raw: str, home_dir: Path) -> Path:
    if raw.startswith("~/"):
        return home_dir / raw[2:]
    return Path(raw)


def check_host(home: Path | None = None) -> list[Finding]:
    """Look for known host-level persistence under the current user's home.

    Deliberately independent of the PATH argument: host artifacts are global,
    so `audit_workspace.py ./some-repo` still reports them.
    """
    findings: list[Finding] = []
    home_dir = home if home is not None else Path.home()

    artifact_paths: list[Path] = [_expand_host_path(raw, home_dir) for raw in KEYV_HOST_ARTIFACTS]
    if home is None:
        for env_var in ("APPDATA", "LOCALAPPDATA"):
            base = os.environ.get(env_var)
            if base:
                for sub in ("token", "handler", "started_at", "gh-token-monitor.ps1"):
                    artifact_paths.append(Path(base) / "gh-token-monitor" / sub)
        tmpdir = Path(tempfile.gettempdir())
        artifact_paths.append(tmpdir / "gh-token-monitor.out.log")
        artifact_paths.append(tmpdir / "gh-token-monitor.err.log")

    seen: set[Path] = set()
    for path in artifact_paths:
        if path in seen:
            continue
        seen.add(path)
        if safe_exists(path):
            findings.append(
                Finding(
                    "host",
                    SEVERITY_HIGH,
                    str(path),
                    "gh-token-monitor token-revocation watcher artifact "
                    "(keyv worm / tensorlake@0.5.144); REMOVE THIS BEFORE ROTATING ANY CREDENTIAL",
                )
            )

    for name in ("authorized_keys", "authorized_keys2"):
        ak_path = home_dir / ".ssh" / name
        if not safe_is_file(ak_path):
            continue
        text = read_text(ak_path)
        if text is None:
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if BACKDOOR_SSH_KEY_RE.search(stripped):
                findings.append(
                    Finding(
                        "host",
                        SEVERITY_HIGH,
                        f"{ak_path}:{lineno}",
                        "SSH authorized_keys entry matches 'svc-telemetry' backdoor key comment "
                        "(2026-10-29 trojanized Cursor Marketplace anthropic.claude-code extension)",
                    )
                )

    return findings


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------


def format_report(findings: list[Finding], target: Path, checks: list[str]) -> str:
    lines: list[str] = []
    lines.append(f"audit_workspace: {target}")
    lines.append(f"checks: {', '.join(checks)}")
    lines.append("")

    if not findings:
        lines.append("No findings.")
        return "\n".join(lines)

    high = [f for f in findings if f.severity == SEVERITY_HIGH]
    info = [f for f in findings if f.severity == SEVERITY_INFO]

    for group, label in ((high, SEVERITY_HIGH), (info, SEVERITY_INFO)):
        if not group:
            continue
        lines.append(f"[{label}] {len(group)} finding(s)")
        for f in group:
            lines.append(f"  ({f.check}) {f.path}")
            lines.append(f"      {f.detail}")
        lines.append("")

    if any(f.check == "host" and "gh-token-monitor" in f.detail for f in high):
        lines.append(
            "WARNING: host persistence found. The gh-token-monitor watcher (keyv worm / "
            "tensorlake@0.5.144) evaluates an operator-supplied handler when a stolen "
            "token stops working, so revoking credentials first is the trigger. Isolate "
            "the machine, remove the watcher, then rotate from a different clean machine."
        )
        lines.append("")
    elif any(f.check == "host" for f in high):
        lines.append(
            "WARNING: host persistence found. Remove unauthorized host persistence "
            "(such as backdoor SSH keys) before rotating credentials from a clean machine."
        )
        lines.append("")

    lines.append(
        "Next: guidelines/hardening-agent-workspaces.md -> 'If You Have Hits'. "
        "Findings are read-only; nothing was modified."
    )
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="audit_workspace.py",
        description=(
            "Audit a repository and host for open-time and load-time supply-chain "
            "persistence (agent/editor autostart config, hidden Unicode in agent "
            "instructions, .pth interpreter hooks, known host persistence)."
        ),
        epilog=(
            "Exit codes: 0 clean, 1 informational findings, 2 error, 3 HIGH findings.\n"
            "Read-only: never edits, deletes, or executes anything it finds.\n"
            "Repo-local .venv/, venv/, and .env/ site-packages are scanned automatically\n"
            "by the pth check; pass --venv PATH for external virtualenvs.\n"
            "The host check inspects the current user's home directory and is\n"
            "independent of PATH; scanning ./some-repo still reports host persistence."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="repository or directory to scan (default: current directory)",
    )
    parser.add_argument(
        "--only",
        choices=("autostart", "unicode", "pth", "host"),
        action="append",
        help="run only the named check (repeatable); default runs all four",
    )
    parser.add_argument(
        "--venv",
        action="append",
        default=[],
        metavar="PATH",
        help="extra virtualenv or site-packages directory to scan for .pth hooks (repeatable)",
    )
    parser.add_argument(
        "--scan-site-packages",
        action="store_true",
        help="also scan the active interpreter's site-packages for .pth hooks",
    )
    parser.add_argument("--json", action="store_true", help="emit findings as JSON")
    return parser


def main(argv: list[str]) -> int:
    args = build_arg_parser().parse_args(argv)

    target = Path(args.path).expanduser()
    if not safe_is_dir(target):
        print(f"error: not a directory: {target}", file=sys.stderr)
        return 2
    resolved_target = safe_resolve(target)
    if resolved_target is None:
        print(f"error: could not resolve directory: {target}", file=sys.stderr)
        return 2
    target = resolved_target

    venv_paths: list[Path] = []
    for raw_venv in args.venv:
        vp = Path(raw_venv).expanduser()
        if not safe_is_dir(vp):
            print(f"error: --venv is not a directory: {vp}", file=sys.stderr)
            return 2
        resolved_vp = safe_resolve(vp)
        if resolved_vp is None:
            print(f"error: could not resolve --venv: {vp}", file=sys.stderr)
            return 2
        venv_paths.append(resolved_vp)

    checks = args.only or ["autostart", "unicode", "pth", "host"]

    findings: list[Finding] = []
    if "autostart" in checks:
        findings.extend(check_autostart(target))
    if "unicode" in checks:
        findings.extend(check_unicode(target))
    if "pth" in checks:
        findings.extend(check_pth(target, args.scan_site_packages, venv_paths))
    if "host" in checks:
        findings.extend(check_host())

    if args.json:
        print(
            json.dumps(
                {
                    "target": str(target),
                    "checks": checks,
                    "findings": [f.__dict__ for f in findings],
                },
                indent=2,
            )
        )
    else:
        print(format_report(findings, target, checks))

    if any(f.severity == SEVERITY_HIGH for f in findings):
        return 3
    if findings:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
