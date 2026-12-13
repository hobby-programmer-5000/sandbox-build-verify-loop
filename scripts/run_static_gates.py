#!/usr/bin/env python3
"""Multi-stack deterministic static, syntax, structural, and security gate runner.

Zero-dependency Python 3.10+ stdlib baseline with optional auto-detected
ecosystem linters/compilers. Outputs human-readable diagnostics or structured
JSON (--json) and uses distinct exit codes for automated agent branching.

Exit codes:
  0  All executed checks passed (0 errors; skipped tools noted cleanly)
  1  Syntax / parse / compile error
  2  Structural / hygiene error (duplicate HTML IDs, CRLF/BOM shebang, conflict markers)
  3  Security / secret / Trojan Source finding
  4  Invalid CLI usage, target path not found, or no checkable file in the targets (status NO_FILES_CHECKED)
  5  Subprocess timeout or execution environment error
"""
from __future__ import annotations

import argparse
import ast
import functools
import html.parser
import io
import json
import math
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import tokenize
import xml.etree.ElementTree as ET
from typing import Any

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

try:
    import yaml  # type: ignore[import-untyped]
except ImportError:
    yaml = None

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

# Excluded by name at any depth: VCS metadata, caches, vendored packages and tool outputs whose names are not
# also common source folder names. `build/`, `dist/`, `target/` and `out/` are excluded at the walked target's root.
# Deeper, `dist/` and `target/` are excluded unless they hold an `__init__.py` (a Python package of that name is
# source); `build/` and `out/` are source folders (tools/build, src/out) and excluded only next to a build marker
# (package.json, tsconfig.json, CMakeLists.txt, pom.xml, Cargo.toml, ... in the parent) or holding one
# (CMakeCache.txt, build.ninja), and never when they hold an `__init__.py`; `bin/` and `obj/` only next
# to a .NET project file; any directory holding a `pyvenv.cfg` (virtualenv) or a `conda-meta/` folder (conda
# environment), whatever its name. See `_is_excluded_dir`.
DEFAULT_EXCLUDE_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".next",
        ".nuxt",
        ".vite",
        "coverage",
        ".tox",
    }
)
BUILD_OUTPUT_DIRS = frozenset({"build", "dist", "target", "out"})
# Below the root these names are output folders only next to (or holding) a build marker: see `_is_excluded_dir`.
SOURCE_LIKE_OUTPUT_DIRS = frozenset({"build", "out"})
BUILD_MARKERS_BESIDE = (
    "package.json", "tsconfig.json", "CMakeLists.txt", "meson.build", "build.gradle", "build.gradle.kts",
    "settings.gradle", "settings.gradle.kts", "pom.xml", "setup.py", "pyproject.toml", "Cargo.toml",
)
BUILD_MARKERS_INSIDE = ("CMakeCache.txt", "build.ninja")
DOTNET_OUTPUT_DIRS = frozenset({"bin", "obj"})
DOTNET_PROJECT_SUFFIXES = (".csproj", ".fsproj", ".vbproj", ".sln")
# Files of unknown type larger than this are not read for the secret scan.
MAX_UNKNOWN_TEXT_BYTES = 2 * 1024 * 1024

# High-confidence secret & security patterns (line-level; skip lines with 'gate:ignore')
PRIVATE_KEY_RX = re.compile(
    r"-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|PGP\s+)?PRIVATE\s+KEY-----"
)
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key_header", PRIVATE_KEY_RX),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe_live_key", re.compile(r"\bsk_live_[0-9A-Za-z]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
]

# Bidirectional Unicode override characters (Trojan Source, CVE-2021-42574)
BIDI_CONTROL_RX = re.compile(r"[\u202A-\u202E\u2066-\u2069]")

# Git merge conflict markers at line start. A bare `=======` line is also a Markdown setext heading underline, so it
# is reported only inside a complete `<<<<<<<` ... `=======` ... `>>>>>>>` block; a `<<<<<<<` or `>>>>>>>` line is
# reported on its own too (a half-resolved conflict). See `_conflict_blocks`.
CONFLICT_START_RX = re.compile(r"^<<<<<<<(?:\s|$)")
CONFLICT_SEP_RX = re.compile(r"^=======\s*$")
CONFLICT_END_RX = re.compile(r"^>>>>>>>(?:\s|$)")

TEXT_SUFFIXES = frozenset(
    {
        ".py",
        ".pyw",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".mts",
        ".cts",
        ".html",
        ".htm",
        ".css",
        ".svg",
        ".xml",
        ".csproj",
        ".fsproj",
        ".vbproj",
        ".props",
        ".targets",
        ".json",
        ".toml",
        ".yml",
        ".yaml",
        ".sql",
        ".sh",
        ".bash",
        ".ps1",
        ".psm1",
        ".go",
        ".rs",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".cc",
        ".cs",
        ".java",
        ".kt",
        ".md",
        ".jsx",
        ".jsonc",
    }
)

# JSON-with-comments files: their tools accept // and /* */ comments and trailing commas.
JSONC_NAMES = frozenset({"jsconfig.json", "devcontainer.json", ".devcontainer.json", ".eslintrc.json", ".babelrc.json"})


def _is_jsonc(path: pathlib.Path) -> bool:
    name = path.name.lower()
    if path.suffix.lower() == ".jsonc" or name in JSONC_NAMES:
        return True
    if name.startswith("tsconfig") and name.endswith(".json"):
        return True
    return path.parent.name.lower() in {".vscode", ".devcontainer"} and name.endswith(".json")


def _strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas outside JSON strings. Removed characters become spaces
    (newlines are kept), so line and column numbers in parse errors still point at the original text."""
    chars = list(text)
    n = len(chars)
    code_idx: list[int] = []  # indexes of significant characters outside strings and comments
    i = 0
    while i < n:
        ch = chars[i]
        if ch == '"':
            code_idx.append(i)
            i += 1
            while i < n and chars[i] != '"':
                i += 2 if chars[i] == "\\" else 1
            if i < n:
                code_idx.append(i)
            i += 1
            continue
        if ch == "/" and i + 1 < n and chars[i + 1] in "/*":
            if chars[i + 1] == "/":
                stop = text.find("\n", i)
                stop = n if stop == -1 else stop
            else:
                stop = text.find("*/", i + 2)
                stop = n if stop == -1 else stop + 2
            for k in range(i, stop):
                if chars[k] != "\n":
                    chars[k] = " "
            i = stop
            continue
        if not ch.isspace():
            code_idx.append(i)
        i += 1
    for a, b in zip(code_idx, code_idx[1:]):
        if chars[a] == "," and chars[b] in "}]":
            chars[a] = " "
    return "".join(chars)


def _conflict_blocks(lines: list[str]) -> list[int]:
    """Return 1-based line numbers of conflict markers: every line of a complete <<<<<<< / ======= / >>>>>>> block,
    plus any lone <<<<<<< or >>>>>>> line. A `=======` line outside a block is a setext underline, not a marker."""
    flagged: list[int] = []
    i, n = 0, len(lines)
    while i < n:
        if CONFLICT_START_RX.match(lines[i]):
            sep = end = -1
            for j in range(i + 1, n):
                if CONFLICT_START_RX.match(lines[j]):
                    break
                if sep < 0 and CONFLICT_SEP_RX.match(lines[j]):
                    sep = j
                elif sep >= 0 and CONFLICT_END_RX.match(lines[j]):
                    end = j
                    break
            if sep >= 0 and end >= 0:
                flagged.extend([i + 1, sep + 1, end + 1])
                i = end + 1
                continue
        if CONFLICT_START_RX.match(lines[i]) or CONFLICT_END_RX.match(lines[i]):
            flagged.append(i + 1)
        i += 1
    return flagged


def _decode_text(path: pathlib.Path, raw: bytes) -> str:
    """Decode by BOM (UTF-8/16/32), by PEP 263 coding cookie for Python, else as UTF-8 (raises UnicodeDecodeError)."""
    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return raw.decode("utf-32")
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig")
    if path.suffix.lower() in {".py", ".pyw"}:
        try:
            enc, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
        except SyntaxError:
            enc = "utf-8"
        return raw.decode(enc)
    return raw.decode("utf-8")


def _is_excluded_dir(parent: pathlib.Path, name: str, exclude_dirs: set[str], *, at_root: bool = False) -> bool:
    if name in exclude_dirs:
        return True
    d = parent / name
    if (d / "pyvenv.cfg").is_file() or (d / "conda-meta").is_dir():
        return True
    if name.lower() in BUILD_OUTPUT_DIRS:
        if at_root:
            return True
        if (d / "__init__.py").is_file():
            return False
        if name.lower() not in SOURCE_LIKE_OUTPUT_DIRS:
            return True
        return any((parent / m).is_file() for m in BUILD_MARKERS_BESIDE) or \
            any((d / m).is_file() for m in BUILD_MARKERS_INSIDE)
    if name.lower() in DOTNET_OUTPUT_DIRS:
        try:
            return any(c.suffix.lower() in DOTNET_PROJECT_SUFFIXES for c in parent.iterdir() if c.is_file())
        except OSError:
            return False
    return False


def _safe_which(name: str) -> str | None:
    """shutil.which without the current directory, which Windows searches before PATH.

    The scanned project could otherwise supply its own node.bat, bash.exe, pwsh.cmd and so on.
    A current directory that is itself listed in PATH is still searched, in PATH order."""
    found = shutil.which(name)
    if not found or os.name != "nt" or os.path.dirname(name):
        return found
    here = os.path.normcase(os.path.abspath(os.curdir))
    if os.path.normcase(os.path.dirname(os.path.abspath(found))) != here:
        return found
    exts = [e for e in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(os.pathsep) if e]
    names = [name] if os.path.splitext(name)[1].lower() in {e.lower() for e in exts} else [name + e for e in exts]
    for d in os.environ.get("PATH", "").split(os.pathsep):
        for n in names:
            if d and os.path.isfile(os.path.join(d, n)):
                return os.path.join(d, n)
    return None


@functools.lru_cache(maxsize=32)
def _which_cached(name: str) -> str | None:
    return _safe_which(name)


def _clean_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _run_tool(cmd: list[str], timeout: int, extra_env: dict[str, str] | None = None) -> tuple[int, str, str]:
    env = _clean_env()
    if extra_env:
        env.update(extra_env)
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=env,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except subprocess.TimeoutExpired:
        return 124, "", f"Command timed out after {timeout}s: {' '.join(cmd)}"


# A `/` after one of these characters (or one of the keywords below) starts a JS/TS regex literal, not a division.
_REGEX_PRECEDERS = set("(,=:[!&|?{};+-*%~^")
_REGEX_KEYWORDS = frozenset({"return", "typeof", "case", "do", "else", "in", "of", "new", "delete", "void", "throw", "yield", "await"})


def _regex_literal_end(text: str, i: int) -> int:
    """If text[i] == '/' opens a regex literal, return the index just past it (incl. flags), else -1."""
    j = i - 1
    while j >= 0 and text[j] in " \t":
        j -= 1
    if j >= 0 and text[j] not in _REGEX_PRECEDERS and text[j] != "\n":
        k = j
        while k >= 0 and (text[k].isalnum() or text[k] in "_$"):
            k -= 1
        if text[k + 1 : j + 1] not in _REGEX_KEYWORDS:
            return -1
    n = len(text)
    k = i + 1
    in_class = False
    while k < n:
        c = text[k]
        if c == "\n":
            return -1
        if c == "\\":
            k += 2
            continue
        if c == "[":
            in_class = True
        elif c == "]":
            in_class = False
        elif c == "/" and not in_class:
            k += 1
            while k < n and text[k].isalpha():
                k += 1
            return k
        k += 1
    return -1


def _check_balanced_delimiters(text: str, *, allow_angle: bool = False, lang: str = "") -> str | None:
    """Fast lexer-aware brace/bracket/paren balance checker ignoring strings, // /* */ comments, Rust lifetimes,
    JS/TS regex literals (lang "js") and C# verbatim strings @"..." (lang "cs")."""
    stack: list[tuple[str, int]] = []
    pairs = {")": "(", "]": "[", "}": "{"}
    openers = set(pairs.values())
    is_rust = lang == "rust"
    is_js = lang == "js"
    is_cs = lang == "cs"
    i = 0
    n = len(text)
    line = 1
    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        # C# verbatim / interpolated verbatim strings: @"...", @$"..." and $@"..." (the `$` is an ordinary
        # character here); "" is the only escape
        if is_cs and (text.startswith('@"', i) or text.startswith('@$"', i)):
            k = text.index('"', i) + 1
            while k < n:
                if text[k] == '"':
                    if k + 1 < n and text[k + 1] == '"':
                        k += 2
                        continue
                    break
                k += 1
            line += text.count("\n", i, k)
            i = k + 1
            continue
        # Line comment //
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            i = n if nl == -1 else nl
            continue
        # Block comment /* ... */
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            if end == -1:
                return f"Unclosed block comment starting at line {line}"
            line += text.count("\n", i, end + 2)
            i = end + 2
            continue
        if is_js and ch == "/":
            end_rx = _regex_literal_end(text, i)
            if end_rx != -1:
                i = end_rx
                continue
        # Rust lifetimes ('a, 'static, '_) vs char literals ('x', '\n', '\x7f')
        if is_rust and ch == "'":
            if i + 2 < n and text[i + 1] == "\\":
                # Escaped char literal like '\n' or '\u{...}'
                end_q = text.find("'", i + 2)
                nl = text.find("\n", i + 2)
                if end_q != -1 and (nl == -1 or end_q < nl):
                    i = end_q + 1
                    continue
            elif i + 2 < n and text[i + 2] == "'":
                # Single-char literal like 'x'
                i += 3
                continue
            else:
                # Lifetime identifier like 'a or 'static -> consume identifier only
                i += 1
                while i < n and (text[i].isalnum() or text[i] == "_"):
                    i += 1
                continue
        # Quoted strings (' " `)
        if ch in ('"', "'", "`"):
            quote = ch
            start_line = line
            i += 1
            closed = False
            while i < n:
                c = text[i]
                if c == "\\":
                    i += 2
                    continue
                if c == "\n":
                    if quote in ('"', "'"):
                        # Unescaped newline inside single/double string
                        break
                    line += 1
                if c == quote:
                    closed = True
                    i += 1
                    break
                i += 1
            if not closed and quote == "`":
                return f"Unclosed template literal starting at line {start_line}"
            continue
        if ch in openers:
            stack.append((ch, line))
        elif ch in pairs:
            if not stack:
                return f"Unexpected closing '{ch}' at line {line}"
            top, top_line = stack.pop()
            if top != pairs[ch]:
                return f"Mismatched '{ch}' at line {line} (expected closing for '{top}' from line {top_line})"
        i += 1
    if stack:
        top, top_line = stack[-1]
        return f"Unclosed '{top}' opened at line {top_line}"
    _ = allow_angle
    return None


# `<` starts a JSX element after one of these characters, after `=>`, or after one of the keywords below.
_JSX_PRECEDERS = frozenset("(,=:[!&|?{};")
_JSX_KEYWORDS = frozenset({"return", "yield", "await", "case", "default", "else", "do"})
_JSX_NAME_RX = re.compile(r"[A-Za-z_$][\w$.:-]*")


def _blank_jsx_checked(text: str) -> tuple[str, bool]:
    """(`_blank_jsx_raw(text)`, True), or (text unchanged, False) when the JSX nests deeper than the recursion limit
    allows."""
    try:
        return _blank_jsx_raw(text), True
    except RecursionError:
        return text, False


def _blank_jsx(text: str) -> str:
    """`_blank_jsx_raw`; text nested too deep to scan comes back unchanged (see `_blank_jsx_checked`)."""
    return _blank_jsx_checked(text)[0]


def _blank_jsx_raw(text: str) -> str:
    """Blank JSX text, tag markup and attribute strings in .jsx/.tsx source (newlines kept), so `(`, `'` or `/` in
    text like `<p>Don't (incl. tax)</p>` or `<img src={u} />` does not count as code. Expression containers `{...}`
    stay, so their braces and parentheses are still checked. A `<` that does not parse as a complete element with
    its closing tag (a comparison, a TS generic such as `<T,>` or `<T extends X>`, broken JSX) is left as it is, and
    anything blanked while trying it is restored."""
    n = len(text)
    ranges: list[tuple[int, int]] = []

    def skip_ws(j: int) -> int:
        while j < n and text[j].isspace():
            j += 1
        return j

    def jsx_may_start(i: int, last: int) -> bool:
        if not (i + 1 < n and (text[i + 1].isalpha() or text[i + 1] in "_$>")):
            return False
        if last < 0:
            return True
        c = text[last]
        if c in _JSX_PRECEDERS or (c == ">" and last > 0 and text[last - 1] == "="):
            return True
        if c.isalnum() or c in "_$":
            k = last
            while k >= 0 and (text[k].isalnum() or text[k] in "_$"):
                k -= 1
            return text[k + 1 : last + 1] in _JSX_KEYWORDS
        return False

    def scan_js(i: int, in_container: bool) -> int:
        """Scan code from i. In a container, return the index of its closing `}` (-1 if none); else return n."""
        depth = 0
        last = -1  # index of the last significant character
        while i < n:
            ch = text[i]
            if ch == "/" and i + 1 < n and text[i + 1] == "/":
                nl = text.find("\n", i)
                i = n if nl == -1 else nl
                continue
            if ch == "/" and i + 1 < n and text[i + 1] == "*":
                end = text.find("*/", i + 2)
                i = n if end == -1 else end + 2
                continue
            if ch in "'\"`":
                k = i + 1
                while k < n and text[k] != ch:
                    if text[k] == "\\":
                        k += 1
                    elif text[k] == "\n" and ch != "`":
                        break
                    k += 1
                last = min(k, n - 1)
                i = k + 1
                continue
            if ch == "/":
                end_rx = _regex_literal_end(text, i)
                if end_rx != -1:
                    last = end_rx - 1
                    i = end_rx
                    continue
            if ch == "<" and jsx_may_start(i, last):
                end = scan_element(i)
                if end > 0:
                    last = end - 1
                    i = end
                    continue
            if ch in "{([":
                depth += 1
            elif ch in "})]":
                if ch == "}" and depth == 0 and in_container:
                    return i
                depth = max(depth - 1, 0)
            if not ch.isspace():
                last = i
            i += 1
        return -1 if in_container else n

    def scan_element(start: int) -> int:
        """Parse the element at text[start] == '<'; return the index after it, or -1 (ranges rolled back)."""
        mark = len(ranges)
        end = parse_element(start)
        if end < 0:
            del ranges[mark:]
        return end

    def parse_element(start: int) -> int:
        j = start + 1
        if j < n and text[j] == ">":  # fragment <>...</>
            name, j = "", j + 1
        else:
            m = _JSX_NAME_RX.match(text, j)
            if not m:
                return -1
            name, j = m.group(0), m.end()
            seg = start
            while True:
                j = skip_ws(j)
                if j >= n:
                    return -1
                c = text[j]
                if c == ">":
                    j += 1
                    break
                if c == "/" and text.startswith("/>", j):
                    ranges.append((seg, j + 2))
                    return j + 2
                if c == "{":  # {...spread}
                    ranges.append((seg, j))
                    close = scan_js(j + 1, True)
                    if close < 0:
                        return -1
                    seg = j = close + 1
                    continue
                m = _JSX_NAME_RX.match(text, j)
                if not m:
                    return -1  # `<T,>` or not a tag at all
                j = skip_ws(m.end())
                if j < n and text[j] == "=":
                    j = skip_ws(j + 1)
                    if j < n and text[j] in "\"'":
                        k = text.find(text[j], j + 1)
                        if k < 0:
                            return -1
                        j = k + 1
                    elif j < n and text[j] == "{":
                        ranges.append((seg, j))
                        close = scan_js(j + 1, True)
                        if close < 0:
                            return -1
                        seg = j = close + 1
                    else:
                        return -1
            ranges.append((seg, j))
        # Children: text, {containers}, nested elements, then the closing tag.
        seg = j
        while j < n:
            c = text[j]
            if c == "{":
                ranges.append((seg, j))
                close = scan_js(j + 1, True)
                if close < 0:
                    return -1
                seg = j = close + 1
                continue
            if c == "<":
                if text.startswith("</", j):
                    k = text.find(">", j)
                    if k < 0 or text[j + 2 : k].strip() != name:
                        return -1
                    ranges.append((seg, k + 1))
                    return k + 1
                ranges.append((seg, j))
                end = scan_element(j)
                if end < 0:
                    return -1
                seg = j = end
                continue
            j += 1
        return -1

    scan_js(0, False)
    if not ranges:
        return text
    chars = list(text)
    for a, b in ranges:
        for k in range(a, b):
            if chars[k] != "\n":
                chars[k] = " "
    return "".join(chars)


class _HTMLInspector(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.ids: dict[str, list[int]] = {}
        self.scripts: list[dict[str, Any]] = []
        self.styles: list[dict[str, Any]] = []
        self._in_script: dict[str, Any] | None = None
        self._in_style: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        line, _ = self.getpos()
        if "id" in attr_map and attr_map["id"].strip():
            dom_id = attr_map["id"].strip()
            self.ids.setdefault(dom_id, []).append(line)
        if t == "script":
            if "src" not in attr_map:
                self._in_script = {
                    "type": attr_map.get("type", "").strip().lower(),
                    "line": line,
                    "chunks": [],
                }
        elif t == "style":
            self._in_style = {"line": line, "chunks": []}

    def handle_data(self, data: str) -> None:
        if self._in_script is not None:
            self._in_script["chunks"].append(data)
        elif self._in_style is not None:
            self._in_style["chunks"].append(data)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "script" and self._in_script is not None:
            self._in_script["content"] = "".join(self._in_script.pop("chunks"))
            self.scripts.append(self._in_script)
            self._in_script = None
        elif t == "style" and self._in_style is not None:
            self._in_style["content"] = "".join(self._in_style.pop("chunks"))
            self.styles.append(self._in_style)
            self._in_style = None


# Compiles argv[1] as a classic script (no module wrapper, no ESM detection) and prints the SyntaxError.
_VM_SCRIPT_CHECK = (
    "const fs=require('fs'),vm=require('vm');"
    "try{new vm.Script(fs.readFileSync(process.argv[1],'utf8'),{filename:process.argv[2]});}"
    "catch(e){console.error(String(e&&e.stack||e).split('\\n').filter(Boolean).slice(0,4).join('\\n'));"
    "process.exit(1);}"
)


def _check_node_script(
    code: str,
    *,
    is_module: bool,
    label: str,
    timeout: int,
    node_bin: str | None,
    skipped_tools: set[str],
) -> list[dict[str, Any]]:
    if not node_bin:
        skipped_tools.add("node")
        return []
    # A module is checked as .mjs. A classic script is compiled with vm.Script, the browser's classic-script grammar:
    # `import`/`export` and a top-level `return` fail, and `const module = ...` is fine (a .cjs file would be wrapped
    # as CommonJS, where module/exports/require are already declared, and `node --check` on a .js file may
    # auto-detect ESM).
    suffix = ".mjs" if is_module else ".js"
    with tempfile.NamedTemporaryFile(
        "w", suffix=suffix, encoding="utf-8", delete=False
    ) as tf:
        tf.write(code)
        tmp_path = tf.name
    try:
        cmd = [node_bin, "--check", tmp_path] if is_module else [node_bin, "-e", _VM_SCRIPT_CHECK, tmp_path, label]
        rc, _, err = _run_tool(cmd, timeout)
        gate = "node --check"  # one gate name for module and classic scripts (a public JSON contract)
        if rc == 124:
            return [{"file": label, "category": "timeout", "gate": gate, "message": err}]
        if rc != 0:
            cleaned = err.replace(tmp_path, label)
            return [{"file": label, "category": "syntax", "gate": gate, "message": cleaned}]
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
    return []


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(s))
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


HEX_RX = re.compile(r"[0-9a-fA-F]+")
ENTROPY_ASSIGN_RX = re.compile(
    r"\b[A-Za-z0-9_]*(?:SECRET|TOKEN|API_?KEY|PASSWORD|PASSWD|PRIVATE_?KEY)[A-Za-z0-9_]*\s*[:=]\s*['\"]([A-Za-z0-9+/=_\-]{20,})['\"]",
    re.I,
)


def _scan_python_ast_sinks(pstr: str, tree: ast.AST, lines: list[str], strict: bool) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Detect dangerous Python execution sinks via AST (suppressible per line with `# gate:ignore`)."""
    errs: list[dict[str, Any]] = []
    warns: list[dict[str, Any]] = []
    bucket = errs if strict else warns

    # Resolve import aliases so `import subprocess as sp`, `from os import system` and
    # `from pickle import loads as l` match the same sinks as the dotted names.
    module_alias: dict[str, str] = {}
    name_alias: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    module_alias[alias.asname] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for alias in node.names:
                if alias.name != "*":
                    name_alias[alias.asname or alias.name] = f"{node.module}.{alias.name}"

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        lno = getattr(node, "lineno", 1)
        if 1 <= lno <= len(lines) and "gate:ignore" in lines[lno - 1]:
            continue
        func_name = ""
        if isinstance(node.func, ast.Name):
            func_name = name_alias.get(node.func.id, node.func.id)
        elif isinstance(node.func, ast.Attribute):
            owner = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
            if owner:
                owner = module_alias.get(owner) or name_alias.get(owner) or owner
            func_name = f"{owner}.{node.func.attr}" if owner else node.func.attr

        if func_name in {"eval", "exec"}:
            bucket.append({"file": pstr, "category": "security", "gate": f"ast_{func_name}", "message": f"Line {lno}: dangerous dynamic execution call '{func_name}()'"})
        elif func_name in {"os.system", "os.popen"}:
            bucket.append({"file": pstr, "category": "security", "gate": "ast_os_shell", "message": f"Line {lno}: shell command execution sink '{func_name}()'"})
        elif func_name in {"pickle.loads", "pickle.load", "marshal.loads", "marshal.load"}:
            bucket.append({"file": pstr, "category": "security", "gate": "ast_pickle_load", "message": f"Line {lno}: unsafe deserialization '{func_name}()'"})
        elif func_name in {"yaml.unsafe_load", "yaml.unsafe_load_all"}:
            bucket.append({"file": pstr, "category": "security", "gate": "ast_unsafe_yaml", "message": f"Line {lno}: {func_name}() constructs arbitrary Python objects"})
        elif func_name in {"yaml.load", "yaml.load_all"}:
            # The Loader may be passed by keyword or as the second positional argument.
            loader = next((kw.value for kw in node.keywords if kw.arg == "Loader"), None)
            if loader is None and len(node.args) >= 2:
                loader = node.args[1]
            loader_name = (getattr(loader, "id", "") or getattr(loader, "attr", "")) if isinstance(loader, (ast.Name, ast.Attribute)) else ""
            if "Safe" not in loader_name:
                bucket.append({"file": pstr, "category": "security", "gate": "ast_unsafe_yaml", "message": f"Line {lno}: {func_name}() without SafeLoader"})
        elif func_name.startswith("subprocess."):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    bucket.append({"file": pstr, "category": "security", "gate": "ast_shell_true", "message": f"Line {lno}: '{func_name}(..., shell=True)' command-injection risk"})
    return errs, warns


def _run_project_checks(targets: list[pathlib.Path], timeout: int, skipped_tools: set[str]) -> list[dict[str, Any]]:
    """Auto-detect project manifests (tsconfig, Cargo.toml, go.mod, *.csproj) and run native build/type checks."""
    errors: list[dict[str, Any]] = []
    seen_dirs: set[pathlib.Path] = set()
    for t in targets:
        d = t.resolve() if t.is_dir() else t.resolve().parent
        if d in seen_dirs or not d.is_dir():
            continue
        seen_dirs.add(d)

        # TypeScript
        if (d / "tsconfig.json").exists():
            tsc = _safe_which("tsc")
            npx = _safe_which("npx")
            cmd = [tsc, "--noEmit", "-p", str(d / "tsconfig.json")] if tsc else ([npx, "--no-install", "tsc", "--noEmit", "-p", str(d / "tsconfig.json")] if npx else None)
            if cmd:
                rc, out, err = _run_tool(cmd, timeout)
                if rc == 124:
                    errors.append({"file": str(d / "tsconfig.json"), "category": "timeout", "gate": "project_tsc", "message": err})
                elif rc != 0:
                    errors.append({"file": str(d / "tsconfig.json"), "category": "syntax", "gate": "project_tsc", "message": (out or err)[:400]})
            else:
                skipped_tools.add("tsc")

        # Rust
        if (d / "Cargo.toml").exists():
            cargo = _safe_which("cargo")
            if cargo:
                rc, out, err = _run_tool([cargo, "check", "--manifest-path", str(d / "Cargo.toml"), "--all-targets"], timeout)
                if rc != 0:
                    errors.append({"file": str(d / "Cargo.toml"), "category": "timeout" if rc == 124 else "syntax", "gate": "project_cargo_check", "message": (err or out)[:400]})
            else:
                skipped_tools.add("cargo")

        # Go
        if (d / "go.mod").exists():
            go_bin = _safe_which("go")
            if go_bin:
                try:
                    proc = subprocess.run([go_bin, "vet", "./..."], cwd=str(d), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, env=_clean_env())
                    if proc.returncode != 0:
                        errors.append({"file": str(d / "go.mod"), "category": "syntax", "gate": "project_go_vet", "message": (proc.stderr or proc.stdout).strip()[:400]})
                except subprocess.TimeoutExpired:
                    errors.append({"file": str(d / "go.mod"), "category": "timeout", "gate": "project_go_vet", "message": f"go vet timed out after {timeout}s"})
            else:
                skipped_tools.add("go")

        # C# / .NET
        csprojs = list(d.glob("*.csproj"))
        if csprojs:
            dotnet = _safe_which("dotnet")
            if dotnet:
                for cs in csprojs:
                    rc, out, err = _run_tool([dotnet, "build", str(cs), "--no-restore", "-nologo"], timeout)
                    if rc != 0:
                        errors.append({"file": str(cs), "category": "timeout" if rc == 124 else "syntax", "gate": "project_dotnet_build", "message": (out or err)[:400]})
            else:
                skipped_tools.add("dotnet")
    return errors


def _scan_security_and_hygiene(
    path: pathlib.Path, raw_bytes: bytes, text: str, *, strict_security: bool = False
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (errors, warnings) for security, Trojan Source, entropy secrets, BOM/CRLF shebangs, and conflict markers."""
    errors: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    pstr = str(path)
    lines = text.splitlines()

    # 1. Trojan Source bidi controls
    for m in BIDI_CONTROL_RX.finditer(text):
        line_no = text.count("\n", 0, m.start()) + 1
        line_text = lines[line_no - 1] if line_no <= len(lines) else ""
        if "gate:ignore" in line_text:
            continue
        errors.append(
            {
                "file": pstr,
                "category": "security",
                "gate": "trojan_source_bidi",
                "message": f"Line {line_no}: disallowed bidirectional Unicode control U+{ord(m.group(0)):04X}",
            }
        )

    # 2. High-confidence secret literals & high-entropy secret assignments
    for line_no, line in enumerate(lines, 1):
        if "gate:ignore" in line:
            continue
        for rule_name, rx in SECRET_PATTERNS:
            if rx.search(line):
                errors.append(
                    {
                        "file": pstr,
                        "category": "security",
                        "gate": rule_name,
                        "message": f"Line {line_no}: high-confidence secret pattern '{rule_name}' detected",
                    }
                )
        em = ENTROPY_ASSIGN_RX.search(line)
        if em:
            val = em.group(1)
            if not any(ph in val.lower() for ph in ("example", "placeholder", "dummy", "changeme", "your_")):
                ent = _shannon_entropy(val)
                # Hex strings carry at most log2(16) = 4 bits/char, so they get a hex-relative threshold.
                threshold = 3.0 if HEX_RX.fullmatch(val) else 4.0
                if ent >= threshold:
                    bucket = errors if strict_security else warnings
                    bucket.append(
                        {
                            "file": pstr,
                            "category": "security",
                            "gate": "high_entropy_secret",
                            "message": f"Line {line_no}: suspicious high-entropy credential literal (H={ent:.2f} bits/char)",
                        }
                    )

    # 3. Git merge conflict markers (complete blocks only)
    for line_no in _conflict_blocks(lines):
        line_text = lines[line_no - 1]
        if "gate:ignore" in line_text:
            continue
        errors.append(
            {
                "file": pstr,
                "category": "structural",
                "gate": "merge_conflict_marker",
                "message": f"Line {line_no}: unresolved git merge conflict marker '{line_text.strip()[:20]}'",
            }
        )

    # 4. UTF-8 BOM & CRLF shebang checks
    has_bom = raw_bytes.startswith(b"\xef\xbb\xbf")
    if has_bom and path.suffix.lower() in {".json", ".sh", ".bash", ".py"}:
        errors.append(
            {
                "file": pstr,
                "category": "structural",
                "gate": "utf8_bom",
                "message": "UTF-8 BOM detected (breaks strict JSON parsers and Unix shebang execution)",
            }
        )
    if raw_bytes.startswith(b"#!"):
        first_nl = raw_bytes.find(b"\n")
        if first_nl > 0 and raw_bytes[first_nl - 1 : first_nl] == b"\r":
            errors.append(
                {
                    "file": pstr,
                    "category": "structural",
                    "gate": "crlf_shebang",
                    "message": "CRLF (\\r\\n) line ending on shebang line breaks Linux/container execution",
                }
            )

    return errors, warnings


def _is_dockerfile(path: pathlib.Path) -> bool:
    name = path.name
    return name == "Dockerfile" or name.startswith("Dockerfile.") or path.suffix.lower() == ".dockerfile"


def _read_unknown_text(path: pathlib.Path) -> tuple[bytes, str] | None:
    """Read a file of unknown type (.env, *.pem, *.key, id_rsa, LICENSE, ...) for the secret/hygiene scan.
    Text that is not UTF-8 (a Latin-1 `.env`, say) is decoded as Latin-1, which maps every byte, so the ASCII secret
    patterns still match. Returns None for binary (NUL bytes) or unreadable files; the caller handles oversized ones."""
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:8192] and not raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return None
    try:
        return raw, _decode_text(path, raw)
    except (UnicodeDecodeError, LookupError):
        return raw, raw.decode("latin-1")


def check_file(
    path: pathlib.Path,
    *,
    timeout: int = 15,
    enable_security: bool = True,
    strict_security: bool = False,
    enable_external: bool = False,
    skipped_tools: set[str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Check a single file and return (errors, warnings)."""
    errors, warnings, _ = _check_file(
        path,
        timeout=timeout,
        enable_security=enable_security,
        strict_security=strict_security,
        enable_external=enable_external,
        skipped_tools=skipped_tools,
    )
    return errors, warnings


def _check_file(
    path: pathlib.Path,
    *,
    timeout: int = 15,
    enable_security: bool = True,
    strict_security: bool = False,
    enable_external: bool = False,
    skipped_tools: set[str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
    """Check a single file; return (errors, warnings, checked). Files of unknown type that decode as text get the
    security/hygiene scan only; binary files are not checked."""
    if skipped_tools is None:
        skipped_tools = set()
    errors: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    pstr = str(path)
    # External tools get the absolute path: a relative name that starts with "-" or "@" would be read as an option.
    tool_path = os.path.abspath(pstr)

    def run_on_file(cmd: list[str], extra_env: dict[str, str] | None = None) -> tuple[int, str, str]:
        rc, out, err = _run_tool(cmd, timeout, extra_env)
        return rc, out.replace(tool_path, pstr), err.replace(tool_path, pstr)

    suffix = path.suffix.lower()
    is_dockerfile = _is_dockerfile(path)

    if suffix not in TEXT_SUFFIXES and not is_dockerfile:
        try:
            size = path.stat().st_size
        except OSError:
            size = 0
        if size > MAX_UNKNOWN_TEXT_BYTES:
            warnings.append({
                "file": pstr, "category": "env", "gate": "unscanned_large_file",
                "message": f"Not secret-scanned: {size} bytes is over the {MAX_UNKNOWN_TEXT_BYTES}-byte limit for "
                           "files of unknown type; check it separately.",
            })
            return errors, warnings, False
        loaded = _read_unknown_text(path)
        if loaded is None:
            return errors, warnings, False
        if enable_security:
            sec_err, sec_warn = _scan_security_and_hygiene(path, loaded[0], loaded[1], strict_security=strict_security)
            errors.extend(sec_err)
            warnings.extend(sec_warn)
        return errors, warnings, True

    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        errors.append({"file": pstr, "category": "env", "gate": "read_file", "message": str(exc)})
        return errors, warnings, True

    try:
        text = _decode_text(path, raw_bytes)
    except (UnicodeDecodeError, LookupError) as exc:
        errors.append(
            {
                "file": pstr,
                "category": "syntax",
                "gate": "utf8_decode",
                "message": f"Invalid UTF-8 encoding: {exc}",
            }
        )
        return errors, warnings, True

    if enable_security:
        sec_err, sec_warn = _scan_security_and_hygiene(path, raw_bytes, text, strict_security=strict_security)
        errors.extend(sec_err)
        warnings.extend(sec_warn)

    node_bin = _which_cached("node") if suffix in {".js", ".mjs", ".cjs", ".html", ".htm"} else None

    # --- Python (in-memory AST + compile: zero __pycache__ pollution!) ---
    if suffix in {".py", ".pyw"}:
        src_clean = text.lstrip("\ufeff")
        try:
            tree = ast.parse(src_clean, filename=pstr)
            compile(tree, pstr, "exec")
        except (SyntaxError, ValueError) as exc:
            errors.append(
                {
                    "file": pstr,
                    "category": "syntax",
                    "gate": "python_compile",
                    "message": f"{type(exc).__name__}: {exc}",
                }
            )
        else:
            if enable_security:
                ast_err, ast_warn = _scan_python_ast_sinks(pstr, tree, src_clean.splitlines(), strict_security)
                errors.extend(ast_err)
                warnings.extend(ast_warn)
        if enable_external:
            ruff_bin = _which_cached("ruff")
            if ruff_bin:
                rc, out, err = run_on_file([ruff_bin, "check", "--quiet", tool_path])
                if rc == 124:
                    errors.append({"file": pstr, "category": "timeout", "gate": "ruff", "message": err})
                elif rc != 0:
                    errors.append(
                        {"file": pstr, "category": "structural", "gate": "ruff", "message": out or err}
                    )
            else:
                skipped_tools.add("ruff")

    # --- JavaScript ---
    elif suffix in {".js", ".mjs", ".cjs"}:
        if node_bin:
            rc, _, err = run_on_file([node_bin, "--check", tool_path])
            if rc == 124:
                errors.append({"file": pstr, "category": "timeout", "gate": "node --check", "message": err})
            elif rc != 0:
                errors.append({"file": pstr, "category": "syntax", "gate": "node --check", "message": err})
        else:
            skipped_tools.add("node")
            bal = _check_balanced_delimiters(text, lang="js")
            if bal:
                errors.append({"file": pstr, "category": "syntax", "gate": "js_balance", "message": bal})

    # --- HTML (duplicate IDs + inline <script> node --check + inline JSON + <style> balance) ---
    elif suffix in {".html", ".htm"}:
        inspector = _HTMLInspector()
        try:
            inspector.feed(text)
            inspector.close()
        except Exception as exc:
            errors.append({"file": pstr, "category": "syntax", "gate": "html_parse", "message": str(exc)})
        else:
            for dom_id, lines in inspector.ids.items():
                if len(lines) > 1:
                    errors.append(
                        {
                            "file": pstr,
                            "category": "structural",
                            "gate": "html_duplicate_id",
                            "message": f"Duplicate DOM id='{dom_id}' on lines {lines}",
                        }
                    )
            for idx, sc in enumerate(inspector.scripts, 1):
                stype = sc["type"]
                body = sc["content"].strip()
                if not body:
                    continue
                if stype in {"application/json", "importmap", "application/ld+json"}:
                    try:
                        json.loads(body)
                    except json.JSONDecodeError as exc:
                        errors.append(
                            {
                                "file": pstr,
                                "category": "syntax",
                                "gate": f"html_inline_json#{idx}",
                                "message": f"<script type='{stype}'> at line {sc['line']}: {exc}",
                            }
                        )
                elif stype in {"", "text/javascript", "application/javascript", "module"}:
                    # Only type="module" is a module; a classic script with import/export is a browser SyntaxError.
                    is_mod = stype == "module"
                    label = f"{pstr}#inline-script-{idx}(line:{sc['line']})"
                    errors.extend(
                        _check_node_script(
                            body,
                            is_module=is_mod,
                            label=label,
                            timeout=timeout,
                            node_bin=node_bin,
                            skipped_tools=skipped_tools,
                        )
                    )
            for idx, st in enumerate(inspector.styles, 1):
                bal = _check_balanced_delimiters(st["content"])
                if bal:
                    errors.append(
                        {
                            "file": pstr,
                            "category": "syntax",
                            "gate": f"html_inline_css#{idx}",
                            "message": f"<style> at line {st['line']}: {bal}",
                        }
                    )

    # --- JSON (JSONC for tsconfig*.json, jsconfig.json, .vscode/*.json, devcontainer.json, .eslintrc.json, *.jsonc) ---
    elif suffix in {".json", ".jsonc"}:
        src_json = text.lstrip("\ufeff")
        if _is_jsonc(path):
            src_json = _strip_jsonc(src_json)
        try:
            json.loads(src_json)
        except json.JSONDecodeError as exc:
            errors.append({"file": pstr, "category": "syntax", "gate": "json_parse", "message": str(exc)})

    # --- TOML ---
    elif suffix == ".toml":
        if tomllib is not None:
            try:
                tomllib.loads(text)
            except Exception as exc:
                errors.append({"file": pstr, "category": "syntax", "gate": "toml_parse", "message": str(exc)})
        else:
            skipped_tools.add("tomllib(py>=3.11)")

    # --- XML / SVG / MSBuild project files ---
    elif suffix in {".xml", ".svg", ".csproj", ".fsproj", ".vbproj", ".props", ".targets"}:
        try:
            ET.fromstring(text.lstrip("\ufeff"))
        except ET.ParseError as exc:
            errors.append({"file": pstr, "category": "syntax", "gate": "xml_parse", "message": str(exc)})

    # --- YAML ---
    elif suffix in {".yml", ".yaml"}:
        if yaml is not None:
            try:
                list(yaml.safe_load_all(text))
            except Exception as exc:
                errors.append({"file": pstr, "category": "syntax", "gate": "yaml_parse", "message": str(exc)})
        else:
            skipped_tools.add("PyYAML")
            for lno, ln in enumerate(text.splitlines(), 1):
                if "\t" in ln and not ln.lstrip().startswith("#"):
                    errors.append(
                        {
                            "file": pstr,
                            "category": "syntax",
                            "gate": "yaml_tabs",
                            "message": f"Line {lno}: tab character found in YAML indentation",
                        }
                    )
                    break

    # --- CSS ---
    elif suffix == ".css":
        bal = _check_balanced_delimiters(text)
        if bal:
            errors.append({"file": pstr, "category": "syntax", "gate": "css_balance", "message": bal})

    # --- TypeScript / JSX / Go / Rust / C / C++ / C# / Java / Kotlin ---
    elif suffix in {".ts", ".tsx", ".mts", ".cts", ".jsx", ".go", ".rs", ".c", ".h", ".cpp", ".hpp", ".cc", ".cs", ".java", ".kt"}:
        lang = {".rs": "rust", ".cs": "cs", ".ts": "js", ".tsx": "js", ".mts": "js", ".cts": "js", ".jsx": "js"}.get(suffix, "")
        # JSX text and tag markup are not code: blank them (expression containers `{...}` stay) before the check.
        # JSX nested deeper than the recursion limit is not checked: a warning says so.
        checked, ok = _blank_jsx_checked(text) if suffix in {".jsx", ".tsx"} else (text, True)
        bal = _check_balanced_delimiters(checked, lang=lang) if ok else None
        if not ok:
            warnings.append({"file": pstr, "category": "env", "gate": "jsx_nesting_too_deep",
                             "message": "JSX nests too deep for the delimiter check; it was not checked."})
        if bal:
            errors.append({"file": pstr, "category": "syntax", "gate": "delimiter_balance", "message": bal})
        if enable_external:
            if suffix == ".go":
                gofmt = _which_cached("gofmt")
                if gofmt:
                    rc, _, err = run_on_file([gofmt, "-e", tool_path])
                    if rc != 0:
                        errors.append({"file": pstr, "category": "syntax", "gate": "gofmt", "message": err})
                else:
                    skipped_tools.add("gofmt")
            elif suffix in {".c", ".cpp", ".cc"}:
                cc = _which_cached("clang") or _which_cached("gcc")
                if cc:
                    rc, _, err = run_on_file([cc, "-fsyntax-only", tool_path])
                    if rc != 0:
                        errors.append({"file": pstr, "category": "syntax", "gate": cc, "message": err})
                else:
                    skipped_tools.add("clang/gcc")

    # --- SQL ---
    elif suffix == ".sql":
        # Strip -- line comments before delimiter check
        cleaned = re.sub(r"--[^\n]*", "", text)
        bal = _check_balanced_delimiters(cleaned)
        if bal:
            errors.append({"file": pstr, "category": "syntax", "gate": "sql_balance", "message": bal})

    # --- Shell scripts ---
    elif suffix in {".sh", ".bash"}:
        sh_bin = _which_cached("bash") or _which_cached("sh")
        if sh_bin:
            rc, _, err = run_on_file([sh_bin, "-n", tool_path])
            if rc == 124:
                errors.append({"file": pstr, "category": "timeout", "gate": "sh -n", "message": err})
            elif rc != 0:
                errors.append({"file": pstr, "category": "syntax", "gate": "sh -n", "message": err})
        else:
            skipped_tools.add("bash/sh")

    # --- PowerShell scripts ---
    elif suffix in {".ps1", ".psm1"}:
        ps_bin = _which_cached("pwsh") or _which_cached("powershell")
        if ps_bin:
            # The path goes through the environment, never into the command text: PowerShell also reads
            # U+2018, U+2019, U+201A and U+201B as quote characters, so a quoted file name could end the string
            # and run the rest of the name as code.
            ps_cmd = (
                "$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile("
                "$env:SBVL_PS_FILE, [ref]$null, [ref]$e); "
                "if ($e.Count -gt 0) { $e | ForEach-Object { [Console]::Error.WriteLine($_.ToString()) }; exit 1 }"
            )
            rc, _, err = run_on_file([ps_bin, "-NoProfile", "-Command", ps_cmd], {"SBVL_PS_FILE": tool_path})
            if rc == 124:
                errors.append({"file": pstr, "category": "timeout", "gate": "ps_parse", "message": err})
            elif rc != 0:
                errors.append({"file": pstr, "category": "syntax", "gate": "ps_parse", "message": err})
        else:
            skipped_tools.add("powershell/pwsh")

    # --- Dockerfile ---
    elif is_dockerfile:
        non_comment = [
            ln.strip()
            for ln in text.splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        if not non_comment or not any(ln.upper().startswith("FROM ") for ln in non_comment):
            errors.append(
                {
                    "file": pstr,
                    "category": "structural",
                    "gate": "dockerfile_from",
                    "message": "Dockerfile is missing a valid FROM instruction",
                }
            )
        if enable_external:
            hadolint = _which_cached("hadolint")
            if hadolint:
                rc, out, err = run_on_file([hadolint, "--failure-threshold", "warning", tool_path])
                if rc != 0:
                    errors.append(
                        {"file": pstr, "category": "structural", "gate": "hadolint", "message": out or err}
                    )
            else:
                skipped_tools.add("hadolint")

    return errors, warnings, True


def _compute_exit_code(errors: list[dict[str, Any]]) -> int:
    if not errors:
        return 0
    cats = {e["category"] for e in errors}
    if "security" in cats:
        return 3
    if "syntax" in cats:
        return 1
    if "structural" in cats:
        return 2
    if "timeout" in cats or "env" in cats:
        return 5
    return 1


def _iter_files(
    targets: list[pathlib.Path], exclude_dirs: set[str], excluded: list[str] | None = None
) -> tuple[list[pathlib.Path], list[str]]:
    files: list[pathlib.Path] = []
    missing: list[str] = []
    for target in targets:
        if not target.exists():
            missing.append(str(target))
            continue
        if target.is_file():
            files.append(target)
        elif target.is_dir():
            for root, dirs, filenames in os.walk(target):
                parent = pathlib.Path(root)
                keep = []
                for d in sorted(dirs):
                    if _is_excluded_dir(parent, d, exclude_dirs, at_root=parent == target):
                        if excluded is not None:
                            excluded.append(str(parent / d))
                    else:
                        keep.append(d)
                dirs[:] = keep
                for fn in sorted(filenames):
                    files.append(parent / fn)
    return files, missing


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=(
            "Multi-stack deterministic static, syntax, inline-HTML, and security gate runner. "
            "Exit codes: 0=pass, 1=syntax, 2=structural, 3=security, 4=bad-args/missing/no-files, 5=timeout/env."
        )
    )
    p.add_argument("targets", nargs="+", help="Files or directories to verify.")
    p.add_argument("--json", action="store_true", help="Emit machine-readable JSON report to stdout.")
    p.add_argument("--no-security", action="store_true", help="Disable secret/Trojan-Source/AST-sink/conflict checks.")
    p.add_argument(
        "--strict-security",
        action="store_true",
        help="Promote Python AST dangerous sinks (eval/exec/shell=True/pickle/unsafe yaml) and high-entropy secret warnings to exit-3 errors.",
    )
    p.add_argument(
        "--external",
        action="store_true",
        help="Also invoke auto-detected external per-file linters/compilers (ruff, gofmt, clang/gcc, hadolint).",
    )
    p.add_argument(
        "--project-check",
        action="store_true",
        help="Auto-detect project manifests (tsconfig.json, Cargo.toml, go.mod, *.csproj) and run native build/type checks.",
    )
    p.add_argument("--timeout", type=int, default=15, help="Per-tool subprocess timeout in seconds (default: 15).")
    p.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Additional directory name(s) to exclude (may be repeated).",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    targets = [pathlib.Path(t) for t in args.targets]
    exclude_dirs = set(DEFAULT_EXCLUDE_DIRS) | set(args.exclude)
    excluded: list[str] = []
    files, missing = _iter_files(targets, exclude_dirs, excluded)

    if missing:
        payload = {
            "status": "ERROR",
            "exit_code": 4,
            "missing_targets": missing,
            "checked_files": 0,
            "errors": [{"file": m, "category": "env", "gate": "target_exists", "message": "Path not found"} for m in missing],
            "warnings": [],
            "skipped_tools": [],
        }
        if args.json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            for m in missing:
                print(f"[FAIL] Target not found: {m}", file=sys.stderr)
        return 4

    all_errors: list[dict[str, Any]] = []
    all_warnings: list[dict[str, Any]] = []
    skipped_tools: set[str] = set()
    checked = 0

    for fp in files:
        errs, warns, was_checked = _check_file(
            fp,
            timeout=args.timeout,
            enable_security=not args.no_security,
            strict_security=args.strict_security,
            enable_external=args.external,
            skipped_tools=skipped_tools,
        )
        checked += int(was_checked)
        all_errors.extend(errs)
        all_warnings.extend(warns)

    if args.project_check:
        all_errors.extend(_run_project_checks(targets, max(args.timeout, 30), skipped_tools))

    exit_code = _compute_exit_code(all_errors)
    status = "PASS" if exit_code == 0 else "FAIL"
    if checked == 0 and not all_errors:
        # Nothing was checked (only binary files, or everything excluded): that is not a pass.
        exit_code, status = 4, "NO_FILES_CHECKED"
    payload = {
        "status": status,
        "exit_code": exit_code,
        "checked_files": checked,
        "error_count": len(all_errors),
        "warning_count": len(all_warnings),
        "skipped_tools": sorted(skipped_tools),
        "excluded_dirs": excluded,
        "errors": all_errors,
        "warnings": all_warnings,
    }

    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        for w in all_warnings:
            print(f"[WARN][{w['gate']}] {w['file']}: {w['message']}", file=sys.stderr)
        for e in all_errors:
            print(f"[FAIL][{e['category']}:{e['gate']}] {e['file']}: {e['message']}", file=sys.stderr)
        if exit_code == 0:
            skip_note = f" (skipped optional tools: {', '.join(sorted(skipped_tools))})" if skipped_tools else ""
            print(f"[PASS] Checked {checked} file(s) across {len(targets)} target(s) with 0 errors.{skip_note}")
        elif status == "NO_FILES_CHECKED":
            print(f"[FAIL] No checkable file found in {len(targets)} target(s) (exit=4).", file=sys.stderr)
        else:
            print(
                f"[FAIL] {len(all_errors)} error(s) across {checked} checked file(s) (exit={exit_code}).",
                file=sys.stderr,
            )

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
