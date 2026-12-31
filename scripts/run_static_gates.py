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
import signal
import subprocess
import sys
import tempfile
import tokenize
import xml.etree.ElementTree as ET
from typing import Any, Callable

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


@functools.lru_cache(maxsize=1)
def _find_shell() -> str | None:
    """bash or sh. On Windows not the WSL launcher (`bash.exe` in System32 or WindowsApps): it starts Linux, which
    cannot open a Windows path. Git's own bash is looked for next to `git` and in its install folder."""
    if os.name != "nt":
        return _which_cached("bash") or _which_cached("sh")
    system = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows"))
    folders = []
    for d in os.environ.get("PATH", "").split(os.pathsep):
        d = os.path.normcase(os.path.normpath(d.strip('"'))) if d.strip('" ') else ""
        if os.path.isabs(d) and not d.startswith(system + os.sep) and os.path.basename(d) != "windowsapps":
            folders.append(d)
    git = _which_cached("git")
    if git:
        folders.append(os.path.join(os.path.dirname(os.path.dirname(git)), "bin"))
    for var in ("ProgramFiles", "ProgramW6432", "LocalAppData"):
        base = os.environ.get(var)
        if base:
            folders.append(os.path.join(base, *(["Programs"] if var == "LocalAppData" else []), "Git", "bin"))
    for name in ("bash.exe", "sh.exe"):
        for d in folders:
            if os.path.isfile(os.path.join(d, name)):
                return os.path.join(d, name)
    return None


def _clean_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _kill_tree(pid: int) -> None:
    if os.name == "nt":
        # Full path: a bare name would be looked up in the current directory first.
        taskkill = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "taskkill.exe")
        subprocess.run([taskkill, "/T", "/F", "/PID", str(pid)], capture_output=True, check=False)
    else:
        try:
            os.killpg(pid, signal.SIGKILL)  # the tool leads its own session: see `_run_tool`
        except OSError:
            pass


def _run_tool(
    cmd: list[str], timeout: int, extra_env: dict[str, str] | None = None, cwd: str | None = None
) -> tuple[int, str, str]:
    """Run a tool; return (exit code, stdout, stderr). At the time limit its whole process tree is ended (124): a
    `.cmd` launcher or a shell script leaves the real program behind when only the launcher is killed. The output goes
    to files, not pipes, so a process that outlives the tool cannot keep the gate waiting."""
    env = _clean_env()
    if extra_env:
        env.update(extra_env)
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        proc = subprocess.Popen(
            cmd, stdin=subprocess.DEVNULL, stdout=out, stderr=err, env=env, cwd=cwd, start_new_session=os.name != "nt"
        )
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill_tree(proc.pid)
            proc.kill()
            proc.wait()
            return 124, "", f"Command timed out after {timeout}s: {' '.join(cmd)}"
        except BaseException:  # Ctrl+C: the tool is not in the terminal's process group on POSIX
            _kill_tree(proc.pid)
            raise
        texts = []
        for stream in (out, err):
            stream.seek(0)
            raw = stream.read().decode("utf-8", errors="replace")
            texts.append(raw.replace("\r\n", "\n").replace("\r", "\n").strip())
    return proc.returncode, texts[0], texts[1]


# A `/` after one of these characters (or after `=>`, or one of the keywords below) starts a JS/TS regex literal, not
# a division.
_REGEX_PRECEDERS = set("(,=:[!&|?{};+-*%~^")
_REGEX_KEYWORDS = frozenset({"return", "typeof", "case", "do", "else", "in", "of", "new", "delete", "void", "throw", "yield", "await"})


def _regex_literal_end(text: str, i: int, last: int) -> int:
    """If text[i] == '/' opens a regex literal, return the index just past it (incl. flags), else -1. `last` is the
    index of the last character of code before it (-1: none)."""
    if last >= 0 and text[last] not in _REGEX_PRECEDERS and not (text[last] == ">" and text[last - 1 : last] == "="):
        k = last
        while k >= 0 and (text[k].isalnum() or text[k] in "_$"):
            k -= 1
        # On a new line it is a regex statement, unless a space follows: `\n  / (a + b)` goes on dividing.
        new_line = "\n" in text[last + 1 : i] and text[i + 1 : i + 2] not in (" ", "\t")
        if text[k + 1 : last + 1] not in _REGEX_KEYWORDS and not new_line:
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


# Delimiter check: one scanner reads every language, and `_SYNTAX` says what is not code in each. A row is an ordered
# list of (kind, regex); at each position the first match wins:
#   note       comments and other text that is dropped
#   nested     opens a block comment that may hold block comments
#   lit        literals that are dropped whole: strings, char literals, numbers with digit separators
#   text       opens a string with code in it. A third item finds the next stop inside: an `esc`ape, a `hole` that
#              opens an expression (`${` in JS and Kotlin, `{` in C#; it is checked like other code), or the `end`
#   open       opens a comment or string that never ends (it comes after the regex of the complete one): an error
#   directive  #if ... #else ... #endif lines
#   slash      a `/` that may open a regex literal
_ESC = r"\\(?:\r\n|[\s\S])"  # a backslash escape, or a line continuation


def _quoted(quote: str, *, lines: bool = False, doubled: bool = False) -> str:
    """A string with backslash escapes, on one line unless `lines`; `doubled`: a doubled quote is an escape too."""
    plain = rf"[^{quote}\\]*" if lines else rf"[^{quote}\\\n]*"
    return rf"{quote}{plain}(?:(?:{_ESC}{'|' + quote * 2 if doubled else ''}){plain})*{quote}"


_BLOCK_COMMENT = [("note", r"/\*[\s\S]*?\*/"), ("open", r"/\*")]
_LINE_COMMENT = ("note", r"//[^\n]*")
_BACKTICKS = [("lit", _quoted("`", lines=True)), ("open", "`")]
# Strings and chars on one line. A quote with no partner on its line drops the rest of the line.
_QUOTES = [("lit", _quoted('"')), ("lit", _quoted("'")), ("lit", rf"[\"'][^\\\n]*(?:{_ESC}[^\\\n]*)*")]
_C_LINES = [("directive", r"^[ \t]*#[ \t]*(?:if|ifdef|ifndef|elif\w*|else|endif)\b"
                          r"(?:[ \t]*(?:0|1|true|false)[ \t]*(?=/[/*]|\r?$))?"),
            ("note", r"^[ \t]*#[ \t]*(?:error|warning|region|endregion)\b[^\n]*")]
_SQL_NOTES = [*_BLOCK_COMMENT, _LINE_COMMENT, ("note", r"--[^\n]*"), ("note", r"^[ \t]*#(?=\s)[^\n]*"),
              ("note", r"^(?:REM(?:ARK)?|PROMPT)[ \t][^\n]*")]  # the last one: SQL*Plus
_SYNTAX: dict[str, list[tuple[str, ...]]] = {
    "css": [
        *_BLOCK_COMMENT, ("note", r"(?<!:)//[^\n]*"),
        # url(https://a.b/c) without quotes; a backslash escapes outside strings too (.w-\[10px\])
        ("lit", r"""(?<![\w-])(?i:url)\(\s*(?=[^\s"'()])[^\\()"'\s]*(?:\\[^\n][^\\()"'\s]*)*\s*\)"""), ("lit", r"\\[^\n]"),
        *_QUOTES, *_BACKTICKS,
    ],
    "js": [
        *_BLOCK_COMMENT, _LINE_COMMENT, *_QUOTES, ("text", "`", rf"(?P<esc>{_ESC})|(?P<hole>\$\{{)|(?P<end>`)"),
        ("slash", "/"),
    ],
    "java": [
        *_BLOCK_COMMENT, _LINE_COMMENT, ("lit", rf'"""[^"\\]*(?:(?:{_ESC}|"(?!""))[^"\\]*)*"""'), ("open", '"""'),
        *_QUOTES, *_BACKTICKS,
    ],
    "kotlin": [
        ("nested", r"/\*"), _LINE_COMMENT, ("text", '"""', r'(?P<hole>\$\{)|(?P<end>"{3,})'),
        ("text", '"', rf'(?P<esc>{_ESC})|(?P<hole>\$\{{)|(?P<end>"|(?=\n)|\Z)'), *_QUOTES, *_BACKTICKS,
    ],
    "cs": [
        *_C_LINES, *_BLOCK_COMMENT, _LINE_COMMENT, ("lit", r'(?<!@)\$*(?P<fence>"{3,})(?!")[\s\S]*?(?P=fence)'),
        ("text", r'(?:\$@|@\$)"', r'(?P<esc>""|\{\{|\}\})|(?P<hole>\{)|(?P<end>")'),
        ("lit", r'@"[^"]*(?:""[^"]*)*"'), ("open", r'@"|(?<!@)"""'),
        ("text", r'\$"', rf'(?P<esc>{_ESC}|\{{\{{|\}}\}})|(?P<hole>\{{)|(?P<end>"|(?=\n)|\Z)'), *_QUOTES, *_BACKTICKS,
    ],
    "go": [*_BLOCK_COMMENT, _LINE_COMMENT, *_QUOTES, ("lit", r"`[^`]*`"), ("open", "`")],
    "rust": [
        ("nested", r"/\*"), _LINE_COMMENT, ("lit", r'(?<!\w)[bc]?r(?P<fence>#*)"[\s\S]*?"(?P=fence)'),
        ("lit", _quoted('"', lines=True)), ("open", '"'),
        # char literals, then lifetimes ('a, 'static, '_)
        ("lit", r"'(?:\\(?:u\{[^}\n]*\}|x\w\w|[^\n])|[^\\'\n])'"), ("lit", r"'\w+"), *_BACKTICKS,
    ],
    "c": [
        *_C_LINES, *_BLOCK_COMMENT, _LINE_COMMENT,
        # R"tag(...)tag" and numbers, whose digits may be separated by quotes: 1'000
        ("lit", r'(?<![A-Za-z0-9_])(?:u8|[uUL])?R"(?P<fence>[^()\\\s"]{0,16})\([\s\S]*?\)(?P=fence)"'),
        ("lit", r"(?<![\w.])\d(?:'?[\w.])*"), *_QUOTES, *_BACKTICKS,
    ],
    # Standard SQL: a quote inside a string is doubled and a backslash is an ordinary character.
    "sql": [
        *_SQL_NOTES,
        # a one-line $$text$$ or $tag$text$tag$, unless it is a function body
        ("lit", r"(?<!\bAS\s)(?<!\bDO\s)\$(?P<fence>\w*)\$[^\n]{0,4000}?\$(?P=fence)\$"),
        ("lit", r"(?<![\w$])E" + _quoted("'", lines=True, doubled=True)), ("lit", r"'[^']*(?:''[^']*)*'"), ("open", "'"),
        ("lit", r'"[^"\n]*(?:"|$)'), *_BACKTICKS,
    ],
    # MySQL and MariaDB: a backslash escapes in strings and `#` starts a comment. See `_check_sql_delimiters`.
    "mysql": [
        *_SQL_NOTES, ("note", r"(?<!\S)#(?=\s)[^\n]*"), ("lit", _quoted("'", lines=True, doubled=True)), ("open", "'"),
        ("lit", _quoted('"', lines=True, doubled=True)), ("open", '"'), *_BACKTICKS,
    ],
}
_SUFFIX_SYNTAX = {".go": "go", ".rs": "rust", ".cs": "cs", ".java": "java", ".kt": "kotlin",
                  ".c": "c", ".h": "c", ".cpp": "c", ".hpp": "c", ".cc": "c"}
_DIRECTIVE_RX = re.compile(r"#[ \t]*(if|el|endif)\w*[ \t]*(0|1|true|false)?")
_COMMENT_EDGE_RX = re.compile(r"/\*|\*/")
_CLOSERS = {")": "(", "]": "[", "}": "{"}


@functools.lru_cache(maxsize=None)
def _scanner(lang: str) -> tuple[re.Pattern[str], dict[str, re.Pattern[str]]]:
    """Compile a row of `_SYNTAX`: the regex of everything the scanner stops at (group names are kind_index), and the
    stops inside each `text`."""
    row = [*_SYNTAX[lang], ("bracket", r"[()\[\]{}]")]
    rx = re.compile("|".join(f"(?P<{item[0]}_{i}>{item[1]})" for i, item in enumerate(row)),
                    re.M | (re.I if lang in {"sql", "mysql"} else 0))
    return rx, {f"text_{i}": re.compile(item[2]) for i, item in enumerate(row) if item[0] == "text"}


class _Mismatch(Exception):
    """A closing bracket meets another kind of opener: (closer, its index, opener, its index)."""


class _Brackets:
    """The brackets of one stretch of code: closers whose opener comes before it, and openers still open at its end.
    An opener is (token, its index, the string it is a hole of: its start and stops, or None)."""

    def __init__(self, *, dead: bool = False) -> None:
        self.closed: list[tuple[str, int]] = []
        self.opened: list[tuple[str, int, Any]] = []
        self.dead = dead  # inside `#if 0`: not compiled, so nothing in it is an error

    def close(self, ch: str, at: int) -> Any:
        """Close the innermost opener; return the string to go on reading when that ends a hole."""
        if not self.opened:
            self.closed.append((ch, at))
            return None
        token, token_at, string = self.opened.pop()
        if token[-1] != _CLOSERS[ch] and not self.dead:
            raise _Mismatch(ch, at, token, token_at)
        return string if ch == "}" else None

    def add(self, other: _Brackets) -> None:
        """Append the stretch that follows."""
        for ch, at in other.closed:
            self.close(ch, at)
        self.opened.extend(other.opened)


def _join_branches(branches: list[_Brackets]) -> _Brackets:
    """What `#if ... #else ... #endif` does to the brackets around it. Only one branch is compiled, so branches that
    leave the same brackets open or closed count once. Branches that differ are added up: such a block usually has a
    counterpart further down that adds up to the opposite."""
    live = [b for b in branches if not b.dead and (b.closed or b.opened)]
    shapes = {("".join(c[0] for c in b.closed), "".join(o[0] for o in b.opened)) for b in live}
    if len(shapes) > 1:
        total = _Brackets()
        try:
            for b in live:
                total.add(b)
            return total
        except _Mismatch:
            pass  # not such a pair: go on with the first branch
    return live[0] if live else _Brackets()


def _check_balanced_delimiters(text: str, lang: str) -> str | None:
    """Brace/bracket/paren balance of code, without the comments, strings and other literals of `_SYNTAX[lang]`."""
    try:
        return _scan_delimiters(text, lang)
    except _Mismatch as exc:
        ch, at, token, token_at = exc.args
        return (f"Mismatched '{ch}' at line {_line_of(text, at)} "
                f"(expected closing for '{token}' from line {_line_of(text, token_at)})")


def _line_of(text: str, at: int) -> int:
    return text.count("\n", 0, at) + 1


def _scan_delimiters(text: str, lang: str) -> str | None:
    rx, stops = _scanner(lang)
    here = _Brackets()
    around: list[tuple[_Brackets, list[_Brackets], bool]] = []  # per open #if: code before it, branches, is it `#if 1`
    last = -1  # index of the last character of code before the current one (for JS regex literals)
    pos = 0
    while True:
        m = rx.search(text, pos)
        if m is None:
            break
        group = m.lastgroup or ""
        kind = group.partition("_")[0]
        start = m.start()
        if lang == "js":
            code = text[pos:start].rstrip()
            last = pos + len(code) - 1 if code else last
        pos = m.end()
        if kind == "note":
            continue
        if kind == "open":
            what = {"/*": "block comment", "`": "template literal"}.get(m.group(), "string")
            return f"Unclosed {what} starting at line {_line_of(text, start)}"
        if kind == "nested":
            depth = 1
            while depth:
                edge = _COMMENT_EDGE_RX.search(text, pos)
                if edge is None:
                    return f"Unclosed block comment starting at line {_line_of(text, start)}"
                depth += 1 if edge.group() == "/*" else -1
                pos = edge.end()
            continue
        string: tuple[int, re.Pattern[str]] | None = None  # a string with holes, to go on reading at `pos`
        if kind == "directive":
            d = _DIRECTIVE_RX.search(m.group())
            word, const = d.groups() if d else ("", None)
            if word == "if":
                around.append((here, [], const in {"1", "true"}))
                here = _Brackets(dead=here.dead or const in {"0", "false"})
            elif around:
                before, branches, always = around[-1]
                branches.append(here)
                if word == "el":
                    here = _Brackets(dead=before.dead or always)
                else:
                    around.pop()
                    here = before
                    here.add(_join_branches(branches))
        elif kind == "slash":
            end = _regex_literal_end(text, start, last)
            pos = end if end != -1 else pos
        elif kind == "text":
            string = (start, stops[group])
        elif kind == "bracket":
            ch = m.group()
            if ch in _CLOSERS:
                string = here.close(ch, start)
            else:
                here.opened.append((ch, start, None))
        if string is not None:
            stop = next((s for s in string[1].finditer(text, pos) if s.lastgroup != "esc"), None)
            if stop is None:
                what = "template literal" if text[string[0]] == "`" else "string"
                return f"Unclosed {what} starting at line {_line_of(text, string[0])}"
            pos = stop.end()
            if stop.lastgroup == "hole":
                here.opened.append((stop.group(), stop.start(), string))
        if here.closed and not around:
            ch, at = here.closed[0]
            return f"Unexpected closing '{ch}' at line {_line_of(text, at)}"
        last = pos - 1
    while around:  # an #if without its #endif: the file ends inside a branch
        before, branches, _ = around.pop()
        before.add(_join_branches([*branches, here]))
        here = before
    if here.closed:
        ch, at = here.closed[0]
        return f"Unexpected closing '{ch}' at line {_line_of(text, at)}"
    if here.opened:
        token, at, _ = here.opened[-1]
        return f"Unclosed '{token}' opened at line {_line_of(text, at)}"
    return None


def _check_sql_delimiters(text: str) -> str | None:
    """The dialects disagree on `\\'`: an escaped quote in MySQL, a backslash and the end of the string in standard
    SQL. A file that uses backslashes or `#` comments passes when either reading balances."""
    parts = []  # without the data rows of pg_dump: COPY ... FROM stdin; up to a `\.` line
    pos = 0
    for m in re.finditer(r"(?i)\bFROM\s+stdin\b[^\n]*\n", text):
        end = text.find("\n\\.", m.end() - 1)
        if end == -1:
            break
        if m.start() >= pos:
            parts += [text[pos : m.end()], "\n" * text.count("\n", m.end(), end)]
            pos = max(end, m.end())
    text = "".join(parts) + text[pos:]
    problem = _check_balanced_delimiters(text, "sql")
    if problem and ("\\" in text or "#" in text) and _check_balanced_delimiters(text, "mysql") is None:
        return None
    return problem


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


def _jsx_to_js(text: str) -> tuple[str, bool]:
    """Turn every JSX element into an array of its `{...}` expressions, `<p a={x}>Hi {y}</p>` into `[ x, y, ]`, so
    that node can check the whole file. Length and lines stay the same. (text, False) as in `_blank_jsx_checked`."""
    try:
        return _blank_jsx_raw(text, as_arrays=True), True
    except RecursionError:
        return text, False


def _blank_jsx_raw(text: str, *, as_arrays: bool = False) -> str:
    """Blank JSX text, tag markup and attribute strings in .jsx/.tsx source (newlines kept), so `(`, `'` or `/` in
    text like `<p>Don't (incl. tax)</p>` or `<img src={u} />` does not count as code. Expression containers `{...}`
    stay, so their braces and parentheses are still checked. A `<` that does not parse as a complete element with
    its closing tag (a comparison, a TS generic such as `<T,>` or `<T extends X>`, broken JSX) is left as it is, and
    anything blanked while trying it is restored. `as_arrays`: see `_jsx_to_js`."""
    n = len(text)
    ranges: list[tuple[int, int]] = []
    marks: list[tuple[int, str]] = []  # characters to write for `as_arrays`
    failed: set[int] = set()  # a `<` that is no complete element is not tried again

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
                    elif ch == "`" and text.startswith("${", k):  # code, which may hold strings of its own
                        close = scan_js(k + 2, True)
                        k = n if close < 0 else close
                    k += 1
                last = min(k, n - 1)
                i = k + 1
                continue
            if ch == "/":
                end_rx = _regex_literal_end(text, i, last)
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

    def scan_element(start: int, nested: bool = False) -> int:
        """Parse the element at text[start] == '<'; return the index after it, or -1 (ranges rolled back)."""
        if start in failed:
            return -1
        mark, mark2 = len(ranges), len(marks)
        end = parse_element(start)
        if end < 0:
            del ranges[mark:]
            del marks[mark2:]
            failed.add(start)
        else:
            marks.extend([(start, "["), (end - 2, "]"), (end - 1, ",")] if nested else [(start, "["), (end - 1, "]")])
        return end

    def scan_container(start: int) -> int:
        """Scan the `{...}` at text[start] == '{'; return the index of its closing brace, or -1."""
        close = scan_js(start + 1, True)
        if close >= 0:
            marks.extend([(start, " "), (close, ",")])
        return close

    def parse_element(start: int) -> int:
        j = start + 1
        if j < n and text[j] == ">":  # fragment <>...</>
            name, j = "", j + 1
            ranges.append((start, j))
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
                if text.startswith(("/*", "//"), j):  # a comment between attributes
                    k = text.find("*/" if text[j + 1] == "*" else "\n", j + 2)
                    if k < 0:
                        return -1
                    j = k + 2 if text[j + 1] == "*" else k
                    continue
                if c == "{":  # {...spread}
                    ranges.append((seg, j))
                    close = scan_container(j)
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
                        close = scan_container(j)
                        if close < 0:
                            return -1
                        seg = j = close + 1
                    elif j < n and text[j] == "<":  # icon=<Star />
                        ranges.append((seg, j))
                        end = scan_element(j, True)
                        if end < 0:
                            return -1
                        seg = j = end
                    else:
                        return -1
            ranges.append((seg, j))
        # Children: text, {containers}, nested elements, then the closing tag.
        seg = j
        while j < n:
            c = text[j]
            if c == "{":
                ranges.append((seg, j))
                close = scan_container(j)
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
                end = scan_element(j, True)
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
    if as_arrays:
        for k, mark in marks:
            chars[k] = mark
    return "".join(chars)


class _HTMLInspector(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.ids: dict[str, list[int]] = {}
        self.scripts: list[dict[str, Any]] = []
        self.styles: list[dict[str, Any]] = []
        self._in_script: dict[str, Any] | None = None
        self._in_style: dict[str, Any] | None = None
        self.unclosed: tuple[str, int] | None = None  # <script>/<style> (tag, line) still open; checked after close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        line, _ = self.getpos()
        if "id" in attr_map and attr_map["id"].strip():
            dom_id = attr_map["id"].strip()
            self.ids.setdefault(dom_id, []).append(line)
        if t in {"script", "style"}:
            self.unclosed = (t, line)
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
        if self.unclosed is not None and t == self.unclosed[0]:
            self.unclosed = None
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


_JS_MODULE_RX = re.compile(r"^[ \t]*(?:import\b(?![ \t]*[(.])|export\b)", re.M)


def _jsx_too_deep(pstr: str) -> dict[str, Any]:
    return {"file": pstr, "category": "env", "gate": "jsx_nesting_too_deep",
            "message": "JSX nests too deep for the delimiter check; it was not checked."}


@functools.lru_cache(maxsize=4)
def _node_skips_modules(node_bin: str) -> bool:
    """True when `node --check` accepts any .js file with module syntax, as Node 22 does: it parses the file as
    CommonJS only, stops at the first `import` or `export` and reports nothing. Node 24 checks it as a module."""
    with tempfile.TemporaryDirectory() as tmp:
        folder = pathlib.Path(tmp)
        (folder / "package.json").write_text("{}", encoding="utf-8")  # no "type" from a folder above
        probe = folder / "probe.js"
        probe.write_text("export {};\nfunction f( {\n", encoding="utf-8")
        return _run_tool([node_bin, "--check", str(probe)], 30)[0] == 0


def _check_js_goal(code: str, *, label: str, timeout: int, node_bin: str) -> tuple[int, str]:
    """(exit code, stderr) of `node --check` for a .js file that is fine as CommonJS or else as a module."""
    rc, err = 0, ""
    with tempfile.TemporaryDirectory() as tmp:
        for suffix in (".cjs", ".mjs"):
            copy = os.path.join(tmp, "check" + suffix)
            with open(copy, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(code)
            rc, _, err = _run_tool([node_bin, "--check", copy], timeout)
            err = err.replace(copy, label)
            if rc in (0, 124):
                break
    return rc, err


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


# Placeholders of a template language in an inline script: {{ value }} and {% tag %} of Jinja, Django, Liquid and Twig,
# {{ if }} ... {{ end }} of Go, {{#if}} ... {{/if}} of Handlebars. `{{a: 1}}` and `{{ f(); }}` are JavaScript.
_TEMPLATE_RX = re.compile(
    r"""\{\{\{[^;]{0,4000}?\}\}\}|\{\{(?!\s*[\w$"'-]+\s*:(?!=))[^;]{0,4000}?\}\}|\{%[\s\S]{0,4000}?%\}|\{\#[\s\S]{0,4000}?\#\}"""
)
_TEMPLATE_WORD_RX = re.compile(r"\{(?:%|\{+)[-+~]?\s*([#/^!>&]?)\s*([\w.]*)")
_TEMPLATE_ELSE = frozenset({"else", "elif", "elseif", "elsif", "empty", "when", "plural"})
_TEMPLATE_BARE_END = frozenset({"if", "range", "with", "block", "define", "for", "while", "try"})  # closed by `end`


def _template_variants(code: str, value: str) -> list[list[str]]:
    """Ways to read a templated script as plain code; the script is fine when every text of one way is.

    `{{ x }}` becomes `value` (a digit after a digit), tags go away. The ways: all branches of all `{% if %} ...
    {% else %} ...` blocks in a row; or one text per branch, with, or else without, the commas that stand alone in a
    block (`{% if not loop.last %},{% endif %}`). Line numbers stay the same. Empty when there is no placeholder."""
    tokens = list(_TEMPLATE_RX.finditer(code))
    if not tokens:
        return []
    words = [m.groups() if (m := _TEMPLATE_WORD_RX.match(t.group())) else ("", "") for t in tokens]
    ended = {w[3:] for t, (_, w) in zip(tokens, words) if t.group()[1] == "%" and w.startswith("end")}
    bare_end = any(w == "end" for _, w in words)
    # A block is (name, branches); a branch is a list of texts and blocks.
    stack: list[tuple[str, list[list[Any]]]] = [("", [[]])]
    pos = 0

    def close(name: str) -> None:
        at = next((i for i in range(len(stack) - 1, 0, -1) if name in ("", stack[i][0])), 0)
        while at and len(stack) > at:
            block = stack.pop()
            stack[-1][1][-1].append(block)

    for t, (sign, word) in zip(tokens, words):
        tag = t.group()
        stack[-1][1][-1].append(code[pos : t.start()])
        pos = t.end()
        lines = "\n" * tag.count("\n")
        is_tag = tag[1] == "%"
        text = lines
        if tag[1] == "#" or sign == "!" or (sign == "/" and tag.rstrip("}").rstrip("-~ ").endswith("*/")):
            pass  # a comment
        elif word in _TEMPLATE_ELSE and not sign or (sign == "^" and not word):
            if len(stack) > 1:
                stack[-1][1].append([])
        elif sign == "/" or word == "end" or (is_tag and word.startswith("end")):
            close(word[3:] if word.startswith("end") else word)
        elif sign in ("#", "^") or (is_tag and word in ended) or (bare_end and word in _TEMPLATE_BARE_END):
            stack.append((word, [[]]))
        elif is_tag or ":=" in tag:  # {% include "x" %} is a value only where one is missing
            if is_tag and code[: t.start()].rstrip()[-1:] in tuple("=(,:[?+"):
                text = value + lines
        else:
            text = ("1" if code[t.start() - 1 : t.start()].isdigit() else value) + lines
        stack[-1][1][-1].append(text)
    stack[-1][1][-1].append(code[pos:])
    while len(stack) > 1:
        block = stack.pop()
        stack[-1][1][-1].append(block)

    most = 1

    def render(branch: list[Any], pick: int | None, commas: bool) -> str:
        nonlocal most
        out = []
        for part in branch:
            if isinstance(part, str):
                out.append(part)
                continue
            name, branches = part
            most = max(most, len(branches))
            texts = [render(b, pick, commas) for b in branches]
            if len(texts) == 1 and texts[0].strip() == "," and not commas:
                texts = [texts[0].replace(",", "")]
            wanted = None if pick is None else min(pick, len(texts) - 1)
            for i, text in enumerate(texts):
                out.append(text if name != "comment" and wanted in (None, i) else "\n" * text.count("\n"))
        return "".join(out)

    root = stack[0][1][0]
    ways = [[render(root, None, True)]]
    ways += [list(dict.fromkeys(render(root, i, commas) for i in range(most))) for commas in (True, False)]
    return ways


def _check_templated(code: str, value: str, check: Callable[[str], list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """`check(code)`; when that fails and the code holds template placeholders, the check of what they stand for."""
    errors = check(code)
    if not errors:
        return []
    done: dict[str, list[dict[str, Any]]] = {}
    for way in _template_variants(code, value):
        for text in way:
            if text not in done:
                done[text] = check(text)
            if done[text]:
                errors = done[text]
                break
        else:
            return []
    return errors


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


# The same names in the other ways to write an assignment: a quoted key ("api_key": "...", CONF["api_key"] = "..."), a
# type before the value (apiKey: string = "..."), `:=` and `=>`, and values without quotes (.env, YAML, INI, shell).
_SECRET_WORD = r"(?:SECRET|TOKEN|API[_-]?KEY|PASSWORD|PASSWD|PRIVATE[_-]?KEY)"
_SECRET_WORD_RX = re.compile(_SECRET_WORD, re.I)
_SECRET_NAME = rf"[A-Za-z0-9_-]*{_SECRET_WORD}[A-Za-z0-9_-]*"
_SECRET_VALUE = r"[A-Za-z0-9+/=_\-]{20,}"
SECRET_QUOTED_RX = re.compile(
    rf"""(?<![A-Za-z0-9_-])({_SECRET_NAME})(?:['"]?\]?\s*(?::=|=>|[:=])"""
    r"""|[?!]?\s*:\s*&?(?:'\w+\s)?[A-Za-z_][\w.]*(?:\[[^\]]{0,40}\]|<[^>]{0,40}>)?(?:\s*\|\s*[\w.]+){0,3}\??\s*=)"""
    rf"""\s*[rbu]?['"`]({_SECRET_VALUE})['"`]""", re.I)
SECRET_BARE_RX = re.compile(
    rf"^\s*(?:-\s+)?(?:(?:export|set|ENV|ARG)\s+)?(?:[\w-]+\.)*({_SECRET_NAME})\s*[:=]\s*({_SECRET_VALUE})\s*(?:\s[#;].*)?$", re.I)
BARE_VALUE_SUFFIXES = frozenset({".env", ".envrc", ".yml", ".yaml", ".ini", ".cfg", ".conf", ".properties", ".sh", ".bash"})
_LOCKFILE_RX = re.compile(r"(?:\.lock|\.lockb|[-.]lock\.\w+|^go\.sum|^npm-shrinkwrap\.json)$")
_EXAMPLE_FILE_RX = re.compile(
    r"^(?:example|sample)s?[._-]|[._-](?:example|sample)s?(?:[._-]|$)|\.(?:template|tmpl|dist)(?:\.\w+)?$")
# Names that say where or what a secret is, or a key that is public by design.
_NOT_A_SECRET_NAME_RX = re.compile(
    r"(?i:public|publishable)|(?i:name|file|path|dir|url|uri|ref|type|endpoint|hash|checksum|digest)$|(?:Id|ID|_id|-id)$")
_NOT_A_SECRET_RX = re.compile(
    r"example|placeholder|dummy|change[_-]?me|your[_-]|replace|insert|sample|x{4}|12345678|abcdefgh|^sha\d+[-=]|^pk_"
    r"|^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$", re.I)
_WORDS_RX = re.compile(r"[A-Z]?[a-z]{2,}|[A-Z]{3,}|(?<![A-Za-z0-9])\d{1,4}(?![A-Za-z0-9])|[-_/+=]")


def _takes_bare_values(path: pathlib.Path) -> bool:
    name = path.name.lower()
    return path.suffix.lower() in BARE_VALUE_SUFFIXES or name in {".env", ".envrc"} or name.startswith(".env.") or _is_dockerfile(path)


def _secret_entropy(value: str) -> float | None:
    """Bits per character of a value that is random enough for a credential, else None."""
    ent = _shannon_entropy(value)
    # Hex strings carry at most log2(16) = 4 bits/char, so they get a hex-relative threshold.
    return ent if ent >= (3.0 if HEX_RX.fullmatch(value) else 4.0) else None


def _find_entropy_secret(line: str, *, other_forms: bool, bare: bool) -> float | None:
    """The entropy of a credential literal assigned on this line, or None. `other_forms` adds the notations of
    SECRET_QUOTED_RX and, with `bare`, SECRET_BARE_RX. Those cover data files, so they leave out more of what only
    looks like a secret: paths and names made of words, ids, digests, placeholders."""
    if not _SECRET_WORD_RX.search(line):
        return None
    em = ENTROPY_ASSIGN_RX.search(line)
    if em and not any(ph in em.group(1).lower() for ph in ("example", "placeholder", "dummy", "changeme", "your_")):
        ent = _secret_entropy(em.group(1))
        if ent is not None:
            return ent
    if not other_forms:
        return None
    for m in [*SECRET_QUOTED_RX.finditer(line), *(SECRET_BARE_RX.finditer(line) if bare else ())]:
        name, value = m.groups()
        if _NOT_A_SECRET_NAME_RX.search(name) or _NOT_A_SECRET_RX.search(value):
            continue
        if not HEX_RX.fullmatch(value) and len(_WORDS_RX.sub("", value)) < 0.15 * len(value):
            continue
        ent = _secret_entropy(value)
        if ent is not None:
            return ent
    return None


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


def _find_tsc(project: pathlib.Path) -> list[str] | None:
    """The TypeScript compiler of the project (its own or a parent folder's `node_modules`), else one installed next to
    the current directory or on PATH. `npx` is not asked: without a local copy it goes to the network."""
    node = _safe_which("node")
    here = pathlib.Path.cwd()
    for folder in dict.fromkeys([project, *project.parents, here, *here.parents]):
        modules = folder / "node_modules"
        script = modules / "typescript" / "bin" / "tsc"
        if node and script.is_file():
            return [node, str(script)]
        for name in ("tsc.exe", "tsc.cmd") if os.name == "nt" else ("tsc",):
            launcher = modules / ".bin" / name
            # cmd.exe would run what follows an `&` in the path of a .cmd file.
            if launcher.is_file() and not (name.endswith(".cmd") and re.search(r"[&|<>^%]", str(launcher))):
                return [str(launcher)]
    tsc = _safe_which("tsc")
    return [os.path.abspath(tsc)] if tsc else None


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
            cmd = _find_tsc(d)
            if cmd:
                # Run in the project folder: its path then never passes through cmd.exe as an argument.
                rc, out, err = _run_tool([*cmd, "--noEmit", "-p", "tsconfig.json"], timeout, cwd=str(d))
                if rc == 124:
                    errors.append({"file": str(d / "tsconfig.json"), "category": "timeout", "gate": "project_tsc", "message": err})
                elif rc != 0 and re.search(r"\bTS\d+\b", out + err):
                    errors.append({"file": str(d / "tsconfig.json"), "category": "syntax", "gate": "project_tsc", "message": (out or err)[:400]})
                elif rc != 0:  # no diagnostic: the compiler itself did not run
                    errors.append({"file": str(d / "tsconfig.json"), "category": "env", "gate": "project_tsc", "message": f"tsc did not run (exit {rc}): {(err or out)[:400]}"})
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
                rc, out, err = _run_tool([go_bin, "vet", "./..."], timeout, cwd=str(d))
                if rc == 124:
                    errors.append({"file": str(d / "go.mod"), "category": "timeout", "gate": "project_go_vet", "message": f"go vet timed out after {timeout}s"})
                elif rc != 0:
                    errors.append({"file": str(d / "go.mod"), "category": "syntax", "gate": "project_go_vet", "message": (err or out)[:400]})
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
    file_name = path.name.lower()
    other_forms = not (_LOCKFILE_RX.search(file_name) or _EXAMPLE_FILE_RX.search(file_name))
    bare = _takes_bare_values(path)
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
        ent = _find_entropy_secret(line, other_forms=other_forms, bare=bare)
        if ent is not None:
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


def _yaml_loader() -> Any:
    """yaml.SafeLoader for a syntax check. Tags it does not know (`!Ref`, `!!python/name:...`) give the plain value
    under them; no object is ever built from a tag. A tab that only separates (`key:<tab>value`, before a comment, on
    a blank line) is allowed, as YAML does; PyYAML's own scanner refuses it. A tab that indents stays an error."""

    class Loader(yaml.SafeLoader):
        def tab_indents(self) -> bool:
            """Is the tab at the current position in the indentation of its line, with something after it?"""
            blanks = re.compile(r"[ \t]*")
            after = blanks.match(self.buffer, self.pointer).end()
            before = blanks.match(self.buffer, self.pointer - self.column).end()
            return before > self.pointer and self.buffer[after] not in "#\0\r\n"

        def skip_blanks(self) -> None:
            while self.peek() in (" ", "\t"):
                self.forward()

        def scan_to_next_token(self) -> None:
            super().scan_to_next_token()
            while self.peek() == "\t" and not self.tab_indents():
                self.skip_blanks()
                super().scan_to_next_token()

        def scan_plain_spaces(self, indent: int, start_mark: Any) -> Any:
            found = super().scan_plain_spaces(indent, start_mark)
            while found is not None and self.peek() == "\t" and (self.column >= indent or not self.tab_indents()):
                self.skip_blanks()
                more = super().scan_plain_spaces(indent, start_mark)
                found = more if more is None else [*found, *(more or [" "])]
            return found

    def plain_value(loader: Any, node: Any) -> Any:
        if isinstance(node, yaml.MappingNode):
            return loader.construct_mapping(node, deep=True)
        if isinstance(node, yaml.SequenceNode):
            return loader.construct_sequence(node, deep=True)
        return loader.construct_scalar(node)

    Loader.add_constructor(None, plain_value)
    return Loader


# Without PyYAML: the header of a block scalar at the end of a line (`run: |`, `- >2-`), and the quoted strings and
# comments of a line; a string with no closing quote goes on in the next line.
_YAML_BLOCK_RX = re.compile(r"(?:^\s*|(?:[:?-]|[!&]\S*)\s+)[|>][+-]?([1-9]?)[+-]?\s*$")
_YAML_QUOTED_RX = re.compile(r"""(?:^|(?<=[\s\[{,:]))(?:"(?:\\.|[^"\\])*(?P<d>"|\\?$)|'(?:''|[^'])*(?P<s>'|$)|\#.*)""")


def _yaml_tab_indent(text: str) -> int | None:
    """The first line indented with a tab. Tabs in text (block scalars, strings over several lines), after a value and
    on blank or comment lines do not indent."""
    block = None  # (indent of the header line, indent of the text) inside a block scalar
    quote = ""  # inside a string that goes on over several lines
    for lno, ln in enumerate(text.splitlines(), 1):
        if not ln.strip():
            continue
        indent = len(ln) - len(ln.lstrip(" "))
        if block is not None:
            header, body = block
            if indent > header and indent >= body:
                block = (header, body or indent)
                continue
            block = None
        rest = ln
        if quote:
            end = re.search(r'^(?:\\.|[^"\\])*"' if quote == '"' else r"^(?:''|[^'])*'(?!')", ln)
            if end is None:
                continue
            rest, quote = ln[end.end():], ""
        elif "\t" in ln[: len(ln) - len(ln.lstrip())] and not ln.lstrip().startswith("#"):
            return lno
        for m in _YAML_QUOTED_RX.finditer(rest):
            quote = '"' if m.group("d") in ("", "\\") else "'" if m.group("s") == "" else ""
        header_end = None if quote else _YAML_BLOCK_RX.search(_YAML_QUOTED_RX.sub("", rest))
        if header_end:
            header = -1 if ln.startswith("---") else indent
            block = (header, header + int(header_end.group(1)) if header_end.group(1) else 0)
    return None


def _is_dockerfile(path: pathlib.Path) -> bool:
    name = path.name
    if name.lower().endswith(".dockerignore"):  # Dockerfile.dockerignore: the ignore list of one Dockerfile
        return False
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
            if rc == 0 and suffix == ".js" and _node_skips_modules(node_bin):
                rc, err = _check_js_goal(text.lstrip("\ufeff"), label=pstr, timeout=timeout, node_bin=node_bin)
            if rc == 124:
                errors.append({"file": pstr, "category": "timeout", "gate": "node --check", "message": err})
            elif rc != 0:
                found = [{"file": pstr, "category": "syntax", "gate": "node --check", "message": err}]
                # React Native, Next.js and Create React App keep JSX in .js files, which node does not read: check
                # the file again with its JSX turned into plain JavaScript. A file that starts with `<` is markup.
                if suffix == ".js" and not text.lstrip("\ufeff \t\r\n").startswith("<"):
                    plain, ok = _jsx_to_js(text)
                    if not ok:
                        warnings.append(_jsx_too_deep(pstr))
                        found = []
                    elif plain != text:
                        found = _check_node_script(
                            plain.lstrip("\ufeff"),
                            is_module=_JS_MODULE_RX.search(plain) is not None,
                            label=pstr,
                            timeout=timeout,
                            node_bin=node_bin,
                            skipped_tools=skipped_tools,
                        )
                errors.extend(found)
        else:
            skipped_tools.add("node")
            checked, ok = _blank_jsx_checked(text) if suffix == ".js" else (text, True)
            bal = _check_balanced_delimiters(checked, "js") if ok else None
            if not ok:
                warnings.append(_jsx_too_deep(pstr))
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
            if inspector.unclosed is not None:  # a file cut off here: the browser drops the block and all after it
                tag, tag_line = inspector.unclosed
                errors.append(
                    {
                        "file": pstr,
                        "category": "syntax",
                        "gate": "html_unclosed_tag",
                        "message": f"<{tag}> at line {tag_line} is never closed (truncated file?)",
                    }
                )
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

                    def check_json(code: str) -> list[dict[str, Any]]:
                        try:
                            json.loads(code)
                        except json.JSONDecodeError as exc:
                            return [
                                {
                                    "file": pstr,
                                    "category": "syntax",
                                    "gate": f"html_inline_json#{idx}",
                                    "message": f"<script type='{stype}'> at line {sc['line']}: {exc}",
                                }
                            ]
                        return []

                    errors.extend(_check_templated(body, "1", check_json))
                elif stype in {"", "text/javascript", "application/javascript", "module"}:
                    # Only type="module" is a module; a classic script with import/export is a browser SyntaxError.
                    is_mod = stype == "module"
                    label = f"{pstr}#inline-script-{idx}(line:{sc['line']})"
                    check_js = functools.partial(
                        _check_node_script,
                        is_module=is_mod,
                        label=label,
                        timeout=timeout,
                        node_bin=node_bin,
                        skipped_tools=skipped_tools,
                    )
                    errors.extend(_check_templated(body, "_", check_js))
            for idx, st in enumerate(inspector.styles, 1):
                bal = _check_balanced_delimiters(st["content"], "css")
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
                SafeLoader = _yaml_loader()
                list(yaml.load_all(text, Loader=SafeLoader))
            except Exception as exc:
                errors.append({"file": pstr, "category": "syntax", "gate": "yaml_parse", "message": str(exc)})
        else:
            skipped_tools.add("PyYAML")
            tab_line = _yaml_tab_indent(text)
            if tab_line is not None:
                errors.append(
                    {
                        "file": pstr,
                        "category": "syntax",
                        "gate": "yaml_tabs",
                        "message": f"Line {tab_line}: tab character found in YAML indentation",
                    }
                )

    # --- CSS ---
    elif suffix == ".css":
        bal = _check_balanced_delimiters(text, "css")
        if bal:
            errors.append({"file": pstr, "category": "syntax", "gate": "css_balance", "message": bal})

    # --- TypeScript / JSX / Go / Rust / C / C++ / C# / Java / Kotlin ---
    elif suffix in {".ts", ".tsx", ".mts", ".cts", ".jsx", ".go", ".rs", ".c", ".h", ".cpp", ".hpp", ".cc", ".cs", ".java", ".kt"}:
        lang = _SUFFIX_SYNTAX.get(suffix, "js")
        # JSX text and tag markup are not code: blank them (expression containers `{...}` stay) before the check.
        # JSX nested deeper than the recursion limit is not checked: a warning says so.
        checked, ok = _blank_jsx_checked(text) if suffix in {".jsx", ".tsx"} else (text, True)
        bal = _check_balanced_delimiters(checked, lang) if ok else None
        if not ok:
            warnings.append(_jsx_too_deep(pstr))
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
        bal = _check_sql_delimiters(text)
        if bal:
            errors.append({"file": pstr, "category": "syntax", "gate": "sql_balance", "message": bal})

    # --- Shell scripts ---
    elif suffix in {".sh", ".bash"}:
        sh_bin = _find_shell()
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


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:
        """Bad arguments end with exit code 4; argparse's own 2 means a structural error here."""
        self.print_usage(sys.stderr)
        self.exit(4, f"{self.prog}: error: {message}\n")


def build_parser() -> argparse.ArgumentParser:
    p = _ArgumentParser(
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
