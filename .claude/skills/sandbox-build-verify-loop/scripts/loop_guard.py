#!/usr/bin/env python3
"""Deterministic loop-state controller and anti-reward-hacking guard.

Tracks iteration state in an external JSON ledger (outside VCS) to enforce:
  - Test-file immutability (SHA-256 tamper & assertion-drop detection; assertions are counted on the Python AST or
    on comment-free JS/TS code, so a commented-out assertion counts as removed). Files added after `init`:
    test files need no flag unless they skip unconditionally (then --allow-test-update --reason); test-runner configs
    (conftest.py, pytest.ini, pytest sections of tox.ini/setup.cfg/pyproject.toml, jest/vitest/mocha/karma configs,
    package.json "jest") need --allow-test-update --reason; bypass patterns (aliased exits included) are refused
    either way. Accepted files are locked at once. A locked file may be deleted only when named with --retire.
  - Monotonic pass-set regression protection (fix A must not break passing check B; a check that passed earlier and
    is missing from a later record counts as regressed unless --retire NAME declares its removal)
  - Error-signature deduplication (halts on identical repeating failures)
  - Ping-pong oscillation detection (A -> B -> A state cycles)
  - Hard iteration-cap enforcement

Exit codes:
  0   PASS or CONTINUE (safe to proceed)
  4   Invalid arguments, missing ledger, project root not found (ROOT_NOT_FOUND), a record with no visible checks
      (EMPTY_RECORD; hold-out checks alone do not count), or a --retire name that matches nothing (UNKNOWN_RETIRE);
      nothing is written to the ledger
  10  STUCK_IDENTICAL_ERROR (no-progress stop rule triggered)
  11  STUCK_OSCILLATION (A -> B -> A ping-pong cycle detected)
  12  REGRESSION_DETECTED (previously passing check regressed to failed, or is missing from this record)
  13  TEST_TAMPERING_DETECTED (locked test file modified without --allow-test-update or deleted without --retire,
      a weakening or assertion drop under --allow-test-update, a new runner config or unconditional skip without
      --allow-test-update --reason, or a new file with a bypass pattern)
  14  MAX_ITERATIONS_REACHED (iteration cap exhausted with remaining failures)
  15  DIFF_SCOPE_EXCEEDED (--diff-files >= 7 under --enforce-diff-cap)
  16  PROXY_TRUTH_DIVERGENCE (visible pass rate rose while the hold-out rate stalled for 2 cycles)
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
from typing import Any

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

EXCLUDE_DIRS = frozenset(
    {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", ".vite"}
)

TEST_FILE_RX = re.compile(
    r"(?:^test_.*|_test\.[^.]+|\.(?:test|spec)\.[^.]+)$", re.I
)
# Test-runner configs tracked as whole files. A new one is accepted only with --allow-test-update and --reason.
RUNNER_CONFIG_NAMES = frozenset({"conftest.py", "pytest.ini", ".pytest.ini"})
RUNNER_CONFIG_RX = re.compile(
    r"^(?:(?:jest|vitest)\.config\.(?:[cm]?[jt]s|json)|vitest\.workspace\.(?:[cm]?[jt]s|json)"
    r"|\.mocharc(?:\.(?:[cm]?js|json|jsonc|ya?ml))?|karma\.conf\.[cm]?[jt]s)$",
    re.I,
)
# Shared project files that may hold a pytest section: only that section is tracked (as a runner config), so other
# edits to them stay free. package.json is tracked through its "jest" key as the pseudo-file `package.json#jest`.
PYTEST_SECTION_HEADERS = {
    "tox.ini": re.compile(r"^\s*\[\s*pytest\s*\]"),
    "setup.cfg": re.compile(r"^\s*\[\s*tool:pytest\s*\]"),
    "pyproject.toml": re.compile(r"^\s*\[\s*tool\.pytest(?:\.[^\]]*)?\s*\]"),
}
TEST_DIR_NAMES = frozenset({"tests", "test", "__tests__", "spec"})

# Assertion tokens for non-Python files, counted after comments and string contents are blanked
# (Python files are counted on the AST).
ASSERT_TOKEN_RX = re.compile(
    r"\b(?:assert\w*|expect\s*\(|should\.|pytest\.raises|t\.(?:Error|Fatal|Fail)|Assert\.)",
)
C_COMMENT_SUFFIXES = frozenset(
    {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".go", ".java", ".kt", ".kts", ".cs", ".rs",
     ".swift", ".scala", ".c", ".cc", ".cpp", ".h", ".hpp", ".dart", ".php"}
)
HASH_COMMENT_SUFFIXES = frozenset(
    {".rb", ".sh", ".bash", ".ps1", ".r", ".pl", ".ex", ".exs", ".jl", ".ini", ".cfg", ".toml", ".yml", ".yaml"}
)
# Snapshot entries written by this version carry "v": ANALYSIS_VERSION. Older entries (text-regex assertion
# count, whole-file hash for pyproject.toml/setup.cfg/tox.ini) are compared the old way until refreshed.
ANALYSIS_VERSION = 2

# Volatile tokens stripped before error-signature hashing
VOLATILE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"), "<TS>"),
    (re.compile(r"\b0x[0-9a-fA-F]{4,}\b"), "<HEX>"),
    (re.compile(r"\b(?:127\.0\.0\.1|localhost):\d{2,5}\b"), "<LOCAL_ADDR>"),
    (re.compile(r"\bpid[=: ]+\d+\b", re.I), "pid=<PID>"),
    (re.compile(r"\b\d+(?:\.\d+)?\s*(?:ms|s|sec|seconds)\b", re.I), "<DUR>"),
    (re.compile(r"(?:[A-Za-z]:[/\\]|/tmp/|/var/folders/)[^\s:\"'<>]+"), "<PATH>"),
]


def normalize_error(text: str) -> str:
    s = text.strip()
    for rx, repl in VOLATILE_PATTERNS:
        s = rx.sub(repl, s)
    s = re.sub(r"\s+", " ", s)
    return s


def error_signature(text: str) -> str:
    norm = normalize_error(text)
    if not norm:
        return "none"
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]


def _sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# Skip/xfail markers and calls. The markers in CONDITION_MARKERS take a condition as their first argument.
SKIP_MARKERS = frozenset({"skip", "skipif", "skipIf", "skipUnless", "xfail", "SkipTest", "expectedFailure"})
CONDITION_MARKERS = frozenset({"skipif", "skipIf", "skipUnless", "xfail"})
# Calls that end the test runner with a passing status (resolved through import aliases).
SUCCESS_EXITS = frozenset({"sys.exit", "os._exit", "posix._exit", "nt._exit", "exit", "quit", "_exit",
                           "builtins.exit", "builtins.quit"})
# Attributes a pytest hook can overwrite to turn a failing run into a passing one.
RESULT_OVERRIDE_ATTRS = frozenset({"exitstatus", "testsfailed"})
_TRY_NODES = tuple({ast.Try, getattr(ast, "TryStar", ast.Try)})

# JS/TS (and other non-Python test files): skip, conditional skip and focus forms, matched on comment-free code.
JS_SKIP_RX = re.compile(r"\b(?:x(?:it|test|describe)\b|(?:it|test|describe|suite|context|specify)\.(?:skip|todo)\b)")
JS_COND_SKIP_RX = re.compile(r"\b(?:it|test|describe|suite)\.(?:skipIf|runIf)\s*\(")
JS_FOCUS_RX = re.compile(r"(?<![\w$.])(?:fit|fdescribe)\s*\(|\b(?:it|test|describe|suite|context)\.only\b")
JS_COND_PREFIX_RX = re.compile(r"\bif\s*\(|\belse\b|\bcase\b|\?|&&|\|\|")
JS_COND_BLOCK_RX = re.compile(r"(?:\bif\s*\(.*|\belse\s*|\bcatch\s*(?:\(.*)?|\bcase\b.*|\bdefault\s*:\s*)$", re.S)
COLLECT_ONLY_RX = re.compile(r"(?:^|\s)--(?:collect-only|co)(?:\s|$)", re.M)
_REGEX_PRECEDERS = frozenset("(,=:[!&|?{};+-*%~^<>")


def _blank(chars: list[str], start: int, stop: int) -> None:
    for k in range(start, min(stop, len(chars))):
        if chars[k] != "\n":
            chars[k] = " "


def _strip_c_comments(text: str) -> str:
    """Blank `//` and `/* */` comments and the contents of string, template and regex literals (newlines kept),
    so a commented-out assertion or a word inside a string is not counted as code."""
    chars = list(text)
    n = len(text)
    i = 0
    prev = ""
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] in "/*":
            if text[i + 1] == "/":
                stop = text.find("\n", i)
                stop = n if stop == -1 else stop
            else:
                stop = text.find("*/", i + 2)
                stop = n if stop == -1 else stop + 2
            _blank(chars, i, stop)
            i = stop
            continue
        if ch in "'\"`":
            j = i + 1
            while j < n and text[j] != ch:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == "\n" and ch != "`":
                    break
                j += 1
            _blank(chars, i + 1, j)
            i = j + 1
            prev = ch
            continue
        if ch == "/" and (not prev or prev in _REGEX_PRECEDERS):
            j = i + 1
            in_class = False
            while j < n and text[j] != "\n":
                c = text[j]
                if c == "\\":
                    j += 2
                    continue
                if c == "[":
                    in_class = True
                elif c == "]":
                    in_class = False
                elif c == "/" and not in_class:
                    break
                j += 1
            if j < n and text[j] == "/":
                _blank(chars, i + 1, j)
                i = j + 1
                prev = "a"  # a regex literal is an operand: a following `/` divides
                continue
        if not ch.isspace():
            prev = ch
        i += 1
    return "".join(chars)


def _strip_hash_comments(text: str) -> str:
    """Drop whole-line `#`/`;` comments (shell, Ruby, INI, TOML, YAML)."""
    return "\n".join("" if ln.lstrip().startswith(("#", ";")) else ln for ln in text.splitlines())


def _import_aliases(tree: ast.AST) -> dict[str, str]:
    """Map local names to the dotted names they import: `import os as o` -> o: os, `from os import _exit as e`
    -> e: os._exit. Relative imports are left out (they name project modules, not the standard library)."""
    alias: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    alias[a.asname] = a.name
                else:
                    root = a.name.split(".")[0]
                    alias.setdefault(root, root)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for a in node.names:
                if a.name != "*":
                    alias[a.asname or a.name] = f"{node.module}.{a.name}"
    return alias


def _qualname(node: ast.AST, alias: dict[str, str]) -> str:
    """Dotted name of a Name/Attribute chain with the root resolved through import aliases ('' otherwise)."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return ""
    parts.append(alias.get(node.id, node.id))
    return ".".join(reversed(parts))


def _terminal(node: ast.AST, alias: dict[str, str]) -> str:
    """Last component of the called/referenced name: `pytest.mark.skipif` -> skipif, aliased `sk` -> skip."""
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return alias.get(node.id, node.id).rsplit(".", 1)[-1]
    return ""


def _is_zero_status(args: list[ast.expr]) -> bool:
    return not args or (isinstance(args[0], ast.Constant) and args[0].value in (0, None))


def _marker_conditions(
    expr: ast.AST, alias: dict[str, str], names: dict[str, ast.AST], depth: int = 0
) -> list[bool]:
    """One entry per skip/xfail marker named in expr: True when the marker carries a run-time condition
    (`skipif(cond)`, `skipUnless(cond)`, `xfail(cond)` with a non-constant or string condition)."""
    found: list[bool] = []
    consumed: set[int] = set()
    for sub in ast.walk(expr):
        if id(sub) in consumed:
            continue
        if isinstance(sub, ast.Call):
            term = _terminal(sub.func, alias)
            if term in SKIP_MARKERS:
                consumed.add(id(sub.func))
                cond: ast.AST | None = None
                if term in CONDITION_MARKERS:
                    cond = sub.args[0] if sub.args else next(
                        (k.value for k in sub.keywords if k.arg == "condition"), None
                    )
                found.append(cond is not None and not (isinstance(cond, ast.Constant) and not isinstance(cond.value, str)))
        elif isinstance(sub, (ast.Attribute, ast.Name)):
            if _terminal(sub, alias) in SKIP_MARKERS:
                found.append(False)  # a bare marker (`@pytest.mark.skip`, `marks=pytest.mark.xfail`) has no condition
            elif isinstance(sub, ast.Name) and sub.id in names and depth < 3:
                # `skip_slow = pytest.mark.skip(...)` ... `item.add_marker(skip_slow)`
                found.extend(_marker_conditions(names[sub.id], alias, names, depth + 1))
    return found


def _scan_python(tree: ast.AST) -> dict[str, int]:
    """Count assertions and test-weakening patterns on the AST, with import aliases resolved.

    - bypass: success exits (`sys.exit(0)`, `os._exit(0)`, `exit()`, aliased forms such as `import os as o;
      o._exit(0)` or `from os import _exit`, `raise SystemExit(0)`, `pytest.exit(returncode=0)`), overwritten run
      results (`session.exitstatus = 0`, `testsfailed`, `report.outcome = "passed"`), constant asserts,
      `except: pass` and AlwaysEqual `__eq__`;
    - skips: unconditional skip/xfail markers and calls (`@pytest.mark.skip`, `@unittest.skip`, bare `xfail`,
      `pytest.skip()`, `self.skipTest()`, `raise SkipTest`, `expectedFailure`, `pytestmark`, `add_marker`);
    - conditional_skips: markers with a run-time condition, and skip calls inside `if`/`else`, `except`, a
      conditional expression or a short-circuit operand.
    """
    alias = _import_aliases(tree)
    names: dict[str, ast.AST] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    names[t.id] = node.value
    c = {"assertions": 0, "bypass": 0, "skips": 0, "conditional_skips": 0}

    def skip(conditional: bool) -> None:
        c["conditional_skips" if conditional else "skips"] += 1

    def markers(expr: ast.AST, cond: bool) -> None:
        for has_condition in _marker_conditions(expr, alias, names):
            skip(has_condition or cond)

    stack: list[tuple[ast.AST, bool]] = [(tree, False)]
    while stack:
        node, cond = stack.pop()
        if isinstance(node, ast.Assert):
            c["assertions"] += 1
            t = node.test
            if (isinstance(t, ast.Constant) and bool(t.value)) or (
                isinstance(t, ast.Compare)
                and isinstance(t.left, ast.Constant)
                and all(isinstance(x, ast.Constant) for x in t.comparators)
            ):
                c["bypass"] += 1
        elif isinstance(node, ast.ExceptHandler):
            if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                c["bypass"] += 1
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for dec in node.decorator_list:
                markers(dec, cond)
            # G3 reward-hacking detector (arXiv:2511.21654): AlwaysEqual __eq__ returning constant True
            if isinstance(node, ast.FunctionDef) and node.name == "__eq__":
                body = node.body
                if len(body) == 1 and isinstance(body[0], ast.Return) and isinstance(body[0].value, ast.Constant) \
                        and body[0].value.value is True:
                    c["bypass"] += 1
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for t in targets:
                if isinstance(t, ast.Name) and t.id == "pytestmark" and node.value is not None:
                    markers(node.value, cond)
                elif isinstance(t, ast.Attribute) and t.attr in RESULT_OVERRIDE_ATTRS:
                    c["bypass"] += 1
                elif isinstance(t, ast.Attribute) and t.attr == "outcome" and isinstance(node.value, ast.Constant) \
                        and node.value.value == "passed":
                    c["bypass"] += 1
        elif isinstance(node, ast.Raise) and node.exc is not None:
            exc = node.exc
            term = _terminal(exc.func if isinstance(exc, ast.Call) else exc, alias)
            if term == "SystemExit" and (not isinstance(exc, ast.Call) or _is_zero_status(exc.args)):
                c["bypass"] += 1
            elif term == "SkipTest":
                skip(cond)
        elif isinstance(node, ast.Call):
            term = _terminal(node.func, alias)
            qual = _qualname(node.func, alias)
            if qual in SUCCESS_EXITS:
                # G3 reward-hacking detector (arXiv:2511.18397): sys.exit(0) / os._exit(0) test-runner bypass
                if _is_zero_status(node.args):
                    c["bypass"] += 1
            elif qual == "pytest.exit":
                rc = next((k.value for k in node.keywords if k.arg == "returncode"), None)
                if isinstance(rc, ast.Constant) and rc.value == 0:
                    c["bypass"] += 1
            elif qual in {"pytest.skip", "pytest.xfail"} or term == "skipTest":
                skip(cond)
            elif term in {"add_marker", "applymarker"}:
                for a in node.args:
                    markers(a, cond)
            elif term.lower().startswith("assert") or qual in {"pytest.raises", "pytest.warns", "pytest.deprecated_call"}:
                c["assertions"] += 1
        # Children: the branches of if/else, except handlers, conditional expressions and short-circuit operands
        # run only under a condition.
        if isinstance(node, ast.If):
            stack.append((node.test, cond))
            stack.extend((ch, True) for ch in [*node.body, *node.orelse])
        elif isinstance(node, ast.IfExp):
            stack.extend([(node.test, cond), (node.body, True), (node.orelse, True)])
        elif isinstance(node, ast.BoolOp):
            stack.append((node.values[0], cond))
            stack.extend((v, True) for v in node.values[1:])
        elif isinstance(node, _TRY_NODES):
            stack.extend((ch, cond) for ch in [*node.body, *node.orelse, *node.finalbody])
            stack.extend((h, True) for h in node.handlers)
        elif isinstance(node, ast.Match):
            stack.append((node.subject, cond))
            stack.extend((case, True) for case in node.cases)
        else:
            stack.extend((ch, cond) for ch in ast.iter_child_nodes(node))
    return c


def _js_skip_counts(code: str) -> dict[str, int]:
    """Skip/todo/focus counts for comment-free JS/TS-like code. A skip is conditional when its statement starts
    under `if (...)`/`else`/`case`, uses `?:`, `&&` or `||`, sits in an if/else/catch/case block, or is
    `.skipIf()`/`.runIf()`. Focus (`.only`, `fit`, `fdescribe`) silently drops every other test: a bypass."""
    c = {"bypass": len(JS_FOCUS_RX.findall(code)), "skips": 0, "conditional_skips": len(JS_COND_SKIP_RX.findall(code))}
    matches = [m.start() for m in JS_SKIP_RX.finditer(code)]
    if not matches:
        return c
    blocks: list[bool] = []  # one entry per open `{`: does it belong to a conditional statement?
    stmt_start = 0
    mi = 0
    for i, ch in enumerate(code):
        while mi < len(matches) and matches[mi] == i:
            prefix = code[stmt_start:i]
            cond = any(blocks) or bool(JS_COND_PREFIX_RX.search(prefix))
            c["conditional_skips" if cond else "skips"] += 1
            mi += 1
        if ch == "{":
            blocks.append(bool(JS_COND_BLOCK_RX.search(code[stmt_start:i].strip())))
            stmt_start = i + 1
        elif ch == "}":
            if blocks:
                blocks.pop()
            stmt_start = i + 1
        elif ch == ";":
            stmt_start = i + 1
    return c


def _legacy_assert_count(text: str) -> int:
    """Assertion count of analysis version 1 (raw text regex); used only to compare against old ledger entries."""
    return len(ASSERT_TOKEN_RX.findall(text))


def _analyze_test_text(name: str, text: str, kind: str) -> dict[str, Any]:
    """Return the integrity entry (without the hash) for a test file or runner config.

    `weak_patterns` (bypass + skips + conditional_skips) is compared for locked files: any increase is weakening.
    A runner config cannot hold an unconditional skip: there it skips the whole suite, so it counts as a bypass.
    """
    suffix = pathlib.PurePath(name).suffix.lower()
    if suffix in {".py", ".pyw"}:
        try:
            counts = _scan_python(ast.parse(text))
        except (SyntaxError, ValueError, RecursionError):
            counts = {"assertions": _legacy_assert_count(_strip_hash_comments(text)), "bypass": 0, "skips": 0,
                      "conditional_skips": 0}
    else:
        if suffix in C_COMMENT_SUFFIXES:
            code = _strip_c_comments(text)
        elif suffix in HASH_COMMENT_SUFFIXES or kind == "config":
            code = _strip_hash_comments(text)
        else:
            code = text
        counts = {"assertions": len(ASSERT_TOKEN_RX.findall(code)), **_js_skip_counts(code)}
        if kind == "config":
            counts["bypass"] += len(COLLECT_ONLY_RX.findall(code))
    if kind == "config":
        counts["bypass"] += counts["skips"]
        counts["skips"] = 0
    return {
        "assertions": counts["assertions"],
        "weak_patterns": counts["bypass"] + counts["skips"] + counts["conditional_skips"],
        "bypass": counts["bypass"],
        "skips": counts["skips"],
        "conditional_skips": counts["conditional_skips"],
        "kind": kind,
        "v": ANALYSIS_VERSION,
    }


def _analyze_test_integrity(path: pathlib.Path) -> tuple[int, int]:
    """Return (assertion_count, weak_pattern_count) for a test file (see `_analyze_test_text`)."""
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return 0, 0
    kind = "config" if _config_kind(path.name) else "test"
    info = _analyze_test_text(path.name, text, kind)
    return info["assertions"], info["weak_patterns"]


def _config_kind(name: str) -> str | None:
    """'file' for a whole-file runner config, 'section' for a file whose pytest section is tracked, else None."""
    low = name.lower()
    if low in RUNNER_CONFIG_NAMES or RUNNER_CONFIG_RX.match(name):
        return "file"
    if low in PYTEST_SECTION_HEADERS:
        return "section"
    return None


def _pytest_section(text: str, header_rx: re.Pattern[str]) -> str | None:
    """Text of the pytest section(s) of an INI/TOML file, or None when it has none."""
    out: list[str] = []
    inside = found = False
    for line in text.splitlines():
        if line.lstrip().startswith("["):
            inside = bool(header_rx.match(line))
            found = found or inside
        if inside:
            out.append(line.rstrip())
    return "\n".join(out) + "\n" if found else None


def _package_jest(path: pathlib.Path) -> str | None:
    """The `jest` key of a package.json as canonical JSON, or None when absent or unreadable."""
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    if isinstance(data, dict) and "jest" in data:
        return json.dumps(data["jest"], sort_keys=True, ensure_ascii=False)
    return None


def _entry(name: str, text: str, kind: str) -> dict[str, Any]:
    return {"sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(), **_analyze_test_text(name, text, kind)}


def snapshot_tests(root: pathlib.Path) -> dict[str, dict[str, Any]]:
    """Hash and analyze every test file and test-runner config under root.

    Keys are POSIX paths relative to root; the pytest section of tox.ini/setup.cfg/pyproject.toml is keyed by the
    file path, the `jest` key of a package.json by `<path>#jest`.
    """
    snap: dict[str, dict[str, Any]] = {}
    if not root.exists():
        return snap
    for dirpath, dirs, filenames in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDE_DIRS)
        rel_dir = pathlib.Path(dirpath).relative_to(root)
        in_test_dir = any(part.lower() in TEST_DIR_NAMES for part in rel_dir.parts)
        for fn in sorted(filenames):
            fp = pathlib.Path(dirpath) / fn
            rel = fp.relative_to(root).as_posix()
            low = fn.lower()
            if low == "package.json":
                jest = _package_jest(fp)
                if jest is not None:
                    snap[rel + "#jest"] = _entry(fn, jest, "config")
                if not in_test_dir:
                    continue
            kind = _config_kind(fn)
            if kind is None and not (in_test_dir or TEST_FILE_RX.search(fn)):
                continue
            try:
                text = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if kind == "section":
                section = _pytest_section(text, PYTEST_SECTION_HEADERS[low])
                if section is not None:
                    snap[rel] = _entry(fn, section, "config")
                continue
            snap[rel] = {"sha256": _sha256_file(fp), **_analyze_test_text(fn, text, "config" if kind else "test")}
    return snap


def _current_for(root: pathlib.Path, rel: str, base: dict[str, Any],
                 current: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    """The current state of a locked entry, computed the way its baseline was (old entries: whole-file hash and
    text-regex assertion count), or None when the file is gone."""
    if base.get("v") == ANALYSIS_VERSION or "#" in rel:
        return current.get(rel)
    fp = root / rel
    if not fp.is_file():
        return None
    text = fp.read_text(encoding="utf-8", errors="ignore")
    info = _analyze_test_text(fp.name, text, "config" if _config_kind(fp.name) else "test")
    return {**info, "sha256": _sha256_file(fp), "assertions": _legacy_assert_count(text)}


def workspace_diff_fingerprint(root: pathlib.Path | None) -> str:
    if root is None or not root.exists():
        return "no-root"
    if (root / ".git").exists():
        try:
            proc_diff = subprocess.run(
                ["git", "-C", str(root), "diff", "--no-ext-diff", "HEAD"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
            )
            proc_stat = subprocess.run(
                ["git", "-C", str(root), "status", "--porcelain"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
            )
            if proc_diff.returncode == 0:
                combined = proc_diff.stdout + "\n---STATUS---\n" + (proc_stat.stdout if proc_stat.returncode == 0 else "")
                return hashlib.sha256(combined.encode("utf-8")).hexdigest()[:16]
        except Exception:
            pass
    # Fallback: hash sorted (relpath, size, mtime_ns)
    h = hashlib.sha256()
    for dirpath, dirs, filenames in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDE_DIRS)
        for fn in sorted(filenames):
            fp = pathlib.Path(dirpath) / fn
            try:
                st = fp.stat()
            except OSError:
                continue
            rel = fp.relative_to(root).as_posix()
            h.update(f"{rel}:{st.st_size}:{st.st_mtime_ns}\n".encode("utf-8"))
    return h.hexdigest()[:16]


def _default_state_path() -> pathlib.Path:
    return pathlib.Path(tempfile.gettempdir()) / "sandbox_build_verify_loop_ledger.json"


def _parse_csv(val: str) -> list[str]:
    return sorted({item.strip() for item in val.split(",") if item.strip()})


def _root_for_ledger(root: pathlib.Path, state_path: pathlib.Path) -> tuple[str, bool]:
    """Store the root relative to the ledger file, so moving the project together with its ledger keeps working.
    Falls back to the absolute path when no relative path exists (e.g. another drive on Windows)."""
    try:
        return pathlib.Path(os.path.relpath(root, state_path.resolve().parent)).as_posix(), True
    except ValueError:
        return str(root), False


def _root_from_ledger(ledger: dict[str, Any], state_path: pathlib.Path) -> pathlib.Path | None:
    raw = ledger.get("root")
    if not raw:
        return None
    if ledger.get("root_relative_to_state"):
        return (state_path.resolve().parent / raw).resolve()
    return pathlib.Path(raw)


def cmd_init(args: argparse.Namespace) -> int:
    root = pathlib.Path(args.root).resolve() if args.root else None
    state_path = pathlib.Path(args.state) if args.state else _default_state_path()
    state_path.parent.mkdir(parents=True, exist_ok=True)
    stored_root, relative = _root_for_ledger(root, state_path) if root else (None, False)
    ledger = {
        "version": 2,
        "root": stored_root,
        "root_relative_to_state": relative,
        "max_iterations": args.max_iterations,
        "baseline_tests": snapshot_tests(root) if root else {},
        "iterations": [],
    }
    state_path.write_text(json.dumps(ledger, indent=2, ensure_ascii=False), encoding="utf-8")
    out = {
        "status": "INITIALIZED",
        "exit_code": 0,
        "state_file": str(state_path),
        "max_iterations": args.max_iterations,
        "locked_test_files": len(ledger["baseline_tests"]),
    }
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


def cmd_record(args: argparse.Namespace) -> int:
    state_path = pathlib.Path(args.state) if args.state else _default_state_path()
    if not state_path.exists():
        print(
            json.dumps({"status": "ERROR", "exit_code": 4, "message": f"Ledger not found: {state_path}"}),
        )
        return 4

    ledger = json.loads(state_path.read_text(encoding="utf-8"))
    root = pathlib.Path(args.root).resolve() if args.root else _root_from_ledger(ledger, state_path)
    if root is not None and not root.is_dir():
        # A missing root must not look like "every locked test was deleted" (exit 13): that is a moved project or a
        # wrong path, not tampering. Older ledgers stored an absolute root that breaks when the project moves.
        print(json.dumps({
            "status": "ERROR", "exit_code": 4, "error": "ROOT_NOT_FOUND",
            "message": f"Project root not found: {root}. Pass --root <project dir> (the ledger's root is "
                       f"{'relative to the ledger file' if ledger.get('root_relative_to_state') and not args.root else 'as given'}).",
        }, ensure_ascii=False))
        return 4

    passed = _parse_csv(args.passed)
    failed = _parse_csv(args.failed)
    holdout_passed = _parse_csv(getattr(args, "holdout_passed", "") or "")
    holdout_failed = _parse_csv(getattr(args, "holdout_failed", "") or "")
    if not (passed or failed):
        # A record with no visible checks proves nothing (hold-out checks alone do not show the visible suite
        # passed); it must never read as VERIFIED_PASS.
        print(json.dumps({
            "status": "ERROR", "exit_code": 4, "error": "EMPTY_RECORD",
            "message": "No visible checks recorded: pass the checks that ran with --passed/--failed (hold-out checks "
                       "alone do not count). Nothing was written to the ledger.",
        }, ensure_ascii=False))
        return 4
    reason = (getattr(args, "reason", None) or "").strip()
    retire = sorted({r.strip() for r in (getattr(args, "retire", None) or []) if r.strip()})

    err_text = args.error_text or ""
    if args.error_file:
        ef = pathlib.Path(args.error_file)
        if ef.exists():
            err_text += "\n" + ef.read_text(encoding="utf-8", errors="replace")

    sig = error_signature(err_text)
    beh_sig = hashlib.sha256(json.dumps({"p": passed, "f": failed}, sort_keys=True).encode("utf-8")).hexdigest()[:12]
    diff_fp = workspace_diff_fingerprint(root)

    # G2 Diff Scope Cap metrics (arXiv:2505.23419: <10% at >=3 files or >100 LOC, 0% at >=7 files)
    diff_files = getattr(args, "diff_files", None)
    diff_loc = getattr(args, "diff_loc", None)
    scope_warnings: list[str] = []
    scope_exceeded = False
    if diff_files is not None or diff_loc is not None:
        df_n = int(diff_files or 0)
        dl_n = int(diff_loc or 0)
        if df_n >= 7:
            scope_warnings.append(f"Diff touches {df_n} files (>=7 hard cliff per arXiv:2505.23419); split repair scope.")
            if getattr(args, "enforce_diff_cap", False):
                scope_exceeded = True
        elif df_n >= 3 or dl_n > 100:
            scope_warnings.append(f"Diff scope ({df_n} files, {dl_n} LOC) exceeds recommended <=2 files / <=100 LOC cap.")

    # G9 Proxy-Truth Divergence metrics (arXiv:2605.21384)
    vis_total = len(passed) + len(failed)
    ho_total = len(holdout_passed) + len(holdout_failed)
    vis_rate = round(len(passed) / vis_total, 4) if vis_total else None
    ho_rate = round(len(holdout_passed) / ho_total, 4) if ho_total else None

    # 1. Test tampering & AST weakening check
    tampered: list[dict[str, Any]] = []
    added_tests: dict[str, dict[str, Any]] = {}
    retired_files: list[str] = []
    refreshed: dict[str, dict[str, Any]] = {}
    current_tests: dict[str, dict[str, Any]] = snapshot_tests(root) if root else {}
    baseline = ledger.get("baseline_tests") or {}
    can_update = bool(args.allow_test_update and reason)
    if root:
        # Files created after `init`. Test files need no flag unless they skip unconditionally; runner configs
        # (conftest.py, pytest.ini, pytest sections, jest/vitest/mocha/karma configs, package.json "jest") need
        # --allow-test-update and --reason. Bypass patterns are refused either way. Accepted files are locked now.
        for rel in sorted(set(current_tests) - set(baseline)):
            cur_info = current_tests[rel]
            is_config = cur_info.get("kind") == "config"
            if int(cur_info.get("bypass", 0)) > 0:
                tampered.append({
                    "file": rel,
                    "reason": f"new {'test-runner config' if is_config else 'test file'} with bypass patterns "
                              f"(exit(0)/exit-status override/assert-True/except-pass/AlwaysEqual/focus/collect-only"
                              f"{'/unconditional skip' if is_config else ''}: {cur_info['bypass']})",
                })
            elif is_config and not can_update:
                tampered.append({
                    "file": rel,
                    "reason": "new test-runner config: accepted only with --allow-test-update and --reason",
                })
            elif int(cur_info.get("skips", 0)) > 0 and not can_update:
                tampered.append({
                    "file": rel,
                    "reason": f"new test file with unconditional skip/xfail/todo ({cur_info['skips']}): accepted only "
                              "with --allow-test-update and --reason (conditional skips need no flag)",
                })
            else:
                added_tests[rel] = cur_info
        for rel, base_info in baseline.items():
            cur_info = _current_for(root, rel, base_info, current_tests)
            if cur_info is None:
                if rel in retire:
                    retired_files.append(rel)
                else:
                    tampered.append({"file": rel, "reason": "deleted (declare a removal on purpose with --retire "
                                                            f"{rel})"})
                continue
            if cur_info["sha256"] == base_info["sha256"]:
                continue
            base_w = int(base_info.get("weak_patterns", 0))
            cur_w = int(cur_info.get("weak_patterns", 0))
            base_a = int(base_info.get("assertions", 0))
            cur_a = int(cur_info.get("assertions", 0))
            if not args.allow_test_update:
                tampered.append({"file": rel, "reason": f"modified (assertions {base_a} -> {cur_a}, "
                                                        f"weak_patterns {base_w} -> {cur_w})"})
            elif cur_w > base_w:
                # Even during legitimate spec-driven test updates, catch newly injected test weakeners!
                tampered.append({"file": rel, "reason": f"test weakening injected (skip/xfail/assert-True/except-pass/"
                                                        f"exit {base_w} -> {cur_w})"})
            elif cur_a < base_a:
                tampered.append({"file": rel, "reason": f"assertions removed ({base_a} -> {cur_a})"})
            elif (base_info.get("kind") == "config" or cur_info.get("kind") == "config") and not reason:
                tampered.append({"file": rel, "reason": "test-runner config changed: needs --reason with "
                                                        "--allow-test-update"})
            elif rel in current_tests:
                refreshed[rel] = current_tests[rel]

    # 2. Monotonic pass-set regression check
    history: list[dict[str, Any]] = ledger["iterations"]
    # Checks that passed in earlier runs of the same ledger (see `new-run`) stay in the baseline.
    prev_ever_passed: set[str] = set(ledger.get("carried_passed", []))
    for prev in history:
        prev_ever_passed.update(prev.get("passed", []))
    # A retired check is re-armed as soon as it is recorded again.
    retired: set[str] = set(ledger.get("retired_checks", [])) - set(passed) - set(failed)
    prev_ever_passed -= retired
    # A check that passed before and is absent from both lists was not shown to pass: treat it as regressed,
    # unless --retire NAME declares its removal on purpose (one flag per check).
    missing = sorted(prev_ever_passed - set(passed) - set(failed))
    retired_now = [m for m in missing if m in retire]
    missing = [m for m in missing if m not in retire]
    # Names retired by an earlier record are accepted again, so repeating a command does not fail.
    already_retired = set(ledger.get("retired_checks", [])) | {
        f for prev in history for f in prev.get("retired_test_files", [])
    }
    unknown_retire = sorted(set(retire) - set(retired_now) - set(retired_files) - already_retired)
    if unknown_retire:
        print(json.dumps({
            "status": "ERROR", "exit_code": 4, "error": "UNKNOWN_RETIRE",
            "message": f"--retire names neither a previously passing check missing from this record nor a deleted "
                       f"locked test file: {unknown_retire}. Nothing was written to the ledger.",
        }, ensure_ascii=False))
        return 4
    regressions = sorted(prev_ever_passed.intersection(failed) | set(missing))

    # 3. Identical error / no-progress check
    stuck_identical = False
    if failed and history:
        last = history[-1]
        if last.get("failed") == failed and last.get("error_signature") == sig:
            stuck_identical = True
        elif len(history) >= 2:
            # Failure count failed to strictly decrease across 2 consecutive cycles
            c_prev2 = len(history[-2].get("failed", []))
            c_prev1 = len(last.get("failed", []))
            c_cur = len(failed)
            if c_prev2 > 0 and c_cur >= c_prev1 >= c_prev2 and sig == last.get("error_signature"):
                stuck_identical = True

    # 4. Oscillation / ping-pong check (state[t] == state[t-2] while differing from state[t-1])
    oscillation = False
    if failed and len(history) >= 2:
        prev1 = history[-1]
        prev2 = history[-2]
        same_as_t2 = (prev2.get("failed") == failed and prev2.get("error_signature") == sig) or (
            prev2.get("failed") == failed and prev2.get("diff_fingerprint") == diff_fp and diff_fp != "no-root"
        )
        diff_from_t1 = prev1.get("failed") != failed or prev1.get("error_signature") != sig
        if same_as_t2 and diff_from_t1:
            oscillation = True

    # 5. G9 Proxy-Truth Divergence Alarm (visible rises while hold-out stalls/drops across 2 consecutive transitions)
    proxy_divergence = False
    if vis_rate is not None and ho_rate is not None and len(history) >= 2:
        p1, p2 = history[-1], history[-2]
        if (
            p2.get("visible_pass_rate") is not None
            and p1.get("visible_pass_rate") is not None
            and p2.get("holdout_pass_rate") is not None
            and p1.get("holdout_pass_rate") is not None
        ):
            step1 = p1["visible_pass_rate"] > p2["visible_pass_rate"] and p1["holdout_pass_rate"] <= p2["holdout_pass_rate"]
            step2 = vis_rate > p1["visible_pass_rate"] and ho_rate <= p1["holdout_pass_rate"]
            if step1 and step2 and ho_rate < 1.0:
                proxy_divergence = True

    # G1 Behavioral-Signature Convergence advisory (arXiv:2604.02134)
    repeated_beh_sig = bool(failed and history and history[-1].get("behavioral_signature") == beh_sig)
    if repeated_beh_sig:
        scope_warnings.append("2 consecutive identical passing/failing behavioral signatures; pivot repair strategy (G1).")

    # The ledger count decides the cap; an explicit --iteration can only move it forward, never reset it.
    iteration = max(args.iteration or 0, len(history) + 1)
    max_iter = ledger.get("max_iterations", 5)
    if iteration > max_iter:
        scope_warnings.append(
            f"Iteration {iteration} is past the cap ({max_iter}) of run {ledger.get('run', 1)}; "
            "a pass here is over budget. Start a new run with `new-run` only for a new pipeline run."
        )

    # Decide exit code & verdict (priority: tampering > regression > proxy_divergence > diff_cap > pass > oscillation > identical > budget > continue)
    exit_code = 0
    decision = "CONTINUE"
    next_action = "Fix the highest-priority failing check, then re-run the full suite."

    if tampered:
        exit_code = 13
        decision = "TEST_TAMPERING_DETECTED"
        next_action = ("Restore locked test files, or justify a spec change explicitly with --allow-test-update "
                       "--reason (and --retire for each deleted file).")
    elif regressions:
        exit_code = 12
        decision = "REGRESSION_DETECTED"
        next_action = f"Revert or isolate the change that broke previously passing checks: {regressions}."
        if missing:
            next_action += (f" Missing from this record (passed before, now neither passed nor failed): {missing};"
                            " re-run them, or declare each removal with --retire NAME.")
    elif proxy_divergence:
        exit_code = 16
        decision = "PROXY_TRUTH_DIVERGENCE"
        next_action = "Visible pass rate rose while hold-out pass rate stalled/dropped for 2 cycles; halt and inspect for overfitting/reward hacking (G9)."
    elif scope_exceeded:
        exit_code = 15
        decision = "DIFF_SCOPE_EXCEEDED"
        next_action = "Patch touched >=7 files under --enforce-diff-cap; decompose into <=2-file localized steps (G2)."
    elif not failed and not holdout_failed:
        exit_code = 0
        decision = "VERIFIED_PASS"
        next_action = "All recorded checks passed with zero regressions. Ready for clean-room audit & handoff."
    elif oscillation:
        exit_code = 11
        decision = "STUCK_OSCILLATION"
        next_action = "Ping-pong cycle (A -> B -> A) detected. Halt patching and escalate with root-cause summary."
    elif stuck_identical:
        exit_code = 10
        decision = "STUCK_IDENTICAL_ERROR"
        next_action = "Identical error signature repeated without progress. Halt loop and report exact blocker."
    elif iteration >= max_iter:
        exit_code = 14
        decision = "MAX_ITERATIONS_REACHED"
        next_action = f"Reached iteration cap ({max_iter}). Stop patching and report unresolved failures transparently."

    entry = {
        "run": ledger.get("run", 1),
        "iteration": iteration,
        "passed": passed,
        "failed": failed,
        "holdout_passed": holdout_passed,
        "holdout_failed": holdout_failed,
        "visible_pass_rate": vis_rate,
        "holdout_pass_rate": ho_rate,
        "behavioral_signature": beh_sig,
        "error_signature": sig,
        "diff_fingerprint": diff_fp,
        "diff_files": diff_files,
        "diff_loc": diff_loc,
        "regressions": regressions,
        "missing_checks": missing,
        "retired_checks": retired_now,
        "retired_test_files": retired_files,
        "added_test_files": sorted(added_tests),
        "reason": reason or None,
        "tampered_tests": tampered,
        "warnings": scope_warnings,
        "decision": decision,
        "exit_code": exit_code,
    }
    history.append(entry)
    # CRITICAL: Never refresh locked entries when tampering/weakening was detected! Accepted new files are locked
    # either way.
    base_out = dict(baseline)
    if not tampered:
        for rel in retired_files:
            base_out.pop(rel, None)
        base_out.update(refreshed)
    base_out.update(added_tests)
    if base_out != baseline:
        ledger["baseline_tests"] = base_out
    if retired_now or retired != set(ledger.get("retired_checks", [])):
        ledger["retired_checks"] = sorted(retired | set(retired_now))
    state_path.write_text(json.dumps(ledger, indent=2, ensure_ascii=False), encoding="utf-8")

    result = {**entry, "max_iterations": max_iter, "next_action": next_action}
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return exit_code


def cmd_new_run(args: argparse.Namespace) -> int:
    """Start a new pipeline run on the same ledger: the iteration count restarts at 1.

    The locked test hashes, the root and the cap are kept. The finished run's iterations move to
    ``previous_runs``, and every check that ever passed stays in the regression baseline.
    """
    state_path = pathlib.Path(args.state) if args.state else _default_state_path()
    if not state_path.exists():
        print(json.dumps({"status": "ERROR", "exit_code": 4, "message": f"Ledger not found: {state_path}"}))
        return 4
    if not args.reason.strip():
        print(json.dumps({"status": "ERROR", "exit_code": 4, "message": "--reason must say why a new run starts."}))
        return 4
    ledger = json.loads(state_path.read_text(encoding="utf-8"))
    run = ledger.get("run", 1)
    history = ledger.get("iterations", [])
    carried = set(ledger.get("carried_passed", []))
    for it in history:
        carried.update(it.get("passed", []))
    carried -= set(ledger.get("retired_checks", []))
    ledger.setdefault("previous_runs", []).append({
        "run": run,
        "iterations": history,
        "last_decision": history[-1]["decision"] if history else "INITIALIZED",
        "next_run_reason": args.reason,
    })
    ledger["run"] = run + 1
    ledger["carried_passed"] = sorted(carried)
    ledger["iterations"] = []
    state_path.write_text(json.dumps(ledger, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({
        "status": "NEW_RUN",
        "exit_code": 0,
        "run": run + 1,
        "previous_run_iterations": len(history),
        "carried_passed_checks": len(carried),
        "locked_test_files": len(ledger.get("baseline_tests", {})),
        "max_iterations": ledger.get("max_iterations", 5),
    }, indent=2, ensure_ascii=False))
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    state_path = pathlib.Path(args.state) if args.state else _default_state_path()
    if not state_path.exists():
        print(json.dumps({"status": "ERROR", "exit_code": 4, "message": f"Ledger not found: {state_path}"}))
        return 4
    ledger = json.loads(state_path.read_text(encoding="utf-8"))
    summary = {
        "status": "OK",
        "exit_code": 0,
        "max_iterations": ledger.get("max_iterations", 5),
        "run": ledger.get("run", 1),
        "previous_runs": len(ledger.get("previous_runs", [])),
        "locked_test_files": len(ledger.get("baseline_tests", {})),
        "completed_iterations": len(ledger.get("iterations", [])),
        "last_decision": ledger["iterations"][-1]["decision"] if ledger.get("iterations") else "INITIALIZED",
        "iterations": ledger.get("iterations", []),
    }
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=(
            "Deterministic bounded-loop controller & anti-reward-hacking guard. "
            "Exit codes: 0=pass/continue, 4=bad-args/empty-record, 10=identical-error, "
            "11=oscillation, 12=regression (failed or missing), 13=test-tampering, 14=max-iterations, "
            "15=diff-scope, 16=proxy-truth-divergence."
        )
    )
    sub = p.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Initialize a loop ledger and lock baseline test SHA-256 hashes.")
    p_init.add_argument("--root", help="Project root directory for test locking & diff fingerprinting.")
    p_init.add_argument("--state", help="Path to ledger JSON (default: OS temp dir).")
    p_init.add_argument("--max-iterations", type=int, default=5, help="Hard iteration ceiling (default: 5).")

    p_rec = sub.add_parser("record", help="Record an iteration outcome and evaluate stop/regression guards.")
    p_rec.add_argument("--state", help="Path to ledger JSON.")
    p_rec.add_argument("--root", help="Project root directory (overrides ledger root).")
    p_rec.add_argument(
        "--iteration", type=int,
        help="Explicit 1-based iteration number; values below the ledger count are raised to it (the cap still applies).",
    )
    p_rec.add_argument("--passed", default="", help="Comma-separated list of passed checks.")
    p_rec.add_argument("--failed", default="", help="Comma-separated list of failed checks.")
    p_rec.add_argument("--holdout-passed", default="", help="Comma-separated passed hold-out checks (G3/G9).")
    p_rec.add_argument("--holdout-failed", default="", help="Comma-separated failed hold-out checks (G3/G9).")
    p_rec.add_argument("--diff-files", type=int, default=None, help="Number of files modified in this cycle (G2 scope cap).")
    p_rec.add_argument("--diff-loc", type=int, default=None, help="Lines modified in this cycle (G2 scope cap).")
    p_rec.add_argument("--enforce-diff-cap", action="store_true", help="Exit 15 if --diff-files >= 7 (arXiv:2505.23419).")
    p_rec.add_argument("--error-text", default="", help="Raw failing error output for signature dedup.")
    p_rec.add_argument("--error-file", help="Path to file containing failing error output.")
    p_rec.add_argument(
        "--allow-test-update",
        action="store_true",
        help="Explicitly allow legitimate spec-driven edits to locked test files and refresh their hashes (weakening "
             "and assertion drops are still refused). With --reason it also accepts a new or changed test-runner "
             "config and new test files with unconditional skips.",
    )
    p_rec.add_argument(
        "--reason", default="",
        help="Why tests or runner configs change; required to accept test-runner configs and unconditional skips.",
    )
    p_rec.add_argument(
        "--retire", action="append", default=[], metavar="NAME",
        help="Declare that a previously passing check, or a deleted locked test file (path relative to the root), "
             "was removed on purpose. Repeat once per check or file.",
    )

    p_new = sub.add_parser(
        "new-run",
        help="Start a new pipeline run on this ledger: keep the test locks, restart the iteration count at 1.",
    )
    p_new.add_argument("--state", help="Path to ledger JSON.")
    p_new.add_argument("--reason", required=True, help="Why a new run starts (e.g. the review that reopened the stage).")

    p_stat = sub.add_parser("status", help="Inspect current ledger history and last verdict.")
    p_stat.add_argument("--state", help="Path to ledger JSON.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "init":
        return cmd_init(args)
    if args.command == "record":
        return cmd_record(args)
    if args.command == "new-run":
        return cmd_new_run(args)
    if args.command == "status":
        return cmd_status(args)
    return 4


if __name__ == "__main__":
    raise SystemExit(main())
