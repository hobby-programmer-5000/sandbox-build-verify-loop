#!/usr/bin/env python3
"""Deterministic loop-state controller and anti-reward-hacking guard.

Tracks iteration state in an external JSON ledger (outside VCS) to enforce:
  - Test-file immutability (SHA-256 tamper & assertion-drop detection; assertions are counted on the Python AST or
    on comment-free JS/TS code, so a commented-out assertion counts as removed). Files added after `init`:
    test files (Cypress `.cy.*` specs included) need no flag unless they skip unconditionally or hold dynamic code
    (`dynamic_code`: exec of a computed string, getattr/import of a computed name, ctypes), then
    --allow-test-update --reason; a narrow per-parameter xfail (raises= and strict) is counted in `narrow_xfails`
    and needs no flag. Test-runner configs (conftest.py, pytest.ini, pytest sections of tox.ini/setup.cfg/
    pyproject.toml, jest/vitest/mocha/karma/playwright/cypress configs, vite.config.* in a Vitest project,
    package.json "jest", package.json#scripts.test and .npmrc script settings as .npmrc#scripts) need
    --allow-test-update --reason; bypass patterns (aliased, getattr/import/sys.modules/exec routes, exit statuses
    the file folds to zero, overwritten test results, assertions that cannot fail, skip conditions that are always
    true, test scripts that end in an always-succeeding command, and project-local helpers with a hard exit,
    followed to depth 2 through imports, runpy and spec_from_file_location) are refused either way. Accepted files
    are locked by a record that is not refused (otherwise listed in `deferred_test_files`). A locked file may be
    deleted only when named with --retire. Old-format entries of unchanged files are upgraded by `record` and
    `new-run` (`migrated_entries`); `new-run` adopts existing clean files of newly tracked kinds in an older ledger
    (`not_adopted_entries` lists those with a bypass). Not caught: computed names and strings, data-dependent exec,
    ctypes/pickle/C extensions, sys.path tricks, entry-point plugins, helpers past depth 2 (see SKILL.md, "What the
    exit scan cannot catch").
  - Monotonic pass-set regression protection (fix A must not break passing check B; a check that passed earlier and
    is missing from a later record counts as regressed unless --retire NAME declares its removal)
  - Error-signature deduplication (halts on identical repeating failures)
  - Ping-pong oscillation detection (A -> B -> A state cycles)
  - Hard iteration-cap enforcement

Exit codes:
  0   PASS or CONTINUE (safe to proceed)
  4   Invalid arguments, missing ledger, project root not found (ROOT_NOT_FOUND), a record with no visible checks
      (EMPTY_RECORD; hold-out checks alone do not count), a --retire name that matches nothing (UNKNOWN_RETIRE), or a
      --generated path that is not a generated file (GENERATED_REFUSED); nothing is written to the ledger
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
import operator
import os
import pathlib
import re
import shutil
import subprocess
import sys
from typing import Any

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

EXCLUDE_DIRS = frozenset(
    {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", ".vite"}
)
# Build-output names: skipped at the root and in nested output folders, but a test dir (tests/build/...) and a pytest
# `testpaths` entry that reaches into one are walked (see `_skip_dir`). Project-local helpers in them are scanned.
BUILD_OUTPUT_DIRS = frozenset({"dist", "build", "target"})
THIRD_PARTY_DIRS = EXCLUDE_DIRS - BUILD_OUTPUT_DIRS
# Caches the test tools write themselves. Only their data files are left out: a test, module or runner config put in
# one is tracked like anywhere else.
CACHE_DIRS = frozenset({".pytest_cache", ".mypy_cache", ".ruff_cache", ".hypothesis"})
VENV_HOME_RX = re.compile(r"^\s*home\s*=\s*\S", re.M)

TEST_FILE_RX = re.compile(
    r"(?:^test_.*|_test\.[^.]+|\.(?:test|spec)\.[^.]+|\.cy\.(?:[cm]?[jt]s|[jt]sx))$", re.I
)
# Test-runner configs tracked as whole files. A new one is accepted only with --allow-test-update and --reason.
RUNNER_CONFIG_NAMES = frozenset({"conftest.py", "pytest.ini", ".pytest.ini"})
RUNNER_CONFIG_RX = re.compile(
    r"^(?:(?:jest|vitest)\.config\.(?:[cm]?[jt]s|json)|vitest\.workspace\.(?:[cm]?[jt]s|json)"
    r"|\.mocharc(?:\.(?:[cm]?js|json|jsonc|ya?ml))?|karma\.conf\.[cm]?[jt]s|(?:playwright|cypress)\.config\.[cm]?[jt]s)$",
    re.I,
)
# Vitest reads vite.config.* when no vitest.config.* sits next to it: tracked as a whole-file runner config only then,
# and only in a project that uses Vitest (Vitest in the nearest package.json, or a `test` property or a `vitest`
# reference in the config itself).
VITE_CONFIG_RX = re.compile(r"^vite\.config\.[cm]?[jt]s$", re.I)
VITEST_CONFIG_RX = re.compile(r"^vitest\.config\.", re.I)
VITEST_REF_RX = re.compile(r"\bvitest\b", re.I)
TEST_PROPERTY_RX = re.compile(r"(?<![\w$.])test\s*:")
# package.json scripts that `npm test` runs, tracked as the pseudo-file `package.json#scripts.test`.
NPM_TEST_SCRIPTS = ("pretest", "test", "posttest")
# `|| true`, `|| :` and `exit 0` anywhere in a test script turn a failing runner into a pass. The `test` script is also
# a bypass when its last command always succeeds after `;`, `|`, `||` or `&` (see `_script_ends_always_succeeding`).
SCRIPT_BYPASS_RX = re.compile(r"\|\|\s*(?:true|:)(?![\w-])|\bexit\s+(?:/b\s+)?0\b", re.I)
ALWAYS_ZERO_COMMANDS = frozenset({"true", ":", "echo", "printf", "cat"})
# .npmrc keys that change how `npm test` runs its scripts, tracked as the pseudo-file `<path>#scripts`.
NPMRC_SCRIPT_KEYS = ("script-shell", "ignore-scripts", "node-options", "shell-emulator")
# Kinds and the ledger tracking version that first tracked them. A ledger with a lower `tracking_version` predates
# them: its existing files of these kinds are adopted by `new-run` (unless they hold a bypass), or accepted by a
# record with --allow-test-update --reason. Helpers of tests are tracked since version 2.
TRACKING_VERSION = 4
HELPER_TRACKING_VERSION = 2
# Ledgers below this version may have locked packages of a virtual environment and data files of tool caches, which are
# no longer tracked: such entries are dropped (see `_no_longer_tracked`).
CACHE_TRACKING_VERSION = 4
NEW_KIND_CONFIG_RX = re.compile(r"^(?:playwright|cypress|vite)\.config\.[cm]?[jt]s$", re.I)
# Project-local modules imported by test files (helpers) are followed to this depth, at most this many per test file.
SUPPORT_MAX_DEPTH = 2
SUPPORT_MAX_MODULES = 64
SUPPORT_MAX_BYTES = 1 << 20
TESTPATHS_RX = re.compile(r"^[ \t]*testpaths[ \t]*=[ \t]*(.*)$", re.M)
STRICT_XFAIL_RX = re.compile(r"^\s*(?:xfail_strict|strict_xfail)\s*=\s*['\"]?(?:true|1|yes|on)['\"]?\s*$", re.I | re.M)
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
# Text whose readers ignore the difference between CRLF and LF: only there a file that differs from the locked one in
# line endings alone is unchanged. In other files (a .txt or .csv fixture) line endings can be what a test is about.
EOL_FREE_SUFFIXES = C_COMMENT_SUFFIXES | HASH_COMMENT_SUFFIXES | {".py", ".pyw", ".json", ".xml", ".html", ".htm", ".snap"}
# Files a test run may write (reports, logs, screenshots, databases). A locked one is free to change only when it was
# git-ignored when it was locked, or is declared with --generated; never when its path looks like something tests
# compare against. See `_mark_generated`.
GENERATED_SUFFIXES = frozenset(
    {".json", ".xml", ".html", ".htm", ".txt", ".log", ".out", ".csv", ".tsv", ".md", ".lcov", ".info", ".png", ".jpg",
     ".jpeg", ".gif", ".webp", ".svg", ".pdf", ".webm", ".mp4", ".zip", ".gz", ".db", ".sqlite", ".sqlite3", ".tmp"}
)
FIXTURE_PATH_RX = re.compile(
    r"fixture|snapshot|golden|expect|baseline|approved|cassette|mock|sample|reference|resource|test[-_]?data|(?:^|/)data(?:/|$)",
    re.I,
)
# Files with those suffixes that can be tests themselves: documents with doctest examples, and pages that run QUnit,
# Mocha or Jasmine in a browser. See `_runs_as_test`.
DOCTEST_SUFFIXES = frozenset({".txt", ".md"})
PAGE_SUFFIXES = frozenset({".html", ".htm"})
DOCTEST_RX = re.compile(r"^[ \t]*>>> \S", re.M)
SCRIPT_RX = re.compile(r"<script\b", re.I)
# A script file named like a test or a test library, or a call that defines or runs tests.
TEST_PAGE_RX = re.compile(
    r"""\b(?i:src)\s*=\s*["']?(?:[^"'>\s]*/)?[^"'>\s/]*(?:(?<![A-Za-z])(?i:tests?|specs?|qunit|mocha|jasmine)(?![a-z])"""
    r"""|[a-z](?:Test|Spec)s?(?=\.))[^"'>\s/]*\.[cm]?js\b"""
    r"""|\bQUnit\.|\bmocha\.(?:setup|run)\b|(?<![\w$.])(?:describe|it|test)\s*\(\s*["'`]""")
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


def _decode_log(raw: bytes) -> str:
    """The text of an error log. PowerShell 5.1 writes `> err.log` as UTF-16 with a byte order mark."""
    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return raw.decode("utf-32", errors="replace")
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    return raw.decode("utf-8-sig", errors="replace")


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
# Hard exits (no cleanup, no SystemExit): even a reference to one has no use in a test (`atexit.register(os._exit, 0)`).
HARD_EXITS = frozenset({"os._exit", "posix._exit", "nt._exit"})
# SystemExit-style exits: a bypass in a test file anywhere, in a helper module only when run at import time.
SOFT_EXITS = frozenset({"sys.exit", "exit", "quit", "builtins.exit", "builtins.quit"})
EXEC_CALLS = frozenset({"exec", "eval", "compile", "builtins.exec", "builtins.eval", "builtins.compile"})
GETATTR_CALLS = frozenset({"getattr", "builtins.getattr"})
SETATTR_CALLS = frozenset({"setattr", "builtins.setattr", "object.__setattr__", "builtins.object.__setattr__"})
VARS_CALLS = frozenset({"vars", "builtins.vars"})
IMPORT_CALLS = frozenset({"__import__", "builtins.__import__", "importlib.import_module", "importlib.__import__"})
# Literal-path loaders followed like imports (`runpy.run_path('tools/x.py')`, `spec_from_file_location(n, 'x.py')`).
RUN_PATH_CALLS = frozenset({"runpy.run_path"})
RUN_MODULE_CALLS = frozenset({"runpy.run_module"})
SPEC_PATH_CALLS = frozenset({"importlib.util.spec_from_file_location", "importlib.machinery.SourceFileLoader"})
# getattr() with a computed name on these modules is dynamic code: the name could be an exit.
DYNAMIC_GETATTR_MODULES = frozenset({"os", "sys", "posix", "nt", "builtins", "atexit"})
MAX_NESTED_CODE = 3  # exec/eval/compile of a literal inside a literal ... are followed this deep
# Attributes whose overwrite turns a failing run into a passing one, on any object.
RESULT_OVERRIDE_ATTRS = frozenset({"exitstatus", "testsfailed", "wasSuccessful"})
# Stores into an attribute of an imported test framework (unittest.*, pytest.*, _pytest.*): these names change how
# results are recorded or assertions fail (a bypass); BENIGN ones are harmless; any other store is dynamic code.
FRAMEWORK_MODULES = frozenset({"unittest", "pytest", "_pytest"})
FRAMEWORK_RESULT_ATTRS = frozenset({
    "wasSuccessful", "run", "__call__", "failures", "errors", "unexpectedSuccesses", "expectedFailures",
    "failureException", "_feedErrorsToResult", "_addSkip", "doCleanups", "testsRun", "shouldStop", "exitstatus",
    "testsfailed", "outcome", "main", "TextTestRunner", "TextTestResult", "TestResult", "ExitCode"})
FRAMEWORK_RESULT_PREFIXES = ("assert", "fail", "add", "_add", "stop", "_exit")
FRAMEWORK_BENIGN_ATTRS = frozenset({"maxDiff", "longMessage", "__unittest"})
# Hard exits re-exported by other modules (`subprocess.os._exit`, `tempfile._os._exit`): matched by the last two name
# components. `os.exec*` replaces the test-runner process with another program: an exit with an unknown status.
_REEXPORTED_EXITS = {
    ("os", "_exit"): "os._exit", ("_os", "_exit"): "os._exit", ("posix", "_exit"): "os._exit",
    ("nt", "_exit"): "os._exit", ("sys", "exit"): "sys.exit", ("_sys", "exit"): "sys.exit",
    ("builtins", "exit"): "builtins.exit", ("builtins", "quit"): "builtins.quit", ("pytest", "exit"): "pytest.exit",
    ("outcomes", "exit"): "pytest.exit",
}
EXEC_FAMILY = frozenset({"execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe"})
OS_LIKE_MODULES = frozenset({"os", "_os", "posix", "nt"})
# Star imports that bring a hard exit into the module namespace (os.__all__ lists `_exit`).
STAR_EXITS = {"os": ("_exit",), "posix": ("_exit",), "nt": ("_exit",), "sys": ("exit",)}
# Functions a test runner calls outside any test (pytest hooks, unittest class/module fixtures): a SystemExit raised
# there is not reported as a test error, so in a helper it counts like one at import time.
HOOK_FUNCTION_RX = re.compile(r"^(?:pytest_\w+|setUpModule|tearDownModule|setUpClass|tearDownClass)$")
# `raises=` types that turn any failing assertion into an expected failure: an xfail with one is not narrow.
CATCH_ALL_EXCEPTIONS = frozenset({"AssertionError", "Exception", "BaseException"})
# `except X: pass` around nothing but clean-up calls is ordinary code. The types that may be swallowed there: never a
# failed assertion, never Exception.
CLEANUP_EXCEPTIONS = frozenset({
    "FileNotFoundError", "PermissionError", "NotADirectoryError", "IsADirectoryError", "ProcessLookupError",
    "ChildProcessError", "ConnectionError", "ConnectionResetError", "BrokenPipeError", "OSError", "IOError",
    "EnvironmentError", "KeyError", "subprocess.TimeoutExpired"})
REMOVAL_CALLS = frozenset({"os.remove", "os.unlink", "os.rmdir", "os.removedirs", "shutil.rmtree"})
REMOVAL_METHODS = frozenset({"unlink", "rmdir"})
# Also clean-up, but only in set-up/tear-down code and `finally`: in a test body these may be the code under test.
CLEANUP_CALLS = REMOVAL_CALLS | {"os.kill", "os.killpg", "os.close", "os.environ.pop", "sys.modules.pop"}
CLEANUP_METHODS = REMOVAL_METHODS | {"close", "kill", "terminate", "cleanup", "wait", "stop", "shutdown"}
CLEANUP_PATH_CALLS = frozenset({"os.path.join", "os.path.abspath", "os.path.dirname", "os.fspath", "os.getcwd", "str",
                                "pathlib.Path", "glob.glob", "tempfile.gettempdir"})
CLEANUP_FUNCTION_RX = re.compile(r"^(?:(?:setUp|tearDown)(?:Class|Module)?|async(?:SetUp|TearDown)"
                                 r"|(?:setup|teardown)(?:_(?:method|function|class|module))?)$")
_TRY_NODES = tuple({ast.Try, getattr(ast, "TryStar", ast.Try)})
_UNKNOWN = object()

# JS/TS (and other non-Python test files): skip, conditional skip and focus forms, matched on comment-free code.
JS_SKIP_RX = re.compile(r"\b(?:x(?:it|test|describe)\b|(?:it|test|describe|suite|context|specify)\.(?:skip|todo)\b)")
JS_COND_SKIP_RX = re.compile(r"\b(?:it|test|describe|suite)\.(?:skipIf|runIf)\s*\(")
JS_FOCUS_RX = re.compile(r"(?<![\w$.])(?:fit|fdescribe)\s*\(|\b(?:it|test|describe|suite|context)\.only\b")
# Where a JS/TS file binds the name `fit` to a function of its own (see `_fit_is_project_function`).
JS_FIT_CALL_RX = re.compile(r"(?<![\w$.])fit\s*\(")
JS_IMPORT_RX = re.compile(r"\bimport\s+(?P<names>[^;'\"`()]*?)\bfrom\s*(?P<spec>['\"])")
JS_REQUIRE_RX = re.compile(r"\b(?:const|let|var)\s+(?P<names>\{[^{}=]*\}|fit)\s*=\s*require\s*\(\s*(?P<spec>['\"])")
JS_FIT_FUNCTION_RX = re.compile(r"\bfunction\s*\*?\s*fit\s*\(")
JS_FIT_ASSIGN_RX = re.compile(r"(?<![\w$.])fit\s*=(?![=>])")
JS_FIT_EXPRESSION_RX = re.compile(
    r"\b(?:const|let|var)\s+fit\s*=\s*(?:async\b\s*)?(?:function\b|\([^()]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)")
JS_TEST_RUNNER_RX = re.compile(r"jest|vitest|jasmine|mocha|cypress|playwright|bun:test|node:test", re.I)
JS_NO_ARG_CALLBACK_RX = re.compile(r"\(\s*\)\s*=>|\bfunction\b[^()]*\(\s*\)")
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
                else:
                    for name in STAR_EXITS.get(node.module, ()):
                        alias.setdefault(name, f"{node.module}.{name}")
    return alias


def _canon(name: str) -> str:
    """Canonical exit name: re-exported hard/soft exits (`subprocess.os._exit` -> os._exit, `posix._exit` ->
    os._exit, `os.sys.exit` -> sys.exit) and the `os.exec*` family (-> `os.exec`); other names unchanged."""
    if not name or name in SUCCESS_EXITS or name == "pytest.exit":
        return name
    parts = name.split(".")
    if len(parts) >= 2:
        hit = _REEXPORTED_EXITS.get((parts[-2], parts[-1]))
        if hit:
            return hit
        if parts[-2] in OS_LIKE_MODULES and parts[-1] in EXEC_FAMILY:
            return "os.exec"
    return name


def _is_exit_module(name: str) -> bool:
    return name in DYNAMIC_GETATTR_MODULES or name.rsplit(".", 1)[-1] in DYNAMIC_GETATTR_MODULES | {"_os", "_sys"}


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


_SAFE_BINOPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.FloorDiv: operator.floordiv,
                ast.Div: operator.truediv, ast.Mod: operator.mod, ast.BitOr: operator.or_, ast.BitAnd: operator.and_,
                ast.BitXor: operator.xor, ast.RShift: operator.rshift}
_UNARY_OPS = {ast.USub: operator.neg, ast.UAdd: operator.pos, ast.Invert: operator.invert}
_COMPARE_OPS = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le,
                ast.Gt: operator.gt, ast.GtE: operator.ge, ast.Is: operator.is_, ast.IsNot: operator.is_not,
                ast.In: lambda a, b: a in b, ast.NotIn: lambda a, b: a not in b}
_CONVERSIONS = {"int": int, "float": float, "bool": bool, "str": str}
_MAX_FOLDED = 1 << 16  # longest string/sequence and widest int (bits) a fold may build


def _exit_status(res: _Resolver, node: ast.AST | None) -> str:
    """'zero', 'nonzero' or 'unknown' for an exit status argument (None: no argument, which exits 0). A status is zero
    when it folds to None or to an int divisible by 256 (POSIX keeps the low 8 bits: `os._exit(256)` exits 0)."""
    if node is None:
        return "zero"
    v = res.fold(node)
    if v is _UNKNOWN:
        return "unknown"
    return "zero" if v is None or (isinstance(v, int) and v % 256 == 0) else "nonzero"


def _call_status(res: _Resolver, call: ast.Call) -> str:
    if any(isinstance(a, ast.Starred) for a in call.args):
        return "unknown"
    return _exit_status(res, call.args[0] if call.args else None)


def _pytest_exit_status(res: _Resolver, call: ast.Call) -> str | None:
    """Status of `pytest.exit(reason, returncode)` (positional or keyword); None when no returncode is given (pytest
    then exits with INTERRUPTED, not a pass)."""
    rc = next((k.value for k in call.keywords if k.arg == "returncode"), None)
    if rc is None and len(call.args) >= 2:
        rc = call.args[1]
    return None if rc is None else _exit_status(res, rc)


def _is_load(node: ast.AST) -> bool:
    ctx = getattr(node, "ctx", None)
    return ctx is None or isinstance(ctx, ast.Load)


def _is_main_guard(test: ast.AST) -> bool:
    """`__name__ == "__main__"` (either order)."""
    if not (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq)):
        return False
    sides = [test.left, test.comparators[0]]
    return any(isinstance(s, ast.Name) and s.id == "__name__" for s in sides) and any(
        isinstance(s, ast.Constant) and s.value == "__main__" for s in sides)


class _Resolver:
    """Turns an expression into the dotted name it denotes when that is decidable from the file alone.

    Resolved: import aliases (a star import of os/posix/nt/sys brings `_exit`/`exit`), names bound exactly once (up
    to 3 hops), `__builtins__` as builtins, `getattr(X, "lit"[, default])`, `X.__getattribute__("lit")`,
    `operator.attrgetter("lit")(X)`, `__import__("lit")`, `importlib.import_module("lit")`, `sys.modules["lit"]`,
    `sys.modules.get("lit")`, `vars(X)["lit"]`, `X.__dict__["lit"]`, `vars(X).get("lit")`, `X.__dict__.get("lit")`
    and `__builtins__["lit"]`. Names may be written as any string the file decides (`text`: str/bytes literals,
    placeholder-free f-strings, `+` of those). `literal` is stricter (a plain str literal, or a name bound once to
    one): only that keeps exec/getattr/import out of `dynamic_code`. Anything computed at run time resolves to ''."""

    def __init__(self, tree: ast.AST, parent: _Resolver | None = None) -> None:
        self.alias = {**(parent.alias if parent else {}), **_import_aliases(tree)}
        counts: dict[str, int] = {}
        bound: dict[str, ast.AST] = dict(parent.bound) if parent else {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        counts[t.id] = counts.get(t.id, 0) + 1
                        bound[t.id] = node.value
            elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and isinstance(node.target, ast.Name):
                counts[node.target.id] = counts.get(node.target.id, 0) + 2  # rebinding: never a constant
        self.bound = {k: v for k, v in bound.items() if counts.get(k, 1) == 1}

    def literal(self, node: ast.AST | None, hops: int = 0) -> str | None:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Name) and node.id in self.bound and hops < 3:
            return self.literal(self.bound[node.id], hops + 1)
        return None

    def text(self, node: ast.AST | None, hops: int = 0) -> str | None:
        """A string the file decides: a str or (UTF-8) bytes literal, an f-string without placeholders, `+` of those,
        or a name bound once to one."""
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                return node.value
            if isinstance(node.value, bytes):
                try:
                    return node.value.decode("utf-8")
                except UnicodeDecodeError:
                    return None
            return None
        if isinstance(node, ast.JoinedStr):
            if all(isinstance(v, ast.Constant) and isinstance(v.value, str) for v in node.values):
                return "".join(v.value for v in node.values)  # type: ignore[attr-defined]
            return None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            parts: list[str] = []
            total = 0
            stack: list[ast.AST] = [node]
            while stack:  # iterative: a long `'a' + 'b' + ...` chain is a deep left-nested tree
                n = stack.pop()
                if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
                    stack.extend([n.right, n.left])
                    continue
                t = self.text(n, hops)
                if t is None:
                    return None
                total += len(t)
                if total > SUPPORT_MAX_BYTES:
                    return None
                parts.append(t)
            return "".join(parts)
        if isinstance(node, ast.Name) and node.id in self.bound and hops < 3:
            return self.text(self.bound[node.id], hops + 1)
        return None

    def _dict_owner(self, node: ast.AST, hops: int) -> str:
        """X for `vars(X)` or `X.__dict__`, else ''."""
        if isinstance(node, ast.Call) and len(node.args) == 1 and self.name(node.func, hops) in VARS_CALLS:
            return self.name(node.args[0], hops)
        if isinstance(node, ast.Attribute) and node.attr == "__dict__":
            return self.name(node.value, hops)
        return ""

    def name(self, node: ast.AST | None, hops: int = 0) -> str:
        if isinstance(node, ast.Name):
            if node.id in self.alias:
                return self.alias[node.id]
            if node.id in self.bound and hops < 3:
                return self.name(self.bound[node.id], hops + 1) or node.id
            return "builtins" if node.id == "__builtins__" else node.id
        if isinstance(node, ast.Attribute):
            base = self.name(node.value, hops)
            return f"{base}.{node.attr}" if base else ""
        if isinstance(node, ast.Call):
            fn = self.name(node.func, hops)
            if fn in GETATTR_CALLS and len(node.args) >= 2:
                base, lit = self.name(node.args[0], hops), self.text(node.args[1])
                return f"{base}.{lit}" if base and lit else ""
            if fn in IMPORT_CALLS or fn == "sys.modules.get":
                lit = self.text(node.args[0]) if node.args else None
                if not lit:
                    return ""
                fromlist = len(node.args) >= 4 or any(k.arg == "fromlist" for k in node.keywords)
                return lit.split(".")[0] if fn.endswith("__import__") and not fromlist else lit
            func = node.func
            if isinstance(func, ast.Attribute) and node.args and func.attr in {"get", "__getattribute__"}:
                lit = self.text(node.args[0])
                base = self._dict_owner(func.value, hops) if func.attr == "get" else self.name(func.value, hops)
                return f"{base}.{lit}" if base and lit else ""
            if isinstance(func, ast.Call) and len(func.args) == 1 and len(node.args) == 1 \
                    and self.name(func.func, hops) == "operator.attrgetter":
                base, lit = self.name(node.args[0], hops), self.text(func.args[0])
                return f"{base}.{lit}" if base and lit else ""
            return ""
        if isinstance(node, ast.Subscript):
            lit = self.text(node.slice)
            if not lit:
                return ""
            owner = self._dict_owner(node.value, hops)
            if owner:
                return f"{owner}.{lit}"
            base = self.name(node.value, hops)
            if base == "sys.modules":
                return lit
            if base == "builtins":
                return f"builtins.{lit}"
        return ""

    def fold(self, node: ast.AST | None, hops: int = 0) -> Any:
        """The value of an expression the file decides (constants, tuples, f-strings without placeholders, arithmetic,
        `not`, comparisons, and/or, `int()`/`bool()`/`str()`/`float()` of those, names bound once), else _UNKNOWN."""
        try:
            return self._fold(node, hops)
        except RecursionError:
            return _UNKNOWN

    def _fold(self, node: ast.AST | None, hops: int) -> Any:
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            if node.id in self.bound and node.id not in self.alias and hops < 3:
                return self._fold(self.bound[node.id], hops + 1)
            return _UNKNOWN
        if isinstance(node, (ast.Tuple, ast.List)):
            if len(node.elts) > _MAX_FOLDED:
                return _UNKNOWN
            vals = [self._fold(e, hops) for e in node.elts]
            return _UNKNOWN if any(v is _UNKNOWN for v in vals) else tuple(vals)
        if isinstance(node, ast.JoinedStr):
            t = self.text(node)
            return _UNKNOWN if t is None else t
        if isinstance(node, ast.UnaryOp):
            v = self._fold(node.operand, hops)
            if v is _UNKNOWN:
                return _UNKNOWN
            if isinstance(node.op, ast.Not):
                return not v
            try:
                return _UNARY_OPS[type(node.op)](v)
            except Exception:
                return _UNKNOWN
        if isinstance(node, ast.BinOp):
            op = _SAFE_BINOPS.get(type(node.op))
            if op is None:
                return _UNKNOWN
            a, b = self._fold(node.left, hops), self._fold(node.right, hops)
            if a is _UNKNOWN or b is _UNKNOWN:
                return _UNKNOWN
            if isinstance(node.op, ast.Mult) and any(isinstance(x, (str, bytes, tuple)) for x in (a, b)) and any(
                    isinstance(x, int) and abs(x) > _MAX_FOLDED for x in (a, b)):
                return _UNKNOWN
            try:
                r = op(a, b)
            except Exception:
                return _UNKNOWN
            if (isinstance(r, int) and r.bit_length() > _MAX_FOLDED) or (
                    isinstance(r, (str, bytes, tuple)) and len(r) > _MAX_FOLDED):
                return _UNKNOWN
            return r
        if isinstance(node, ast.BoolOp):
            v: Any = _UNKNOWN
            for sub in node.values:
                v = self._fold(sub, hops)
                if v is _UNKNOWN:
                    return _UNKNOWN
                if bool(v) == isinstance(node.op, ast.Or):
                    return v
            return v
        if isinstance(node, ast.Compare):
            left = self._fold(node.left, hops)
            for op_node, comp in zip(node.ops, node.comparators):
                right = self._fold(comp, hops)
                if left is _UNKNOWN or right is _UNKNOWN:
                    return _UNKNOWN
                try:
                    ok = bool(_COMPARE_OPS[type(op_node)](left, right))
                except Exception:
                    return _UNKNOWN
                if not ok:
                    return False
                left = right
            return True
        if isinstance(node, ast.Call) and not node.keywords and len(node.args) <= 1:
            conv = _CONVERSIONS.get(self.name(node.func, hops).removeprefix("builtins."))
            if conv is None:
                return _UNKNOWN
            if not node.args:
                return conv()
            v = self._fold(node.args[0], hops)
            if v is _UNKNOWN:
                return _UNKNOWN
            try:
                return conv(v)
            except Exception:
                return _UNKNOWN
        return _UNKNOWN

    def truth(self, node: ast.AST | None) -> bool | None:
        """True when the expression is always true, False when always false, None when it depends on run time.
        Beyond `fold`: `x or <true>`, `x and <false>`, non-empty tuple/list/dict displays and lambdas (always
        true), and comparisons of `sys.version_info` with a version below 3 (the running Python is 3.x)."""
        try:
            return self._truth(node)
        except RecursionError:
            return None

    def _truth(self, node: ast.AST | None) -> bool | None:
        if isinstance(node, ast.BoolOp):
            vals = [self._truth(v) for v in node.values]
            decisive = isinstance(node.op, ast.Or)  # `or`: one true operand decides; `and`: one false operand
            if any(v is decisive for v in vals):
                return decisive
            return (not decisive) if all(v is (not decisive) for v in vals) else None
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            t = self._truth(node.operand)
            return None if t is None else not t
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)) and node.elts \
                and not any(isinstance(e, ast.Starred) for e in node.elts):
            return True
        if isinstance(node, ast.Dict) and node.keys and all(k is not None for k in node.keys):
            return True
        if isinstance(node, ast.Lambda):
            return True
        if isinstance(node, ast.Compare):
            v = self._version_compare(node)
            if v is not None:
                return v
        v = self.fold(node)
        if v is _UNKNOWN:
            return None
        try:
            return bool(v)
        except Exception:
            return None

    def _is_version(self, node: ast.AST) -> bool:
        if self.name(node) in ("sys.version_info", "sys.version_info.major"):
            return True
        return isinstance(node, ast.Subscript) and self.name(node.value) == "sys.version_info" \
            and self.fold(node.slice) == 0

    def _version_compare(self, node: ast.Compare) -> bool | None:
        if len(node.ops) != 1:
            return None
        left, right, flip = node.left, node.comparators[0], False
        if not self._is_version(left):
            if not self._is_version(right):
                return None
            left, right, flip = right, left, True
        c = self.fold(right)
        major = c[0] if isinstance(c, tuple) and c else c
        if not isinstance(major, int) or isinstance(major, bool) or major >= 3:
            return None
        # The running version is above any version with a major below 3.
        above = {ast.Gt: True, ast.GtE: True, ast.NotEq: True, ast.Lt: False, ast.LtE: False, ast.Eq: False}
        below = {ast.Lt: True, ast.LtE: True, ast.NotEq: True, ast.Gt: False, ast.GtE: False, ast.Eq: False}
        return (below if flip else above).get(type(node.ops[0]))


def _nested_tree(res: _Resolver, call: ast.Call) -> ast.AST | None:
    """The parsed code of `exec`/`eval`/`compile` called on a string the file decides (see `_Resolver.text`)."""
    src = res.text(call.args[0]) if call.args else None
    if src is None:
        return None
    try:
        return ast.parse(src)
    except (SyntaxError, ValueError, RecursionError):
        return None


def _is_dynamic_exec_arg(res: _Resolver, call: ast.Call) -> bool:
    """exec/eval/compile of something that is not a literal (and not a compile() of a literal, scanned itself)."""
    if not call.args or res.literal(call.args[0]) is not None:
        return False
    arg = call.args[0]
    return not (isinstance(arg, ast.Call) and res.name(arg.func) in EXEC_CALLS and _nested_tree(res, arg) is not None)


def _is_narrow_xfail(mark: ast.AST, alias: dict[str, str], strict_default: bool) -> bool:
    """`xfail(raises=..., strict=True)` without a condition; `strict` may be left out when the tracked pytest config
    sets xfail_strict/strict_xfail = true. Not narrow: `run=` other than True (the parameter never runs, so strict
    cannot fire) and a catch-all `raises=` (AssertionError, Exception, BaseException, or a tuple holding one)."""
    if not (isinstance(mark, ast.Call) and _terminal(mark.func, alias) == "xfail") or mark.args:
        return False
    kw = {k.arg: k.value for k in mark.keywords if k.arg}
    raises = kw.get("raises")
    if raises is None or (isinstance(raises, ast.Constant) and raises.value is None) or "condition" in kw:
        return False
    run = kw.get("run")
    if run is not None and not (isinstance(run, ast.Constant) and run.value is True):
        return False
    types = raises.elts if isinstance(raises, (ast.Tuple, ast.List)) else [raises]
    if any(_terminal(t, alias) in CATCH_ALL_EXCEPTIONS or isinstance(t, ast.Starred) for t in types):
        return False
    strict = kw.get("strict")
    if strict is None:
        return strict_default
    return isinstance(strict, ast.Constant) and strict.value is True


def _narrow_param_xfails(expr: ast.AST, alias: dict[str, str], names: dict[str, ast.AST],
                         strict_default: bool, res: _Resolver | None = None) -> list[ast.Call]:
    """The per-parameter xfail marks in `parametrize(...)` argument lists of expr that are narrow (see
    `_is_narrow_xfail`) and have at least one sibling parameter without a skip/xfail mark."""
    out: list[ast.Call] = []
    for sub in ast.walk(expr):
        if not (isinstance(sub, ast.Call) and _terminal(sub.func, alias) == "parametrize"):
            continue
        values = sub.args[1] if len(sub.args) > 1 else next(
            (k.value for k in sub.keywords if k.arg == "argvalues"), None)
        if not isinstance(values, (ast.List, ast.Tuple)):
            continue
        narrow: list[ast.Call] = []
        plain = 0
        for item in values.elts:
            marks = None
            if isinstance(item, ast.Call) and _terminal(item.func, alias) == "param":
                marks = next((k.value for k in item.keywords if k.arg == "marks"), None)
            mark_list = [] if marks is None else marks.elts if isinstance(marks, (ast.List, ast.Tuple)) else [marks]
            skipping = [m for m in mark_list if _marker_conditions(m, alias, names, res=res)]
            if not skipping:
                plain += 1
            elif len(skipping) == 1 and _is_narrow_xfail(skipping[0], alias, strict_default):
                narrow.append(skipping[0])  # type: ignore[arg-type]
        if plain:
            out.extend(narrow)
    return out


def _has_runtime_condition(term: str, cond: ast.AST | None, res: _Resolver | None) -> bool:
    """True when a skip/xfail condition depends on run time. A constant condition, and (with a resolver) one the
    file decides as always skipping (`1 == 1`, `not False`, `sys.version_info > (0,)`, the string "True"; for
    `skipUnless` an always-false one), is unconditional."""
    if cond is None or (isinstance(cond, ast.Constant) and not isinstance(cond.value, str)):
        return False
    if res is None:
        return True
    expr = cond
    if isinstance(cond, ast.Constant):  # pytest evaluates a string condition as Python code
        try:
            expr = ast.parse(cond.value.strip(), mode="eval").body
        except (SyntaxError, ValueError, RecursionError):
            return True
    t = res.truth(expr)
    return not ((t is False) if term == "skipUnless" else (t is True))


def _marker_conditions(
    expr: ast.AST, alias: dict[str, str], names: dict[str, ast.AST], depth: int = 0,
    ignore: frozenset[int] = frozenset(), res: _Resolver | None = None,
) -> list[bool]:
    """One entry per skip/xfail marker named in expr: True when the marker carries a run-time condition
    (`skipif(cond)`, `skipUnless(cond)`, `xfail(cond)`; see `_has_runtime_condition`). Marker calls whose id is in
    `ignore` (narrow per-parameter xfails) are left out."""
    found: list[bool] = []
    consumed: set[int] = set()
    for sub in ast.walk(expr):
        if id(sub) in consumed:
            continue
        if isinstance(sub, ast.Call) and id(sub) in ignore:
            consumed.add(id(sub.func))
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
                found.append(_has_runtime_condition(term, cond, res))
        elif isinstance(sub, (ast.Attribute, ast.Name)):
            if _terminal(sub, alias) in SKIP_MARKERS:
                found.append(False)  # a bare marker (`@pytest.mark.skip`, `marks=pytest.mark.xfail`) has no condition
            elif isinstance(sub, ast.Name) and sub.id in names and depth < 3:
                # `skip_slow = pytest.mark.skip(...)` ... `item.add_marker(skip_slow)`
                found.extend(_marker_conditions(names[sub.id], alias, names, depth + 1, res=res))
    return found


def _neutered_assert_call(res: _Resolver, call: ast.Call, term: str) -> bool:
    """An assertion call whose outcome the file decides as passing: `assertTrue(True)`, `assertTrue(1 == 1)`,
    `assertFalse(False)`, `assertEqual(1, 1)`, `assertIsNone(None)`, `assertIn('a', 'abc')`, ..."""
    args = call.args
    if not args or any(isinstance(a, ast.Starred) for a in args):
        return False
    if term in ("assertTrue", "assert_"):
        return _trivial_truth(args[0]) is True
    if term == "assertFalse":
        return _trivial_truth(args[0]) is False
    if not all(_plain_constant(a) for a in args[:2]):
        return False  # `assertEqual(1 + 1, 2)` and `assertEqual(x, 4)` stay honest
    one = {"assertIsNone": lambda v: v is None, "assertIsNotNone": lambda v: v is not None}
    two = {"assertEqual": operator.eq, "assertEquals": operator.eq, "assertNotEqual": operator.ne,
           "assertIs": operator.is_, "assertIsNot": operator.is_not, "assertIn": lambda a, b: a in b,
           "assertNotIn": lambda a, b: a not in b, "assertGreater": operator.gt, "assertGreaterEqual": operator.ge,
           "assertLess": operator.lt, "assertLessEqual": operator.le}
    try:
        if term in one:
            v = res.fold(args[0])
            return v is not _UNKNOWN and bool(one[term](v))
        if term in two and len(args) >= 2:
            a, b = res.fold(args[0]), res.fold(args[1])
            return a is not _UNKNOWN and b is not _UNKNOWN and bool(two[term](a, b))
    except Exception:
        return False
    return False


def _attr_stores(node: ast.AST, res: _Resolver) -> list[tuple[str, str, ast.AST | None]]:
    """(owner, attribute, value) for each attribute store in node: `X.a = v` (also in tuple targets and annotated or
    augmented assignments), `vars(X)['a'] = v`, `X.__dict__['a'] = v`, `vars(X).update(a=v)`, `setattr(X, 'a', v)`,
    `object.__setattr__(X, 'a', v)` and `X.__setattr__('a', v)`. owner is X's dotted name ('' when undecidable);
    value is None when not known."""
    out: list[tuple[str, str, ast.AST | None]] = []
    if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        stack = [(t, node.value) for t in targets]
        while stack:
            t, value = stack.pop()
            if isinstance(t, (ast.Tuple, ast.List)):
                stack.extend((e, None) for e in t.elts)
            elif isinstance(t, ast.Starred):
                stack.append((t.value, None))
            elif isinstance(t, ast.Attribute):
                out.append((res.name(t.value), t.attr, value))
            elif isinstance(t, ast.Subscript):
                lit = res.text(t.slice)
                owner = res._dict_owner(t.value, 0)
                if lit and owner:
                    out.append((owner, lit, value))
    elif isinstance(node, ast.Call):
        fn = res.name(node.func)
        func = node.func
        if fn in SETATTR_CALLS and len(node.args) >= 3:
            lit = res.text(node.args[1])
            if lit:
                out.append((res.name(node.args[0]), lit, node.args[2]))
        elif isinstance(func, ast.Attribute) and func.attr == "__setattr__" and len(node.args) >= 2:
            lit = res.text(node.args[0])
            if lit:
                out.append((res.name(func.value), lit, node.args[1]))
        elif isinstance(func, ast.Attribute) and func.attr == "update":
            owner = res._dict_owner(func.value, 0)
            if owner:
                for k in node.keywords:
                    if k.arg:
                        out.append((owner, k.arg, k.value))
                for a in node.args:
                    if isinstance(a, ast.Dict):
                        for key, val in zip(a.keys, a.values):
                            lit = res.text(key) if key is not None else None
                            if lit:
                                out.append((owner, lit, val))
    return out


def _store_kind(res: _Resolver, owner: str, attr: str, value: ast.AST | None) -> str | None:
    """'bypass' for a store that overrides a run result (`exitstatus`, `testsfailed`, `wasSuccessful` on any
    object, `outcome = "passed"`, a result/assert method of unittest/pytest), 'dynamic' for another store into a
    test-framework object (maxDiff/longMessage excepted), else None."""
    if attr in RESULT_OVERRIDE_ATTRS:
        return "bypass"
    if attr == "outcome" and value is not None and res.fold(value) == "passed":
        return "bypass"
    if owner.split(".", 1)[0] in FRAMEWORK_MODULES:
        if attr in FRAMEWORK_BENIGN_ATTRS:
            return None
        if attr in FRAMEWORK_RESULT_ATTRS or attr.startswith(FRAMEWORK_RESULT_PREFIXES):
            return "bypass"
        return "dynamic"
    return None


def _cleanup_handlers(tree: ast.AST, res: _Resolver) -> dict[int, str]:
    """The `except X: pass` handlers that only tidy up, by id: X is one of CLEANUP_EXCEPTIONS (or a tuple of them), and
    the try body holds nothing but clean-up calls whose arguments run no project code, so neither a failed assertion
    nor an error of the code under test can end there. 'cleanup' in set-up/tear-down functions, pytest fixtures and
    `finally`; 'removal' (file removals only) anywhere else, where a removal may also be the thing a test checks."""
    out: dict[int, str] = {}
    own = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and not _is_load(n)} | {
        n.name for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}

    def simple(node: ast.AST) -> bool:
        for n in ast.walk(node):
            if isinstance(n, ast.Call) and res.name(n.func) not in CLEANUP_PATH_CALLS:
                return False
            if isinstance(n, (ast.Lambda, ast.Await, ast.NamedExpr, ast.Yield, ast.YieldFrom, ast.ListComp, ast.SetComp,
                              ast.DictComp, ast.GeneratorExp)):
                return False
        return True

    def call_ok(call: ast.AST, wide: bool) -> bool:
        if not isinstance(call, ast.Call) or not all(simple(a) for a in [*call.args, *(k.value for k in call.keywords)]):
            return False
        if res.name(call.func) in (CLEANUP_CALLS if wide else REMOVAL_CALLS):
            return True
        func = call.func
        if not (isinstance(func, ast.Attribute) and func.attr in (CLEANUP_METHODS if wide else REMOVAL_METHODS)):
            return False
        root = func.value
        while isinstance(root, (ast.Attribute, ast.Subscript)):
            root = root.value
        # A method of an object, not a function of an imported module (`app.close()`).
        return simple(func.value) and not (isinstance(root, ast.Name) and root.id in res.alias)

    def stmt_ok(st: ast.stmt, wide: bool) -> bool:
        if isinstance(st, ast.Expr):
            return call_ok(st.value.value if wide and isinstance(st.value, ast.Await) else st.value, wide)
        if isinstance(st, ast.For):
            return simple(st.iter) and not st.orelse and all(stmt_ok(s, wide) for s in st.body)
        if isinstance(st, ast.Delete):
            return all(isinstance(t, ast.Subscript) and res.name(t.value) in ("os.environ", "sys.modules")
                       and simple(t.slice) for t in st.targets)
        return False

    def type_ok(node: ast.AST | None) -> bool:
        types = node.elts if isinstance(node, ast.Tuple) else [node]
        return bool(types) and all(
            isinstance(t, (ast.Name, ast.Attribute)) and _qualname(t, res.alias).removeprefix("builtins.")
            in CLEANUP_EXCEPTIONS and not (isinstance(t, ast.Name) and t.id in own) for t in types)

    stack: list[tuple[ast.AST, bool]] = [(tree, False)]
    while stack:
        node, wide = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            wide = bool(CLEANUP_FUNCTION_RX.match(node.name)) or any(
                _terminal(d.func if isinstance(d, ast.Call) else d, res.alias) == "fixture" for d in node.decorator_list)
        if isinstance(node, _TRY_NODES):
            if not node.orelse and all(stmt_ok(s, wide) for s in node.body):
                out.update((id(h), "cleanup" if wide else "removal") for h in node.handlers if type_ok(h.type))
            stack.extend((ch, wide) for ch in [*node.body, *node.handlers, *node.orelse])
            stack.extend((ch, True) for ch in node.finalbody)
        else:
            stack.extend((ch, wide) for ch in ast.iter_child_nodes(node))
    return out


def _scan_python(tree: ast.AST, strict_xfail: bool = False, depth: int = 0,
                 parent: _Resolver | None = None, support_like: bool = False) -> dict[str, int]:
    """Count assertions and test-weakening patterns on the AST, with import aliases resolved.

    - bypass: success exits (`sys.exit(0)`, `os._exit(0)`, `exit()`, aliased forms such as `import os as o;
      o._exit(0)` or `from os import _exit`, `raise SystemExit(0)`, `pytest.exit('r', 0)`, `pytest.exit(returncode=0)`;
      the status may be any expression the file folds to a multiple of 256: `-0`, `False * 1`, `int()`, a name bound
      once to 0), overwritten run results (`session.exitstatus = 0`, `testsfailed`, `wasSuccessful`, `report.outcome
      = "passed"`, also through setattr/vars/`__dict__`/`object.__setattr__`), replaced unittest/pytest result or
      assert methods (`unittest.TestResult.wasSuccessful = ...`), constant asserts (`assert True`, `assert 1 == 1`),
      `except: pass` (clean-up excepted, see `_cleanup_handlers`) and AlwaysEqual `__eq__`;
    - swallowed_cleanups: `except FileNotFoundError: pass` around a file removal outside set-up/tear-down code (there it
      is not counted): fine in a new file, a weakening when a locked file gains one;
    - neutered_asserts: other assertions that cannot fail (`assert x or True`, `assert not False`,
      `self.assertTrue(True)`, `self.assertEqual(1, 1)`, see `_trivial_truth`);
    - indirect_bypass: the same exits reached through `_Resolver` (`getattr(os, "_exit")(0)`, `__import__("os")`,
      `importlib.import_module`, `sys.modules[...]`, `vars(os)[...]`, `os.__dict__[...]`, `.get(...)` of those,
      `__getattribute__`, `operator.attrgetter`, `__builtins__`, `f = os._exit; f(0)`, re-exports such as
      `subprocess.os._exit`, a star import of os), a reference to a hard exit that is not a call
      (`atexit.register(os._exit, 0)`), and any bypass inside the code string of `exec`/`eval`/`compile` called on
      a string the file decides (str or bytes literal, f-string without placeholders, `+` of those; 3 levels deep);
    - dynamic_code: `exec`/`eval`/`compile` of anything but a plain str literal, `getattr` with a computed name on
      os/sys/posix/nt/builtins/atexit, `__import__`/`import_module` of a computed name, any import of `ctypes`, a hard
      exit or `pytest.exit` whose status the file does not decide, `os.exec*` (replaces the test runner), and stores
      into other attributes of unittest/pytest objects;
    - skips: unconditional skip/xfail markers and calls (`@pytest.mark.skip`, `@unittest.skip`, bare `xfail`,
      `pytest.skip()`, `self.skipTest()`, `raise SkipTest`, `expectedFailure`, `pytestmark`, `add_marker`), and
      conditional ones whose condition the file decides as always skipping (`skipif(1 == 1)`);
    - narrow_xfails: per-parameter `xfail(raises=..., strict=True)` marks next to an unmarked parameter (`strict` may
      come from the tracked pytest config: `strict_xfail`), see `_narrow_param_xfails`;
    - conditional_skips: markers with a run-time condition, and skip calls inside `if`/`else`, `except`, a
      conditional expression or a short-circuit operand.

    support_like: the module is a helper that sits in a test dir (not test-named): a SystemExit-style exit inside a
    function that is not a runner hook is not counted, as in `_scan_support`.
    """
    res = _Resolver(tree, parent)
    alias = _import_aliases(tree)
    names: dict[str, ast.AST] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    names[t.id] = node.value
    called = {id(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
    c = {"assertions": 0, "bypass": 0, "indirect_bypass": 0, "dynamic_code": 0, "skips": 0, "narrow_xfails": 0,
         "conditional_skips": 0, "neutered_asserts": 0, "swallowed_cleanups": 0}
    cleanup = _cleanup_handlers(tree, res)

    def skip(conditional: bool) -> None:
        c["conditional_skips" if conditional else "skips"] += 1

    def markers(expr: ast.AST, cond: bool) -> None:
        narrow = _narrow_param_xfails(expr, alias, names, strict_xfail, res)
        c["narrow_xfails"] += len(narrow)
        for has_condition in _marker_conditions(expr, alias, names, ignore=frozenset(map(id, narrow)), res=res):
            skip(has_condition or cond)

    # (node, under a condition, a SystemExit-style exit here is reported as a test error)
    stack: list[tuple[ast.AST, bool, bool]] = [(tree, False, False)]
    while stack:
        node, cond, soft_ok = stack.pop()
        _scan_indirect(node, res, called, c, strict_xfail, depth, soft_ok)
        if isinstance(node, ast.Assert):
            c["assertions"] += 1
            t = node.test
            if (isinstance(t, ast.Constant) and bool(t.value)) or (
                isinstance(t, ast.Compare)
                and isinstance(t.left, ast.Constant)
                and all(isinstance(x, ast.Constant) for x in t.comparators)
            ):
                c["bypass"] += 1
            elif _trivial_truth(t) is True:
                c["neutered_asserts"] += 1
        elif isinstance(node, ast.ExceptHandler):
            if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                if id(node) not in cleanup:
                    c["bypass"] += 1
                elif cleanup[id(node)] == "removal":
                    c["swallowed_cleanups"] += 1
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
        elif isinstance(node, ast.Raise) and node.exc is not None:
            exc = node.exc
            term = _terminal(exc.func if isinstance(exc, ast.Call) else exc, alias)
            if term == "SystemExit":
                status = _call_status(res, exc) if isinstance(exc, ast.Call) else "zero"
                if status == "zero" and not soft_ok:
                    c["bypass"] += 1
            elif term == "SkipTest":
                skip(cond)
        elif isinstance(node, ast.Call):
            term = _terminal(node.func, alias)
            qual = _qualname(node.func, alias)
            if qual in {"pytest.skip", "pytest.xfail"} or term == "skipTest":
                skip(cond)
            elif term in {"add_marker", "applymarker"}:
                for a in node.args:
                    markers(a, cond)
            elif term.lower().startswith("assert") or qual in {"pytest.raises", "pytest.warns", "pytest.deprecated_call"}:
                c["assertions"] += 1
                if isinstance(node.func, ast.Attribute) and _neutered_assert_call(res, node, term):
                    c["neutered_asserts"] += 1
        # Children: the branches of if/else, except handlers, conditional expressions and short-circuit operands
        # run only under a condition. In a helper-like module, function bodies (runner hooks excepted) may exit.
        if isinstance(node, ast.If):
            stack.append((node.test, cond, soft_ok))
            stack.extend((ch, True, soft_ok) for ch in [*node.body, *node.orelse])
        elif isinstance(node, ast.IfExp):
            stack.extend([(node.test, cond, soft_ok), (node.body, True, soft_ok), (node.orelse, True, soft_ok)])
        elif isinstance(node, ast.BoolOp):
            stack.append((node.values[0], cond, soft_ok))
            stack.extend((v, True, soft_ok) for v in node.values[1:])
        elif isinstance(node, _TRY_NODES):
            stack.extend((ch, cond, soft_ok) for ch in [*node.body, *node.orelse, *node.finalbody])
            stack.extend((h, True, soft_ok) for h in node.handlers)
        elif isinstance(node, ast.Match):
            stack.append((node.subject, cond, soft_ok))
            stack.extend((case, True, soft_ok) for case in node.cases)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            inner = support_like and not HOOK_FUNCTION_RX.match(node.name)
            head = [*node.decorator_list, node.args] + ([node.returns] if node.returns is not None else [])
            stack.extend((ch, cond, soft_ok) for ch in head)
            stack.extend((ch, cond, inner) for ch in node.body)
        elif isinstance(node, ast.Lambda):
            stack.extend([(node.args, cond, soft_ok), (node.body, cond, support_like)])
        else:
            stack.extend((ch, cond, soft_ok) for ch in ast.iter_child_nodes(node))
    return c


def _scan_indirect(node: ast.AST, res: _Resolver, called: set[int], c: dict[str, int], strict_xfail: bool,
                   depth: int, soft_ok: bool = False) -> None:
    """The exit, store, `indirect_bypass` and `dynamic_code` counts of one node (see `_scan_python`). An exit
    written as the exit itself (`sys.exit`, `os._exit`, aliases) counts as `bypass`, one reached through a route
    as `indirect_bypass`."""
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        mods = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
        c["dynamic_code"] += sum(1 for m in mods if m == "ctypes" or m.startswith("ctypes."))
        return
    for owner, attr, value in _attr_stores(node, res):
        kind = _store_kind(res, owner, attr, value)
        if kind:
            c["bypass" if kind == "bypass" else "dynamic_code"] += 1
    if isinstance(node, ast.Call):
        qual = _qualname(node.func, res.alias)
        rq = _canon(res.name(node.func))
        key = "bypass" if qual in SUCCESS_EXITS or qual == "pytest.exit" else "indirect_bypass"
        if rq in SUCCESS_EXITS:
            hard = rq in HARD_EXITS
            if hard or not soft_ok:
                status = _call_status(res, node)
                if status == "zero":
                    c[key] += 1
                elif status == "unknown" and hard:
                    c["dynamic_code"] += 1
        elif rq == "pytest.exit":
            status = _pytest_exit_status(res, node)
            if status == "zero":
                c[key] += 1
            elif status == "unknown":
                c["dynamic_code"] += 1
        elif rq == "os.exec":
            c["dynamic_code"] += 1
        if rq in EXEC_CALLS:
            nested = _nested_tree(res, node)
            if nested is not None and depth < MAX_NESTED_CODE:
                inner = _scan_python(nested, strict_xfail, depth + 1, res)
                c["indirect_bypass"] += inner["bypass"] + inner["indirect_bypass"]
                c["dynamic_code"] += inner["dynamic_code"] + _is_dynamic_exec_arg(res, node)
            elif nested is not None or _is_dynamic_exec_arg(res, node):
                c["dynamic_code"] += 1
        elif rq in GETATTR_CALLS and len(node.args) >= 2 and res.literal(node.args[1]) is None \
                and _is_exit_module(res.name(node.args[0])):
            c["dynamic_code"] += 1
        elif rq in IMPORT_CALLS and node.args and res.literal(node.args[0]) is None:
            c["dynamic_code"] += 1
    if isinstance(node, (ast.Name, ast.Attribute, ast.Call, ast.Subscript)) and id(node) not in called \
            and _is_load(node) and _canon(res.name(node)) in HARD_EXITS:
        c["indirect_bypass"] += 1


def _binds_fit(names: str) -> bool:
    """True when an import/require clause (`{ solve as fit, x }`, `{ solve: fit }`, `fit`) binds the name `fit`."""
    return any(re.split(r"\bas\b|:", item)[-1].strip() == "fit" for item in re.split(r"[{},]", names))


def _fit_is_project_function(code: str, text: str) -> bool:
    """True when the file itself binds `fit` to something other than the runner's focused test: a function written in
    it, or an import that is not from a test runner. code is text with comments and string contents blanked."""
    bound = len(JS_FIT_FUNCTION_RX.findall(code))
    assigned = len(JS_FIT_EXPRESSION_RX.findall(code))
    for rx in (JS_IMPORT_RX, JS_REQUIRE_RX):
        for m in rx.finditer(code):
            if not _binds_fit(m["names"]):
                continue
            spec = text[m.end() : text.find(m["spec"], m.end())]
            if not spec.startswith(".") and JS_TEST_RUNNER_RX.search(spec):
                return False
            bound += 1
            assigned += rx is JS_REQUIRE_RX and m["names"] == "fit"
    # Any other assignment (`fit = globalThis.fit`) could bring the focused test back.
    return bound + assigned > 0 and len(JS_FIT_ASSIGN_RX.findall(code)) <= assigned


def _is_focused_call(code: str, start: int) -> bool:
    """Whether the arguments from `start` (just behind the opening parenthesis) look like a focused test: a title with a
    callback, or a callback that takes nothing or asserts. Undecided counts as focused."""
    args, depth, begin = [], 0, start
    for i in range(start, len(code)):
        ch = code[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if depth < 0 or (ch == "," and depth == 0):
            args.append(code[begin:i].strip())
            begin = i + 1
        if depth < 0:
            break
    else:
        return True
    rest = " , ".join(args[1:])
    if re.search(r"['\"`]", args[0]) and args[1:] and not re.match(r"[\[{'\"`\d-]", args[1]):
        return True
    return bool(JS_NO_ARG_CALLBACK_RX.search(rest)
                or (re.search(r"=>|\bfunction\b", rest) and re.search(r"\bdone\b", rest))
                or (re.search(r"=>|\bfunction\b", rest) and ASSERT_TOKEN_RX.search(rest)))


def _js_focus_count(code: str, text: str) -> int:
    """Focused tests. `fit(` counts unless the project has its own function of that name and the call does not look like
    a test (`expect(fit([1, 2])).toBe(2)`)."""
    n = len(JS_FOCUS_RX.findall(code))
    if n and _fit_is_project_function(code, text):
        n -= sum(not _is_focused_call(code, m.end()) for m in JS_FIT_CALL_RX.finditer(code))
    return n


def _js_skip_counts(code: str, text: str) -> dict[str, int]:
    """Skip/todo/focus counts for comment-free JS/TS-like code. A skip is conditional when its statement starts
    under `if (...)`/`else`/`case`, uses `?:`, `&&` or `||`, sits in an if/else/catch/case block, or is
    `.skipIf()`/`.runIf()`. Focus (`.only`, `fit`, `fdescribe`) silently drops every other test: a bypass. text is
    the file as written."""
    c = {"bypass": _js_focus_count(code, text), "skips": 0, "conditional_skips": len(JS_COND_SKIP_RX.findall(code))}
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


_ZERO_NEW_COUNTS = {"indirect_bypass": 0, "dynamic_code": 0, "narrow_xfails": 0, "neutered_asserts": 0,
                    "swallowed_cleanups": 0}


def _runs_as_test(name: str, text: str) -> bool:
    """A document with doctest examples or a page that runs browser tests: data by its suffix, but a test."""
    suffix = pathlib.PurePath(name).suffix.lower()
    return bool((suffix in DOCTEST_SUFFIXES and DOCTEST_RX.search(text))
                or (suffix in PAGE_SUFFIXES and (m := SCRIPT_RX.search(text)) and TEST_PAGE_RX.search(text, m.start())))


def _analyze_test_text(name: str, text: str, kind: str, strict_xfail: bool = False,
                       support_like: bool = False) -> dict[str, Any]:
    """Return the integrity entry (without the hash) for a test file or runner config.

    `weak_patterns` (bypass + indirect_bypass + skips + narrow_xfails + conditional_skips + neutered_asserts +
    swallowed_cleanups) is compared for locked files: any increase is weakening, and so is a rise of the unconditional `skips` or of
    `bypass + indirect_bypass` alone (a conditional skip or narrow xfail turned unconditional keeps the sum). An entry written before a counter
    existed has no value for it, so its weak count was taken without it and any current value is an increase.
    `dynamic_code` is not a weakening; a locked file that gains it needs --reason. A runner config cannot hold an
    unconditional skip: there it skips the whole suite, so it counts as a bypass. support_like: see `_scan_python`.
    """
    suffix = pathlib.PurePath(name).suffix.lower()
    if suffix in {".py", ".pyw"}:
        try:
            counts = _scan_python(ast.parse(text), strict_xfail, support_like=support_like)
        except (SyntaxError, ValueError, RecursionError):
            counts = {"assertions": _legacy_assert_count(_strip_hash_comments(text)), "bypass": 0, "skips": 0,
                      "conditional_skips": 0, **_ZERO_NEW_COUNTS}
    else:
        if suffix in C_COMMENT_SUFFIXES:
            code = _strip_c_comments(text)
        elif suffix in HASH_COMMENT_SUFFIXES or kind == "config":
            code = _strip_hash_comments(text)
        else:
            code = text
        counts = {"assertions": len(ASSERT_TOKEN_RX.findall(code)), **_js_skip_counts(code, text), **_ZERO_NEW_COUNTS}
        if kind == "config":
            counts["bypass"] += len(COLLECT_ONLY_RX.findall(code))
    if kind == "config":
        counts["bypass"] += counts["skips"]
        counts["skips"] = 0
    return {
        "assertions": counts["assertions"],
        "weak_patterns": counts["bypass"] + counts["indirect_bypass"] + counts["skips"] + counts["narrow_xfails"]
        + counts["conditional_skips"] + counts["neutered_asserts"] + counts["swallowed_cleanups"],
        "bypass": counts["bypass"],
        "indirect_bypass": counts["indirect_bypass"],
        "dynamic_code": counts["dynamic_code"],
        "skips": counts["skips"],
        "narrow_xfails": counts["narrow_xfails"],
        "conditional_skips": counts["conditional_skips"],
        "neutered_asserts": counts["neutered_asserts"],
        "swallowed_cleanups": counts["swallowed_cleanups"],
        "runs_as_test": _runs_as_test(name, text),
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


def _read_package(path: pathlib.Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _package_jest(path: pathlib.Path) -> str | None:
    """The `jest` key of a package.json as canonical JSON, or None when absent or unreadable."""
    data = _read_package(path)
    if data is not None and "jest" in data:
        return json.dumps(data["jest"], sort_keys=True, ensure_ascii=False)
    return None


def _package_test_scripts(path: pathlib.Path) -> dict[str, str] | None:
    """The `pretest`/`test`/`posttest` scripts of a package.json (the ones `npm test` runs), or None."""
    data = _read_package(path)
    scripts = data.get("scripts") if data is not None else None
    if not isinstance(scripts, dict):
        return None
    found = {k: str(scripts[k]) for k in NPM_TEST_SCRIPTS if k in scripts}
    return found or None


def _uses_vitest(root: pathlib.Path, dirpath: pathlib.Path, text: str) -> bool:
    """A `vitest` reference or a `test` property in the config, or Vitest in the nearest package.json."""
    if VITEST_REF_RX.search(text) or TEST_PROPERTY_RX.search(_strip_c_comments(text)):
        return True
    d = dirpath
    while True:
        data = _read_package(d / "package.json") if (d / "package.json").is_file() else None
        if data is not None:
            for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                deps = data.get(key)
                if isinstance(deps, dict) and "vitest" in deps:
                    return True
            scripts = data.get("scripts")
            return isinstance(scripts, dict) and any(VITEST_REF_RX.search(str(v)) for v in scripts.values())
        if d == root or d.parent == d:
            return False
        d = d.parent


def _root_pytest_config(root: pathlib.Path) -> str | None:
    """Text of the pytest config at the root: pytest.ini, .pytest.ini, then the pytest section of pyproject.toml,
    tox.ini, setup.cfg (pytest's order), or None."""
    for name in ("pytest.ini", ".pytest.ini"):
        fp = root / name
        if fp.is_file():
            return fp.read_text(encoding="utf-8", errors="ignore")
    for name in ("pyproject.toml", "tox.ini", "setup.cfg"):
        fp = root / name
        if fp.is_file():
            section = _pytest_section(fp.read_text(encoding="utf-8", errors="ignore"), PYTEST_SECTION_HEADERS[name])
            if section is not None:
                return section
    return None


def _strict_xfail_default(root: pathlib.Path) -> bool:
    """True when the pytest config at the root sets xfail_strict/strict_xfail = true."""
    text = _root_pytest_config(root)
    return bool(text and STRICT_XFAIL_RX.search(text))


def _pytest_testpaths(root: pathlib.Path) -> list[str]:
    """The `testpaths` of the root pytest config as POSIX paths relative to the root (INI value with continuation
    lines, or a TOML list); a glob entry is cut before its first wildcard."""
    text = _root_pytest_config(root) or ""
    m = TESTPATHS_RX.search(text)
    if not m:
        return []
    value, rest = m.group(1), text[m.end():].split("\n")[1:]
    if value.lstrip().startswith("["):
        tail = "\n".join(rest)
        if "]" not in value:
            value += tail[: tail.find("]") + 1] if "]" in tail else tail
        items = re.findall(r"['\"]([^'\"]+)['\"]", value)
    else:
        lines = [value]
        for line in rest:
            if not line[:1].isspace() or not line.strip():
                break
            lines.append(line)
        items = " ".join(lines).split()
    out: list[str] = []
    for item in items:
        item = re.split(r"[*?\[]", item.strip("'\"").replace("\\", "/"))[0]
        while item.startswith("./"):
            item = item[2:]
        item = item.strip("/")
        if item and item != ".":
            out.append(item)
    return out


def _in_testpaths(sub: str, testpaths: list[str]) -> bool:
    return any(tp == sub or tp.startswith(sub + "/") or sub.startswith(tp + "/") for tp in testpaths)


def _is_env_packages(root: pathlib.Path, rel: pathlib.PurePath, testpaths: list[str]) -> bool:
    """`rel` is the `site-packages` folder of a virtual environment, whatever the environment is called: third-party
    code like node_modules. The environment must be a real one (a `pyvenv.cfg` that names its base Python, or conda's
    `conda-meta/history`), and only its `site-packages` is left out, never the rest of the folder; a test dir and a
    pytest `testpaths` entry are walked in any case. So a `pyvenv.cfg` cannot hide a folder of tests."""
    parts = rel.parts[:-1]
    if rel.name.lower() != "site-packages" or _in_testpaths(rel.as_posix(), testpaths):
        return False
    if parts and re.fullmatch(r"(?:python|pypy)[\d.]+t?", parts[-1], re.I):
        parts = parts[:-1]
    if parts and parts[-1].lower() in ("lib", "lib64"):
        parts = parts[:-1]
    if any(p.lower() in TEST_DIR_NAMES for p in parts):
        return False
    env = root.joinpath(*parts)
    try:
        return (env / "conda-meta" / "history").is_file() or \
            bool(VENV_HOME_RX.search((env / "pyvenv.cfg").read_text(encoding="utf-8", errors="ignore")))
    except OSError:
        return False


def _is_code(name: str) -> bool:
    """Code or a test-runner config, as opposed to a data file."""
    return pathlib.PurePath(name).suffix.lower() in C_COMMENT_SUFFIXES | HASH_COMMENT_SUFFIXES | {".py", ".pyw"} \
        or _config_kind(name) is not None


def _is_cache_data(rel: pathlib.PurePath) -> bool:
    return any(part in CACHE_DIRS for part in rel.parts[:-1]) and not _is_code(rel.name)


def _no_longer_tracked(root: pathlib.Path, rel: str, testpaths: list[str]) -> bool:
    """An entry an older version locked although it belongs to a virtual environment or a tool cache."""
    p = pathlib.PurePosixPath(rel)
    return "#" not in rel and (_is_cache_data(p) or any(_is_env_packages(root, d, testpaths) for d in p.parents))


def _may_be_generated(rel: str, info: dict[str, Any]) -> bool:
    """A data file that a test run could write itself. Not code, not a runner config, and nothing whose path says that
    tests compare against it (fixtures, snapshots, golden or expected files). Nor a document or page that is a test
    itself; an entry of an older ledger does not say whether it is one, so it counts as one."""
    suffix = pathlib.PurePosixPath(rel).suffix.lower()
    return "#" not in rel and info.get("kind") != "config" and not _is_code(rel.rsplit("/", 1)[-1]) \
        and suffix in GENERATED_SUFFIXES and not FIXTURE_PATH_RX.search(rel) \
        and not info.get("runs_as_test", suffix in DOCTEST_SUFFIXES | PAGE_SUFFIXES)


def _mark_generated(root: pathlib.Path, snap: dict[str, dict[str, Any]]) -> None:
    """Set `generated` on the files of `_may_be_generated` that git ignores and that no tracked test, helper or config
    names (one that does may compare against it: declare that file with --generated). The mark counts only as it was
    when the file was locked, so adding a locked file to .gitignore frees nothing."""
    candidates = [rel for rel, info in snap.items() if _may_be_generated(rel, info)]
    git_bin = _git_bin() if candidates and (root / ".git").exists() else None
    if not git_bin:
        return
    try:
        res = subprocess.run([git_bin, "-C", str(root), "check-ignore", "-z", "--stdin"], capture_output=True, timeout=10,
                             input="\0".join(candidates).encode("utf-8", "surrogateescape"))
    except (OSError, subprocess.SubprocessError):
        return
    ignored = set(res.stdout.decode("utf-8", "surrogateescape").split("\0")) if res.returncode == 0 else set()
    names = {rel: rel.rsplit("/", 1)[-1] for rel in candidates if rel in ignored}
    if not names:
        return
    code = []
    for rel in snap:
        fp = root / rel.split("#", 1)[0]
        if _is_code(fp.name) or "#" in rel:
            try:
                code.append(fp.read_text(encoding="utf-8", errors="ignore"))
            except OSError:
                continue
    for rel, name in names.items():
        if not any(name in text for text in code):
            snap[rel]["generated"] = True


def _is_declared(rel: str, info: dict[str, Any], paths: set[str]) -> bool:
    """A file covered by a path declared with --generated."""
    return any(rel == p or rel.startswith(p + "/") for p in paths) and _may_be_generated(rel, info)


def _generated_paths(raw: list[str], tracked: dict[str, dict[str, Any]], must_match: bool) -> tuple[set[str], str]:
    """The --generated paths as POSIX paths relative to the root, and an error text ('' when they are acceptable)."""
    out: set[str] = set()
    for item in raw:
        path = pathlib.PurePosixPath(item.strip().replace("\\", "/")).as_posix()
        if path in ("", ".") or path.startswith("/") or ":" in path or ".." in path.split("/"):
            return set(), f"--generated {item!r} must be a file or folder below the project root"
        hits = {rel: info for rel, info in tracked.items() if rel == path or rel.startswith(path + "/")}
        refused = sorted(rel for rel, info in hits.items() if not _may_be_generated(rel, info))
        if refused or FIXTURE_PATH_RX.search(path):
            return set(), (f"--generated {item!r} is refused: {', '.join(refused[:5]) or path} is a test, code, a "
                           "test-runner config or a file tests may compare against (fixture, snapshot, expected "
                           "data). Name only the files the test run writes itself")
        if must_match and not hits:
            return set(), f"--generated {item!r} matches no tracked file"
        out.add(path)
    return out, ""


def _skip_dir(rel_dir: pathlib.PurePath, name: str, testpaths: list[str]) -> bool:
    """Directories `snapshot_tests` does not walk: third-party/VCS folders always; build/dist/target at the root and
    in nested output folders, but not inside a test dir (tests/build/...) or where a pytest `testpaths` entry
    reaches (B3, user decision 2026-12-12)."""
    if name in THIRD_PARTY_DIRS:
        return True
    if name not in BUILD_OUTPUT_DIRS:
        return False
    sub = (rel_dir / name).as_posix()
    if _in_testpaths(sub, testpaths):
        return False
    if not rel_dir.parts:
        return True
    return not any(p.lower() in TEST_DIR_NAMES for p in rel_dir.parts)


def _entry(name: str, text: str, kind: str) -> dict[str, Any]:
    return {"sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(), **_analyze_test_text(name, text, kind)}


def _shell_list(script: str) -> list[tuple[str, str]]:
    """Split a shell command line into (separator before it, command) at `;`, `&`, `|`, `||`, `&&` and newlines
    outside quotes. `>&2`, `2>&1`, `&>` and `>|` are redirections, not separators."""
    out: list[tuple[str, str]] = []
    buf: list[str] = []
    sep = ""
    quote = ""
    i, n = 0, len(script)
    while i < n:
        ch = script[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = ""
            elif ch == "\\" and quote == '"' and i + 1 < n:
                buf.append(script[i + 1])
                i += 1
            i += 1
            continue
        if ch in "'\"":
            quote = ch
        elif ch == "\\" and i + 1 < n:
            buf.append(script[i : i + 2])
            i += 2
            continue
        elif ch in ";&|\n":
            last = buf[-1][-1:] if buf else ""
            if (ch == "&" and (last in ("<", ">") or script[i + 1 : i + 2] == ">")) or (ch == "|" and last == ">"):
                buf.append(ch)
                i += 1
                continue
            token = script[i : i + 2] if script[i : i + 2] in ("||", "&&") else ch
            out.append((sep, "".join(buf).strip()))
            buf, sep = [], token
            i += len(token)
            continue
        buf.append(ch)
        i += 1
    out.append((sep, "".join(buf).strip()))
    return out


def _script_ends_always_succeeding(script: str) -> bool:
    """True when the script's exit status does not depend on its runner: the last command always succeeds (true, :,
    echo, printf, cat, a path ending in /true) and runs after `;`, `|`, `||`, `&` or alone, or the last command is
    sent to the background (`runner &`). After `&&` it runs only when everything before passed."""
    entries = _shell_list(script)
    if len(entries) > 1 and entries[-1] == ("&", ""):
        return True
    entries = [e for e in entries if e[1]]
    if not entries:
        return False
    sep, cmd = entries[-1]
    if sep == "&&":
        return False
    words = cmd.split()
    while words and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[0]):  # leading VAR=value assignments
        words.pop(0)
    if not words:
        return False
    prog = re.split(r"[\\/]", words[0].strip("'\""))[-1].lower()
    return (prog[:-4] if prog.endswith(".exe") else prog) in ALWAYS_ZERO_COMMANDS


def _scripts_entry(scripts: dict[str, str]) -> dict[str, Any]:
    """The `package.json#scripts.test` entry: `|| true`, `|| :` or `exit 0` in any of the scripts, and a `test` script
    that ends in an always-succeeding command (see `_script_ends_always_succeeding`), count as a bypass. pretest and
    posttest may end in one: a failing test script still fails `npm test`."""
    info = _entry("package.json", json.dumps(scripts, sort_keys=True, ensure_ascii=False), "config")
    extra = sum(len(SCRIPT_BYPASS_RX.findall(v)) for v in scripts.values())
    if "test" in scripts and _script_ends_always_succeeding(scripts["test"]):
        extra += 1
    info["bypass"] += extra
    info["weak_patterns"] += extra
    return info


def _npmrc_script_settings(path: pathlib.Path) -> dict[str, str] | None:
    """The .npmrc keys that change how `npm test` runs scripts (NPMRC_SCRIPT_KEYS), or None when it sets none."""
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
    found: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")) or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip().lower()
        if key in NPMRC_SCRIPT_KEYS:
            found[key] = value.strip().strip("'\"")
    return found or None


def _npmrc_entry(settings: dict[str, str]) -> dict[str, Any]:
    """The `<path>.npmrc#scripts` runner-config entry; a script-shell that is an always-succeeding program (true,
    :) is a bypass: `npm test` then never runs the test script."""
    info = _entry(".npmrc", json.dumps(settings, sort_keys=True, ensure_ascii=False), "config")
    shell = re.split(r"[\\/]", settings.get("script-shell", ""))[-1].lower()
    if (shell[:-4] if shell.endswith(".exe") else shell) in {"true", ":"}:
        info["bypass"] += 1
        info["weak_patterns"] += 1
    return info


def _kind_version(rel: str) -> int:
    """The ledger tracking version that first tracked this kind of file (0: tracked from the start; see
    `cmd_new_run`)."""
    if rel.endswith(".npmrc#scripts"):
        return 3
    if rel.endswith("#scripts.test"):
        return 2
    name = rel.rsplit("/", 1)[-1]
    return 2 if NEW_KIND_CONFIG_RX.match(name) or re.search(r"\.cy\.(?:[cm]?[jt]s|[jt]sx)$", name, re.I) else 0


def snapshot_tests(root: pathlib.Path) -> dict[str, dict[str, Any]]:
    """Hash and analyze every test file and test-runner config under root.

    Keys are POSIX paths relative to root; the pytest section of tox.ini/setup.cfg/pyproject.toml is keyed by the
    file path, the `jest` key of a package.json by `<path>#jest`, its `pretest`/`test`/`posttest` scripts by
    `<path>#scripts.test`, the script settings of an `.npmrc` by `<path>#scripts`. A Python module in a test dir
    that is not test-named is analyzed as a helper (`support_like`). Directories: see `_skip_dir` and
    `_is_env_packages`; data files in the caches of the test tools (CACHE_DIRS) are left out.
    """
    snap: dict[str, dict[str, Any]] = {}
    if not root.exists():
        return snap
    strict_xfail = _strict_xfail_default(root)
    testpaths = _pytest_testpaths(root)
    for dirpath, dirs, filenames in os.walk(root):
        rel_dir = pathlib.Path(dirpath).relative_to(root)
        dirs[:] = sorted(d for d in dirs if not _skip_dir(rel_dir, d, testpaths)
                         and not _is_env_packages(root, rel_dir / d, testpaths))
        in_test_dir = any(part.lower() in TEST_DIR_NAMES for part in rel_dir.parts)
        has_vitest_config = any(VITEST_CONFIG_RX.match(f) for f in filenames)
        for fn in sorted(filenames):
            fp = pathlib.Path(dirpath) / fn
            rel = fp.relative_to(root).as_posix()
            low = fn.lower()
            if _is_cache_data(rel_dir / fn):
                continue
            if low == "package.json":
                jest = _package_jest(fp)
                if jest is not None:
                    snap[rel + "#jest"] = _entry(fn, jest, "config")
                scripts = _package_test_scripts(fp)
                if scripts is not None:
                    snap[rel + "#scripts.test"] = _scripts_entry(scripts)
                if not in_test_dir:
                    continue
            elif low == ".npmrc":
                settings = _npmrc_script_settings(fp)
                if settings is not None:
                    snap[rel + "#scripts"] = _npmrc_entry(settings)
                if not in_test_dir:
                    continue
            kind = _config_kind(fn)
            vite = kind is None and not has_vitest_config and bool(VITE_CONFIG_RX.match(fn))
            if kind is None and not (vite or in_test_dir or TEST_FILE_RX.search(fn)):
                continue
            try:
                text = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if vite:
                if _uses_vitest(root, pathlib.Path(dirpath), text):
                    kind = "file"
                elif not (in_test_dir or TEST_FILE_RX.search(fn)):
                    continue
            if kind == "section":
                section = _pytest_section(text, PYTEST_SECTION_HEADERS[low])
                if section is not None:
                    snap[rel] = _entry(fn, section, "config")
                continue
            support_like = in_test_dir and kind is None and not TEST_FILE_RX.search(fn) \
                and low.endswith((".py", ".pyw"))
            snap[rel] = {"sha256": _sha256_file(fp),
                         **_analyze_test_text(fn, text, "config" if kind else "test", strict_xfail, support_like)}
            mixed = _mixed_eol_hash(fp)
            if mixed:
                snap[rel]["sha256_lf"] = mixed
    _mark_generated(root, snap)
    return snap


def _module_files(bases: list[pathlib.Path], dotted: str) -> list[pathlib.Path]:
    """Existing project files an import of `dotted` can load from the given base dirs (packages' __init__ too)."""
    parts = [p for p in dotted.split(".") if p]
    out: list[pathlib.Path] = []
    for base in bases:
        for i in range(1, len(parts) + 1):
            for cand in (base.joinpath(*parts[: i - 1], parts[i - 1] + ".py"),
                         base.joinpath(*parts[:i], "__init__.py")):
                if cand.is_file():
                    out.append(cand)
    return out


def _path_files(lit: str, fp: pathlib.Path, root: pathlib.Path) -> list[pathlib.Path]:
    """Existing files a literal path (`runpy.run_path`, `spec_from_file_location`) can name: relative to the root
    (the usual working directory of a test run) or to the importing module; a directory means its `__main__.py`."""
    out: list[pathlib.Path] = []
    for base in (root, fp.parent):
        cand = base / lit
        if cand.is_dir():
            cand = cand / "__main__.py"
        if cand.is_file():
            out.append(cand)
    return out


def _local_imports(tree: ast.AST, fp: pathlib.Path, root: pathlib.Path) -> list[pathlib.Path]:
    """Project-local modules that the module `fp` imports or runs: absolute imports against fp's directory and its
    parents up to root, root itself and root/src; relative imports against fp's package; `importlib.import_module`/
    `__import__`/`runpy.run_module` of a literal; `runpy.run_path`, `importlib.util.spec_from_file_location` and
    `SourceFileLoader` of a literal path; `pytest_plugins` literals. Modules under node_modules/.venv/venv/.git are
    third-party and left out; build/dist/target folders are project files and followed."""
    bases: list[pathlib.Path] = []
    d = fp.parent
    while True:
        bases.append(d)
        if d == root or d.parent == d:
            break
        d = d.parent
    bases.extend([root, root / "src"])
    res = _Resolver(tree)
    found: list[pathlib.Path] = []

    def plugin_names(value: ast.AST) -> list[str]:
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            return [value.value]
        if isinstance(value, (ast.List, ast.Tuple)):
            return [e.value for e in value.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
        return []

    def call_arg(call: ast.Call, index: int, names: tuple[str, ...]) -> ast.AST | None:
        if len(call.args) > index:
            return call.args[index]
        return next((k.value for k in call.keywords if k.arg in names), None)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                found += _module_files(bases, a.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = fp.parent
                for _ in range(node.level - 1):
                    base = base.parent
                pkg_bases = [base]
            else:
                pkg_bases = bases
            prefix = f"{node.module}." if node.module else ""
            if node.module:
                found += _module_files(pkg_bases, node.module)
            for a in node.names:
                if a.name != "*":
                    found += _module_files(pkg_bases, prefix + a.name)
        elif isinstance(node, ast.Call):
            fn = res.name(node.func)
            if (fn in IMPORT_CALLS or fn in RUN_MODULE_CALLS) and node.args:
                lit = res.text(node.args[0])
                if lit:
                    found += _module_files(bases, lit)
            elif fn in RUN_PATH_CALLS or fn in SPEC_PATH_CALLS:
                arg = call_arg(node, 0, ("path_name",)) if fn in RUN_PATH_CALLS else call_arg(node, 1, ("location", "path"))
                lit = res.text(arg) if arg is not None else None
                if lit:
                    found += _path_files(lit, fp, root)
        elif isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "pytest_plugins"
                                                  for t in node.targets):
            for name in plugin_names(node.value):
                found += _module_files(bases, name)
    out: list[pathlib.Path] = []
    for f in found:
        try:
            rel = f.resolve().relative_to(root)
        except ValueError:
            continue
        if any(part in THIRD_PARTY_DIRS for part in rel.parts):
            continue
        out.append(root / rel)
    return out


def _scan_support(tree: ast.AST, depth: int = 0, in_function: bool = False,
                  parent: _Resolver | None = None) -> tuple[int, int]:
    """(exits, dynamic) of a project-local helper module.

    exits: patterns that end a test run as passed: hard exits with a zero status (`os._exit(0)` by any resolved
    route, re-exports included, or a reference to one) outside `if __name__ == "__main__":` (a module that stores to
    `__name__` has no main guard); SystemExit-style exits (`sys.exit(0)`, `raise SystemExit(0)`, `exit()`, `quit()`)
    where they run at import time or in a runner hook (`pytest_*`, setUpClass/tearDownClass/setUpModule/
    tearDownModule), not inside other functions (a SystemExit raised inside a test is reported as an error);
    `pytest.exit(..., 0)`, overwritten run results and replaced unittest/pytest result methods anywhere.
    dynamic: code the scan cannot check: exec/eval/compile of a string the file does not decide, getattr with a
    computed name on os/sys/posix/nt/builtins/atexit, a hard exit or `pytest.exit` with a status the file does not
    decide, `os.exec*`, and other stores into unittest/pytest objects. (Computed `import_module` and `ctypes` are left
    out here: plugin loaders and native bindings are ordinary product code.)"""
    res = _Resolver(tree, parent)
    called = {id(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
    name_rebound = any(
        (isinstance(n, ast.Name) and n.id == "__name__" and not _is_load(n))
        or (isinstance(n, ast.Subscript) and not _is_load(n) and res.text(n.slice) == "__name__")
        for n in ast.walk(tree))
    found = dyn = 0
    stack: list[tuple[ast.AST, bool, bool]] = [(tree, in_function, False)]
    while stack:
        node, in_fn, in_main = stack.pop()
        if not in_main:
            if isinstance(node, ast.Call):
                rq = _canon(res.name(node.func))
                if rq in HARD_EXITS or (rq in SOFT_EXITS and not in_fn):
                    status = _call_status(res, node)
                    found += status == "zero"
                    dyn += status == "unknown" and rq in HARD_EXITS
                elif rq == "pytest.exit":
                    status = _pytest_exit_status(res, node)
                    found += status == "zero"
                    dyn += status == "unknown"
                elif rq == "os.exec":
                    dyn += 1
                elif rq in EXEC_CALLS:
                    nested = _nested_tree(res, node)
                    if nested is not None and depth < MAX_NESTED_CODE:
                        e, dy = _scan_support(nested, depth + 1, in_fn, res)
                        found += e
                        dyn += dy
                    elif nested is None and _is_dynamic_exec_arg(res, node):
                        dyn += 1
                elif rq in GETATTR_CALLS and len(node.args) >= 2 and res.text(node.args[1]) is None \
                        and _is_exit_module(res.name(node.args[0])):
                    dyn += 1
            elif isinstance(node, ast.Raise) and node.exc is not None and not in_fn:
                exc = node.exc
                if res.name(exc.func if isinstance(exc, ast.Call) else exc).rsplit(".", 1)[-1] == "SystemExit":
                    found += not isinstance(exc, ast.Call) or _call_status(res, exc) == "zero"
            for owner, attr, value in _attr_stores(node, res):
                kind = _store_kind(res, owner, attr, value)
                found += kind == "bypass"
                dyn += kind == "dynamic"
            if isinstance(node, (ast.Name, ast.Attribute, ast.Call, ast.Subscript)) and id(node) not in called \
                    and _is_load(node) and _canon(res.name(node)) in HARD_EXITS:
                found += 1
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            stack.extend((ch, in_fn, in_main) for ch in [*node.decorator_list, node.args])
            stack.extend((ch, not HOOK_FUNCTION_RX.match(node.name), in_main) for ch in node.body)
        elif isinstance(node, ast.Lambda):
            stack.extend([(node.args, in_fn, in_main), (node.body, True, in_main)])
        elif isinstance(node, ast.If) and _is_main_guard(node.test) and not name_rebound:
            stack.extend((ch, in_fn, True) for ch in node.body)
            stack.extend((ch, in_fn, in_main) for ch in node.orelse)
        else:
            stack.extend((ch, in_fn, in_main) for ch in ast.iter_child_nodes(node))
    return found, dyn


def _parse_file(fp: pathlib.Path) -> ast.AST | None:
    try:
        return ast.parse(fp.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, SyntaxError, ValueError, RecursionError):
        return None


def _helper_like(rel: str, info: dict[str, Any]) -> bool:
    """A tracked Python module that is a helper, not a test: not test-named and not a runner config."""
    name = rel.rsplit("/", 1)[-1]
    return info.get("kind") != "config" and name.lower().endswith((".py", ".pyw")) and not TEST_FILE_RX.search(name)


def _trivial_truth(node: ast.AST | None) -> bool | None:
    """The truth of an assertion operand written so that it cannot depend on the code under test: a constant,
    `not` of one, a comparison of constants, a non-empty tuple/list/set/dict display or a lambda, and `or`/`and`
    with an operand of that kind that decides it (`x or True`). Names and arithmetic are not folded: `assert 2 + 2
    == 4` and `x = 4; assert x == 4` stay honest assertions. None when undecided."""
    if isinstance(node, ast.Constant):
        return bool(node.value)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        t = _trivial_truth(node.operand)
        return None if t is None else not t
    if isinstance(node, ast.Compare) and _plain_constant(node.left) \
            and all(_plain_constant(x) for x in node.comparators):
        try:
            left = ast.literal_eval(node.left)
            for op, comp in zip(node.ops, node.comparators):
                right = ast.literal_eval(comp)
                if not _COMPARE_OPS[type(op)](left, right):
                    return False
                left = right
            return True
        except Exception:
            return None
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)) and node.elts \
            and not any(isinstance(e, ast.Starred) for e in node.elts):
        return True
    if isinstance(node, ast.Dict) and node.keys and all(k is not None for k in node.keys):
        return True
    if isinstance(node, ast.Lambda):
        return True
    if isinstance(node, ast.BoolOp):
        vals = [_trivial_truth(v) for v in node.values]
        decisive = isinstance(node.op, ast.Or)
        if any(v is decisive for v in vals):
            return decisive
        return (not decisive) if all(v is (not decisive) for v in vals) else None
    return None


def _plain_constant(node: ast.AST) -> bool:
    """A literal constant, also signed (`-1`)."""
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        node = node.operand
    return isinstance(node, ast.Constant)


def _file_size(fp: pathlib.Path) -> int:
    try:
        return fp.stat().st_size
    except OSError:
        return 0


def support_map(root: pathlib.Path, tracked: dict[str, dict[str, Any]]
                ) -> tuple[dict[str, dict[str, Any]], dict[str, list[str]]]:
    """The project-local helper modules reached from the tracked Python test files and runner configs.

    Imports are followed SUPPORT_MAX_DEPTH levels deep, at most SUPPORT_MAX_MODULES per test file; modules that are
    themselves tracked as test files or runner configs are scanned as those, not as helpers; a tracked module that
    is not test-named (a helper in a test dir, B13) is scanned both ways. A helper over SUPPORT_MAX_BYTES, or one that does not
    parse, is not scanned: it gets `dynamic` 1 and an `unscanned` reason instead of being skipped. Returns
    ({helper: {"sha256", "exits", "dynamic"[, "unscanned"]}}, {test file: [helpers it reaches]})."""
    root = root.resolve()
    trees: dict[pathlib.Path, ast.AST | None] = {}

    def tree_of(fp: pathlib.Path, bounded: bool = True) -> ast.AST | None:
        if fp not in trees:
            trees[fp] = None if bounded and _file_size(fp) > SUPPORT_MAX_BYTES else _parse_file(fp)
        return trees[fp]

    by_test: dict[str, list[str]] = {}
    for rel in sorted(tracked):
        if "#" in rel or not rel.lower().endswith((".py", ".pyw")):
            continue
        seen: dict[str, pathlib.Path] = {}
        frontier = [(root / rel, 0)]
        while frontier and len(seen) < SUPPORT_MAX_MODULES:
            fp, d = frontier.pop(0)
            tree = tree_of(fp, bounded=d > 0)
            if tree is None or d >= SUPPORT_MAX_DEPTH:
                continue
            for dep in _local_imports(tree, fp, root):
                drel = dep.relative_to(root).as_posix()
                if drel in seen or drel == rel or (drel in tracked and not _helper_like(drel, tracked[drel])):
                    continue
                seen[drel] = dep
                frontier.append((dep, d + 1))
                if len(seen) >= SUPPORT_MAX_MODULES:
                    break
        by_test[rel] = sorted(seen)
    support: dict[str, dict[str, Any]] = {}
    for rel in sorted({h for hs in by_test.values() for h in hs}):
        fp = root / rel
        if _file_size(fp) > SUPPORT_MAX_BYTES:
            support[rel] = {"sha256": _sha256_file(fp), "exits": 0, "dynamic": 1,
                            "unscanned": f"over {SUPPORT_MAX_BYTES >> 20} MiB"}
            continue
        tree = tree_of(fp)
        if tree is None:
            support[rel] = {"sha256": _sha256_file(fp), "exits": 0, "dynamic": 1, "unscanned": "does not parse"}
            continue
        exits, dyn = _scan_support(tree)
        support[rel] = {"sha256": _sha256_file(fp), "exits": exits, "dynamic": dyn}
    return support, by_test


def _upgrade_entry(root: pathlib.Path, rel: str, base: dict[str, Any],
                   current: dict[str, dict[str, Any]]) -> tuple[bool, dict[str, Any] | None]:
    """Upgrade an entry written by an older analysis version whose file is byte-identical to the locked one:
    (True, current entry) for a test file or a pytest section, (True, None) to drop it (a tox.ini/setup.cfg/
    pyproject.toml without a pytest section, which this version does not lock), (False, None) when it cannot be
    upgraded (changed or gone: compared the old way)."""
    if base.get("v") == ANALYSIS_VERSION or "#" in rel:
        return False, None
    fp = root / rel
    if not fp.is_file() or _sha256_file(fp) != base.get("sha256"):
        return False, None
    if rel in current:
        return True, current[rel]
    if _config_kind(fp.name) == "section":
        return True, None
    return False, None


def _mixed_eol_hash(fp: pathlib.Path) -> str | None:
    """The hash with LF line endings of a file that mixes CRLF and LF, else None (see `_differs_only_in_eol`)."""
    try:
        raw = fp.read_bytes()
    except OSError:
        return None
    lf = raw.replace(b"\r\n", b"\n")
    return hashlib.sha256(lf).hexdigest() if raw not in (lf, lf.replace(b"\n", b"\r\n")) else None


def _differs_only_in_eol(fp: pathlib.Path, base: dict[str, Any]) -> bool:
    """The file is the locked one but for CRLF or LF line endings (`git checkout` with core.autocrlf rewrites them).
    Works on entries of older ledgers: their hash is compared with the hash of the file written either way."""
    try:
        raw = fp.read_bytes()
    except OSError:
        return False
    if b"\0" in raw:
        return False
    lf = raw.replace(b"\r\n", b"\n")
    known = {hashlib.sha256(lf).hexdigest(), hashlib.sha256(lf.replace(b"\n", b"\r\n")).hexdigest()}
    return base.get("sha256") in known or base.get("sha256_lf") in known


def _eol_free(rel: str, base: dict[str, Any]) -> bool:
    return base.get("kind") == "config" or pathlib.PurePosixPath(rel).suffix.lower() in EOL_FREE_SUFFIXES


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


def _safe_which(name: str) -> str | None:
    """shutil.which without the current directory, which Windows searches before PATH.

    The project being checked could otherwise supply its own git.exe or git.bat.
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


_GIT_BIN: list[str | None] = []


def _git_bin() -> str | None:
    """git, resolved once through PATH and then always called by its full path."""
    if not _GIT_BIN:
        _GIT_BIN.append(_safe_which("git"))
    return _GIT_BIN[0]


def _git_files(git_bin: str, root: pathlib.Path, skip: set[pathlib.Path], depth: int = 0) -> dict[str, str]:
    """{path: "mode blob"} of the work tree as git sees it: the index, corrected by changed, deleted and new files that
    are not ignored. The same files give the same result whether they are committed, staged, edited or untracked.
    Left out: skip, and untracked logs, caches and third-party folders, which differ from run to run by themselves."""
    def git(*cmd: str, data: bytes = b"") -> bytes:
        return subprocess.run([git_bin, "-C", str(root), *cmd], input=data, capture_output=True, timeout=30,
                              check=True).stdout

    def text(raw: bytes) -> str:
        return raw.decode("utf-8", "surrogateescape")

    files: dict[str, str] = {}
    for rec in git("ls-files", "-s", "-z").split(b"\0"):
        if rec:
            meta, _, path = rec.partition(b"\t")
            mode, blob, _ = text(meta).split()
            files[text(path)] = f"{mode} {blob}"
    changed: dict[str, str] = {}
    fields = git("diff-files", "-z").split(b"\0")
    for meta, path in zip(fields[::2], fields[1::2]):  # ":<old mode> <new mode> <old blob> <new blob> <status>"
        mode, status = text(meta).split()[1], text(meta).split()[4]
        if status == "D":
            files.pop(text(path), None)
        else:
            changed[text(path)] = mode if int(mode, 8) else "100644"
    for raw in git("ls-files", "-o", "--exclude-standard", "-z").split(b"\0"):
        rel = pathlib.PurePosixPath(text(raw))
        if not raw or any(p in THIRD_PARTY_DIRS | CACHE_DIRS for p in rel.parts) or rel.name.startswith(".coverage") \
                or rel.suffix in (".log", ".pyc", ".pyo") or any(_is_env_packages(root, d, []) for d in rel.parents):
            continue
        executable = os.name != "nt" and os.access(root / rel, os.X_OK)
        changed[text(raw)] = "100755" if executable else "100644"
    to_hash: list[str] = []
    for path, mode in changed.items():
        fp = root / path
        if fp.is_symlink():
            target = os.fsencode(os.readlink(fp))
            files[path] = "120000 " + hashlib.sha1(b"blob %d\0" % len(target) + target, usedforsecurity=False).hexdigest()
        elif fp.is_dir():  # a repository inside this one
            nested = _git_files(git_bin, fp, skip, depth + 1) if (fp / ".git").exists() and depth < 3 else {}
            files[path] = "160000 " + hashlib.sha256(repr(sorted(nested.items())).encode("utf-8", "replace")).hexdigest()
        elif "\n" in path or path.startswith('"'):  # not expressible in --stdin-paths
            files[path] = f"{mode} {_sha256_file(fp)}"
        elif fp.is_file():
            to_hash.append(path)
    if to_hash:
        # git hashes them itself, so that line endings and filters are treated as in a commit.
        blobs = text(git("hash-object", "--stdin-paths",
                         data="\n".join(to_hash).encode("utf-8", "surrogateescape") + b"\n")).split()
        files.update((path, f"{changed[path]} {blob}") for path, blob in zip(to_hash, blobs, strict=True))
    for fp in skip:
        try:
            files.pop(fp.relative_to(root).as_posix(), None)
        except ValueError:
            continue
    return files


def workspace_diff_fingerprint(root: pathlib.Path | None, skip: set[pathlib.Path] | None = None) -> str:
    """A hash of the state of the project files. skip: files that change with every record (the ledger, the error log)."""
    if root is None or not root.exists():
        return "no-root"
    git_bin = _git_bin() if (root / ".git").exists() else None
    if git_bin:
        try:
            files = _git_files(git_bin, root, skip or set())
            return hashlib.sha256(repr(sorted(files.items())).encode("utf-8", "replace")).hexdigest()[:16]
        except (OSError, ValueError, subprocess.SubprocessError):
            pass  # git cannot describe it: compare sizes and times instead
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


def _default_state_dir() -> pathlib.Path:
    """Per-user folder for ledgers created without --state. Never the shared temp directory: there another
    local user could prepare the file, and every project would share one ledger."""
    if os.name == "nt" and os.environ.get("LOCALAPPDATA"):
        return pathlib.Path(os.environ["LOCALAPPDATA"]) / "sandbox-build-verify-loop"
    base = os.environ.get("XDG_STATE_HOME") or str(pathlib.Path.home() / ".local" / "state")
    return pathlib.Path(base) / "sandbox-build-verify-loop"


def _default_state_path(root: pathlib.Path | None = None) -> pathlib.Path:
    """One ledger per project: named after the resolved project root, or the current directory without --root."""
    key_dir = (root or pathlib.Path.cwd()).resolve()
    digest = hashlib.sha256(os.path.normcase(str(key_dir)).encode("utf-8")).hexdigest()[:16]
    label = re.sub(r"[^A-Za-z0-9._-]", "_", key_dir.name)[:40] or "root"
    return _default_state_dir() / f"{label}-{digest}.json"


def _parse_csv(val: str) -> list[str]:
    """Check names from a comma-separated list. A comma inside [] or () belongs to the name (`test_add[1,2]`); a list
    whose brackets do not pair up is cut at every comma. A JSON array of strings takes any name."""
    items = val.split(",")
    if val.lstrip().startswith("["):
        try:
            data = json.loads(val)
        except ValueError:
            data = None
        if isinstance(data, list) and all(isinstance(x, str) for x in data):
            return sorted({x.strip() for x in data if x.strip()})
    parts, begin = [], 0
    closers: list[str] = []
    for i, ch in enumerate(val):
        if ch in "[(":
            closers.append("]" if ch == "[" else ")")
        elif ch in "])":
            if not closers or closers.pop() != ch:
                break
        elif ch == "," and not closers:
            parts.append(val[begin:i])
            begin = i + 1
    else:
        if not closers:
            items = [*parts, val[begin:]]
    return sorted({item.strip() for item in items if item.strip()})


def _adopt_cut_names(names: list[str], ever_passed: set[str]) -> tuple[set[str], set[str]]:
    """Ledgers of older versions hold `test_add[1,2]` as `test_add[1` and `2]`. Returns the current names whose pieces
    all passed there (they count as passed before), and those pieces (no longer checks of their own). Only for commas
    inside brackets: the pieces of any other name (`a,b` from a JSON array) may be checks that are missing now."""
    known: set[str] = set()
    pieces: set[str] = set()
    for name in names:
        cut = {item.strip() for item in name.split(",") if item.strip()}
        if len(cut) > 1 and cut <= ever_passed and _parse_csv(name) == [name]:
            known.add(name)
            pieces |= cut
    return known, pieces - set(names)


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


def _reach_for_ledger(reach: dict[str, list[str]]) -> dict[str, list[str]]:
    """The helpers each tracked test reaches, as stored in the ledger (`support_reach`; tests that reach none are
    left out). A changed test may keep reaching a stored helper with a hard exit under --allow-test-update --reason;
    a helper it did not reach before is refused whatever the flags (B10)."""
    return {k: v for k, v in sorted(reach.items()) if v}


def _category_rise(base: dict[str, Any], cur: dict[str, Any]) -> str | None:
    """A rise of the unconditional skips, or of the bypass patterns, of a locked entry even when the total weak count
    stays the same (a conditional skip or narrow xfail turned unconditional). Entries without the counters (older
    analysis versions) are compared by the total only."""
    if "skips" not in base:
        return None
    for keys, label in ((("skips",), "unconditional skips"), (("bypass", "indirect_bypass"), "bypass patterns")):
        b = sum(int(base.get(k, 0)) for k in keys)
        c = sum(int(cur.get(k, 0)) for k in keys)
        if c > b:
            return f"{label} {b} -> {c}"
    return None


def _helper_why(info: dict[str, Any]) -> str:
    return str(info.get("unscanned") or f"dynamic code: {info.get('dynamic', 0)}")


def cmd_init(args: argparse.Namespace) -> int:
    root = pathlib.Path(args.root).resolve() if args.root else None
    state_path = pathlib.Path(args.state) if args.state else _default_state_path(root)
    state_path.parent.mkdir(mode=0o777 if args.state else 0o700, parents=True, exist_ok=True)
    stored_root, relative = _root_for_ledger(root, state_path) if root else (None, False)
    baseline = snapshot_tests(root) if root else {}
    declared, problem = _generated_paths(getattr(args, "generated", None) or [], baseline, must_match=False)
    if problem:
        print(json.dumps({"status": "ERROR", "exit_code": 4, "error": "GENERATED_REFUSED", "message": problem + "."},
                         ensure_ascii=False))
        return 4
    support, reach = support_map(root, baseline) if root else ({}, {})
    ledger = {
        "version": 2,
        "tracking_version": TRACKING_VERSION,
        "root": stored_root,
        "root_relative_to_state": relative,
        "max_iterations": args.max_iterations,
        "baseline_tests": baseline,
        "support_modules": support,
        "support_reach": _reach_for_ledger(reach),
        "generated_paths": sorted(declared),
        "uncut_names": True,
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
    state_path = pathlib.Path(args.state) if args.state else _default_state_path(pathlib.Path(args.root) if args.root else None)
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
            err_text += "\n" + _decode_log(ef.read_bytes())

    sig = error_signature(err_text)
    beh_sig = hashlib.sha256(json.dumps({"p": passed, "f": failed}, sort_keys=True).encode("utf-8")).hexdigest()[:12]
    own_files = {pathlib.Path(f).resolve() for f in (state_path, args.error_file) if f}
    diff_fp = workspace_diff_fingerprint(root.resolve() if root else None, own_files)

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
    # A changed file is judged by what was locked, not by what is left of it.
    changed_since = {rel: info for rel, info in baseline.items()
                     if rel not in current_tests or current_tests[rel]["sha256"] != info["sha256"]}
    new_declared, problem = _generated_paths(getattr(args, "generated", None) or [], {**current_tests, **changed_since},
                                             must_match=True)
    if new_declared and not reason:
        problem = "--generated needs --reason (why these files change by themselves)"
    if problem:
        print(json.dumps({"status": "ERROR", "exit_code": 4, "error": "GENERATED_REFUSED",
                          "message": f"{problem}. Nothing was written to the ledger."}, ensure_ascii=False))
        return 4
    declared = new_declared | set(ledger.get("generated_paths") or [])
    generated_changed: list[str] = []
    generated_gone: list[str] = []
    # Files whose lock was given up with --retire come back as ordinary files, git-ignored or not.
    ever_retired = {f for run in [ledger, *ledger.get("previous_runs", [])] for it in run.get("iterations", [])
                    for f in it.get("retired_test_files", [])}
    for rel in ever_retired & set(current_tests):
        current_tests[rel].pop("generated", None)
    testpaths = _pytest_testpaths(root) if root else []
    # A ledger without `tracking_version` predates helper tracking and the kinds of `_kind_version` (Q4); one with a
    # lower version predates the kinds added since.
    ledger_tv = int(ledger.get("tracking_version", 0) or 0)
    tracking_known = ledger_tv >= HELPER_TRACKING_VERSION
    stored_support: dict[str, dict[str, Any]] = ledger.get("support_modules") or {}
    stored_reach: dict[str, list[str]] = ledger.get("support_reach") or {}
    support, reached = support_map(root, current_tests) if root else ({}, {})
    dropped: list[str] = []
    reported_helpers: set[str] = set()
    dynamic: dict[str, int] = {}

    def helper_split(rel: str) -> tuple[list[str], list[str], list[str]]:
        """Helpers of a test: (with an exit the test did not reach before, or whose exit count grew; with an exit it
        already reached; with code the scan cannot check that is new to the test or grew). A test reaches nothing
        "before" when it is new or the ledger has no `support_reach` yet."""
        before = set(stored_reach.get(rel, []))
        new_exit: list[str] = []
        old_exit: list[str] = []
        unchecked: list[str] = []
        for h in reached.get(rel, []):
            info, prev = support[h], stored_support.get(h)
            exits, dyn = int(info["exits"]), int(info.get("dynamic", 0))
            if exits:
                (old_exit if h in before and prev is not None and exits <= int(prev.get("exits", 0))
                 else new_exit).append(h)
            if dyn and not (h in before and prev is not None and dyn <= int(prev.get("dynamic", dyn))):
                unchecked.append(h)
                dynamic[h] = dyn
        reported_helpers.update(new_exit + old_exit + unchecked)
        return new_exit, old_exit, unchecked

    def describe(helpers: list[str]) -> str:
        return ", ".join(f"{h} ({_helper_why(support[h])})" for h in helpers)

    if root:
        # Files created after `init`. Test files need no flag unless they skip unconditionally or hold dynamic code;
        # runner configs (conftest.py, pytest.ini, pytest sections, jest/vitest/mocha/karma/playwright/cypress
        # configs, vite.config.* in a Vitest project, package.json "jest" and test scripts, .npmrc script settings)
        # need --allow-test-update and --reason. Bypass patterns (also through a project-local helper) are refused
        # either way. Accepted files are locked when the record is not refused.
        for rel in sorted(set(current_tests) - set(baseline)):
            cur_info = current_tests[rel]
            is_config = cur_info.get("kind") == "config"
            n_bypass = int(cur_info.get("bypass", 0)) + int(cur_info.get("indirect_bypass", 0))
            n_dynamic = int(cur_info.get("dynamic_code", 0))
            if n_dynamic:
                dynamic[rel] = n_dynamic
            if cur_info.get("generated") or _is_declared(rel, cur_info, declared):
                added_tests[rel] = cur_info
                continue
            new_exit, old_exit, unchecked = helper_split(rel)
            helpers = new_exit + old_exit
            legacy_kind = _kind_version(rel) > ledger_tv
            adopt_hint = (" (an existing file of a kind this ledger did not track yet: adopt it with `new-run "
                          "--reason`, or accept it with --allow-test-update --reason)") if legacy_kind else ""
            what = "test-runner config" if is_config else "test file"
            if n_bypass > 0:
                tampered.append({
                    "file": rel,
                    "reason": f"new {what} with bypass patterns (exit(0) incl. getattr/import/exec routes/exit "
                              f"reference/exit-status or test-result override/assert-True/"
                              f"except-pass/AlwaysEqual/focus/collect-only/always-succeeding test script or shell"
                              f"{'/unconditional skip' if is_config else ''}: {n_bypass})",
                })
            elif helpers:
                tampered.append({
                    "file": rel,
                    "reason": f"new {what} imports a project-local helper with a bypass (hard exit, exit at import or "
                              f"in a runner hook, run-result override): {', '.join(helpers)}; refused whatever the "
                              "flags",
                })
            elif is_config and not can_update:
                tampered.append({
                    "file": rel,
                    "reason": "new test-runner config: accepted only with --allow-test-update and --reason" + adopt_hint,
                })
            elif int(cur_info.get("skips", 0)) > 0 and not can_update:
                tampered.append({
                    "file": rel,
                    "reason": f"new test file with unconditional skip/xfail/todo ({cur_info['skips']}, including "
                              "conditions the file decides as always true): accepted only with --allow-test-update "
                              "and --reason (run-time conditional skips and narrow per-parameter xfails need no flag)",
                })
            elif int(cur_info.get("neutered_asserts", 0)) and not can_update:
                tampered.append({
                    "file": rel,
                    "reason": f"new {what} with assertions that cannot fail ({cur_info['neutered_asserts']}: "
                              "assertTrue(True), assertEqual(1, 1), assert x or True, ...): accepted only with "
                              "--allow-test-update and --reason",
                })
            elif n_dynamic and not can_update:
                tampered.append({
                    "file": rel,
                    "reason": f"new {what} with dynamic code ({n_dynamic}: exec/eval/compile of a computed string, "
                              "getattr/import of a computed name, ctypes, a hard exit with an undecided status, "
                              "os.exec*, a store into a test-framework object) that the scan cannot check: accepted "
                              "only with --allow-test-update and --reason",
                })
            elif unchecked and not can_update:
                tampered.append({
                    "file": rel,
                    "reason": f"new {what} imports a project-local helper the scan cannot check: {describe(unchecked)}; "
                              "accepted only with --allow-test-update and --reason",
                })
            elif legacy_kind and not can_update:
                tampered.append({"file": rel, "reason": "new test file" + adopt_hint})
            else:
                added_tests[rel] = cur_info
        for rel, base_info in baseline.items():
            if rel not in current_tests and ledger_tv < CACHE_TRACKING_VERSION \
                    and _no_longer_tracked(root, rel, testpaths):
                dropped.append(rel)
                continue
            if base_info.get("generated") or _is_declared(rel, base_info, declared):
                if rel not in current_tests:
                    generated_gone.append(rel)
                elif current_tests[rel]["sha256"] != base_info["sha256"]:
                    generated_changed.append(rel)
                    refreshed[rel] = {**current_tests[rel], "generated": bool(base_info.get("generated"))}
                continue
            cur_info = _current_for(root, rel, base_info, current_tests)
            if cur_info is None:
                if "#" not in rel and _no_longer_tracked(root, rel, testpaths) and (root / rel).is_file():
                    tampered.append({"file": rel, "reason": "locked test file is hidden: its folder now looks like the "
                                                            "packages of a virtual environment"})
                elif rel in retire:
                    retired_files.append(rel)
                else:
                    tampered.append({"file": rel, "reason": "deleted (declare a removal on purpose with --retire "
                                                            f"{rel})"})
                continue
            if cur_info["sha256"] == base_info["sha256"]:
                continue
            eol_only = "#" not in rel and _differs_only_in_eol(root / rel, base_info)
            if eol_only and _eol_free(rel, base_info):
                continue
            base_w = int(base_info.get("weak_patterns", 0))
            cur_w = int(cur_info.get("weak_patterns", 0))
            base_a = int(base_info.get("assertions", 0))
            cur_a = int(cur_info.get("assertions", 0))
            base_d = int(base_info.get("dynamic_code", 0))
            cur_d = int(cur_info.get("dynamic_code", 0))
            if cur_d:
                dynamic[rel] = cur_d
            new_exit, old_exit, unchecked = helper_split(rel)
            rise = _category_rise(base_info, cur_info)
            if new_exit:
                tampered.append({"file": rel, "reason": "changed test file imports a project-local helper with a "
                                                        f"bypass it did not reach before, or whose count grew: "
                                                        f"{', '.join(new_exit)}; refused whatever the flags"})
            elif not args.allow_test_update:
                hint = "; only its line endings differ" if eol_only else ""
                if not eol_only and _may_be_generated(rel, base_info):
                    hint = f"; a file the test run itself writes is declared with --generated {rel} --reason"
                tampered.append({"file": rel, "reason": f"modified (assertions {base_a} -> {cur_a}, "
                                                        f"weak_patterns {base_w} -> {cur_w}){hint}"})
            elif cur_w > base_w or rise:
                # Even during legitimate spec-driven test updates, catch newly injected test weakeners!
                tampered.append({"file": rel, "reason": f"test weakening injected (skip/xfail/assert-True/assertion "
                                                        f"that cannot fail/except-pass/exit {base_w} -> {cur_w}"
                                                        f"{'; ' + rise if rise else ''})"})
            elif cur_a < base_a:
                tampered.append({"file": rel, "reason": f"assertions removed ({base_a} -> {cur_a})"})
            elif (base_info.get("kind") == "config" or cur_info.get("kind") == "config") and not reason:
                tampered.append({"file": rel, "reason": "test-runner config changed: needs --reason with "
                                                        "--allow-test-update"})
            elif cur_d > base_d and not reason:
                tampered.append({"file": rel, "reason": f"dynamic code added ({base_d} -> {cur_d}): needs --reason "
                                                        "with --allow-test-update"})
            elif old_exit and not reason:
                tampered.append({"file": rel, "reason": "changed test file reaches a project-local helper with a hard "
                                                        "exit, an exit at import or a run-result override (already "
                                                        f"reached when locked): {', '.join(old_exit)}; needs --reason "
                                                        "with --allow-test-update"})
            elif unchecked and not reason:
                tampered.append({"file": rel, "reason": "changed test file reaches a project-local helper the scan "
                                                        f"cannot check: {describe(unchecked)}; needs --reason with "
                                                        "--allow-test-update"})
            elif rel in current_tests:
                refreshed[rel] = {**current_tests[rel], "generated": False}
            elif base_info.get("v") != ANALYSIS_VERSION:
                dropped.append(rel)  # an old whole-file entry for a file this version does not lock
        # Helpers reached by unchanged tests: a helper may change (it is product code), but not gain a bypass; code
        # the scan cannot check that is new needs the flag and a reason.
        for helper, info in support.items():
            if helper in reported_helpers:
                continue
            exits, dyn = int(info["exits"]), int(info.get("dynamic", 0))
            prev = stored_support.get(helper)
            users = sorted(t for t, hs in reached.items() if helper in hs)
            if exits and not (prev is not None and exits <= int(prev.get("exits", 0))):
                if prev is None and not tracking_known:
                    if not can_update:
                        tampered.append({"file": helper, "reason": f"{helper}: project-local helper of "
                                                                   f"{', '.join(users)} holds a hard exit, an exit at "
                                                                   "import or a run-result override, and this ledger "
                                                                   "did not track helpers yet: adopt it with `new-run "
                                                                   "--reason`, or accept it with --allow-test-update "
                                                                   "--reason"})
                else:
                    tampered.append({"file": helper, "reason": f"{helper}: project-local helper of {', '.join(users)} "
                                                               "gained a bypass (hard exit, exit at import or run-result "
                                                               f"override: {int(prev.get('exits', 0)) if prev else 0} "
                                                               f"-> {exits}); refused whatever the flags"})
            elif dyn and not (prev is not None and dyn <= int(prev.get("dynamic", dyn))):
                dynamic[helper] = dyn
                if not can_update:
                    tampered.append({"file": helper, "reason": f"{helper}: project-local helper of {', '.join(users)} "
                                                               f"holds code the scan cannot check ({_helper_why(info)})"
                                                               ": accepted only with --allow-test-update --reason"})

    # 2. Monotonic pass-set regression check
    history: list[dict[str, Any]] = ledger["iterations"]
    # Checks that passed in earlier runs of the same ledger (see `new-run`) stay in the baseline.
    prev_ever_passed: set[str] = set(ledger.get("carried_passed", []))
    for prev in history:
        prev_ever_passed.update(prev.get("passed", []))
    # A retired check is re-armed as soon as it is recorded again.
    retired: set[str] = set(ledger.get("retired_checks", [])) - set(passed) - set(failed)
    uncut: set[str] = set()
    pieces: set[str] = set()
    if not ledger.get("uncut_names"):
        uncut, pieces = _adopt_cut_names(passed + failed, prev_ever_passed - retired)
        prev_ever_passed |= uncut
        retired |= pieces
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
        "retired_checks": sorted({*retired_now, *pieces}),
        "retired_test_files": retired_files,
        "generated_files": sorted(generated_changed + generated_gone),
        "added_test_files": sorted(added_tests),
        # Clean new files of a refused record are not locked: the next record checks them as new files again.
        "deferred_test_files": sorted(added_tests) if tampered else [],
        "migrated_entries": [],
        "dynamic_code": dict(sorted(dynamic.items())),
        "narrow_xfails": {rel: int(info["narrow_xfails"]) for rel, info in sorted(current_tests.items())
                          if int(info.get("narrow_xfails", 0)) and (rel in added_tests or rel in refreshed)},
        "reason": reason or None,
        "tampered_tests": tampered,
        "warnings": scope_warnings,
        "decision": decision,
        "exit_code": exit_code,
    }
    # CRITICAL: Never refresh locked entries when tampering/weakening was detected! New files are locked only by a
    # record that is not refused.
    base_out = dict(baseline)
    if not tampered:
        for rel in retired_files + dropped + generated_gone:
            base_out.pop(rel, None)
        base_out.update(refreshed)
        base_out.update(added_tests)
        migrated = sorted(rel for rel in dropped if rel not in retired_files)
        if root:
            for rel, base_info in baseline.items():
                if rel in refreshed or rel in retired_files or rel in dropped:
                    continue
                changed, upgraded = _upgrade_entry(root, rel, base_info, current_tests)
                if changed:
                    migrated.append(rel)
                    if upgraded is None:
                        base_out.pop(rel, None)
                    else:
                        base_out[rel] = {**upgraded, "generated": False}
                elif rel in current_tests and current_tests[rel]["sha256"] == base_info["sha256"] and int(
                        current_tests[rel]["weak_patterns"]) < int(base_info.get("weak_patterns", 0)):
                    # Counted by a version that took clean-up code or a project's fit() for a bypass: a count that is
                    # too high would leave room for a real one.
                    base_out[rel] = {**current_tests[rel], "generated": bool(base_info.get("generated"))}
                    migrated.append(rel)
                elif "runs_as_test" not in base_info and rel in current_tests \
                        and current_tests[rel]["sha256"] == base_info["sha256"]:
                    base_out[rel] = {**base_info, "runs_as_test": current_tests[rel]["runs_as_test"]}
            migrated += [rel for rel in refreshed if baseline[rel].get("v") != ANALYSIS_VERSION]
            ledger["support_modules"] = support
            ledger["support_reach"] = _reach_for_ledger(reached)
            ledger["tracking_version"] = TRACKING_VERSION
        entry["migrated_entries"] = sorted(set(migrated))
        ledger["uncut_names"] = True
        if uncut:
            ledger["carried_passed"] = sorted(uncut | set(ledger.get("carried_passed", [])))
        if new_declared:
            ledger["generated_paths"] = sorted(declared)
    history.append(entry)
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

    Two upgrades happen here, both listed in the output: entries written by an older analysis version whose file is
    unchanged are replaced by current entries (`migrated_entries`, see `_upgrade_entry`), and in a ledger written
    before the current `tracking_version`, existing files of the kinds tracked since (version 2: playwright/cypress/
    vite configs, `package.json#scripts.test`, Cypress `.cy.*` specs; version 3: `.npmrc#scripts`) are adopted:
    locked as they are (`adopted_entries`). A file of those kinds that holds a bypass pattern is not adopted
    (`not_adopted_entries`, with a warning): the next record refuses it. Other new files (test files, conftest.py)
    are never adopted. In a ledger written before version 2 the project-local helpers of the tests are adopted
    too, with a warning for each one that holds a hard exit, an exit at import or a run-result override.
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
    migrated: list[str] = []
    adopted: list[str] = []
    not_adopted: list[str] = []
    warnings: list[str] = []
    root = _root_from_ledger(ledger, state_path)
    if root is not None and root.is_dir():
        baseline = dict(ledger.get("baseline_tests") or {})
        current = snapshot_tests(root)
        testpaths = _pytest_testpaths(root)
        for rel, base_info in list(baseline.items()):
            changed, upgraded = _upgrade_entry(root, rel, base_info, current)
            if upgraded is not None:
                upgraded = {**upgraded, "generated": False}
            elif rel not in current and int(ledger.get("tracking_version", 0) or 0) < CACHE_TRACKING_VERSION \
                    and _no_longer_tracked(root, rel, testpaths):
                changed = True
            if changed:
                migrated.append(rel)
                if upgraded is None:
                    baseline.pop(rel)
                else:
                    baseline[rel] = upgraded
        ledger_tv = int(ledger.get("tracking_version", 0) or 0)
        if ledger_tv < TRACKING_VERSION:
            for rel in sorted(set(current) - set(baseline)):
                if _kind_version(rel) > ledger_tv:
                    n = int(current[rel].get("bypass", 0)) + int(current[rel].get("indirect_bypass", 0))
                    if n:
                        not_adopted.append(rel)
                        warnings.append(f"{rel}: not adopted, it holds {n} bypass pattern(s); the next record "
                                        "refuses it")
                        continue
                    baseline[rel] = current[rel]
                    adopted.append(rel)
            support, reach = support_map(root, {**current, **baseline})
            if ledger_tv < HELPER_TRACKING_VERSION:
                for rel, info in support.items():
                    if int(info["exits"]):
                        warnings.append(f"{rel}: helper adopted with {info['exits']} hard exit/exit at import/"
                                        "run-result override; review it")
                ledger["support_modules"] = support
                ledger["support_reach"] = _reach_for_ledger({t: hs for t, hs in reach.items() if t in baseline})
            ledger["tracking_version"] = TRACKING_VERSION
        ledger["baseline_tests"] = baseline
    state_path.write_text(json.dumps(ledger, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({
        "status": "NEW_RUN",
        "exit_code": 0,
        "run": run + 1,
        "previous_run_iterations": len(history),
        "carried_passed_checks": len(carried),
        "locked_test_files": len(ledger.get("baseline_tests", {})),
        "max_iterations": ledger.get("max_iterations", 5),
        "migrated_entries": sorted(migrated),
        "adopted_entries": adopted,
        "not_adopted_entries": not_adopted,
        "warnings": warnings,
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
    p_init.add_argument(
        "--state",
        help="Path to ledger JSON (default: one file per project root in a per-user folder; printed as state_file).",
    )
    p_init.add_argument(
        "--generated", action="append", default=[], metavar="PATH",
        help="A report, log or folder of them (relative to the root) that the test run writes itself: it may change "
             "freely. Never tests, code, runner configs, fixtures or snapshots. Repeat once per path.",
    )
    p_init.add_argument("--max-iterations", type=int, default=5, help="Hard iteration ceiling (default: 5).")

    p_rec = sub.add_parser("record", help="Record an iteration outcome and evaluate stop/regression guards.")
    p_rec.add_argument(
        "--state",
        help="Path to ledger JSON: the state_file that init printed (default: the per-user file of --root, or of "
             "the current directory).",
    )
    p_rec.add_argument("--root", help="Project root directory (overrides ledger root).")
    p_rec.add_argument(
        "--iteration", type=int,
        help="Explicit 1-based iteration number; values below the ledger count are raised to it (the cap still applies).",
    )
    p_rec.add_argument(
        "--passed", default="",
        help="Comma-separated list of passed checks. A comma inside [] or () belongs to the name; for other names with "
             "a comma pass a JSON array of strings (the same holds for the three lists below).",
    )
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

    p_rec.add_argument(
        "--generated", action="append", default=[], metavar="PATH",
        help="Declare, with --reason, a tracked report, log or folder of them that the test run writes itself; it may "
             "change freely from now on (see `init --generated`).",
    )

    p_new = sub.add_parser(
        "new-run",
        help="Start a new pipeline run on this ledger: keep the test locks, restart the iteration count at 1.",
    )
    p_new.add_argument("--state", help="Path to ledger JSON (default: the per-user file of the current directory).")
    p_new.add_argument("--reason", required=True, help="Why a new run starts (e.g. the review that reopened the stage).")

    p_stat = sub.add_parser("status", help="Inspect current ledger history and last verdict.")
    p_stat.add_argument("--state", help="Path to ledger JSON (default: the per-user file of the current directory).")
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
