#!/usr/bin/env python3
"""Isolated 1-Mutant sensitivity smoke verifier for sandbox-build-verify-loop.

Copies the target project into a temporary sandbox directory (never mutating workspace files in place),
confirms the baseline test suite passes, injects localized Python AST mutations one at a time
(boundary operators `<`/`<=`, `>`/`>=`, `==`/`!=`, `True`/`False`, `+`/`-`), and verifies that
the test suite actually FAILS (kills the mutant) rather than passing tautologically.

Zero external dependencies (Python 3.10+ stdlib).

Result classes per mutant:
  KILLED      the test command exited non-zero within --timeout
  SURVIVED    the test command passed: the suite did not notice the fault
  TIMEOUT     the test command did not finish within --timeout. NOT counted as killed by default: a slow
              failure report (e.g. a huge assertion diff) and a genuine hang look the same from outside.
              Re-run with a larger --timeout, or pass --timeouts-count-as-killed when hangs are the expected kill.
  EQUIVALENT  survived, but declared equivalent with --equivalent ID=REASON (excluded from the kill-rate base)

Exit codes:
  0  Killed >= --min-killed mutant(s) (test suite is fault-sensitive)
  1  Killed < --min-killed mutants (tautological or over-mocked test suite detected)
  2  Baseline test command failed before any mutation
  4  Invalid arguments, missing path, a --source outside --root, a source that does not parse, a test command
     that cannot be started (incl. a Windows .cmd/.bat launcher whose path or arguments hold cmd.exe
     metacharacters & | < > ^ %), no mutable operators found, or tests that import another copy of the source than the
     mutated one (an installed package) so that nothing was tested (always with a JSON error under --json)
Stopping the script (Ctrl+C, SIGTERM, a closed terminal) stops the running test command first.
"""
from __future__ import annotations

import argparse
import ast
import contextlib
import copy
import json
import os
import pathlib
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator
from typing import Any, NoReturn

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

IGNORE_DIRS = shutil.ignore_patterns(".git", "node_modules", ".venv", "venv", "__pycache__", ".vite")
# Usually build output, left out of the sandbox unless the folder holds source (see `_copy_filter`).
BUILD_OUTPUT_DIRS = frozenset({"dist", "build", "target"})

CMP_SWAPS: dict[type[ast.cmpop], type[ast.cmpop]] = {
    ast.Lt: ast.LtE,
    ast.LtE: ast.Lt,
    ast.Gt: ast.GtE,
    ast.GtE: ast.Gt,
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
}

BINOP_SWAPS: dict[type[ast.operator], type[ast.operator]] = {
    ast.Add: ast.Sub,
    ast.Sub: ast.Add,
}


def _is_int_const(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and type(node.value) is int


def _is_main_guard(node: ast.AST) -> bool:
    if not isinstance(node, ast.If):
        return False
    test = node.test
    if isinstance(test, ast.Compare) and isinstance(test.left, ast.Name) and test.left.id == "__name__":
        if len(test.comparators) == 1 and isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value == "__main__":
            return True
    return False


def _is_type_checking_guard(node: ast.AST) -> bool:
    if not isinstance(node, ast.If):
        return False
    t = node.test
    if isinstance(t, ast.Name) and t.id == "TYPE_CHECKING":
        return True
    if isinstance(t, ast.Attribute) and t.attr == "TYPE_CHECKING":
        return True
    return False


def _collect_mutation_sites(tree: ast.AST, extended: bool = False) -> tuple[list[dict[str, Any]], int]:
    """Collect AST mutation sites, filtering dead/equivalent guards (__main__, TYPE_CHECKING, CLI default bools).

    With ``extended``, integer constants also get a +1 and a -1 mutant (off-by-one bounds, default
    arguments) and ``not x`` gets a mutant that drops the ``not``. Site ids follow the same traversal
    order as ``_apply_mutation``.
    """
    sites: list[dict[str, Any]] = []
    filtered = 0
    idx = 0

    def visit(node: ast.AST, in_func: bool) -> None:
        nonlocal idx, filtered
        if _is_main_guard(node) or _is_type_checking_guard(node):
            filtered += 1
            return
        # Skip CLI parser default=True/False keyword args (high equivalent/dead-mutant rate)
        if isinstance(node, ast.keyword) and node.arg in {"default", "required", "exist_ok", "check"}:
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, bool):
                filtered += 1
                return
        lno = getattr(node, "lineno", 0)
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and type(node.ops[0]) in CMP_SWAPS:
            sites.append({"id": idx, "kind": "cmp", "line": lno, "in_func": in_func, "from": type(node.ops[0]).__name__, "to": CMP_SWAPS[type(node.ops[0])].__name__})
            idx += 1
        elif isinstance(node, ast.Constant) and isinstance(node.value, bool):
            sites.append({"id": idx, "kind": "bool", "line": lno, "in_func": in_func, "from": str(node.value), "to": str(not node.value)})
            idx += 1
        elif extended and _is_int_const(node):
            for d in (1, -1):
                sites.append({"id": idx, "kind": "const", "line": lno, "in_func": in_func, "from": str(node.value), "to": str(node.value + d)})
                idx += 1
        elif extended and isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            sites.append({"id": idx, "kind": "not", "line": lno, "in_func": in_func, "from": "not", "to": "(dropped)"})
            idx += 1
        elif isinstance(node, ast.BinOp) and type(node.op) in BINOP_SWAPS:
            sites.append({"id": idx, "kind": "binop", "line": lno, "in_func": in_func, "from": type(node.op).__name__, "to": BINOP_SWAPS[type(node.op)].__name__})
            idx += 1

        next_in_func = in_func or isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        for child in ast.iter_child_nodes(node):
            visit(child, next_in_func)

    visit(tree, False)
    return sites, filtered


def _apply_mutation(tree: ast.AST, target_id: int, extended: bool = False) -> ast.AST:
    cloned = copy.deepcopy(tree)
    idx = 0
    done = False

    def visit(node: ast.AST) -> None:
        nonlocal idx, done
        if done or _is_main_guard(node) or _is_type_checking_guard(node):
            return
        if isinstance(node, ast.keyword) and node.arg in {"default", "required", "exist_ok", "check"}:
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, bool):
                return
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and type(node.ops[0]) in CMP_SWAPS:
            if idx == target_id:
                node.ops[0] = CMP_SWAPS[type(node.ops[0])]()
                done = True
                return
            idx += 1
        elif isinstance(node, ast.Constant) and isinstance(node.value, bool):
            if idx == target_id:
                node.value = not node.value
                done = True
                return
            idx += 1
        elif extended and _is_int_const(node):
            for d in (1, -1):
                if idx == target_id:
                    node.value = node.value + d
                    done = True
                    return
                idx += 1
        elif extended and isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            if idx == target_id:
                # `not x` -> `not not x`, i.e. bool(x): the dropped-not mutant for any operand type. (`+x` raised
                # TypeError for str/list/None, so any test that merely ran the code "killed" it.)
                node.operand = ast.UnaryOp(op=ast.Not(), operand=node.operand)
                done = True
                return
            idx += 1
        elif isinstance(node, ast.BinOp) and type(node.op) in BINOP_SWAPS:
            if idx == target_id:
                node.op = BINOP_SWAPS[type(node.op)]()
                done = True
                return
            idx += 1
        for child in ast.iter_child_nodes(node):
            visit(child)

    visit(cloned)
    return cloned


def _select_distributed_sites(sites: list[dict[str, Any]], max_mutants: int) -> list[dict[str, Any]]:
    """Prioritize executable function bodies and spread selections evenly across the file."""
    func_sites = [s for s in sites if s.get("in_func")]
    pool = func_sites if func_sites else sites
    if len(pool) <= max_mutants:
        return pool
    if max_mutants <= 1:
        return pool[:1]
    step = (len(pool) - 1) / (max_mutants - 1)
    chosen_idxs = sorted({round(i * step) for i in range(max_mutants)})
    return [pool[i] for i in chosen_idxs]


def _safe_which(name: str) -> str | None:
    """shutil.which without the current directory, which Windows searches before PATH.

    The project under test could otherwise supply a launcher that shadows the one on PATH.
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


def _tracked_dirs(root: pathlib.Path) -> set[str]:
    """Folders below root that hold files tracked by git (POSIX paths relative to root); empty without git."""
    git = _safe_which("git")
    if not git:
        return set()
    try:
        res = subprocess.run([git, "-c", "core.fsmonitor=false", "-C", str(root), "ls-files", "-z"],
                             stdin=subprocess.DEVNULL, capture_output=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return set()
    if res.returncode != 0:
        return set()
    files = res.stdout.decode("utf-8", "surrogateescape").split("\0")
    return {d.as_posix() for f in files if f for d in pathlib.PurePosixPath(f).parents}


def _copy_filter(root: pathlib.Path, source: pathlib.Path) -> Callable[[str, list[str]], set[str]]:
    """The `ignore` function for copying the project. A folder named build, dist or target is copied when it is source:
    it holds the file to mutate, Python modules of its own, or files tracked by git."""
    tracked: list[set[str]] = []

    def is_source(d: pathlib.Path) -> bool:
        if source.is_relative_to(d) or any(d.glob("*.py")):
            return True
        if not tracked:
            tracked.append(_tracked_dirs(root))
        return d.relative_to(root).as_posix() in tracked[0]

    def ignore(folder: str, names: list[str]) -> set[str]:
        here = pathlib.Path(folder)
        return set(IGNORE_DIRS(folder, names)) | {
            n for n in names if n in BUILD_OUTPUT_DIRS and (here / n).is_dir() and not is_source(here / n)}

    return ignore


@contextlib.contextmanager
def _catch_stop_signals() -> Iterator[list[int]]:
    """Note Ctrl+C, SIGTERM, SIGHUP and (Windows) Ctrl+Break or a closed console in the yielded list instead of ending at
    once: the started program sits in its own process group, so it gets none of them and has to be stopped first.
    A signal that is ignored (nohup) or has a handler of its own stays as it is."""
    caught: list[int] = []
    previous: dict[int, Any] = {}
    try:
        for name in ("SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK"):
            sig = getattr(signal, name, None)
            if sig is not None and signal.getsignal(sig) in (signal.SIG_DFL, signal.default_int_handler):
                try:
                    previous[sig] = signal.signal(sig, lambda signum, _frame: caught.append(signum))
                except ValueError:  # only the main thread can set handlers
                    break
        yield caught
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def _end_as_signalled(signum: int) -> None:
    """End the way the signal would have: KeyboardInterrupt for Ctrl+C, else exit status 128 + signal number."""
    if signum == signal.SIGINT:
        raise KeyboardInterrupt
    raise SystemExit(128 + signum)


def _kill_tree(pid: int) -> None:
    if os.name == "nt":
        # Full path: a bare name would be looked up in the current directory first.
        taskkill = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "taskkill.exe")
        subprocess.run([taskkill, "/T", "/F", "/PID", str(pid)], capture_output=True, check=False,
                       creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)  # a second Ctrl+C must not end it half-way
    else:
        try:
            os.killpg(os.getpgid(pid), signal.SIGKILL)
        except OSError:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass


# cmd.exe re-parses the command line of a .cmd/.bat file, so these characters in an argument (or in the launcher's
# own path, which is passed unquoted when it has no spaces) would run commands or redirect output (the "BatBadBut" class); `%` cannot be escaped reliably at all.
CMD_METACHARS = frozenset("&|<>^%\r\n")


def _resolve_program(cmd: list[str]) -> list[str]:
    """On Windows, resolve cmd[0] through PATH/PATHEXT so .cmd/.bat launchers (npm, npx, pytest.cmd) start.
    Raises ValueError when such a launcher's path or arguments hold cmd.exe metacharacters (& | < > ^ %)."""
    if os.name == "nt" and cmd and not os.path.dirname(cmd[0]):
        found = _safe_which(cmd[0])
        if found:
            cmd = [found, *cmd[1:]]
    if os.name == "nt" and cmd and cmd[0].rstrip(" .").lower().endswith((".cmd", ".bat")):
        unsafe = [a for a in cmd if CMD_METACHARS.intersection(a)]
        if unsafe:
            raise ValueError(
                f"launcher path or arguments {unsafe} contain cmd.exe metacharacters (& | < > ^ %), which the .cmd/.bat launcher "
                f"{os.path.basename(cmd[0])!r} would execute or mangle; call the underlying program directly"
            )
    return cmd


def _run_test_cmd(cmd: list[str], cwd: pathlib.Path, timeout: float,
                  pythonpath: list[str] | None = None) -> tuple[int, str, bool]:
    """Run the test command; returns (returncode, short message, timed_out). Raises OSError if it cannot start.
    pythonpath replaces PYTHONPATH when given."""
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if pythonpath:
        env["PYTHONPATH"] = os.pathsep.join(pythonpath)
    kwargs: dict[str, Any] = {
        "cwd": str(cwd),
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "env": env,
    }
    if os.name != "nt":
        kwargs["start_new_session"] = True
    else:
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    cmd = _resolve_program(cmd)
    with _catch_stop_signals() as stopped:
        proc = subprocess.Popen(cmd, **kwargs)
        deadline = time.monotonic() + timeout
        while True:
            try:
                # In short steps: on Windows a signal is not noticed while communicate() waits.
                stdout, stderr = proc.communicate(timeout=max(0.0, min(0.2, deadline - time.monotonic())))
                break
            except subprocess.TimeoutExpired:
                if not stopped and time.monotonic() < deadline:
                    continue
            _kill_tree(proc.pid)
            try:
                proc.communicate(timeout=3)
            except Exception:
                pass
            if stopped:
                break
            return 124, f"Timed out after {timeout}s", True
    if stopped:
        _end_as_signalled(stopped[0])
    return int(proc.returncode), (stderr or stdout).strip()[:240], False


# Runs as `sitecustomize` of the test command's Python processes: notes from which files code named like the mutated
# source is executed, then hands over to the real sitecustomize, if there is one.
_LOAD_WATCHER = """import os, sys

def _watch(event, args, seen=set(), os=os, name={name!r}, log={log!r}):
    if event != "exec":
        return
    try:
        path = args[0].co_filename
        if os.path.basename(path) == name and path not in seen:
            seen.add(path)
            with open(log, "a", encoding="utf-8") as fh:
                fh.write(os.path.realpath(path) + "\\n")
    except Exception:
        pass

sys.addaudithook(_watch)
_here = os.path.dirname(os.path.abspath(__file__))
sys.path[:] = [p for p in sys.path if os.path.abspath(p) != _here]
_this = sys.modules.pop("sitecustomize", None)
try:
    import sitecustomize
except ImportError:
    sys.modules["sitecustomize"] = _this
"""


def _find_loaded_copy(cmd: list[str], sandbox: pathlib.Path, source: pathlib.Path, tree: ast.Module, src_bytes: bytes,
                      timeout: float, pythonpath: list[str]) -> tuple[bool, str | None]:
    """Run the tests once on the unmutated code to learn which copy of the source they execute: (the sandbox copy was
    executed, path of another copy with the same content that was executed). The sandbox copy reports itself through an
    added statement, any other copy is noticed by `_LOAD_WATCHER`."""
    work = sandbox.parent / "loaded"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir()
    marker, log = work / "copy", work / "log"
    (work / "sitecustomize.py").write_text(_LOAD_WATCHER.format(name=source.name, log=str(log)), encoding="utf-8")
    marked = copy.deepcopy(tree)
    at = 0
    while at < len(marked.body) and (
            (isinstance(marked.body[at], ast.Expr) and isinstance(getattr(marked.body[at], "value", None), ast.Constant))
            or (isinstance(marked.body[at], ast.ImportFrom) and getattr(marked.body[at], "module", "") == "__future__")):
        at += 1  # a docstring and `from __future__` imports stay first
    marked.body[at:at] = ast.parse(f"try:\n    open({str(marker)!r}, 'a').close()\nexcept OSError:\n    pass\n").body
    source.write_bytes((ast.unparse(ast.fix_missing_locations(marked)) + "\n").encode("utf-8"))
    try:
        _run_test_cmd(cmd, sandbox, timeout, [str(work), *pythonpath])
    finally:
        source.write_bytes(src_bytes)
    if marker.exists():
        return True, None
    for line in log.read_text(encoding="utf-8").splitlines() if log.exists() else []:
        try:
            if pathlib.Path(line).read_bytes().splitlines() == src_bytes.splitlines():
                return False, line
        except OSError:
            continue
    return False, None


def _sandbox_pythonpath(root: pathlib.Path, sandbox: pathlib.Path) -> list[str]:
    """The entries of PYTHONPATH, those inside the project pointing into its sandbox copy."""
    out = []
    for entry in filter(None, os.environ.get("PYTHONPATH", "").split(os.pathsep)):
        if os.path.isabs(entry):
            try:
                entry = str(sandbox / pathlib.Path(entry).resolve().relative_to(root))
            except ValueError:
                pass
        out.append(entry)
    return out


def _import_roots(source: pathlib.Path, sandbox: pathlib.Path) -> list[str]:
    """The folders in the sandbox from which the source can be imported, outermost first: above its regular packages, and
    every folder further up (namespace packages have no `__init__.py`)."""
    d = source.parent
    while d != sandbox and (d / "__init__.py").is_file():
        d = d.parent
    roots = [d]
    while roots[0] != sandbox:
        roots.insert(0, roots[0].parent)
    return [str(r) for r in roots]


def run_mutant_smoke(
    root: pathlib.Path,
    source_rel: pathlib.Path,
    test_cmd: list[str],
    *,
    max_mutants: int = 5,
    min_killed: int = 1,
    timeout: float = 20.0,
    equivalent: dict[int, str] | None = None,
    timeouts_count_as_killed: bool = False,
    extended_operators: bool = False,
) -> dict[str, Any]:
    equivalent = equivalent or {}
    root = root.resolve()
    src_abs = (root / source_rel).resolve()  # an absolute source_rel replaces root here
    try:
        # Mutants are written to the sandbox copy of this path, so the source must sit inside --root; an absolute
        # path outside it would otherwise be written in place in the workspace.
        source_rel = src_abs.relative_to(root)
    except ValueError:
        return {"status": "ERROR", "exit_code": 4, "message": f"Source file is outside --root: {src_abs} (root {root})"}
    if not src_abs.is_file():
        return {"status": "ERROR", "exit_code": 4, "message": f"Source file not found: {src_abs}"}

    src_bytes = src_abs.read_bytes()
    try:
        src_text = src_bytes.decode("utf-8-sig")
        tree = ast.parse(src_text, filename=str(src_abs))
    except (SyntaxError, ValueError) as exc:  # UnicodeDecodeError is a ValueError
        return {"status": "ERROR", "exit_code": 4, "message": f"Cannot parse {source_rel.as_posix()}: {type(exc).__name__}: {exc}"}
    sites, filtered_dead = _collect_mutation_sites(tree, extended_operators)
    if not sites:
        return {"status": "ERROR", "exit_code": 4, "message": f"No mutable operators found in {source_rel}"}

    with tempfile.TemporaryDirectory(prefix="mutant_smoke_", ignore_cleanup_errors=True) as td:
        sandbox = pathlib.Path(td) / "work"
        shutil.copytree(root, sandbox, ignore=_copy_filter(root, src_abs))
        pythonpath = _sandbox_pythonpath(root, sandbox)

        # 1. Confirm baseline passes in isolated sandbox
        try:
            base_rc, base_msg, _ = _run_test_cmd(test_cmd, sandbox, timeout, pythonpath)
        except (OSError, ValueError) as exc:
            return {"status": "ERROR", "exit_code": 4, "message": f"Cannot start test command {test_cmd[0]!r}: {exc}"}
        if base_rc != 0:
            return {
                "status": "BASELINE_FAILED",
                "exit_code": 2,
                "baseline_rc": base_rc,
                "message": f"Baseline tests failed before mutation: {base_msg}",
            }

        sandbox_src = sandbox / source_rel
        selected = _select_distributed_sites(sites, max_mutants)
        results: list[dict[str, Any]] = []
        killed = timed_out = equiv = 0
        src_lines = src_text.splitlines()
        loaded: bool | None = None  # whether the tests execute the sandbox copy; a kill proves it
        other_copy: str | None = None
        queue = list(selected)

        while queue:
            site = queue.pop(0)
            mutated_tree = _apply_mutation(tree, site["id"], extended_operators)
            ast.fix_missing_locations(mutated_tree)
            sandbox_src.write_bytes((ast.unparse(mutated_tree) + "\n").encode("utf-8"))
            rc, _, was_timeout = _run_test_cmd(test_cmd, sandbox, timeout, pythonpath)
            if rc == 0 and not killed and loaded is None:
                # The first survivor: it says something about the tests only if they ran the mutated copy.
                look = (test_cmd, sandbox, sandbox_src, tree, src_bytes, timeout)
                loaded, other_copy = _find_loaded_copy(*look, pythonpath)
                if other_copy:
                    # An editable or regular install came first on sys.path: put the sandbox before it, start over.
                    pythonpath = [*_import_roots(sandbox_src, sandbox), *pythonpath]
                    if _run_test_cmd(test_cmd, sandbox, timeout, pythonpath)[0] == 0:
                        loaded, _ = _find_loaded_copy(*look, pythonpath)
                    if not loaded:
                        return {
                            "status": "ERROR",
                            "exit_code": 4,
                            "message": f"The tests import {other_copy} instead of the mutated copy of "
                                       f"{source_rel.as_posix()}, so no mutant was tested and nothing is known about "
                                       "the tests. Run them against the project folder (uninstall the package from "
                                       "this environment, or use one without it).",
                        }
                    queue, results = list(selected), []
                    killed = timed_out = equiv = 0
                    continue
            entry: dict[str, Any] = {**site, "test_rc": rc}
            if was_timeout:
                timed_out += 1
                entry["result"] = "TIMEOUT"
                if timeouts_count_as_killed:
                    killed += 1
            elif rc != 0:
                killed += 1
                entry["result"] = "KILLED"
            elif site["id"] in equivalent:
                equiv += 1
                entry["result"] = "EQUIVALENT"
                entry["equivalence_reason"] = equivalent[site["id"]]
            else:
                entry["result"] = "SURVIVED"
            if entry["result"] != "KILLED" and 0 < site["line"] <= len(src_lines):
                entry["source_line"] = src_lines[site["line"] - 1].strip()
            if site["id"] in equivalent and entry["result"] != "EQUIVALENT":
                entry["equivalence_annotation_unused"] = True
            results.append(entry)
            # Restore the original bytes before the next mutant (no newline translation, BOM kept)
            sandbox_src.write_bytes(src_bytes)

    tested = len(results)
    base = tested - equiv
    kill_rate = round((killed / base) * 100.0, 1) if base else 0.0
    ok = killed >= min_killed
    warnings = []
    if timed_out and not timeouts_count_as_killed:
        warnings.append(
            f"{timed_out} mutant(s) timed out and were NOT counted as killed; a slow failure report and a hang "
            "look the same. Re-run with a larger --timeout or make failures fast."
        )
    if other_copy:
        warnings.append(f"the tests import {other_copy} (an installed copy); they were run with the sandbox first on "
                        "PYTHONPATH instead")
    if loaded is False:
        warnings.append(f"the tests never executed the mutated copy of {source_rel.as_posix()}: they do not import or "
                        "run this file, or they use another copy of it")
    survivors = [r["id"] for r in results if r["result"] == "SURVIVED"]
    if survivors:
        warnings.append(
            f"survivor id(s) {survivors}: inspect source_line; add a test, or declare with --equivalent ID=REASON "
            "only if no input can tell the mutant apart."
        )
    unknown = sorted(set(equivalent) - {r["id"] for r in results})
    if unknown:
        warnings.append(f"--equivalent id(s) {unknown} were not among the tested mutants")
    return {
        "status": "PASS" if ok else "FAIL",
        "exit_code": 0 if ok else 1,
        "source": source_rel.as_posix(),
        "operators": "extended" if extended_operators else "basic",
        "mutation_sites_total": len(sites),
        # Sites inside functions are preferred; module-level sites are tested only when no function has any.
        "mutation_sites_pool": len([x for x in sites if x.get("in_func")]) or len(sites),
        "mutants_tested": tested,
        "mutants_killed": killed,
        "mutants_timed_out": timed_out,
        "timeouts_counted_as_killed": timeouts_count_as_killed,
        "mutants_declared_equivalent": equiv,
        "filtered_dead_or_equiv": filtered_dead,
        "kill_rate_pct": kill_rate,
        "kill_rate_base": base,
        "min_killed_required": min_killed,
        "warnings": warnings,
        "results": results,
    }


class _Parser(argparse.ArgumentParser):
    """argparse ends with 2 on a wrong option, which here means that the baseline tests failed: use 4 as documented."""

    json_errors = False

    def error(self, message: str) -> NoReturn:
        if self.json_errors:
            print(json.dumps({"status": "ERROR", "exit_code": 4, "message": message}), file=sys.stderr)
        else:
            self.print_usage(sys.stderr)
            print(f"{self.prog}: error: {message}", file=sys.stderr)
        raise SystemExit(4)


def build_parser() -> _Parser:
    p = _Parser(
        description=(
            "Isolated 1-Mutant sensitivity smoke checker (copies project to temp dir, never mutates workspace). "
            "Exit codes: 0=killed>=min, 1=insufficient kills (tautological tests), 2=baseline failed, 4=bad args."
        )
    )
    p.add_argument("--root", required=True, help="Project root directory to copy into isolated temp sandbox.")
    p.add_argument(
        "--source", required=True,
        help="Python source file to mutate: a path relative to --root, or an absolute path inside --root.",
    )
    p.add_argument("--test-cmd", required=True, help="Test command string to execute inside sandbox (e.g., 'python -m unittest').")
    p.add_argument("--max-mutants", type=int, default=5, help="Max mutants to test (default: 5).")
    p.add_argument("--min-killed", type=int, default=1, help="Minimum mutants that must be killed (default: 1).")
    p.add_argument("--timeout", type=float, default=20.0, help="Per-run timeout in seconds (default: 20).")
    p.add_argument(
        "--equivalent", action="append", default=[], metavar="ID=REASON",
        help="Declare a surviving mutant equivalent (repeatable). Excluded from the kill-rate base; the reason is recorded.",
    )
    p.add_argument(
        "--timeouts-count-as-killed", action="store_true",
        help="Count TIMEOUT mutants as killed (only when a hang is the expected failure mode).",
    )
    p.add_argument(
        "--extended-operators", action="store_true",
        help="Also mutate integer constants by +1 and -1 (off-by-one bounds, default arguments) and drop `not`. "
             "Roughly doubles the mutant count; use with a --max-mutants that covers every site.",
    )
    p.add_argument("--json", action="store_true", help="Emit structured JSON to stdout.")
    return p


def _parse_equivalent(items: list[str]) -> dict[int, str]:
    out: dict[int, str] = {}
    for item in items:
        mid, sep, reason = item.partition("=")
        if not sep or not mid.strip().isdigit() or not reason.strip():
            raise ValueError(f"--equivalent expects ID=REASON, got {item!r}")
        out[int(mid)] = reason.strip()
    return out


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    parser.json_errors = "--json" in (sys.argv[1:] if argv is None else argv)
    args = parser.parse_args(argv)
    root = pathlib.Path(args.root).resolve()
    if not root.is_dir():
        print(json.dumps({"status": "ERROR", "exit_code": 4, "message": f"Root not found: {root}"}) if args.json else f"[FAIL] Root not found: {root}", file=sys.stderr)
        return 4
    try:
        equivalent = _parse_equivalent(args.equivalent)
    except ValueError as exc:
        print(json.dumps({"status": "ERROR", "exit_code": 4, "message": str(exc)}) if args.json else f"[FAIL] {exc}", file=sys.stderr)
        return 4
    try:
        cmd = shlex.split(args.test_cmd, posix=(os.name != "nt"))
    except ValueError as exc:
        parser.error(f"--test-cmd {args.test_cmd!r}: {exc}")
    if not cmd:
        parser.error("--test-cmd is empty")
    if os.name == "nt":
        # On Windows posix=False preserves outer quotes around paths with spaces; strip matching pairs
        cmd = [
            tok[1:-1] if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ('"', "'") else tok
            for tok in cmd
        ]
    # Normalize `python` token to current interpreter for cross-platform reliability
    if cmd and cmd[0] in {"python", "python3"}:
        cmd[0] = sys.executable

    res = run_mutant_smoke(
        root,
        pathlib.Path(args.source),
        cmd,
        max_mutants=args.max_mutants,
        min_killed=args.min_killed,
        timeout=args.timeout,
        equivalent=equivalent,
        timeouts_count_as_killed=args.timeouts_count_as_killed,
        extended_operators=args.extended_operators,
    )
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        if res["exit_code"] == 0:
            print(
                f"[PASS] Mutant smoke ({res['source']}): killed {res['mutants_killed']}/{res['kill_rate_base']} "
                f"({res['kill_rate_pct']}%) mutants; timed out {res['mutants_timed_out']}, "
                f"declared equivalent {res['mutants_declared_equivalent']}."
            )
            for w in res.get("warnings", []):
                print(f"[WARN] {w}")
        else:
            print(f"[FAIL] Mutant smoke: {res.get('message') or res}", file=sys.stderr)
    return int(res["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
