#!/usr/bin/env python3
"""Isolated 1-Mutant sensitivity smoke verifier for sandbox-build-verify-loop.

Copies the target project into a temporary sandbox directory (never mutating workspace files in place),
confirms the baseline test suite passes, injects localized Python AST mutations one at a time
(boundary operators `<`/`<=`, `>`/`>=`, `==`/`!=`, `True`/`False`, `+`/`-`), and verifies that
the test suite actually FAILS (kills the mutant) rather than passing tautologically.

Zero external dependencies (Python 3.10+ stdlib).

Exit codes:
  0  Killed >= --min-killed mutant(s) (test suite is fault-sensitive)
  1  Killed < --min-killed mutants (tautological or over-mocked test suite detected)
  2  Baseline test command failed before any mutation
  4  Invalid arguments, missing path, or no mutable operators found
"""
from __future__ import annotations

import argparse
import ast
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
from typing import Any

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

IGNORE_DIRS = shutil.ignore_patterns(
    ".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", ".vite"
)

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


def _collect_mutation_sites(tree: ast.AST) -> tuple[list[dict[str, Any]], int]:
    """Collect AST mutation sites, filtering dead/equivalent guards (__main__, TYPE_CHECKING, CLI default bools)."""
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
        elif isinstance(node, ast.BinOp) and type(node.op) in BINOP_SWAPS:
            sites.append({"id": idx, "kind": "binop", "line": lno, "in_func": in_func, "from": type(node.op).__name__, "to": BINOP_SWAPS[type(node.op)].__name__})
            idx += 1

        next_in_func = in_func or isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        for child in ast.iter_child_nodes(node):
            visit(child, next_in_func)

    visit(tree, False)
    return sites, filtered


def _apply_mutation(tree: ast.AST, target_id: int) -> ast.AST:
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


def _kill_tree(pid: int) -> None:
    if os.name == "nt":
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(pid)], capture_output=True, check=False)
    else:
        try:
            os.killpg(os.getpgid(pid), signal.SIGKILL)
        except OSError:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass


def _run_test_cmd(cmd: list[str], cwd: pathlib.Path, timeout: float) -> tuple[int, str]:
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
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
    proc = subprocess.Popen(cmd, **kwargs)
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
        return int(proc.returncode), (stderr or stdout).strip()[:240]
    except subprocess.TimeoutExpired:
        _kill_tree(proc.pid)
        try:
            proc.communicate(timeout=3)
        except Exception:
            pass
        return 124, f"Timed out after {timeout}s"


def run_mutant_smoke(
    root: pathlib.Path,
    source_rel: pathlib.Path,
    test_cmd: list[str],
    *,
    max_mutants: int = 5,
    min_killed: int = 1,
    timeout: float = 20.0,
) -> dict[str, Any]:
    src_abs = (root / source_rel).resolve()
    if not src_abs.exists():
        return {"status": "ERROR", "exit_code": 4, "message": f"Source file not found: {src_abs}"}

    src_text = src_abs.read_text(encoding="utf-8")
    tree = ast.parse(src_text, filename=str(src_abs))
    sites, filtered_dead = _collect_mutation_sites(tree)
    if not sites:
        return {"status": "ERROR", "exit_code": 4, "message": f"No mutable operators found in {source_rel}"}

    with tempfile.TemporaryDirectory(prefix="mutant_smoke_", ignore_cleanup_errors=True) as td:
        sandbox = pathlib.Path(td) / "work"
        shutil.copytree(root, sandbox, ignore=IGNORE_DIRS)

        # 1. Confirm baseline passes in isolated sandbox
        base_rc, base_msg = _run_test_cmd(test_cmd, sandbox, timeout)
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
        killed = 0

        for site in selected:
            mutated_tree = _apply_mutation(tree, site["id"])
            ast.fix_missing_locations(mutated_tree)
            sandbox_src.write_text(ast.unparse(mutated_tree) + "\n", encoding="utf-8")
            rc, _ = _run_test_cmd(test_cmd, sandbox, timeout)
            status = "KILLED" if rc != 0 else "SURVIVED"
            if status == "KILLED":
                killed += 1
            results.append({**site, "result": status, "test_rc": rc})
            # Restore original source before next mutant
            sandbox_src.write_text(src_text, encoding="utf-8")

    tested = len(results)
    kill_rate = round((killed / tested) * 100.0, 1) if tested else 0.0
    ok = killed >= min_killed
    return {
        "status": "PASS" if ok else "FAIL",
        "exit_code": 0 if ok else 1,
        "source": source_rel.as_posix(),
        "mutants_tested": tested,
        "mutants_killed": killed,
        "filtered_dead_or_equiv": filtered_dead,
        "kill_rate_pct": kill_rate,
        "min_killed_required": min_killed,
        "results": results,
    }


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=(
            "Isolated 1-Mutant sensitivity smoke checker (copies project to temp dir, never mutates workspace). "
            "Exit codes: 0=killed>=min, 1=insufficient kills (tautological tests), 2=baseline failed, 4=bad args."
        )
    )
    p.add_argument("--root", required=True, help="Project root directory to copy into isolated temp sandbox.")
    p.add_argument("--source", required=True, help="Relative path (from --root) of Python source file to mutate.")
    p.add_argument("--test-cmd", required=True, help="Test command string to execute inside sandbox (e.g., 'python -m unittest').")
    p.add_argument("--max-mutants", type=int, default=5, help="Max mutants to test (default: 5).")
    p.add_argument("--min-killed", type=int, default=1, help="Minimum mutants that must be killed (default: 1).")
    p.add_argument("--timeout", type=float, default=20.0, help="Per-run timeout in seconds (default: 20).")
    p.add_argument("--json", action="store_true", help="Emit structured JSON to stdout.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    root = pathlib.Path(args.root).resolve()
    if not root.is_dir():
        print(json.dumps({"status": "ERROR", "exit_code": 4, "message": f"Root not found: {root}"}) if args.json else f"[FAIL] Root not found: {root}", file=sys.stderr)
        return 4
    cmd = shlex.split(args.test_cmd, posix=(os.name != "nt"))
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
    )
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        if res["exit_code"] == 0:
            print(
                f"[PASS] Mutant smoke ({res['source']}): killed {res['mutants_killed']}/{res['mutants_tested']} "
                f"({res['kill_rate_pct']}%) mutants."
            )
        else:
            print(f"[FAIL] Mutant smoke: {res.get('message') or res}", file=sys.stderr)
    return int(res["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
