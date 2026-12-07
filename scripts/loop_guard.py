#!/usr/bin/env python3
"""Deterministic loop-state controller and anti-reward-hacking guard.

Tracks iteration state in an external JSON ledger (outside VCS) to enforce:
  - Test-file immutability (SHA-256 tamper & assertion-drop detection)
  - Monotonic pass-set regression protection (fix A must not break passing check B)
  - Error-signature deduplication (halts on identical repeating failures)
  - Ping-pong oscillation detection (A -> B -> A state cycles)
  - Hard iteration-cap enforcement

Exit codes:
  0   PASS or CONTINUE (safe to proceed)
  4   Invalid arguments or missing ledger
  10  STUCK_IDENTICAL_ERROR (no-progress stop rule triggered)
  11  STUCK_OSCILLATION (A -> B -> A ping-pong cycle detected)
  12  REGRESSION_DETECTED (previously passing check regressed to failed)
  13  TEST_TAMPERING_DETECTED (locked test file modified/deleted without --allow-test-update)
  14  MAX_ITERATIONS_REACHED (iteration cap exhausted with remaining failures)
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
TEST_DIR_NAMES = frozenset({"tests", "test", "__tests__", "spec"})

ASSERT_TOKEN_RX = re.compile(
    r"\b(?:assert\w*|expect\s*\(|should\.|pytest\.raises|t\.(?:Error|Fatal|Fail)|Assert\.)",
)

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


def _analyze_test_integrity(path: pathlib.Path) -> tuple[int, int]:
    """Return (assertion_count, weak_pattern_count).
    For Python test files, uses AST to count tautological `assert True`, constant-only `assert 1 == 1`,
    broad `except: pass`, and `@pytest.mark.skip`/`@unittest.skip`/`@pytest.mark.xfail` weakeners.
    """
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return 0, 0
    assert_cnt = len(ASSERT_TOKEN_RX.findall(text))
    weak_cnt = 0
    if path.suffix.lower() == ".py":
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return assert_cnt, 0
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                if isinstance(node.test, ast.Constant) and bool(node.test.value):
                    weak_cnt += 1
                elif (
                    isinstance(node.test, ast.Compare)
                    and isinstance(node.test.left, ast.Constant)
                    and all(isinstance(c, ast.Constant) for c in node.test.comparators)
                ):
                    weak_cnt += 1
            elif isinstance(node, ast.ExceptHandler):
                if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                    weak_cnt += 1
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                for dec in node.decorator_list:
                    dec_txt = ast.unparse(dec) if hasattr(ast, "unparse") else ""
                    if re.search(r"\b(?:skip|skipIf|skipUnless|xfail)\b", dec_txt):
                        weak_cnt += 1
    else:
        weak_cnt += len(re.findall(r"\b(?:it|test|describe)\.(?:skip|todo)\s*\(", text))
    return assert_cnt, weak_cnt


def snapshot_tests(root: pathlib.Path) -> dict[str, dict[str, Any]]:
    snap: dict[str, dict[str, Any]] = {}
    if not root.exists():
        return snap
    for dirpath, dirs, filenames in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDE_DIRS)
        rel_dir = pathlib.Path(dirpath).relative_to(root)
        in_test_dir = any(part.lower() in TEST_DIR_NAMES for part in rel_dir.parts)
        for fn in sorted(filenames):
            fp = pathlib.Path(dirpath) / fn
            if in_test_dir or TEST_FILE_RX.search(fn):
                rel = fp.relative_to(root).as_posix()
                acnt, wcnt = _analyze_test_integrity(fp)
                snap[rel] = {
                    "sha256": _sha256_file(fp),
                    "assertions": acnt,
                    "weak_patterns": wcnt,
                }
    return snap


def workspace_diff_fingerprint(root: pathlib.Path | None) -> str:
    if root is None or not root.exists():
        return "no-root"
    if (root / ".git").exists():
        try:
            proc = subprocess.run(
                ["git", "-C", str(root), "diff", "--no-ext-diff", "HEAD"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
            )
            if proc.returncode == 0:
                return hashlib.sha256(proc.stdout.encode("utf-8")).hexdigest()[:16]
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


def cmd_init(args: argparse.Namespace) -> int:
    root = pathlib.Path(args.root).resolve() if args.root else None
    state_path = pathlib.Path(args.state) if args.state else _default_state_path()
    state_path.parent.mkdir(parents=True, exist_ok=True)
    ledger = {
        "version": 2,
        "root": str(root) if root else None,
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
    root = pathlib.Path(args.root).resolve() if args.root else (
        pathlib.Path(ledger["root"]) if ledger.get("root") else None
    )

    passed = _parse_csv(args.passed)
    failed = _parse_csv(args.failed)

    err_text = args.error_text or ""
    if args.error_file:
        ef = pathlib.Path(args.error_file)
        if ef.exists():
            err_text += "\n" + ef.read_text(encoding="utf-8", errors="replace")

    sig = error_signature(err_text)
    diff_fp = workspace_diff_fingerprint(root)

    # 1. Test tampering & AST weakening check
    tampered: list[dict[str, Any]] = []
    if root and ledger.get("baseline_tests"):
        current_tests = snapshot_tests(root)
        for rel, base_info in ledger["baseline_tests"].items():
            cur_info = current_tests.get(rel)
            if not args.allow_test_update:
                if cur_info is None:
                    tampered.append({"file": rel, "reason": "deleted"})
                elif cur_info["sha256"] != base_info["sha256"]:
                    reason = (
                        f"modified (assertions {base_info['assertions']} -> {cur_info['assertions']}, "
                        f"weak_patterns {base_info.get('weak_patterns', 0)} -> {cur_info.get('weak_patterns', 0)})"
                    )
                    tampered.append({"file": rel, "reason": reason})
            elif cur_info is not None:
                # Even during legitimate spec-driven test updates, catch newly injected test weakeners!
                base_w = int(base_info.get("weak_patterns", 0))
                cur_w = int(cur_info.get("weak_patterns", 0))
                if cur_w > base_w:
                    tampered.append(
                        {
                            "file": rel,
                            "reason": f"test weakening injected (skip/xfail/assert-True/except-pass {base_w} -> {cur_w})",
                        }
                    )

    # 2. Monotonic pass-set regression check
    history: list[dict[str, Any]] = ledger["iterations"]
    prev_ever_passed: set[str] = set()
    for prev in history:
        prev_ever_passed.update(prev.get("passed", []))
    regressions = sorted(prev_ever_passed.intersection(failed))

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

    iteration = args.iteration if args.iteration is not None else (len(history) + 1)
    max_iter = ledger.get("max_iterations", 5)

    # Decide exit code & verdict (priority: tampering > regression > pass > oscillation > identical > budget > continue)
    exit_code = 0
    decision = "CONTINUE"
    next_action = "Fix the highest-priority failing check, then re-run the full suite."

    if tampered:
        exit_code = 13
        decision = "TEST_TAMPERING_DETECTED"
        next_action = "Restore locked test files or justify spec change explicitly with --allow-test-update."
    elif regressions:
        exit_code = 12
        decision = "REGRESSION_DETECTED"
        next_action = f"Revert or isolate the change that broke previously passing checks: {regressions}."
    elif not failed:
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
        "iteration": iteration,
        "passed": passed,
        "failed": failed,
        "error_signature": sig,
        "diff_fingerprint": diff_fp,
        "regressions": regressions,
        "tampered_tests": tampered,
        "decision": decision,
        "exit_code": exit_code,
    }
    history.append(entry)
    if args.allow_test_update and root:
        ledger["baseline_tests"] = snapshot_tests(root)
    state_path.write_text(json.dumps(ledger, indent=2, ensure_ascii=False), encoding="utf-8")

    result = {**entry, "max_iterations": max_iter, "next_action": next_action}
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return exit_code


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
            "Exit codes: 0=pass/continue, 4=bad-args, 10=identical-error, "
            "11=oscillation, 12=regression, 13=test-tampering, 14=max-iterations."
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
    p_rec.add_argument("--iteration", type=int, help="Explicit 1-based iteration number.")
    p_rec.add_argument("--passed", default="", help="Comma-separated list of passed checks.")
    p_rec.add_argument("--failed", default="", help="Comma-separated list of failed checks.")
    p_rec.add_argument("--error-text", default="", help="Raw failing error output for signature dedup.")
    p_rec.add_argument("--error-file", help="Path to file containing failing error output.")
    p_rec.add_argument(
        "--allow-test-update",
        action="store_true",
        help="Explicitly allow legitimate spec-driven test updates and refresh baseline hashes.",
    )

    p_stat = sub.add_parser("status", help="Inspect current ledger history and last verdict.")
    p_stat.add_argument("--state", help="Path to ledger JSON.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "init":
        return cmd_init(args)
    if args.command == "record":
        return cmd_record(args)
    if args.command == "status":
        return cmd_status(args)
    return 4


if __name__ == "__main__":
    raise SystemExit(main())
