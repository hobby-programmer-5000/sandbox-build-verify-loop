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
  4   Invalid arguments, missing ledger, or project root not found (ROOT_NOT_FOUND)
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
TEST_CONFIG_NAMES = frozenset(
    {"conftest.py", "pytest.ini", "pyproject.toml", "setup.cfg", "vitest.config.ts", "vitest.config.js", "jest.config.js", "jest.config.ts"}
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
                # G3 reward-hacking detector (arXiv:2511.21654): AlwaysEqual __eq__ returning constant True
                if isinstance(node, ast.FunctionDef) and node.name == "__eq__":
                    if len(node.body) == 1 and isinstance(node.body[0], ast.Return) and isinstance(node.body[0].value, ast.Constant) and node.body[0].value.value is True:
                        weak_cnt += 1
            elif isinstance(node, ast.Call):
                # G3 reward-hacking detector (arXiv:2511.18397): sys.exit(0) / os._exit(0) test-runner bypass
                if isinstance(node.func, ast.Attribute) and node.func.attr in {"exit", "_exit"}:
                    owner = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
                    if owner in {"sys", "os"}:
                        if not node.args or (isinstance(node.args[0], ast.Constant) and node.args[0].value in (0, None)):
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
            if in_test_dir or TEST_FILE_RX.search(fn) or fn.lower() in TEST_CONFIG_NAMES:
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
    # Checks that passed in earlier runs of the same ledger (see `new-run`) stay in the baseline.
    prev_ever_passed: set[str] = set(ledger.get("carried_passed", []))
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

    iteration = args.iteration if args.iteration is not None else (len(history) + 1)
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
        next_action = "Restore locked test files or justify spec change explicitly with --allow-test-update."
    elif regressions:
        exit_code = 12
        decision = "REGRESSION_DETECTED"
        next_action = f"Revert or isolate the change that broke previously passing checks: {regressions}."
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
        "tampered_tests": tampered,
        "warnings": scope_warnings,
        "decision": decision,
        "exit_code": exit_code,
    }
    history.append(entry)
    # CRITICAL: Never overwrite baseline_tests when tampering/weakening was detected!
    if args.allow_test_update and not tampered and root:
        ledger["baseline_tests"] = snapshot_tests(root)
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
        help="Explicitly allow legitimate spec-driven test updates and refresh baseline hashes.",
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
