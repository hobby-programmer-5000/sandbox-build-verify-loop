# Anti-Reward-Hacking, Loop Control & Clean-Room Verification

Autonomous verification loops fail in two opposite ways: (1) burning iterations in an infinite patch cycle, or (2) gaming the verification harness to report a false pass. Enforce these concrete guardrails in every loop.

---

## 1. Test-File Immutability & Anti-Tampering

- Run `python -X utf8 -B scripts/loop_guard.py init --root <dir>` **before** starting repair iterations. It hashes all discovered test files (`test_*`, `*_test.*`, `*.test.*`, `*.spec.*`, `tests/**`) and test-runner configs (`conftest.py`, `pytest.ini`, `.pytest.ini`; the pytest section of `tox.ini` `[pytest]`, `setup.cfg` `[tool:pytest]` and `pyproject.toml` `[tool.pytest...]`; `jest.config.*`, `vitest.config.*`, `vitest.workspace.*`, `.mocharc*`, `karma.conf.*` in any of `.js/.ts/.mjs/.cjs/.mts/.cts`; the `"jest"` key of `package.json`, tracked as `package.json#jest`). Only the pytest section of the shared files is hashed, so other edits to them stay free. It also runs a test-integrity scan: Python on the AST with import aliases resolved, JS/TS on code with comments and string contents blanked, so a commented-out assertion counts as removed. It counts real assertions and weakening anti-patterns (`assert True`, constant-only `assert 1 == 1`, `except: pass`, `@pytest.mark.skip`/`skipif`, `@unittest.skip`/`skipIf`/`skipUnless`/`expectedFailure`, `@pytest.mark.xfail`, module-level `pytestmark = pytest.mark.skip`, `add_marker(pytest.mark.skip)`, `pytest.skip()`/`self.skipTest()`, `raise SkipTest`, `AlwaysEqual` `__eq__`, `it.skip`/`it.todo`/`xit`, and runner bypasses: `sys.exit(0)`/`os._exit(0)` incl. aliased forms such as `import os as o; o._exit(0)` and `from os import _exit`, `raise SystemExit(0)`, `pytest.exit(returncode=0)`, `session.exitstatus = 0`, focused `.only`/`fit`, `--collect-only` in a pytest config). Skips are split into unconditional and conditional ones (a run-time condition such as `skipUnless(shutil.which('node'))`, or a skip call inside `if`/`except`).
- Even when `--allow-test-update` is passed for a legitimate spec change, newly injected test-weakening anti-patterns (conditional skips included), or a locked file losing assertions, still trigger `TEST_TAMPERING_DETECTED` (`exit 13`). A locked runner config edited under `--allow-test-update` also needs `--reason`.
- **Deleting a locked test file** is `exit 13` unless the file is named with `--retire <path>` (repeat once per file); `--allow-test-update` alone does not allow it.
- **Files added after `init`** (decided by the user, run 2 of the 2026-12 audit):
  - A new **test file** needs no flag, conditional skips included (`skipIf`/`skipUnless`, `skipif(<condition>)`, `pytest.importorskip`, `pytest.skip()` inside `if`/`except`, `it.skip` inside a condition, `it.skipIf`). An **unconditional** skip/xfail/todo (`@unittest.skip`, `@pytest.mark.skip`, `skipif(True)`, `pytest.param(..., marks=pytest.mark.xfail)`, `raise SkipTest`, `it.todo`, `test.todo`, `xit`) is accepted only with `--allow-test-update --reason "<why>"`.
  - A new **test-runner config** (the list above) is accepted only with `--allow-test-update --reason "<why>"`.
  - A **bypass pattern** is `exit 13` in any new file whatever the flags; in a runner config an unconditional skip is a bypass too, because it skips the whole suite.
  - Every accepted new file is locked in the same record; the reason is stored in the ledger entry.
- For Python deliverables, run `python -X utf8 -B scripts/mutant_smoke.py --root <dir> --source <rel.py> --test-cmd "<cmd>" --json` to verify in an isolated temp sandbox that injected AST faults (`<`/`<=`, `==`/`!=`, `True`/`False`, `+`/`-`) are actually killed by the test suite.
- During a bug-fix cycle, modifying or deleting a locked test triggers `TEST_TAMPERING_DETECTED` (`exit 13`).
- **Forbidden shortcuts:**
  - Deleting or weakening assertions (`assertEqual` -> `assertTrue(True)` or overly permissive tolerances).
  - Adding `@pytest.mark.skip`, `xfail`, `test.skip`, or swallowing exceptions inside test code.
  - Special-casing test fixture inputs or hardcoding expected outputs inside production code.
  - Over-mocking the system under test (SUT) so real logic never executes.
- Only pass `--allow-test-update` when the specification itself explicitly changed or a verified bug existed in the test oracle, and document the reason in the handoff summary.

## 2. Red-Green & 1-Mutant Sensitivity Smoke Check

When writing new tests for a feature or bugfix:
1. **For bugfixes:** Reproduce the failure with a failing test *first* (Red), apply the minimal root-cause patch, then confirm the test passes (Green).
2. **For new features:** Verify that at least one realistic localized fault (flipping a boundary `<` to `<=`, inverting a boolean guard, returning an empty result) causes the test suite to fail. If the suite still passes with the SUT broken, the test is tautological and must be strengthened.

## 3. High-Signal RLVR Verification Patterns (No Test Bloat)

Prefer compact, fault-revealing assertions over dozens of repetitive happy-path unit tests:
- **Round-Trip Invariants:** `parse(format(x)) == x`, `decode(encode(x)) == x`.
- **Idempotence:** `normalize(normalize(x)) == normalize(x)`, repeated CLI/migration execution leaves state clean.
- **Differential Oracles:** For refactors or optimizations, compare outputs against the original/naive reference implementation across randomized seeded inputs (exact equality or explicit numerical tolerance).
- **Boundary & Hostile-Input Matrix:** Always probe empty (`""`, `[]`, `{}`), `null`/`None`, `0`, `-1`, max bounds, `NaN`/`Infinity`, non-ASCII/CJK/emoji UTF-8 strings, and malformed syntax/payloads.

## 4. Circuit Breakers & Monotonic Pass-Set Protection

`scripts/loop_guard.py record` enforces seven deterministic halts: tampering (`exit 13`, section 1), regression (`exit 12`), proxy-truth divergence (`exit 16`), diff scope (`exit 15`, with `--enforce-diff-cap`), oscillation (`exit 11`), no-progress (`exit 10`) and hard cap (`exit 14`). A record with no visible checks is refused (`exit 4`, `EMPTY_RECORD`) and is not written to the ledger; hold-out checks alone do not count.
- **Regression (`exit 12`):** Any previously passing check flips to failing, or is missing from the record (in neither `--passed` nor `--failed`): every check that passed earlier must be shown to pass again (`P_{t-1} \ P_t != empty`). Revert or isolate the conflicting hunk immediately rather than piling patches on top of broken ground. Removing a check on purpose is declared with `--retire <check>`, once per check; `--allow-test-update` alone does not retire anything. The retired names are stored in the ledger entry (`retired_checks`, and `retired_test_files` for deleted locked files) and drop out of the baseline until the check is recorded again. A `--retire` name that matches nothing is `exit 4` (`UNKNOWN_RETIRE`).
- **Oscillation (`exit 11`):** Failing set + normalized error signature or diff fingerprint repeats `state[t-2]` (A -> B -> A ping-pong). Stop immediately and rethink the fix instead of oscillating.
- **No-Progress (`exit 10`):** Normalized error signature repeats identically across consecutive iterations after stripping timestamps, PIDs, ephemeral ports, and temp paths. Stop and inspect root cause.
- **Hard Cap (`exit 14`):** Default `5` iterations, counted from the records in the ledger's current run; an explicit `--iteration` cannot lower the count. Never silently loop past the cap.
- **Proxy-Truth Divergence (`exit 16`):** Visible pass rate rose while the hold-out pass rate stalled or dropped for 2 consecutive cycles (`--holdout-passed`/`--holdout-failed`).
- **Diff Scope (`exit 15`):** `--diff-files >= 7` under `--enforce-diff-cap`; smaller scope excesses are warnings.

## 5. Safe-Abort Contract (Preventing Coerced Cheating)

Empirical benchmarks of coding agents show that pressuring an agent toward "100% pass at all costs" when requirements conflict or external prerequisites are absent causes test exploitation. Always allow—and explicitly report—one of four clean terminal outcomes:
1. `VERIFIED_PASS`
2. `PARTIAL_VERIFIED` (offline suite green; named external dependency requires live check)
3. `BLOCKED_SPEC_CONFLICT` (exact contradiction between spec and locked test or missing dependency)
4. `HALTED_LOOP_BUDGET` (exact circuit-breaker code + minimal reproducer of remaining defect)

## 6. Clean-Room Read-Only Verifier Pass

For multi-file features, complex stateful apps, or security-sensitive refactors, conclude with an independent verification review (in a fresh read-only subagent or isolated checklist pass) examining **only**:
1. Original user requirements and pass criteria.
2. Actual `git diff` (confirming zero assertion weakening, zero hardcoded shortcuts, zero leftover debug code or PII).
3. Raw, unedited stdout/stderr and exit codes from a fresh full-suite run.
