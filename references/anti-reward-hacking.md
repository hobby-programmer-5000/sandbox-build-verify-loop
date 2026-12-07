# Anti-Reward-Hacking, Loop Control & Clean-Room Verification

Autonomous verification loops fail in two opposite ways: (1) burning iterations in an infinite patch cycle, or (2) gaming the verification harness to report a false pass. Enforce these concrete guardrails in every loop.

---

## 1. Test-File Immutability & Anti-Tampering

- Run `python -X utf8 -B scripts/loop_guard.py init --root <dir>` **before** starting repair iterations. It hashes all discovered test files (`test_*`, `*_test.*`, `*.test.*`, `*.spec.*`, `tests/**`) and runs an AST test-integrity scan counting real assertions and weakening anti-patterns (`assert True`, constant-only `assert 1 == 1`, `except: pass`, `@pytest.mark.skip`, `@unittest.skip`, `@pytest.mark.xfail`).
- Even when `--allow-test-update` is passed for a legitimate spec change, newly injected test-weakening anti-patterns still trigger `TEST_TAMPERING_DETECTED` (`exit 13`).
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

`scripts/loop_guard.py record` enforces four deterministic halts:
- **Regression (`exit 12`):** Any previously passing check flips to failing (`P_{t-1} \ P_t != empty`). Revert or isolate the conflicting hunk immediately rather than piling patches on top of broken ground.
- **Oscillation (`exit 11`):** Failing set + normalized error signature or diff fingerprint repeats `state[t-2]` (A -> B -> A ping-pong). Stop immediately and rethink the fix instead of oscillating.
- **No-Progress (`exit 10`):** Normalized error signature repeats identically across consecutive iterations after stripping timestamps, PIDs, ephemeral ports, and temp paths. Stop and inspect root cause.
- **Hard Cap (`exit 14`):** Default `5` iterations. Never silently loop past the cap.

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
