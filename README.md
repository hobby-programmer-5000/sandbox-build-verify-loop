# sandbox-build-verify-loop

> **Domain-agnostic, model-agnostic AI agent skill (v2.2.0) for autonomous software building, RLAIF/RLVR self-critique, multi-stack static/AST-security gating, anti-regression & 1-mutant loop control (G1/G2/G3/G5/G9 literature guards), and cross-platform offline sandbox E2E verification.**

`sandbox-build-verify-loop` turns multi-turn manual debugging into a disciplined, bounded execution loop. Built on the [Agent Skills open specification](https://agentskills.io/specification) with progressive disclosure (`SKILL.md` + on-demand `references/` + zero-dependency Python 3.10+ `scripts/`), it runs **100% standalone** with zero lock-in to any model or plugin.

## What's New in v2.2.0

- **2023–2026 Literature Frontiers (`references/literature_frontiers_2026.md`):** Verbatim-verified synthesis of 60 `cs.SE`/`cs.CL`/`cs.CR` arXiv papers establishing 12 guardrails (`G1–G12`) covering APR convergence, a diff-scope cap heuristic (`>=3` files / `>100` LOC / `>=7` hard halt, derived from the scope of reference fixes, not of agents' own diffs), reward hacking, equivalent-mutant filtering, and static-vs-dynamic security verification.
- **Anti-Reward-Hacking & Divergence Loop Controller (`scripts/loop_guard.py`):** Fixes baseline-poisoning bug when tampering is detected under `--allow-test-update`; locks root test runner configs (`conftest.py`, `pytest.ini`, `pyproject.toml`); detects AST `AlwaysEqual` and `sys.exit(0)` bypasses (`G3`); adds `behavioral_signature` tracking (`G1`), `--diff-files`/`--diff-loc`/`--enforce-diff-cap` (`exit 15`, `G2`), and `--holdout-passed`/`--holdout-failed` `PROXY_TRUTH_DIVERGENCE` (`exit 16`, `G9`).
- **Equivalent-Filtered Mutant Smoke & Faster Multi-Stack Gates (`scripts/mutant_smoke.py`, `scripts/run_static_gates.py`, `scripts/sandbox_harness_probe.py`):** Filters `__main__`/`TYPE_CHECKING`/CLI `default=` dead/equivalent mutants and spreads mutations across function bodies (`G5`); fixes Windows `shlex.split` quote handling and Rust lifetime (`'a`) delimiter false positives; expands AST sinks (`os.system`, `os.popen`, `marshal.loads`, aliased `from subprocess import run`); caches `shutil.which` for ~`1.59x` faster static scans.

## Highlights from v2.1.0

- **AST Dangerous-Sink, High-Entropy Secret & Project Build Checks (`scripts/run_static_gates.py`):** Detects Python `eval`/`exec`/`pickle.loads`/`shell=True`/unsafe `yaml.load` via AST, flags high-entropy credential assignments (`--strict-security`), and adds `--project-check` to auto-run `tsc --noEmit`, `cargo check`, `go vet`, and `dotnet build --no-restore` when manifests exist.
- **AST Test-Weakening Guard (`scripts/loop_guard.py`):** Catches newly injected `assert True`, constant-only assertions, `except: pass`, and `@skip`/`@xfail` weakeners even when `--allow-test-update` is enabled.
- **Isolated 1-Mutant Sensitivity Smoke Checker (`scripts/mutant_smoke.py`):** Copies the project into an isolated temp sandbox (never touching workspace files), injects localized Python AST mutations (`<`/`<=`, `>`/`>=`, `==`/`!=`, `True`/`False`, `+`/`-`), and exits `1` if the test suite fails to kill at least one fault.

## Highlights from v2.0.0

- **Multi-Stack & Inline-HTML Static Gate (`scripts/run_static_gates.py`):**
  - Covers Python (in-memory `compile()` with **zero `__pycache__` pollution**), JS/ESM (`node --check`), **inline `<script>` (classic/module/JSON/importmap), `<style>`, and duplicate DOM IDs in `.html` files**, JSON, TOML, XML/SVG/`.csproj`, YAML, CSS, SQL, Dockerfile, Shell (`sh -n`), PowerShell parser, and delimiter checks for TS/Go/Rust/C/C++/C#/Java/Kotlin, plus optional `--external` auto-detection (`ruff`, `gofmt`, `clang/gcc`, `hadolint`).
  - Built-in security & hygiene scanning: high-confidence secrets, Trojan Source bidirectional Unicode controls, unresolved git merge conflict markers, UTF-8 BOM, and CRLF shebang detection.
  - Structured `--json` output and distinct exit codes (`0`=pass, `1`=syntax, `2`=structural, `3`=security, `4`=bad args, missing target, or no checkable file (`NO_FILES_CHECKED`: an empty directory, binary files only, or everything excluded), `5`=timeout/env).
  - Keeps `scripts/check_syntax_gates.py` as a 100% backward-compatible wrapper.
- **Deterministic Loop Controller & Anti-Reward-Hacking Guard (`scripts/loop_guard.py`):**
  - Locks baseline test file SHA-256 hashes and assertion counts (`exit 13` on test tampering).
  - Tracks test-runner configs (pytest, jest, vitest, mocha, karma, playwright, cypress, `vite.config.*` in a Vitest project, `package.json#jest` and `package.json#scripts.test`) and Cypress `.cy.*` specs; refuses runner bypasses in new files also through `getattr`/`__import__`/`importlib`/`sys.modules`/`exec`-literal routes, exit references, always-true test scripts (`|| true`, `exit 0`) and project-local helper modules (followed to depth 2). Dynamic code (`dynamic_code`) needs `--allow-test-update --reason`; a narrow per-parameter xfail (`raises=` + `strict=True`, `narrow_xfails`) does not. A refused record locks no new file (`deferred_test_files`); old-format entries are upgraded (`migrated_entries`) and `new-run` adopts newly tracked kinds in older ledgers. Computed names and strings, data-dependent `exec`, `ctypes`/`pickle`/C extensions, `sys.path` tricks, entry-point plugins and helpers past depth 2 are not caught.
  - Since the 2026-12 clean-room review: exit statuses folded to zero (`-0`, `False * 1`, `256`), positional `pytest.exit('r', 0)`, overwritten unittest/pytest results (`TestResult.wasSuccessful`, also through `setattr`/`vars`), assertions that cannot fail (`assertTrue(True)`, `assert x or True`: weakening in a locked file, flag and reason in a new one), skips with an always-true condition the file decides, test scripts ending in an always-succeeding command (`; true`, `| cat`, `echo`, a trailing `&`), `.npmrc` script settings (`.npmrc#scripts`), helpers reached through `runpy`/`spec_from_file_location` and in runner hooks, and tests under `build/`/`dist/`/`target/` inside test dirs or pytest `testpaths` are all caught; `new-run` no longer adopts files with a bypass.
  - Known limits (documented, not closed): helpers over 1 MiB are not scanned (they need `--allow-test-update --reason`), computed `runpy` paths and computed imports in helpers, `mock.patch` of `TestResult` methods and custom runners, an always-true condition built from names outside the file, JS `process.exit` in specs, `| tee`, `.yarnrc` and the user's `~/.npmrc`. AC-L2-7's adoption applies to a ledger made by the previous version. Details: `SKILL.md` ("What the exit scan cannot catch") and `references/anti-reward-hacking.md`.
  - Enforces monotonic pass-set protection (`exit 12` when a fix regresses a previously passing check, or a check that passed earlier is missing from a record and was not retired with `--retire`).
  - Normalizes volatile tokens (timestamps, PIDs, ephemeral ports, hex pointers) to detect identical repeating errors (`exit 10`), `A -> B -> A` ping-pong oscillation (`exit 11`), and hard iteration-cap exhaustion (`exit 14`).
  - Adds an explicit 4-state Terminal Status Contract (`VERIFIED_PASS`, `PARTIAL_VERIFIED`, `BLOCKED_SPEC_CONFLICT`, `HALTED_LOOP_BUDGET`) to prevent coerced test-cheating.
- **Cross-Platform Sandbox Probe (`scripts/sandbox_harness_probe.py`):**
  - Ephemeral IPv4 `127.0.0.1:0` port allocation (eliminates `localhost` IPv6 `::1` mismatches), proxy-bypassing loopback HTTP polling (`NO_PROXY`), offline-isolated headless Chromium flags, PEP 540 UTF-8 mode, and full process-tree cleanup on timeout (`taskkill /T /F` on Windows, `os.killpg` on POSIX).
- **Progressive Disclosure Reference Packs (`references/`):**
  - Stack verification profiles, anti-reward-hacking & clean-room verification checklists, and Windows/Linux/macOS sandbox guidance loaded only when relevant.

## Installation (Agent Skills Open Standard)

Clone or copy this folder into any [Agent Skills](https://agentskills.io/specification)-compatible workspace or global skills directory (such as `.agents/skills/sandbox-build-verify-loop/` for project-level use, or your agent's global skills/plugins directory):

```bash
git clone https://github.com/hobby-programmer-5000/sandbox-build-verify-loop.git .agents/skills/sandbox-build-verify-loop
```

All bundled gate, loop-guard, mutant-smoke, and sandbox-probe scripts run on **Python 3.10+ standard library only** (`pip install` is not required). Optional ecosystem tools (`node`, `tsc`, `ruff`, `go`, `cargo`, `dotnet`, `clang`/`gcc`, `hadolint`) are auto-detected when installed.

## Quick Verification

```bash
# Run multi-stack static, inline-HTML, and security gates
python -X utf8 -B scripts/run_static_gates.py --json .

# Run the bundled self-test suite
python -X utf8 -B -m unittest discover -s tests -v
```

## Repository Structure

```text
sandbox-build-verify-loop/
├── SKILL.md                           # Core agent skill specification (v2.2.0)
├── scripts/
│   ├── run_static_gates.py            # Multi-stack syntax, inline-HTML, AST-security & --project-check gate
│   ├── check_syntax_gates.py          # Backward-compatible CLI/import wrapper
│   ├── loop_guard.py                  # Ledger, SHA-256/AST anti-tamper (G1/G2/G3/G9), regression & oscillation guard
│   ├── mutant_smoke.py                # Isolated temp-sandbox equivalent-filtered 1-mutant verifier (G5)
│   └── sandbox_harness_probe.py       # IPv4 port, offline browser flags & tree-kill runner
├── references/
│   ├── stack-gates.md                 # Per-stack verification profiles
│   ├── anti-reward-hacking.md         # Test immutability, 1-mutant & clean-room verifier guide
│   ├── cross-platform-sandbox.md      # Windows PowerShell, UTF-8, loopback & headless browser guide
│   └── literature_frontiers_2026.md   # Verbatim-verified 2023-2026 arXiv cross-analysis (60 cs.SE/CL/CR papers)
├── tests/
│   ├── test_gates.py                  # Unit & integration test suite for all bundled scripts
│   ├── test_audit_2026_12.py          # Regression tests for the 2026-12 audit fixes (AC-sbx-B1 ... B19)
│   ├── test_cleanroom_2026_12.py      # Regression tests for the clean-room review findings (RV-sbx-F1 ... F15)
│   ├── test_limits_2026_12.py         # Acceptance tests for the 2026-12 limits run (AC-L1 ... AC-L3, AC-G)
│   └── test_cleanroom_limits_r1.py    # Regression tests for the limits clean-room review (cr1 A1 ... B15)
├── CONTRIBUTORS.md                    # Human-AI role division
├── LICENSE                            # MIT License
└── README.md
```

## Contributors

| Role | Contributor | Scope |
| :--- | :--- | :--- |
| **Project Owner & Loop Architect** | `@hobby-programmer-5000` | Loop architecture, domain-agnostic & model-agnostic policy, stop-rule governance, final review |
| **AI Co-Author & Verification Engineer** | **Gemini** (`@gemini-code-assist-user`) | `SKILL.md` v1–v2.2, 2026 literature guardrails (G1–G12), `run_static_gates.py` (13 stacks, AST sinks, secrets), `loop_guard.py` (test lock, regression guard, test-weakening check), `sandbox_harness_probe.py`, first `mutant_smoke.py`, references, tests, CI & install guide |
| **AI Co-Author & Loop Verification Engineer** | **Claude** (`@claude`) | `.claude/skills` copy + sync CI, `mutant_smoke.py` timeout/equivalent/extended operators, `loop_guard.py` relative root, `new-run` & cap warning, matching tests |

## License

Released under the [MIT License](./LICENSE).
