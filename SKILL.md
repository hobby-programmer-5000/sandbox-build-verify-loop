---
name: sandbox-build-verify-loop
description: Build any software deliverable (web apps, interactive simulators, APIs, CLI tools, data scripts, or full-stack prototypes) and run a bounded autonomous RLAIF/RLVR self-critique, debugging, and sandbox E2E test loop until all checks pass. Use when the user asks to build, prototype, upgrade, refactor, or harden any code or application with automated self-review, debugging, and verification instead of manual back-and-forth iteration.
---
# Sandbox Build Verify Loop

Execute a domain-agnostic build, self-critique (RLAIF/RLVR), and sandbox verification loop so any software deliverable ships working without manual debugging turns.

## When to Use

- The user asks to build, upgrade, or refactor a web app, interactive tool/simulator, backend API, CLI utility, or automation/data script.

- The user wants RLAIF self-critique, optimization, debugging, and E2E verification run automatically before handoff.

- Any coding or engineering task benefits from bounded self-healing iterations (default 3 to 5 cycles) until deterministic checks pass.

## Steps

1. **Define Scope, Stop Rules, and Iteration Cap**

   - Identify the target stack and runtime (browser HTML/JS/CSS, Python, Node.js/TypeScript, SQL, or shell) and define measurable pass criteria (zero syntax/runtime errors, passing unit/functional/E2E tests, clean performance and safety checks).
   - Set an explicit max-iteration cap (default 5) and a no-progress stop rule so repeated identical failures halt instead of burning compute.

2. **Build the Initial Working Implementation**

   - Write clean, modular, idempotent code with proper input validation, resource cleanup, and error boundaries (`try/catch`, safe fallbacks, schema checks).
   - Keep complexity proportional to the goal rather than adding unrequested boilerplate.

3. **Run RLAIF and RLVR Self-Critique**

   - **Correctness, Safety, and Performance Audit:** Check for logic bugs, edge cases (empty/null/boundary inputs), memory or render bottlenecks, and security gaps (unsafe parsing, missing validation or auth where applicable).
   - **Bloat Audit:** Remove over-engineered abstractions or dead code that hurt maintainability.
   - **Deterministic RLVR Checks:** Define concrete numeric or structural assertions tailored to the domain (DOM ID/layout integrity, schema validity, arithmetic accuracy, output bounds, or latency/resource thresholds) and patch all gaps before E2E testing.

4. **Execute the Bounded Debug and E2E Loop (Max 5 Iterations)**

   - Run fast static and syntax checks first (`node --check`, `python3 -m py_compile`, balanced delimiters, or linter checks).
   - Spin up a local sandbox test harness suited to the project (headless browser/DOM checks, unit + integration suites, CLI/script smoke runs, or `127.0.0.1` mock servers) with offline host-resolver flags and short timeouts.
   - Test both normal paths and failure/edge paths (invalid inputs, boundary values, state resets, error handling).
   - If any assertion fails, inspect the exact error, patch the root cause, and re-run the entire suite until 100% pass or the cap is reached.

5. **Deliver the Verified Build**

   - Present the final deliverable files or Canvas preview without dumping raw code into chat.
   - Report the exact verified test results and note any external services or live credentials that still require user-side verification.

## Gotchas

- Never let headless browser checks hang on external CDN or font URLs in an offline sandbox; block external hosts and enforce short command timeouts.

- Never test only happy paths; always verify edge cases, invalid inputs, and state transitions.

- Never exceed the iteration cap; if an issue persists after the final cycle, report the exact failing check instead of hiding it.
