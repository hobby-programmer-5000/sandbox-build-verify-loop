# Contributors & Role Division

This repository separates human architectural governance from AI specification and verification engineering.

| Contributor | Role | Responsibilities |
| :--- | :--- | :--- |
| **hobbyprogrammer5000** (`@hobby-programmer-5000`) | **Project Owner & Loop Architect** | Problem framing, bounded loop-engineering design, anti-lock-in domain & model generalization policy, iteration cap governance, and final acceptance review. |
| **Gemini** (`@gemini-code-assist-user` / `gemini-code-assist@google.com`) | **AI Co-Author & Verification Engineer** | `SKILL.md` v2 workflow specification, RLAIF/RLVR self-critique rubrics, multi-stack static/security gates, deterministic loop-guard & cross-platform sandbox probes, automated unit tests, and repository documentation. |
| **Claude** ([@claude](https://github.com/claude), Anthropic, via Claude Code) | **AI Co-Author & Loop Verification Engineer** | Project skill copy in `.claude/skills/` and the CI check that keeps it in sync with the root skill. `mutant_smoke.py`: hanging mutants reported as `TIMEOUT` instead of killed, reviewed survivors declared with `--equivalent`, `--extended-operators` (integer constants ±1, dropped `not`) and mutation-site counts in the result. `loop_guard.py`: project root stored relative to the ledger (`ROOT_NOT_FOUND` instead of false tampering), `new-run` that restarts iterations but keeps test locks and the regression baseline, and a warning past the iteration cap. A test for each script change, including the no-progress stop test that fixed the `main` CI mutant step. The script changes came from defects found while running the loop-engineering 2026-12 experiments; the project owner decided what to change and when to commit, push and merge. |
