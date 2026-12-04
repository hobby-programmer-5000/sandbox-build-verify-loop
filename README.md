# sandbox-build-verify-loop

> **Domain-agnostic AI agent skill for autonomous software building, RLAIF/RLVR self-critique, debugging, and bounded sandbox E2E verification.**

`sandbox-build-verify-loop` turns multi-turn manual debugging into a single bounded execution loop. Instead of waiting for human prompts to audit, fix, and test prototypes, an agent using this skill automatically cycles through implementation, RLAIF/RLVR critique, and local sandbox E2E verification (capped at 3–5 iterations) before handing off working software.

## Loop Architecture

1. **Scope & Stop Rules:** Fix measurable pass criteria, a hard iteration ceiling (default `5`), and no-progress detection.
2. **Initial Build:** Implement modular, idempotent code with input validation and error boundaries.
3. **RLAIF & RLVR Self-Critique:** Audit security, edge cases, performance bottlenecks, and bloat; enforce deterministic structural/numeric assertions.
4. **Bounded Sandbox E2E Loop:** Execute syntax gates (`py_compile`, `node --check`) and local happy/failure-path E2E harnesses until 100% pass.
5. **Verified Handoff:** Deliver verified artifacts and clearly separate offline-verified behavior from external live credentials.

## Repository Structure

```text
sandbox-build-verify-loop/
├── SKILL.md                     # Core agent skill specification
├── scripts/
│   └── check_syntax_gates.py    # Fast static & delimiter verification helper
├── CONTRIBUTORS.md              # Human-AI role division
├── LICENSE                      # MIT License
└── README.md
```

## Contributors

| Role | Contributor | Scope |
| :--- | :--- | :--- |
| **Project Owner & Loop Architect** | `@hobby-programmer-5000` | Loop architecture, domain-agnostic policy, stop-rule governance, final review |
| **AI Co-Author & Verification Engineer** | **Gemini** (`@gemini-code-assist-user`) | `SKILL.md` authoring, RLAIF/RLVR verification gates, helper script & docs |

## License

Released under the [MIT License](./LICENSE).
