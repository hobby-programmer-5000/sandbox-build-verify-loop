# Stack-Specific Verification Profiles

Load only the section matching the active deliverable stack. Always run `python -X utf8 scripts/run_static_gates.py --json <target>` first, then apply the stack profile below.

---

## 1. Web Apps, SPAs & Single-File HTML / 2D-3D Canvas Studios

- **Static & Bundle Gates:**
  - `run_static_gates.py` validates HTML duplicate DOM IDs, inline `<script>` (classic + ESM via `node --check`), inline `importmap`/`application/json`, and `<style>` brace balance.
  - TypeScript/SPA projects: `npx --no-install tsc --noEmit`, project linter (`eslint`/`biome`), and production build (`npm run build`).
- **Sandbox E2E Harness (Offline-Isolated Headless Browser):**
  - Allocate an ephemeral port via `scripts/sandbox_harness_probe.py free-port` and serve over `http://127.0.0.1:<port>`.
  - Launch headless browser with flags from `scripts/sandbox_harness_probe.py browser-flags` (add `--allow-webgl` for WebGL/Canvas apps; `--container` inside Linux containers).
  - Assert **zero** `console.error` messages and **zero** uncaught `pageerror` exceptions during boot, mode switches, resize, and invalid user inputs.
  - For **single-file standalone HTML deliverables**, test both `http://127.0.0.1:<port>` and `file:///` load parity (catching CORS, ESM module, or relative asset failures).
  - For **Canvas / WebGL / 3D / Visual apps**: run 2–3 warmup frames before measuring frame time, verify non-blank pixel variance (canvas readback), test 10–20 repeated scene/state rebuild cycles for GPU/DOM resource-count invariance (catching memory/buffer leaks), and inspect screenshots at native scale.

## 2. Backend APIs, Microservices & Databases

- **Static & Contract Gates:**
  - Validate OpenAPI/JSON Schema/SQL/TOML/YAML configs via `run_static_gates.py`.
  - Check migration idempotency (up/down or clean-DB bootstrap) and strict request/response schema validation.
- **Sandbox E2E Harness:**
  - Start the service bound explicitly to `127.0.0.1:<ephemeral-port>` with isolated temp/in-memory storage (SQLite `:memory:` or temp dir) and wrap startup in `scripts/sandbox_harness_probe.py wait-http`.
  - Test CRUD happy paths, malformed JSON / wrong content-type (`400`/`415`/`422`), missing resources (`404`), unauthorized access (`401`/`403` where auth exists), duplicate/idempotency keys (`409`), and concurrent requests.
  - Verify graceful shutdown and zero lingering child processes.

## 3. CLI Utilities, Automation & Shell/PowerShell Scripts

- **Static Gates:**
  - `run_static_gates.py` checks Python/Node/Bash (`sh -n`)/PowerShell parser syntax, rejects UTF-8 BOM and CRLF line endings on `#!` shebang scripts.
  - Optionally run `shellcheck -S warning` (POSIX) or `PSScriptAnalyzer` (PowerShell) when installed.
- **Sandbox E2E Harness:**
  - Execute `--help`, standard invocation, empty input, non-existent input path (non-zero exit code + stderr message), Unicode/space-containing paths, and `--json` stdout purity (no log noise mixed into stdout).
  - Verify idempotency: running twice on the same directory does not corrupt state or leave temp files behind.

## 4. Data Pipelines, Numerical Computing & ML Scripts

- **Static & Determinism Gates:**
  - Fix RNG seeds (`random`, `numpy`, framework seeds) in test fixtures so verification runs are reproducible.
  - Verify `Decimal(str(x))` for financial/accounting arithmetic and explicit tolerance bounds (`rtol`/`atol`) for floating-point numerical methods.
- **Sandbox E2E Harness:**
  - Run a fast deterministic smoke dataset (sub-second to <15s) validating schema columns, null/NaN/Inf absence, row-count conservation, conservation laws / checksum parity against a naive reference implementation, and edge cases (0 rows, 1 row, skewed/missing values).
  - Keep multi-minute full training or GPU benchmark sweeps outside tight interactive fix cycles.

## 5. Compiled & Systems Languages (Go, Rust, C/C++, C#/.NET)

- **Go:** `gofmt -e`, `go vet ./...`, `go test -race -count=1 ./...`
- **Rust:** `cargo check --all-targets`, `cargo clippy --all-targets -- -D warnings`, `cargo test`
- **C / C++:** `clang`/`gcc -fsyntax-only -Wall -Wextra`, compile & execute tests with `-fsanitize=address,undefined` when supported
- **C# / .NET:** `dotnet build --no-restore -c Release` (or `-warnaserror`), `dotnet test --no-build`
- **Supply-Chain Hygiene (All Stacks):** Check lockfile presence when shipping applications; run `osv-scanner`, `pip-audit`, or `npm audit --audit-level=high` when available and network/offline DB permits.

## 6. Libraries & Reusable Packages

- Verify public exports/imports from a clean working directory outside the source tree (`PYTHONPATH` / packed tarball / wheel smoke import) so hidden relative-import bugs are caught.
- Test boundary inputs, type contracts, error types/messages, and backward compatibility of documented public signatures.
