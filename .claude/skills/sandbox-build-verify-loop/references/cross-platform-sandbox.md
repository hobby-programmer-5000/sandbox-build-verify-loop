# Cross-Platform Sandbox Execution Guide (Windows PowerShell, Linux & macOS)

Load this reference whenever executing build/test harnesses on Windows hosts, inside Linux containers, or with headless browsers.

---

## 1. UTF-8 & East-Asian Locale Encoding (PEP 540)

- On Windows locales such as `cp949` / `cp932` / `cp936`, default Python I/O encoding can throw `UnicodeEncodeError` or `UnicodeDecodeError` when processing UTF-8 logs, JSON, or non-ASCII test fixtures.
- **Standard invocation:** Always invoke Python helpers with `python -X utf8 -B` (enables PEP 540 UTF-8 mode and suppresses `__pycache__` writes).
- Set `PYTHONUTF8=1`, `PYTHONIOENCODING=utf-8`, and `PYTHONDONTWRITEBYTECODE=1` in child subprocess environments (`scripts/sandbox_harness_probe.py run` sets these automatically).
- In Windows PowerShell 5.1, set `[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)` when piping UTF-8 JSON between commands.

## 2. Windows PowerShell 5.1 vs POSIX Shell Rules

- **Command chaining:** Windows PowerShell 5.1 does **not** support `&&` or `||`. Use `;` paired with `if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }` (or invoke a bundled Python script).
- **Quoting hazards:** PowerShell 5.1 strips unescaped double quotes inside inline arguments passed to native executables (`python -c '...'`). Put multi-line test harnesses in a scratch `.py`/`.mjs` file instead of complex inline one-liners.
- **Line endings & BOM:** Ensure executable `.sh` and `#!/usr/bin/env ...` scripts use LF (`\n`) without UTF-8 BOM (`\ufeff`). `scripts/run_static_gates.py` flags CRLF shebangs and BOMs automatically.

## 3. Loopback Networking: `127.0.0.1` vs `localhost` & Proxy Bypass

- **Avoid `localhost`:** Since Node 17, `dns.lookup` returns addresses in resolver order (verbatim) instead of IPv4-first, so `localhost` may resolve to IPv6 `::1` while local test servers bind IPv4 `127.0.0.1`, causing `ECONNREFUSED` or multi-second fallback timeouts.
- **Use ephemeral IPv4 ports:** Allocate a guaranteed free port via `python -X utf8 scripts/sandbox_harness_probe.py free-port` and bind/connect strictly to `http://127.0.0.1:<port>`.
- **Bypass sandbox/corporate proxies for loopback:** Many environments set `http_proxy` / `https_proxy`, which breaks local HTTP or Chrome DevTools Protocol (CDP) `/json/list` requests unless bypassed. Always:
  - Export `NO_PROXY=127.0.0.1,localhost` and `no_proxy=127.0.0.1,localhost`.
  - Use `urllib.request.ProxyHandler({})` in Python loopback clients (built into `sandbox_harness_probe.py wait-http`).
  - Headless Chromium/Edge already bypasses the proxy for loopback. Never pass `--proxy-bypass-list=<-loopback>`: that token removes the implicit loopback bypass and sends `127.0.0.1` traffic to a configured proxy. To force direct connections use `--no-proxy-server`, or list hosts explicitly (`--proxy-bypass-list=127.0.0.1;localhost`, which `browser-flags` emits).

## 4. Offline-Isolated Headless Browser Flags

External CDN scripts, analytics, or webfont URLs cause headless browser E2E checks to hang in offline sandboxes. Always launch Chromium/Edge with:

```text
--headless=new
--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1
--proxy-bypass-list=127.0.0.1;localhost
--no-first-run
--no-default-browser-check
--disable-background-networking
--disable-extensions
--mute-audio
```

- Generate the exact JSON flag list via `python -X utf8 scripts/sandbox_harness_probe.py browser-flags` (add `--allow-webgl` for 3D/WebGL apps, `--container` for Docker/Linux `--no-sandbox --disable-dev-shm-usage`).
- Enforce short page-load and test timeouts (`10–30s`) so a broken render loop fails fast.

## 5. Process-Tree Cleanup & Timeouts

- Killing only a parent shell/wrapper PID on Windows leaves grandchild dev servers (`node`, `uvicorn`, `chrome`) running and holding open ports or temp file locks (`PermissionError` on `TemporaryDirectory` cleanup).
- Wrap every E2E command with `python -X utf8 scripts/sandbox_harness_probe.py run --timeout <sec> -- <cmd...>`, which kills the entire process tree on timeout and when it is stopped itself (Ctrl+C, SIGTERM, a closed terminal) (`taskkill /T /F /PID` on Windows; `start_new_session=True` + `os.killpg` on POSIX).
- On Windows, `run` (and `mutant_smoke.py --test-cmd`) resolves `npm`, `npx` and other `.cmd`/`.bat` launchers through `PATH`/`PATHEXT`. The current directory is not searched for a bare name: write `.\run_tests.cmd` for a launcher that sits in the project folder. `cmd.exe` re-parses a batch file's command line, so an argument containing `&`, `|`, `<`, `>`, `^` or `%` would run a command or redirect output (the "BatBadBut" class); the same holds for the launcher's own path (a folder named `R&D`), which goes to `cmd.exe` unquoted when it has no spaces. Such a launch is refused with exit `4`; call the underlying program directly (for example `node <script>`) when an argument needs those characters.
