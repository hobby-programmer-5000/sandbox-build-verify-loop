#!/usr/bin/env python3
"""Cross-platform sandbox E2E harness probe for sandbox-build-verify-loop.

Provides zero-dependency helpers for reliable offline E2E verification across
Windows PowerShell, Linux, and macOS:
  - free-port:     Allocate an ephemeral IPv4 127.0.0.1:0 port (avoids ::1 mismatch)
  - browser-flags: Emit offline-isolated Chromium/Edge headless CLI flags
  - wait-http:     Poll a local 127.0.0.1 URL bypassing http_proxy/https_proxy
  - run:           Execute a command with UTF-8 env, hard timeout, and full process-tree kill

Exit codes:
  0  Success
  4  Invalid usage, or (Windows) a .cmd/.bat launcher whose path or arguments hold cmd.exe metacharacters (& | < > ^ %)
  5  Timeout or target unreachable
  N  Child process exit code (for `run`)
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")


def _safe_which(name: str) -> str | None:
    """shutil.which without the current directory, which Windows searches before PATH.

    The project under test could otherwise supply a launcher that shadows the one on PATH.
    A current directory that is itself listed in PATH is still searched, in PATH order."""
    found = shutil.which(name)
    if not found or os.name != "nt" or os.path.dirname(name):
        return found
    here = os.path.normcase(os.path.abspath(os.curdir))
    if os.path.normcase(os.path.dirname(os.path.abspath(found))) != here:
        return found
    exts = [e for e in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(os.pathsep) if e]
    names = [name] if os.path.splitext(name)[1].lower() in {e.lower() for e in exts} else [name + e for e in exts]
    for d in os.environ.get("PATH", "").split(os.pathsep):
        for n in names:
            if d and os.path.isfile(os.path.join(d, n)):
                return os.path.join(d, n)
    return None


def _kill_tree(pid: int) -> None:
    if os.name == "nt":
        # Full path: a bare name would be looked up in the current directory first.
        taskkill = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "taskkill.exe")
        subprocess.run(
            [taskkill, "/T", "/F", "/PID", str(pid)],
            capture_output=True,
            check=False,
        )
    else:
        try:
            os.killpg(os.getpgid(pid), signal.SIGKILL)
        except OSError:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass


def cmd_free_port(_: argparse.Namespace) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    print(json.dumps({"host": "127.0.0.1", "port": port, "url": f"http://127.0.0.1:{port}"}))
    return 0


def cmd_browser_flags(args: argparse.Namespace) -> int:
    flags = [
        "--headless=new",
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
        # Chromium already bypasses the proxy for loopback; list the hosts explicitly. Never `<-loopback>`: that token
        # REMOVES the implicit loopback bypass and sends 127.0.0.1 traffic to a configured proxy.
        "--proxy-bypass-list=127.0.0.1;localhost",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-extensions",
        "--disable-sync",
        "--metrics-recording-only",
        "--mute-audio",
    ]
    if args.container:
        flags.extend(["--no-sandbox", "--disable-dev-shm-usage"])
    if args.allow_webgl:
        flags.extend(["--enable-webgl", "--ignore-gpu-blocklist"])
    else:
        flags.append("--disable-gpu")
    env = {"NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost"}
    print(json.dumps({"flags": flags, "env": env}, indent=2))
    return 0


def cmd_wait_http(args: argparse.Namespace) -> int:
    # Explicitly bypass proxy env vars so 127.0.0.1 never routes through a corporate/sandbox proxy
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + args.timeout
    last_err = ""
    while time.monotonic() < deadline:
        t0 = time.monotonic()
        try:
            with opener.open(args.url, timeout=min(2.0, args.timeout)) as resp:
                ms = round((time.monotonic() - t0) * 1000.0, 2)
                print(json.dumps({"status": "READY", "http_status": resp.status, "latency_ms": ms, "url": args.url}))
                return 0
        except urllib.error.HTTPError as exc:
            ms = round((time.monotonic() - t0) * 1000.0, 2)
            print(json.dumps({"status": "READY", "http_status": exc.code, "latency_ms": ms, "url": args.url}))
            return 0
        except Exception as exc:
            last_err = str(exc)
            time.sleep(0.15)
    print(json.dumps({"status": "TIMEOUT", "url": args.url, "error": last_err}), file=sys.stderr)
    return 5


# cmd.exe re-parses the command line of a .cmd/.bat file, so these characters in an argument (or in the launcher's
# own path, which is passed unquoted when it has no spaces) would run commands or redirect output (the "BatBadBut" class); `%` cannot be escaped reliably at all.
CMD_METACHARS = frozenset("&|<>^%\r\n")


def cmd_metachar_args(cmd: list[str]) -> list[str]:
    """Launcher path and arguments that cmd.exe would interpret when cmd[0] is a .cmd/.bat launcher on Windows
    (else []). The path counts too: `C:\\R&D\\x.cmd` is split at `&` by cmd.exe."""
    if os.name != "nt" or not cmd or not cmd[0].rstrip(" .").lower().endswith((".cmd", ".bat")):
        return []
    return [a for a in cmd if CMD_METACHARS.intersection(a)]


def cmd_run(args: argparse.Namespace) -> int:
    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("Error: missing command after `run`", file=sys.stderr)
        return 4
    if cmd[0] in {"python", "python3"}:
        cmd[0] = sys.executable
    elif os.name == "nt" and not os.path.dirname(cmd[0]):
        # Popen does not apply PATHEXT: resolve .cmd/.bat launchers (npm, npx, pnpm, yarn, tsc, vite) like the shell.
        found = _safe_which(cmd[0])
        if found:
            cmd[0] = found
    unsafe = cmd_metachar_args(cmd)
    if unsafe:
        msg = (f"Refusing to run {os.path.basename(cmd[0])!r}: launcher path or arguments {unsafe} contain cmd.exe metacharacters "
               "(& | < > ^ %), which a .cmd/.bat launcher would execute or mangle. Call the underlying program "
               "directly (for example `node <script>`), or drop those characters.")
        if args.json:
            print(json.dumps({"status": "ERROR", "exit_code": 4, "message": msg}, indent=2, ensure_ascii=False))
        else:
            print(f"[ERROR] {msg}", file=sys.stderr)
        return 4

    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["no_proxy"] = "127.0.0.1,localhost"

    kwargs: dict[str, object] = {
        "env": env,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if os.name != "nt":
        kwargs["start_new_session"] = True
    else:
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP

    t0 = time.monotonic()
    try:
        proc = subprocess.Popen(cmd, **kwargs)  # type: ignore[arg-type]
    except OSError as exc:
        msg = f"Failed to launch command {cmd[0]!r}: {exc}"
        if args.json:
            print(json.dumps({"status": "ERROR", "exit_code": 4, "message": msg}, indent=2, ensure_ascii=False))
        else:
            print(f"[ERROR] {msg}", file=sys.stderr)
        return 4
    try:
        stdout, stderr = proc.communicate(timeout=args.timeout)
        elapsed = round(time.monotonic() - t0, 3)
        if args.json:
            print(
                json.dumps(
                    {
                        "status": "PASS" if proc.returncode == 0 else "FAIL",
                        "exit_code": proc.returncode,
                        "elapsed_sec": elapsed,
                        "stdout": stdout,
                        "stderr": stderr,
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            if stdout:
                sys.stdout.write(stdout)
            if stderr:
                sys.stderr.write(stderr)
        return int(proc.returncode)
    except subprocess.TimeoutExpired:
        _kill_tree(proc.pid)
        try:
            stdout, stderr = proc.communicate(timeout=3)
        except Exception:
            stdout, stderr = "", ""
        elapsed = round(time.monotonic() - t0, 3)
        msg = f"Command timed out after {args.timeout}s and process tree (PID {proc.pid}) was terminated."
        if args.json:
            print(
                json.dumps(
                    {
                        "status": "TIMEOUT",
                        "exit_code": 5,
                        "elapsed_sec": elapsed,
                        "message": msg,
                        "stdout": stdout,
                        "stderr": stderr,
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            print(f"[TIMEOUT] {msg}", file=sys.stderr)
        return 5


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=(
            "Cross-platform sandbox E2E harness probe (IPv4 127.0.0.1 ports, offline Chromium flags, "
            "proxy-free loopback wait, and process-tree timeout runner)."
        )
    )
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("free-port", help="Allocate and return an available 127.0.0.1 ephemeral port.")

    p_bf = sub.add_parser("browser-flags", help="Emit offline-safe Chromium headless flags and env.")
    p_bf.add_argument("--allow-webgl", action="store_true", help="Enable WebGL/GPU instead of --disable-gpu.")
    p_bf.add_argument("--container", action="store_true", help="Include --no-sandbox and --disable-dev-shm-usage.")

    p_wh = sub.add_parser("wait-http", help="Poll a local loopback HTTP endpoint bypassing proxy env vars.")
    p_wh.add_argument("--url", required=True, help="Target local URL (use http://127.0.0.1:<port>/...).")
    p_wh.add_argument("--timeout", type=float, default=15.0, help="Max wait seconds (default: 15).")

    p_run = sub.add_parser("run", help="Run a command with UTF-8 env, hard timeout, and process-tree cleanup.")
    p_run.add_argument("--timeout", type=float, default=60.0, help="Hard timeout in seconds (default: 60).")
    p_run.add_argument("--json", action="store_true", help="Emit structured JSON output.")
    p_run.add_argument("cmd", nargs=argparse.REMAINDER, help="Command to execute (prefix with --).")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "free-port":
        return cmd_free_port(args)
    if args.command == "browser-flags":
        return cmd_browser_flags(args)
    if args.command == "wait-http":
        return cmd_wait_http(args)
    if args.command == "run":
        return cmd_run(args)
    return 4


if __name__ == "__main__":
    raise SystemExit(main())
