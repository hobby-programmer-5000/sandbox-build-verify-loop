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
  4  Invalid usage
  5  Timeout or target unreachable
  N  Child process exit code (for `run`)
"""
from __future__ import annotations

import argparse
import json
import os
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


def _kill_tree(pid: int) -> None:
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/T", "/F", "/PID", str(pid)],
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
        "--proxy-bypass-list=<-loopback>",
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


def cmd_run(args: argparse.Namespace) -> int:
    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("Error: missing command after `run`", file=sys.stderr)
        return 4
    if cmd[0] in {"python", "python3"}:
        cmd[0] = sys.executable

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
