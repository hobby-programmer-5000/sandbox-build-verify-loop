#!/usr/bin/env python3
"""Cross-platform sandbox E2E harness probe for sandbox-build-verify-loop.

Provides zero-dependency helpers for reliable offline E2E verification across
Windows PowerShell, Linux, and macOS:
  - free-port:     Allocate an ephemeral IPv4 127.0.0.1:0 port (avoids ::1 mismatch)
  - browser-flags: Emit offline-isolated Chromium/Edge headless CLI flags
  - wait-http:     Poll a local 127.0.0.1 URL bypassing http_proxy/https_proxy
  - run:           Execute a command with non-interactive UTF-8 env (no surprise CI=true by default),
                   wall-clock timeout, optional stall/hang watchdog, OS kernel process-tree CPU telemetry,
                   chatty spin-loop detection, 4-way diagnosis (TIMEOUT_ACTIVE_PROGRESS / CHATTY_SPIN_LOOP /
                   IDLE_DEADLOCK_HANG / SILENT_CPU_BURN), and full process-tree kill

Exit codes:
  0  Success
  4  Invalid usage, or (Windows) a .cmd/.bat launcher whose path or arguments hold cmd.exe metacharacters (& | < > ^ %)
  5  Wall-clock timeout or target unreachable
  6  Stall/hang detected (--stall-timeout expired with zero output activity or chatty spin-loop)
  N  Child process exit code (for `run`)
Stopping `run` (Ctrl+C, SIGTERM, a closed terminal) stops the started process tree first; a signal other than Ctrl+C
then ends it with 128 + its number.
"""
from __future__ import annotations

import argparse
import contextlib
import ctypes
import json
import os
import pathlib
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Iterator, Sequence
from typing import Any

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

# Experiment E1: normalize volatile numbers/timestamps only when paired with retry/error signals,
# so monotonic training logs ("step 1 loss=2.1", "step 2 loss=1.9") are never misclassified as spin loops.
_VOLATILE_RX = (
    (re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"), "<TS>"),
    (re.compile(r"\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b"), "<TIME>"),
    (re.compile(r"\b0x[0-9a-fA-F]+\b"), "<HEX>"),
    (re.compile(r"\b\d+(?:\.\d+)?\b"), "<N>"),
)
_RETRY_ERROR_RX = re.compile(
    r"\b(retry(?:ing)?|attempt|wait(?:ing)?|lock(?:ed)?|busy|refused|econnrefused|eaddrinuse|"
    r"timeout|timed\s*out|again|backoff|still\s+waiting|unavailable|throttle|rate.?limit|error|fail(?:ed)?)\b",
    re.I,
)


def _normalize_line(line: str) -> str:
    s = line.strip()
    for rx, rep in _VOLATILE_RX:
        s = rx.sub(rep, s)
    return re.sub(r"\s+", " ", s)


def detect_chatty_spin_loop(raw_output: str) -> bool:
    """Return True if recent output is an infinite identical spam, carriage-return spinner, or repeating error/retry loop."""
    frames = [seg.strip() for seg in re.split(r"[\r\n]+", raw_output) if seg.strip()][-24:]
    if len(frames) < 8:
        return False
    raw_unique = len(set(frames))
    if raw_unique <= 4 and raw_unique / len(frames) <= 0.25:
        return True
    templates = [_normalize_line(f) for f in frames]
    tmpl_unique = len(set(templates))
    if tmpl_unique <= 3 and tmpl_unique / len(frames) <= 0.25:
        err_hits = sum(1 for f in frames if _RETRY_ERROR_RX.search(f))
        if err_hits / len(frames) >= 0.4:
            return True
    return False


def _tree_cpu_seconds_win(root_pid: int) -> float | None:
    from ctypes import wintypes

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_void_p),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    snap = k32.CreateToolhelp32Snapshot(0x00000002, 0)  # TH32CS_SNAPPROCESS
    if snap == wintypes.HANDLE(-1).value:
        return None
    children_map: dict[int, list[int]] = {}
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        if k32.Process32FirstW(snap, ctypes.byref(entry)):
            while True:
                children_map.setdefault(entry.th32ParentProcessID, []).append(entry.th32ProcessID)
                if not k32.Process32NextW(snap, ctypes.byref(entry)):
                    break
    finally:
        k32.CloseHandle(snap)

    pids: list[int] = []
    stack = [root_pid]
    seen: set[int] = set()
    while stack:
        p = stack.pop()
        if p in seen:
            continue
        seen.add(p)
        pids.append(p)
        stack.extend(children_map.get(p, []))

    k32.OpenProcess.restype = wintypes.HANDLE
    k32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    total = 0.0
    for pid in pids:
        h = k32.OpenProcess(0x1000, False, pid)
        if not h:
            continue
        try:
            ct, et, kt, ut = wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME()
            if k32.GetProcessTimes(h, ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)):
                total += (((kt.dwHighDateTime << 32) | kt.dwLowDateTime) + ((ut.dwHighDateTime << 32) | ut.dwLowDateTime)) / 1e7
        finally:
            k32.CloseHandle(h)
    return total


def _tree_cpu_seconds_linux(root_pid: int) -> float | None:
    proc_root = pathlib.Path("/proc")
    if not proc_root.is_dir():
        return None
    ticks = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
    children_map: dict[int, list[int]] = {}
    cpu_by_pid: dict[int, float] = {}
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            stat_text = (entry / "stat").read_text(encoding="utf-8", errors="ignore")
            rparen = stat_text.rfind(")")
            if rparen == -1:
                continue
            fields = stat_text[rparen + 2:].split()
            ppid = int(fields[1])
            utime, stime = int(fields[11]), int(fields[12])
            children_map.setdefault(ppid, []).append(pid)
            cpu_by_pid[pid] = (utime + stime) / float(ticks)
        except Exception:
            continue
    if root_pid not in cpu_by_pid:
        return None
    total = 0.0
    stack = [root_pid]
    seen: set[int] = set()
    while stack:
        p = stack.pop()
        if p in seen:
            continue
        seen.add(p)
        total += cpu_by_pid.get(p, 0.0)
        stack.extend(children_map.get(p, []))
    return total


def _parse_ps_time(raw: str) -> float:
    """Parse BSD/POSIX `ps` TIME formats (`[[DD-]HH:]MM:SS[.cc]`) into seconds."""
    s = raw.strip()
    days = 0
    if "-" in s:
        d_part, s = s.split("-", 1)
        days = int(d_part)
    parts = s.split(":")
    if len(parts) == 3:
        return days * 86400.0 + int(parts[0]) * 3600.0 + int(parts[1]) * 60.0 + float(parts[2])
    if len(parts) == 2:
        return days * 86400.0 + int(parts[0]) * 60.0 + float(parts[1])
    return float(s)


def _tree_cpu_seconds_ps(root_pid: int) -> float | None:
    """Fallback for macOS/BSD (no /proc): walk process tree via `/bin/ps -axo pid=,ppid=,time=`."""
    ps_bin = "/bin/ps" if os.path.isfile("/bin/ps") else shutil.which("ps")
    if not ps_bin:
        return None
    r = subprocess.run(
        [ps_bin, "-axo", "pid=,ppid=,time="],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=3,
        check=False,
    )
    if r.returncode != 0:
        return None
    children_map: dict[int, list[int]] = {}
    cpu_by_pid: dict[int, float] = {}
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
            cpu_s = _parse_ps_time(parts[2])
        except ValueError:
            continue
        children_map.setdefault(ppid, []).append(pid)
        cpu_by_pid[pid] = cpu_s
    if root_pid not in cpu_by_pid:
        return None
    total = 0.0
    stack = [root_pid]
    seen: set[int] = set()
    while stack:
        p = stack.pop()
        if p in seen:
            continue
        seen.add(p)
        total += cpu_by_pid.get(p, 0.0)
        stack.extend(children_map.get(p, []))
    return total


def tree_cpu_seconds(root_pid: int) -> float | None:
    if root_pid <= 0:
        return None
    try:
        if os.name == "nt":
            return _tree_cpu_seconds_win(root_pid)
        res = _tree_cpu_seconds_linux(root_pid)
        if res is not None:
            return res
        return _tree_cpu_seconds_ps(root_pid)
    except Exception:
        return None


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


@contextlib.contextmanager
def _catch_stop_signals() -> Iterator[list[int]]:
    """Note Ctrl+C, SIGTERM, SIGHUP and (Windows) Ctrl+Break or a closed console in the yielded list instead of ending at
    once: the started program sits in its own process group, so it gets none of them and has to be stopped first.
    A signal that is ignored (nohup) or has a handler of its own stays as it is."""
    caught: list[int] = []
    previous: dict[int, Any] = {}
    try:
        for name in ("SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK"):
            sig = getattr(signal, name, None)
            if sig is not None and signal.getsignal(sig) in (signal.SIG_DFL, signal.default_int_handler):
                try:
                    previous[sig] = signal.signal(sig, lambda signum, _frame: caught.append(signum))
                except ValueError:  # only the main thread can set handlers
                    break
        yield caught
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def _end_as_signalled(signum: int) -> None:
    """End the way the signal would have: KeyboardInterrupt for Ctrl+C, else exit status 128 + signal number."""
    if signum == signal.SIGINT:
        raise KeyboardInterrupt
    raise SystemExit(128 + signum)


def _kill_tree(pid: int) -> None:
    if os.name == "nt":
        # Full path: a bare name would be looked up in the current directory first.
        taskkill = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "taskkill.exe")
        subprocess.run(
            [taskkill, "/T", "/F", "/PID", str(pid)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,  # a second Ctrl+C must not end it half-way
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


def cmd_run(args: argparse.Namespace, stopped: Sequence[int] = ()) -> int:
    """Run args.cmd. stopped: signals caught so far (`_catch_stop_signals`); the first one ends the process tree."""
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
    # Experiment E3: inject safe prompt-disablers by default; keep CI=true opt-in (--ci) so warning-as-error builds are not broken.
    if not getattr(args, "keep_interactive_env", False):
        for k, v in (
            ("GIT_TERMINAL_PROMPT", "0"),
            ("PAGER", "cat"),
            ("GIT_PAGER", "cat"),
            ("PIP_NO_INPUT", "1"),
            ("NPM_CONFIG_YES", "true"),
            ("DEBIAN_FRONTEND", "noninteractive"),
            ("PYTHONUNBUFFERED", "1"),
        ):
            env.setdefault(k, v)
    if getattr(args, "ci", False):
        env["CI"] = "true"

    kwargs: dict[str, object] = {
        "env": env,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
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

    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    activity = {"last": t0, "bytes": 0}
    lock = threading.Lock()

    def _drain(pipe, sink: list[bytes]) -> None:
        try:
            while True:
                chunk = pipe.read1(4096)  # what is there now; read(4096) waits until 4096 bytes have come
                if not chunk:
                    break
                sink.append(chunk)
                with lock:
                    activity["last"] = time.monotonic()
                    activity["bytes"] += len(chunk)
        except Exception:
            pass
        finally:
            try:
                pipe.close()
            except Exception:
                pass

    t_out = threading.Thread(target=_drain, args=(proc.stdout, out_chunks), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, err_chunks), daemon=True)
    t_out.start()
    t_err.start()

    stall_timeout = max(0.0, float(getattr(args, "stall_timeout", 0.0)))
    allow_silent_cpu = bool(getattr(args, "allow_silent_cpu", False))
    cpu_sample_interval = max(0.25, min(1.0, stall_timeout * 0.4)) if stall_timeout > 0 else 0.5
    last_cpu_check = t0
    last_cpu_val = tree_cpu_seconds(proc.pid)
    recent_cpu_delta: float | None = 0.0 if last_cpu_val is not None else None
    last_cpu_active_at = t0

    killed_reason: str | None = None
    while True:
        rc = proc.poll()
        now = time.monotonic()
        elapsed = now - t0
        with lock:
            last_act = activity["last"]
        idle = now - last_act

        if rc is not None:
            break

        if stopped:
            _kill_tree(proc.pid)
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                print(f"[WARN] process {proc.pid} is still running", file=sys.stderr)
            return 128 + stopped[0]

        if now - last_cpu_check >= cpu_sample_interval:
            cur_cpu = tree_cpu_seconds(proc.pid)
            if cur_cpu is not None and last_cpu_val is not None:
                recent_cpu_delta = round(max(0.0, cur_cpu - last_cpu_val), 4)
                if recent_cpu_delta >= 0.05:
                    last_cpu_active_at = now
            last_cpu_val = cur_cpu
            last_cpu_check = now

        if stall_timeout > 0 and idle >= stall_timeout:
            # Experiment E2: if --allow-silent-cpu is set and process tree is actively burning CPU, do not kill early as idle deadlock.
            if allow_silent_cpu and recent_cpu_delta is not None and (now - last_cpu_active_at) < stall_timeout:
                pass
            else:
                killed_reason = "STALL_HANG"
                break

        if args.timeout > 0 and elapsed >= args.timeout:
            killed_reason = "TIMEOUT"
            break
        time.sleep(0.05)

    # Final CPU sample right before termination so diagnosis reflects actual live activity
    if killed_reason is not None:
        cur_cpu = tree_cpu_seconds(proc.pid)
        if cur_cpu is not None and last_cpu_val is not None and time.monotonic() > last_cpu_check:
            delta_now = round(max(0.0, cur_cpu - last_cpu_val), 4)
            if recent_cpu_delta is None or delta_now > recent_cpu_delta:
                recent_cpu_delta = delta_now
        _kill_tree(proc.pid)
        try:
            proc.wait(timeout=3)
        except Exception:
            pass
    t_out.join(timeout=2)
    t_err.join(timeout=2)

    elapsed = round(time.monotonic() - t0, 3)
    with lock:
        last_output_age = round(max(0.0, time.monotonic() - activity["last"]), 3)
        out_bytes = activity["bytes"]
    stdout = b"".join(out_chunks).decode("utf-8", errors="replace")
    stderr = b"".join(err_chunks).decode("utf-8", errors="replace")

    if killed_reason is None:
        if args.json:
            print(
                json.dumps(
                    {
                        "status": "PASS" if proc.returncode == 0 else "FAIL",
                        "exit_code": proc.returncode,
                        "elapsed_sec": elapsed,
                        "output_bytes": out_bytes,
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

    combined = stdout + "\n" + stderr
    cpu_burning = recent_cpu_delta is not None and recent_cpu_delta >= 0.05
    cpu_label = f"{recent_cpu_delta}s" if recent_cpu_delta is not None else "unavailable"

    if killed_reason == "STALL_HANG":
        if cpu_burning:
            diagnosis = "SILENT_CPU_BURN"
            recommended_action = (
                f"Zero output for {last_output_age}s, BUT process tree burned {cpu_label} CPU. "
                "Either legitimate silent heavy compute (training/LTO link — re-run with --allow-silent-cpu or flush progress) "
                "or an unyielding CPU infinite loop; inspect code before blindly extending timeout."
            )
        else:
            diagnosis = "IDLE_DEADLOCK_HANG"
            recommended_action = (
                f"Zero output for {last_output_age}s and ~0 CPU activity (cpu_delta={cpu_label}). "
                "Confirmed idle deadlock/wait/block; do NOT blindly raise timeout — inspect partial output and locks."
            )
        msg = f"Command stalled ({diagnosis}) after {stall_timeout}s silence and process tree (PID {proc.pid}) was terminated."
        status_label = "STALL_HANG"
        exit_code = 6
    else:
        active_window = max(2.0, min(30.0, args.timeout * 0.5))
        if out_bytes > 0 and last_output_age <= active_window:
            if detect_chatty_spin_loop(combined):
                diagnosis = "CHATTY_SPIN_LOOP"
                recommended_action = (
                    "Output was arriving continuously, but recent lines repeat the same error/retry/spinner cycle. "
                    "Do NOT raise timeout; inspect the repeating failure in stdout/stderr and break the retry loop."
                )
            else:
                diagnosis = "TIMEOUT_ACTIVE_PROGRESS"
                recommended_action = (
                    "Command was actively producing novel progress when --timeout fired. Do NOT declare an environment limit; "
                    "increase --timeout, move long work to run_detached.py, parallelize safely, or profile if unexpectedly slow."
                )
        elif cpu_burning:
            diagnosis = "SILENT_CPU_BURN"
            recommended_action = (
                f"No recent output before --timeout, BUT process tree burned {cpu_label} CPU. "
                "Distinguish legitimate silent compute (use run_detached.py / --allow-silent-cpu) from a tight CPU infinite loop."
            )
        else:
            diagnosis = "IDLE_DEADLOCK_HANG"
            recommended_action = (
                f"No recent output and ~0 CPU activity (cpu_delta={cpu_label}) before --timeout fired. "
                "Confirmed idle deadlock/wait; do NOT blindly raise timeout — inspect partial output for locks or blocked waits."
            )
        msg = f"Command timed out after {args.timeout}s ({diagnosis}) and process tree (PID {proc.pid}) was terminated."
        status_label = "TIMEOUT"
        exit_code = 5

    if args.json:
        print(
            json.dumps(
                {
                    "status": status_label,
                    "diagnosis": diagnosis,
                    "recommended_action": recommended_action,
                    "exit_code": exit_code,
                    "elapsed_sec": elapsed,
                    "output_bytes": out_bytes,
                    "last_output_age_sec": last_output_age,
                    "cpu_delta_sec": recent_cpu_delta,
                    "message": msg,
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
        print(f"[{status_label}/{diagnosis}] {msg}\n  Next: {recommended_action}", file=sys.stderr)
    return exit_code


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=(
            "Cross-platform sandbox E2E harness probe (IPv4 127.0.0.1 ports, offline Chromium flags, "
            "proxy-free loopback wait, and intelligent process-tree timeout/stall runner)."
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

    p_run = sub.add_parser("run", help="Run a command with non-interactive UTF-8 env, timeout/stall/CPU watchdogs, and tree cleanup.")
    p_run.add_argument("--timeout", type=float, default=60.0, help="Wall-clock timeout in seconds (default: 60).")
    p_run.add_argument("--stall-timeout", type=float, default=0.0,
                       help="Kill early (exit 6) if stdout/stderr stay silent for N seconds (default: 0 = off).")
    p_run.add_argument("--allow-silent-cpu", action="store_true",
                       help="Do not trigger --stall-timeout early while the process tree is actively burning CPU (still bounded by --timeout).")
    p_run.add_argument("--ci", action="store_true",
                       help="Explicitly set CI=true (off by default to avoid unexpected warning-as-error build failures).")
    p_run.add_argument("--keep-interactive-env", action="store_true",
                       help="Do not inject non-interactive prompt-disabler defaults (GIT_TERMINAL_PROMPT, PAGER, etc.).")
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
        with _catch_stop_signals() as stopped:
            rc = cmd_run(args, stopped)
        if stopped:
            _end_as_signalled(stopped[0])
        return rc
    return 4


if __name__ == "__main__":
    raise SystemExit(main())
