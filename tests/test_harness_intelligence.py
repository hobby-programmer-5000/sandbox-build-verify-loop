#!/usr/bin/env python3
"""Tests for v2.4.0 sandbox_harness_probe.py execution intelligence (4-way diagnosis, --allow-silent-cpu, opt-in --ci)."""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import unittest

HARNESS_PROBE = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "sandbox_harness_probe.py"


def _py(*args: str, env: dict[str, str] | None = None, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-X", "utf8", "-B", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=timeout,
    )


class TestSandboxHarnessIntelligence(unittest.TestCase):
    def test_four_way_diagnosis_active_vs_chatty_vs_idle_vs_silent_cpu(self) -> None:
        # 1. Monotonic training steps -> TIMEOUT_ACTIVE_PROGRESS (zero FP on training logs)
        r_active = _py(
            str(HARNESS_PROBE), "run", "--timeout", "1.4", "--json", "--",
            sys.executable, "-u", "-c",
            "import time\nfor i in range(1, 80):\n    print(f'step {i} loss={2.5/(1+i*0.05):.3f}', flush=True)\n    time.sleep(0.06)\n",
        )
        self.assertEqual(r_active.returncode, 5, r_active.stdout + r_active.stderr)
        d1 = json.loads(r_active.stdout)
        self.assertEqual((d1["status"], d1["diagnosis"]), ("TIMEOUT", "TIMEOUT_ACTIVE_PROGRESS"))
        self.assertIn("Do NOT declare an environment limit", d1["recommended_action"])

        # 2. Timestamped error/retry loop -> CHATTY_SPIN_LOOP
        r_chatty = _py(
            str(HARNESS_PROBE), "run", "--timeout", "1.4", "--json", "--",
            sys.executable, "-u", "-c",
            "import time\ni=0\nwhile True:\n    i+=1\n    print(f'[03:05:{i%60:02d}] attempt {i}: ECONNREFUSED 127.0.0.1:5432', flush=True)\n    time.sleep(0.05)\n",
        )
        self.assertEqual(r_chatty.returncode, 5, r_chatty.stdout + r_chatty.stderr)
        d2 = json.loads(r_chatty.stdout)
        self.assertEqual((d2["status"], d2["diagnosis"]), ("TIMEOUT", "CHATTY_SPIN_LOOP"))
        self.assertIn("Do NOT raise timeout", d2["recommended_action"])

        # 3. Idle sleep hang -> IDLE_DEADLOCK_HANG (exit 6)
        r_idle = _py(
            str(HARNESS_PROBE), "run", "--timeout", "10", "--stall-timeout", "1.0", "--json", "--",
            sys.executable, "-c", "import time; time.sleep(10)",
        )
        self.assertEqual(r_idle.returncode, 6, r_idle.stdout + r_idle.stderr)
        d3 = json.loads(r_idle.stdout)
        self.assertEqual((d3["status"], d3["diagnosis"]), ("STALL_HANG", "IDLE_DEADLOCK_HANG"))
        self.assertLess(d3["elapsed_sec"], 5.0)

        # 4. Silent CPU compute -> SILENT_CPU_BURN (distinct from idle deadlock)
        r_cpu = _py(
            str(HARNESS_PROBE), "run", "--timeout", "10", "--stall-timeout", "1.0", "--json", "--",
            sys.executable, "-c", "s=0\nfor i in range(10**9): s+=(i*i)&0xFF\n",
        )
        self.assertEqual(r_cpu.returncode, 6, r_cpu.stdout + r_cpu.stderr)
        d4 = json.loads(r_cpu.stdout)
        self.assertEqual((d4["status"], d4["diagnosis"]), ("STALL_HANG", "SILENT_CPU_BURN"))
        if d4["cpu_delta_sec"] is not None:
            self.assertGreaterEqual(d4["cpu_delta_sec"], 0.05)

    def test_allow_silent_cpu_lets_compute_finish_while_killing_idle_deadlock(self) -> None:
        r_ok = _py(
            str(HARNESS_PROBE), "run", "--timeout", "10", "--stall-timeout", "0.7", "--allow-silent-cpu", "--json", "--",
            sys.executable, "-c",
            "import time\nt0=time.monotonic()\ns=0\nwhile time.monotonic()-t0 < 1.5:\n    for i in range(50000): s += (i*i)&0xFF\nprint('DONE', s)\n",
        )
        self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
        self.assertIn("DONE", json.loads(r_ok.stdout)["stdout"])

        r_dead = _py(
            str(HARNESS_PROBE), "run", "--timeout", "10", "--stall-timeout", "0.8", "--allow-silent-cpu", "--json", "--",
            sys.executable, "-c", "import time; time.sleep(10)",
        )
        self.assertEqual(r_dead.returncode, 6, r_dead.stdout + r_dead.stderr)
        self.assertEqual(json.loads(r_dead.stdout)["diagnosis"], "IDLE_DEADLOCK_HANG")

    def test_non_interactive_env_without_default_ci_and_opt_in_ci(self) -> None:
        env_clean = {k: v for k, v in os.environ.items() if k != "CI"}
        r_default = _py(
            str(HARNESS_PROBE), "run", "--timeout", "5", "--json", "--",
            sys.executable, "-c",
            "import os\nassert 'CI' not in os.environ\nassert os.environ.get('GIT_TERMINAL_PROMPT') == '0'\n"
            "try:\n    input('prompt: ')\nexcept EOFError:\n    print('EOF_OK')\n",
            env=env_clean,
        )
        self.assertEqual(r_default.returncode, 0, r_default.stdout + r_default.stderr)
        self.assertIn("EOF_OK", json.loads(r_default.stdout)["stdout"])

        r_ci = _py(
            str(HARNESS_PROBE), "run", "--timeout", "5", "--ci", "--json", "--",
            sys.executable, "-c", "import os; assert os.environ.get('CI') == 'true'; print('CI_OPTIN_OK')",
            env=env_clean,
        )
        self.assertEqual(r_ci.returncode, 0, r_ci.stdout + r_ci.stderr)
        self.assertIn("CI_OPTIN_OK", json.loads(r_ci.stdout)["stdout"])

    def test_short_lines_count_as_output_at_once(self) -> None:
        # A short line every 0.5 s is progress, not a stall, although 4096 bytes never come together.
        # 5 s leaves room for a slow interpreter start on a busy machine; the lines go on well past it.
        r = _py(
            str(HARNESS_PROBE), "run", "--timeout", "25", "--stall-timeout", "5", "--json", "--",
            sys.executable, "-u", "-c", "import time\nfor i in range(15):\n    print('step', i, flush=True)\n    time.sleep(0.5)\n",
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("step 14", json.loads(r.stdout)["stdout"])

    def test_ps_time_parser_handles_bsd_macos_and_posix_formats(self) -> None:
        sys.path.insert(0, str(HARNESS_PROBE.parent))
        try:
            import sandbox_harness_probe as shp  # type: ignore[import-not-found]
        finally:
            sys.path.pop(0)
        self.assertAlmostEqual(shp._parse_ps_time("0:00.85"), 0.85)
        self.assertAlmostEqual(shp._parse_ps_time("1:23.45"), 83.45)
        self.assertAlmostEqual(shp._parse_ps_time("02:03:04"), 7384.0)
        self.assertAlmostEqual(shp._parse_ps_time("1-02:03:04.50"), 93784.50)


if __name__ == "__main__":
    unittest.main()
