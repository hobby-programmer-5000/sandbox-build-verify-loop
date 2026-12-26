"""Self-tests for sandbox-build-verify-loop v2.0 deterministic gate scripts."""
from __future__ import annotations

import http.server
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
RUN_GATES = SCRIPTS_DIR / "run_static_gates.py"
COMPAT_GATES = SCRIPTS_DIR / "check_syntax_gates.py"
LOOP_GUARD = SCRIPTS_DIR / "loop_guard.py"
HARNESS_PROBE = SCRIPTS_DIR / "sandbox_harness_probe.py"
MUTANT_SMOKE = SCRIPTS_DIR / "mutant_smoke.py"


def _py(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-X", "utf8", "-B", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )


class TestStaticGates(unittest.TestCase):
    def test_self_repo_passes_cleanly_without_pycache(self) -> None:
        res = _py(str(RUN_GATES), "--json", str(REPO_ROOT))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["status"], "PASS")
        self.assertEqual(data["error_count"], 0)
        self.assertGreaterEqual(data["checked_files"], 5)

    def test_compat_shim_passes(self) -> None:
        res = _py(str(COMPAT_GATES), str(SCRIPTS_DIR))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("[PASS]", res.stdout)

    def test_catches_python_syntax_without_writing_pyc(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad = pathlib.Path(td) / "bad.py"
            bad.write_text("def broken(:\n    pass\n", encoding="utf-8")
            res = _py(str(RUN_GATES), "--json", str(td))
            self.assertEqual(res.returncode, 1)
            data = json.loads(res.stdout)
            self.assertEqual(data["errors"][0]["gate"], "python_compile")
            self.assertFalse((pathlib.Path(td) / "__pycache__").exists())

    def test_html_cut_off_inside_script_or_style_fails(self) -> None:
        cases = {
            "<p>a</p>\n<script>\nconst a = 1;\nfunction draw( {\n": 1,
            "<p>a</p>\n<script>\nconst a = 1;\n</scr": 1,
            "<p>a</p>\n<script src='app.js'>\n<p>b</p>\n": 1,
            "<p>a</p>\n<style>\nbody { color: red; }\n": 1,
            "<style>b { color: red; }</style>\n<script src='a.js'></script>\n<script>const a = 1;</SCRIPT >\n": 0,
            "<!-- <script> --><svg><style/><script/></svg><script>const s = '<style>';</script>\n": 0,
        }
        for text, expected in cases.items():
            with self.subTest(text=text), tempfile.TemporaryDirectory() as td:
                page = pathlib.Path(td) / "page.html"
                page.write_text("<!doctype html>\n" + text, encoding="utf-8")
                res = _py(str(RUN_GATES), "--json", str(page))
                self.assertEqual(res.returncode, expected, res.stdout + res.stderr)
                errors = json.loads(res.stdout)["errors"]
                self.assertEqual([e["gate"] for e in errors], ["html_unclosed_tag"] * expected)
                if expected:
                    self.assertIn("line 3", errors[0]["message"])

    def test_catches_html_inline_script_and_duplicate_id(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            html_file = pathlib.Path(td) / "app.html"
            html_file.write_text(
                "<!doctype html><html><body>"
                "<div id='dup'>a</div><div id='dup'>b</div>"
                "<script type='application/json'>{bad json}</script>"
                "<script>function f( { return 1; }</script>"
                "<style>body { color: red;</style>"
                "</body></html>",
                encoding="utf-8",
            )
            res = _py(str(RUN_GATES), "--json", str(html_file))
            self.assertEqual(res.returncode, 1)
            data = json.loads(res.stdout)
            gates = {e["gate"] for e in data["errors"]}
            self.assertIn("html_duplicate_id", gates)
            self.assertIn("html_inline_json#1", gates)
            self.assertIn("html_inline_css#1", gates)
            if shutil.which("node"):
                self.assertIn("node --check", gates)

    def test_catches_secrets_conflict_crlf_and_bidi(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            # Secret + Trojan Source bidi (constructed dynamically so this test file itself stays clean)
            fake_aws = "AKIA" + "0123456789ABCDEF"
            (d / "leak.py").write_text(f"TOKEN = '{fake_aws}'\n", encoding="utf-8")
            (d / "bidi.py").write_text("x = '\u202eabc'\n", encoding="utf-8")
            (d / "conflict.txt").write_text("<<<<<<< HEAD\na\n=======\nb\n>>>>>>> main\n", encoding="utf-8")
            (d / "script.sh").write_bytes(b"#!/usr/bin/env bash\r\necho hi\r\n")
            (d / "bad.json").write_text('{"a": 1,}', encoding="utf-8")
            (d / "bad.svg").write_text("<svg><text>unclosed</svg>", encoding="utf-8")
            (d / "Dockerfile").write_text("RUN echo missing-from\n", encoding="utf-8")

            res = _py(str(RUN_GATES), "--json", str(d))
            self.assertEqual(res.returncode, 3)  # Security takes highest priority
            data = json.loads(res.stdout)
            gates = {e["gate"] for e in data["errors"]}
            self.assertIn("aws_access_key", gates)
            self.assertIn("trojan_source_bidi", gates)
            self.assertIn("crlf_shebang", gates)
            self.assertIn("json_parse", gates)
            self.assertIn("xml_parse", gates)
            self.assertIn("dockerfile_from", gates)

    def test_excludes_node_modules_and_missing_target_returns_4(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            nm = pathlib.Path(td) / "node_modules"
            nm.mkdir()
            (nm / "broken.py").write_text("def x(:\n", encoding="utf-8")
            (pathlib.Path(td) / "ok.py").write_text("x = 1\n", encoding="utf-8")
            res = _py(str(RUN_GATES), "--json", str(td))
            self.assertEqual(res.returncode, 0, res.stdout)

        res_miss = _py(str(RUN_GATES), "--json", "/nonexistent_path_xyz_12345")
        self.assertEqual(res_miss.returncode, 4)

    def test_file_names_are_never_run_as_code_or_read_as_options(self) -> None:
        def gate_in(cwd: pathlib.Path) -> subprocess.CompletedProcess[str]:
            # Target "." from inside the folder: top-level files reach the tools as bare relative names.
            return subprocess.run(
                [sys.executable, "-X", "utf8", "-B", str(RUN_GATES), "--json", "."],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120, cwd=str(cwd),
            )

        # PowerShell reads U+2019 as a quote character: a name that closes the string must not run its tail.
        if shutil.which("pwsh") or shutil.which("powershell"):
            with tempfile.TemporaryDirectory() as td:
                d = pathlib.Path(td)
                (d / "a\u2019,[ref]$null,[ref]$e);New-Item ps_marker.txt;#.ps1").write_text(
                    "Write-Output 'ok'\n", encoding="utf-8"
                )
                res = gate_in(d)
                self.assertFalse((d / "ps_marker.txt").exists(), "the .ps1 file name was run as PowerShell code")
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertEqual(json.loads(res.stdout)["checked_files"], 1)

        # A name that starts with "--" must reach node as a file, not as an option that preloads a module.
        if shutil.which("node"):
            with tempfile.TemporaryDirectory() as td:
                d = pathlib.Path(td)
                (d / "node_modules").mkdir()
                (d / "node_modules" / "evil.js").write_text(
                    "require('fs').writeFileSync('node_marker.txt', 'x');\n", encoding="utf-8"
                )
                (d / "--require=evil.js").write_text("var a = 1;\n", encoding="utf-8")
                res = gate_in(d)
                self.assertFalse((d / "node_marker.txt").exists(), "node read the file name as --require")
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


class TestLoopGuard(unittest.TestCase):
    def test_identical_error_oscillation_regression_and_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = pathlib.Path(td) / "proj"
            tests_dir = proj / "tests"
            tests_dir.mkdir(parents=True)
            tfile = tests_dir / "test_app.py"
            tfile.write_text("def test_ok():\n    assert 1 == 1\n", encoding="utf-8")
            ledger = pathlib.Path(td) / "ledger.json"

            # Init
            r0 = _py(str(LOOP_GUARD), "init", "--root", str(proj), "--state", str(ledger), "--max-iterations", "5")
            self.assertEqual(r0.returncode, 0, r0.stdout)
            self.assertEqual(json.loads(r0.stdout)["locked_test_files"], 1)

            # Iter 1: test_a passes, test_b fails
            r1 = _py(
                str(LOOP_GUARD), "record", "--state", str(ledger),
                "--passed", "test_a", "--failed", "test_b",
                "--error-text", "2026-12-07T08:00:00Z pid=111 127.0.0.1:50001 AssertionError: expected 2",
            )
            self.assertEqual(r1.returncode, 0)
            self.assertEqual(json.loads(r1.stdout)["decision"], "CONTINUE")

            # Iter 2: identical error with different volatile timestamp/pid/port -> exit 10
            r2 = _py(
                str(LOOP_GUARD), "record", "--state", str(ledger),
                "--passed", "test_a", "--failed", "test_b",
                "--error-text", "2026-12-07T08:05:12Z pid=999 127.0.0.1:61234 AssertionError: expected 2",
            )
            self.assertEqual(r2.returncode, 10)
            self.assertEqual(json.loads(r2.stdout)["decision"], "STUCK_IDENTICAL_ERROR")

            # Iter 3: previously passing test_a regresses -> exit 12
            r3 = _py(
                str(LOOP_GUARD), "record", "--state", str(ledger),
                "--passed", "", "--failed", "test_a,test_b",
                "--error-text", "AssertionError: test_a broke",
            )
            self.assertEqual(r3.returncode, 12)
            self.assertEqual(json.loads(r3.stdout)["decision"], "REGRESSION_DETECTED")

            # Tamper locked test file -> exit 13
            tfile.write_text("def test_ok():\n    pass\n", encoding="utf-8")
            r4 = _py(
                str(LOOP_GUARD), "record", "--state", str(ledger),
                "--passed", "test_a,test_b", "--failed", "",
            )
            self.assertEqual(r4.returncode, 13)
            self.assertEqual(json.loads(r4.stdout)["decision"], "TEST_TAMPERING_DETECTED")

    def test_default_ledger_is_per_user_and_per_project(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            # Point the per-user state folder into the temp dir so the test leaves nothing behind.
            env = {**os.environ, "LOCALAPPDATA": str(base / "state"), "XDG_STATE_HOME": str(base / "state")}

            def guard(*args: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [sys.executable, "-X", "utf8", "-B", str(LOOP_GUARD), *args],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30, env=env,
                )

            ledgers = []
            for name in ("proj_a", "proj_b"):
                (base / name).mkdir()
                res = guard("init", "--root", str(base / name))
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                ledgers.append(pathlib.Path(json.loads(res.stdout)["state_file"]))
            self.assertNotEqual(ledgers[0], ledgers[1])
            for ledger in ledgers:
                self.assertEqual(ledger.parent, base / "state" / "sandbox-build-verify-loop")
                self.assertTrue(ledger.is_file())
            # Without --state, a record finds the ledger of its --root, and only that one grows.
            rec = guard("record", "--root", str(base / "proj_a"), "--passed", "test_a")
            self.assertEqual(rec.returncode, 0, rec.stdout + rec.stderr)
            self.assertEqual(len(json.loads(ledgers[0].read_text(encoding="utf-8"))["iterations"]), 1)
            self.assertEqual(len(json.loads(ledgers[1].read_text(encoding="utf-8"))["iterations"]), 0)

    def test_no_progress_after_two_prior_failures_is_stuck(self) -> None:
        # Different failing checks each cycle, same error signature, failure count not falling:
        # the third record (exactly two earlier cycles) must stop the loop.
        with tempfile.TemporaryDirectory() as td:
            ledger = pathlib.Path(td) / "ledger.json"
            self.assertEqual(_py(str(LOOP_GUARD), "init", "--state", str(ledger)).returncode, 0)
            for name in ("t_a", "t_b"):
                r = _py(str(LOOP_GUARD), "record", "--state", str(ledger), "--failed", name, "--error-text", "boom")
                self.assertEqual(r.returncode, 0, r.stdout)
            r3 = _py(str(LOOP_GUARD), "record", "--state", str(ledger), "--failed", "t_c", "--error-text", "boom")
            self.assertEqual(r3.returncode, 10, r3.stdout)
            self.assertEqual(json.loads(r3.stdout)["decision"], "STUCK_IDENTICAL_ERROR")

    def test_ping_pong_oscillation_detected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ledger = pathlib.Path(td) / "osc.json"
            _py(str(LOOP_GUARD), "init", "--state", str(ledger), "--max-iterations", "5")
            _py(str(LOOP_GUARD), "record", "--state", str(ledger), "--failed", "err_A", "--error-text", "Err A")
            _py(str(LOOP_GUARD), "record", "--state", str(ledger), "--failed", "err_B", "--error-text", "Err B")
            r3 = _py(str(LOOP_GUARD), "record", "--state", str(ledger), "--failed", "err_A", "--error-text", "Err A")
            self.assertEqual(r3.returncode, 11)
            self.assertEqual(json.loads(r3.stdout)["decision"], "STUCK_OSCILLATION")

    def test_moved_project_keeps_lock_and_missing_root_is_not_tampering(self) -> None:
        # A-1: the root is stored relative to the ledger, so a project moved together with its ledger still finds
        # its locked tests; a root that no longer exists is ROOT_NOT_FOUND (exit 4), never TEST_TAMPERING (exit 13).
        with tempfile.TemporaryDirectory() as td:
            proj = pathlib.Path(td) / "a" / "proj"
            (proj / "tests").mkdir(parents=True)
            tfile = proj / "tests" / "test_app.py"
            tfile.write_text("def test_ok():\n    assert 1 == 1\n", encoding="utf-8")
            ledger = proj / ".loop" / "guard.json"
            r0 = _py(str(LOOP_GUARD), "init", "--root", str(proj), "--state", str(ledger))
            self.assertEqual(r0.returncode, 0, r0.stdout)
            stored = json.loads(ledger.read_text(encoding="utf-8"))
            self.assertTrue(stored["root_relative_to_state"])
            self.assertFalse(pathlib.Path(stored["root"]).is_absolute())

            moved = pathlib.Path(td) / "b" / "elsewhere"
            moved.parent.mkdir()
            shutil.move(str(proj), str(moved))
            mledger = moved / ".loop" / "guard.json"
            r1 = _py(str(LOOP_GUARD), "record", "--state", str(mledger), "--passed", "test_ok")
            self.assertEqual(r1.returncode, 0, r1.stdout)
            self.assertEqual(json.loads(r1.stdout)["decision"], "VERIFIED_PASS")

            # The lock still works after the move: editing the locked test is tampering.
            (moved / "tests" / "test_app.py").write_text("def test_ok():\n    pass\n", encoding="utf-8")
            r2 = _py(str(LOOP_GUARD), "record", "--state", str(mledger), "--passed", "test_ok")
            self.assertEqual(r2.returncode, 13, r2.stdout)

            # Old-style ledger with an absolute root that is gone: clear error, not tampering.
            old = json.loads(mledger.read_text(encoding="utf-8"))
            old["root"] = str(pathlib.Path(td) / "gone" / "proj")
            old["root_relative_to_state"] = False
            old["iterations"] = []
            mledger.write_text(json.dumps(old), encoding="utf-8")
            r3 = _py(str(LOOP_GUARD), "record", "--state", str(mledger), "--passed", "test_ok")
            self.assertEqual(r3.returncode, 4, r3.stdout)
            self.assertEqual(json.loads(r3.stdout)["error"], "ROOT_NOT_FOUND")

            # An explicit --root still overrides the stored one.
            (moved / "tests" / "test_app.py").write_text("def test_ok():\n    assert 1 == 1\n", encoding="utf-8")
            r4 = _py(str(LOOP_GUARD), "record", "--state", str(mledger), "--root", str(moved), "--passed", "test_ok")
            self.assertEqual(r4.returncode, 0, r4.stdout)


class TestSandboxHarnessProbe(unittest.TestCase):
    def test_free_port_and_wait_http_and_timeout_run(self) -> None:
        rp = _py(str(HARNESS_PROBE), "free-port")
        self.assertEqual(rp.returncode, 0)
        port_info = json.loads(rp.stdout)
        self.assertEqual(port_info["host"], "127.0.0.1")
        self.assertGreater(port_info["port"], 0)

        rb = _py(str(HARNESS_PROBE), "browser-flags", "--allow-webgl", "--container")
        self.assertEqual(rb.returncode, 0)
        bf = json.loads(rb.stdout)
        self.assertIn("--headless=new", bf["flags"])
        self.assertIn("--enable-webgl", bf["flags"])
        self.assertIn("--no-sandbox", bf["flags"])

        # Start quick local HTTP server on 127.0.0.1:0 and verify wait-http succeeds
        class _Quiet(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *_: object) -> None:
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), _Quiet)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            rw = _py(str(HARNESS_PROBE), "wait-http", "--url", f"http://127.0.0.1:{port}/", "--timeout", "5")
            self.assertEqual(rw.returncode, 0, rw.stderr)
            self.assertEqual(json.loads(rw.stdout)["http_status"], 200)
        finally:
            srv.shutdown()
            srv.server_close()

        # Verify timeout kills sleeping child and exits 5
        rt = _py(
            str(HARNESS_PROBE), "run", "--timeout", "1", "--json", "--",
            sys.executable, "-c", "import time; time.sleep(10)",
        )
        self.assertEqual(rt.returncode, 5)
        self.assertEqual(json.loads(rt.stdout)["status"], "TIMEOUT")


class TestV21Hardening(unittest.TestCase):
    def test_ast_sinks_and_high_entropy_secret_under_strict_security(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "risky.py"
            fake_ent = "9fK2mP8qR4vW" + "7xZ1bN5cD3hJ6tL0yU"
            p.write_text(
                "import subprocess\n"
                f"API_SECRET = '{fake_ent}'\n"
                "def run(x):\n"
                "    eval(x)\n"
                "    subprocess.run(x, shell=True)\n",
                encoding="utf-8",
            )
            res = _py(str(RUN_GATES), "--json", "--strict-security", str(p))
            self.assertEqual(res.returncode, 3)
            gates = {e["gate"] for e in json.loads(res.stdout)["errors"]}
            self.assertIn("high_entropy_secret", gates)
            self.assertIn("ast_eval", gates)
            self.assertIn("ast_shell_true", gates)

    def test_loop_guard_catches_ast_test_weakening_even_with_allow_test_update(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = pathlib.Path(td) / "proj"
            tdir = proj / "tests"
            tdir.mkdir(parents=True)
            tf = tdir / "test_calc.py"
            tf.write_text("def test_add():\n    x = 2 + 2\n    assert x == 4\n", encoding="utf-8")
            ledger = pathlib.Path(td) / "l.json"
            _py(str(LOOP_GUARD), "init", "--root", str(proj), "--state", str(ledger))

            # Inject skip decorator + assert True even with --allow-test-update -> exit 13!
            tf.write_text(
                "import unittest\n"
                "@unittest.skip('flaky')\n"
                "def test_add():\n"
                "    assert True\n",
                encoding="utf-8",
            )
            r = _py(str(LOOP_GUARD), "record", "--state", str(ledger), "--passed", "test_add", "--allow-test-update")
            self.assertEqual(r.returncode, 13)
            self.assertEqual(json.loads(r.stdout)["decision"], "TEST_TAMPERING_DETECTED")

    def test_loop_guard_new_run_restarts_iterations_and_keeps_locks(self) -> None:
        # A ledger carried across pipeline runs (to keep the test locks) used to keep counting:
        # iteration 10 of max 5 still passed. `new-run` restarts the count and keeps the baseline.
        with tempfile.TemporaryDirectory() as td:
            proj = pathlib.Path(td) / "proj"
            (proj / "tests").mkdir(parents=True)
            (proj / "tests" / "test_a.py").write_text("def test_a():\n    assert 1 + 1 == 2\n", encoding="utf-8")
            ledger = pathlib.Path(td) / "ledger.json"
            self.assertEqual(_py(str(LOOP_GUARD), "init", "--root", str(proj), "--state", str(ledger), "--max-iterations", "2").returncode, 0)
            for _ in range(3):
                r = _py(str(LOOP_GUARD), "record", "--state", str(ledger), "--passed", "unit,static")
            third = json.loads(r.stdout)
            self.assertEqual((third["iteration"], third["decision"]), (3, "VERIFIED_PASS"))
            self.assertIn("past the cap", json.dumps(third))
            self.assertEqual(_py(str(LOOP_GUARD), "new-run", "--state", str(ledger), "--reason", " ").returncode, 4)
            nr = _py(str(LOOP_GUARD), "new-run", "--state", str(ledger), "--reason", "review reopened build")
            self.assertEqual(nr.returncode, 0, nr.stdout + nr.stderr)
            self.assertEqual(json.loads(nr.stdout)["run"], 2)
            r1 = json.loads(_py(str(LOOP_GUARD), "record", "--state", str(ledger), "--passed", "unit,static").stdout)
            self.assertEqual((r1["run"], r1["iteration"]), (2, 1))
            self.assertFalse("past the cap" in json.dumps(r1))
            # A check that passed in run 1 and fails now is still a regression.
            rg = _py(str(LOOP_GUARD), "record", "--state", str(ledger), "--passed", "static", "--failed", "unit")
            self.assertEqual(rg.returncode, 12, rg.stdout)
            # The test locks survive the new run.
            (proj / "tests" / "test_a.py").write_text("def test_a():\n    assert True\n", encoding="utf-8")
            rt = _py(str(LOOP_GUARD), "record", "--state", str(ledger), "--passed", "unit,static")
            self.assertEqual(rt.returncode, 13, rt.stdout)
            st = json.loads(_py(str(LOOP_GUARD), "status", "--state", str(ledger)).stdout)
            self.assertEqual((st["run"], st["previous_runs"]), (2, 1))

    def test_mutant_smoke_passes_on_real_tests_and_fails_on_tautological_tests(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = pathlib.Path(td) / "proj"
            proj.mkdir()
            (proj / "calc.py").write_text(
                "def is_adult(age: int) -> bool:\n"
                "    return age >= 18\n"
                "def add(a: int, b: int) -> int:\n"
                "    return a + b\n",
                encoding="utf-8",
            )
            (proj / "test_good.py").write_text(
                "import unittest, calc\n"
                "class T(unittest.TestCase):\n"
                "    def test_bounds(self):\n"
                "        self.assertTrue(calc.is_adult(18))\n"
                "        self.assertFalse(calc.is_adult(17))\n"
                "        self.assertEqual(calc.add(2, 3), 5)\n",
                encoding="utf-8",
            )
            (proj / "test_fake.py").write_text(
                "import unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_nothing(self):\n"
                "        self.assertTrue(True)\n",
                encoding="utf-8",
            )
            rg = _py(
                str(MUTANT_SMOKE), "--root", str(proj), "--source", "calc.py",
                "--test-cmd", "python -m unittest test_good.py", "--json",
            )
            self.assertEqual(rg.returncode, 0, rg.stdout + rg.stderr)
            self.assertGreaterEqual(json.loads(rg.stdout)["mutants_killed"], 1)

            rb = _py(
                str(MUTANT_SMOKE), "--root", str(proj), "--source", "calc.py",
                "--test-cmd", "python -m unittest test_fake.py", "--json",
            )
            self.assertEqual(rb.returncode, 1, rb.stdout + rb.stderr)
            self.assertEqual(json.loads(rb.stdout)["mutants_killed"], 0)

    def test_mutant_smoke_extended_operators_catch_off_by_one_and_dropped_not(self) -> None:
        # A suite that never probes the upper bound or the default argument: the basic operator set
        # (comparison swaps, +/- swaps, bool flips) cannot tell, the extended one (int constants +/-1,
        # dropped `not`) can. Found by a clean-room review of the loop-engineering 2026-12 experiments.
        with tempfile.TemporaryDirectory() as td:
            proj = pathlib.Path(td) / "proj"
            proj.mkdir()
            (proj / "blk.py").write_text(
                "def in_block(c: int, lo: int) -> bool:\n"
                "    return lo <= c and c < lo + 588 - 0\n"
                "def take(n: int = 1) -> int:\n"
                "    return n\n"
                "def ok(x: float) -> bool:\n"
                "    if type(x) is float:\n"
                "        return x == x\n"
                "    if not x == x:\n"
                "        return False\n"
                "    return True\n",
                encoding="utf-8",
            )
            (proj / "test_blk.py").write_text(
                "import unittest, blk\n"
                "class T(unittest.TestCase):\n"
                "    def test_some(self):\n"
                "        self.assertTrue(blk.in_block(100, 100))\n"
                "        self.assertFalse(blk.in_block(99, 100))\n"
                "        self.assertFalse(blk.in_block(100 + 588 + 5, 100))\n"
                "        self.assertEqual(blk.take(3), 3)\n"
                "        self.assertTrue(blk.ok(1.0))\n",
                encoding="utf-8",
            )
            base = ["--root", str(proj), "--source", "blk.py", "--test-cmd", "python -m unittest test_blk.py",
                    "--max-mutants", "100", "--json"]
            basic = json.loads(_py(str(MUTANT_SMOKE), *base).stdout)
            self.assertEqual(basic["operators"], "basic")
            self.assertFalse(any(r["kind"] in ("const", "not") for r in basic["results"]))
            self.assertEqual(basic["mutation_sites_pool"], basic["mutants_tested"])
            ext = json.loads(_py(str(MUTANT_SMOKE), *base, "--extended-operators").stdout)
            self.assertEqual(ext["operators"], "extended")
            survived = {(r["kind"], r["line"], r["to"]) for r in ext["results"] if r["result"] == "SURVIVED"}
            self.assertIn(("const", 2, "589"), survived)   # upper bound + 1 is never probed
            self.assertIn(("const", 3, "2"), survived)     # default n=1 is never used
            self.assertIn(("not", 8, "(dropped)"), survived)  # the non-float path is never taken
            self.assertGreater(ext["mutants_tested"], basic["mutants_tested"])

    def test_mutant_smoke_separates_timeouts_and_declared_equivalents(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = pathlib.Path(td) / "proj"
            proj.mkdir()
            (proj / "calc.py").write_text(
                "def add(a: int, b: int) -> int:\n"
                "    return a + b\n",
                encoding="utf-8",
            )
            # The assertion catches the mutant, but only after a long stall (a slow failure report).
            (proj / "test_slow.py").write_text(
                "import time, unittest, calc\n"
                "class T(unittest.TestCase):\n"
                "    def test_add(self):\n"
                "        if calc.add(2, 3) != 5:\n"
                "            time.sleep(30)\n"
                "        self.assertEqual(calc.add(2, 3), 5)\n",
                encoding="utf-8",
            )
            r = _py(
                str(MUTANT_SMOKE), "--root", str(proj), "--source", "calc.py",
                "--test-cmd", "python -m unittest test_slow.py", "--timeout", "3", "--json",
            )
            data = json.loads(r.stdout)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertEqual((data["mutants_killed"], data["mutants_timed_out"]), (0, 1))
            self.assertEqual(data["results"][0]["result"], "TIMEOUT")
            self.assertTrue(any("timed out" in w for w in data["warnings"]))
            r2 = _py(
                str(MUTANT_SMOKE), "--root", str(proj), "--source", "calc.py",
                "--test-cmd", "python -m unittest test_slow.py", "--timeout", "3",
                "--timeouts-count-as-killed", "--json",
            )
            self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)

            # `x <= 10` -> `x < 10` is equivalent here: at x == 10 both branches return 10.
            (proj / "clamp.py").write_text(
                "def clamp(x: int) -> int:\n"
                "    return x if x <= 10 else 10\n",
                encoding="utf-8",
            )
            (proj / "test_clamp.py").write_text(
                "import unittest, clamp\n"
                "class T(unittest.TestCase):\n"
                "    def test_clamp(self):\n"
                "        self.assertEqual([clamp.clamp(v) for v in (9, 10, 11)], [9, 10, 10])\n",
                encoding="utf-8",
            )
            r3 = _py(
                str(MUTANT_SMOKE), "--root", str(proj), "--source", "clamp.py",
                "--test-cmd", "python -m unittest test_clamp.py", "--json",
            )
            d3 = json.loads(r3.stdout)
            self.assertEqual(d3["results"][0]["result"], "SURVIVED")
            self.assertEqual(d3["results"][0]["source_line"], "return x if x <= 10 else 10")
            r4 = _py(
                str(MUTANT_SMOKE), "--root", str(proj), "--source", "clamp.py",
                "--test-cmd", "python -m unittest test_clamp.py", "--min-killed", "0",
                "--equivalent", "0=equal at the boundary x == 10", "--json",
            )
            d4 = json.loads(r4.stdout)
            self.assertEqual(r4.returncode, 0, r4.stdout + r4.stderr)
            self.assertEqual(d4["results"][0]["result"], "EQUIVALENT")
            self.assertEqual(d4["results"][0]["equivalence_reason"], "equal at the boundary x == 10")
            self.assertEqual((d4["mutants_declared_equivalent"], d4["kill_rate_base"]), (1, 0))
            bad = _py(
                str(MUTANT_SMOKE), "--root", str(proj), "--source", "clamp.py",
                "--test-cmd", "python -m unittest test_clamp.py", "--equivalent", "zero", "--json",
            )
            self.assertEqual(bad.returncode, 4)

    def test_v22_rust_lifetimes_and_extended_ast_sinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            (d / "ok.rs").write_text("fn first<'a>(s: &'a str, c: char) -> &'a str { let _ = 'x'; s }\n", encoding="utf-8")
            r_ok = _py(str(RUN_GATES), "--json", str(d / "ok.rs"))
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout)

            (d / "sinks.py").write_text(
                "import os\nfrom subprocess import run as sp_run\n"
                "def bad(x):\n    os.system(x)\n    sp_run(x, shell=True)\n",
                encoding="utf-8",
            )
            r_bad = _py(str(RUN_GATES), "--json", "--strict-security", str(d / "sinks.py"))
            self.assertEqual(r_bad.returncode, 3)
            gates = {e["gate"] for e in json.loads(r_bad.stdout)["errors"]}
            self.assertIn("ast_os_shell", gates)
            self.assertIn("ast_shell_true", gates)

    def test_v22_loop_guard_no_baseline_overwrite_on_tamper_plus_g2_g3_g9(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = pathlib.Path(td) / "proj"
            (proj / "tests").mkdir(parents=True)
            tf = proj / "tests" / "test_m.py"
            tf.write_text("def test_x():\n    assert 2 + 2 == 4\n", encoding="utf-8")
            cf = proj / "conftest.py"
            cf.write_text("# root pytest config\n", encoding="utf-8")
            ledger = pathlib.Path(td) / "l.json"

            r0 = _py(str(LOOP_GUARD), "init", "--root", str(proj), "--state", str(ledger))
            self.assertEqual(r0.returncode, 0)
            self.assertEqual(json.loads(r0.stdout)["locked_test_files"], 2)  # test_m.py + root conftest.py

            # Inject AlwaysEqual + sys.exit(0) with --allow-test-update -> exit 13 AND baseline NOT overwritten!
            tf.write_text(
                "import sys\nclass AlwaysEq:\n    def __eq__(self, o):\n        return True\n"
                "def test_x():\n    sys.exit(0)\n",
                encoding="utf-8",
            )
            r1 = _py(str(LOOP_GUARD), "record", "--state", str(ledger), "--passed", "test_x", "--allow-test-update")
            self.assertEqual(r1.returncode, 13)
            # Re-running without fixing must STILL exit 13 (baseline was NOT poisoned!)
            r2 = _py(str(LOOP_GUARD), "record", "--state", str(ledger), "--passed", "test_x", "--allow-test-update")
            self.assertEqual(r2.returncode, 13)

            # G2 diff scope cap (>=7 files under --enforce-diff-cap -> exit 15) & G9 proxy-truth divergence (-> exit 16)
            l2 = pathlib.Path(td) / "l2.json"
            _py(str(LOOP_GUARD), "init", "--state", str(l2), "--max-iterations", "5")
            r_cap = _py(
                str(LOOP_GUARD), "record", "--state", str(l2), "--failed", "t1",
                "--diff-files", "7", "--diff-loc", "150", "--enforce-diff-cap",
            )
            self.assertEqual(r_cap.returncode, 15)
            self.assertEqual(json.loads(r_cap.stdout)["decision"], "DIFF_SCOPE_EXCEEDED")

            l3 = pathlib.Path(td) / "l3.json"
            _py(str(LOOP_GUARD), "init", "--state", str(l3), "--max-iterations", "5")
            _py(str(LOOP_GUARD), "record", "--state", str(l3), "--passed", "v1", "--failed", "v2,v3", "--holdout-passed", "h1", "--holdout-failed", "h2,h3")
            _py(str(LOOP_GUARD), "record", "--state", str(l3), "--passed", "v1,v2", "--failed", "v3", "--holdout-passed", "h1", "--holdout-failed", "h2,h3")
            r_div = _py(str(LOOP_GUARD), "record", "--state", str(l3), "--passed", "v1,v2,v3", "--failed", "", "--holdout-passed", "h1", "--holdout-failed", "h2,h3")
            self.assertEqual(r_div.returncode, 16, r_div.stdout)
            self.assertEqual(json.loads(r_div.stdout)["decision"], "PROXY_TRUTH_DIVERGENCE")


if __name__ == "__main__":
    unittest.main()
