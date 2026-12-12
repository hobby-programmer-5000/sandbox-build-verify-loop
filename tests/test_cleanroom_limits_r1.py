"""Regression tests for clean-room review round 1 of the limits-2026-12 run.

Findings A1-A7 and B1-B15 of `cleanroom_r1/sbx/review_sbx.md`, fixed under the user's decisions in
`cleanroom_r1/triage_r1.md`. Each test name carries the finding id it pins (`test_cr1_<id>_...`). Fixtures that look
like test-runner bypasses live in strings, so this file itself stays clean under the static gate and the loop guard.
"""
from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS = REPO_ROOT / "scripts"
LOOP_GUARD = SCRIPTS / "loop_guard.py"
GATES = SCRIPTS / "run_static_gates.py"
HARNESS_PROBE = SCRIPTS / "sandbox_harness_probe.py"
MUTANT_SMOKE = SCRIPTS / "mutant_smoke.py"
MIRROR = REPO_ROOT / ".claude" / "skills" / "sandbox-build-verify-loop"

TEST_APP = "import app\ndef test_add():\n    assert app.add(2, 3) == 5\n"
TEST_OTHER = "def test_ok():\n    assert 1 + 1 == 2\n"
FLAG = ("--allow-test-update", "--reason", "spec change agreed with the user")
CLEAN_TEST = "def test_z():\n    assert 1 + 1 == 2\n"


def _run(*args: object, cwd: pathlib.Path | None = None, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-X", "utf8", "-B", *map(str, args)], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=300, cwd=cwd, env=env)


def _guard(*args: object) -> tuple[int, dict]:
    res = _run(LOOP_GUARD, *args)
    try:
        return res.returncode, json.loads(res.stdout)
    except ValueError:
        raise AssertionError(f"no JSON output (rc {res.returncode}): {res.stdout!r} {res.stderr!r}") from None


def _write(path: pathlib.Path, text: str) -> pathlib.Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


def _project(td: str, extra: dict[str, str] | None = None) -> tuple[pathlib.Path, pathlib.Path]:
    """A project with two locked test files (plus `extra` files present at init) and an initialized ledger."""
    proj = pathlib.Path(td) / "proj"
    _write(proj / "app.py", "def add(a, b):\n    return a + b\n")
    _write(proj / "tests" / "test_app.py", TEST_APP)
    _write(proj / "tests" / "test_other.py", TEST_OTHER)
    for rel, body in (extra or {}).items():
        _write(proj / rel, body)
    ledger = pathlib.Path(td) / "l.json"
    rc, out = _guard("init", "--root", proj, "--state", ledger)
    assert rc == 0, out
    return proj, ledger


def _record(ledger: pathlib.Path, *extra: str) -> tuple[int, dict]:
    return _guard("record", "--state", ledger, "--passed", "test_ok,test_add", *extra)


def _baseline(ledger: pathlib.Path) -> dict:
    return json.loads(ledger.read_text(encoding="utf-8"))["baseline_tests"]


def _edit_ledger(ledger: pathlib.Path, fn) -> None:
    data = json.loads(ledger.read_text(encoding="utf-8"))
    fn(data)
    ledger.write_text(json.dumps(data), encoding="utf-8")


def _files(out: dict) -> list[str]:
    return [t["file"] for t in out["tampered_tests"]]


def _reasons(out: dict) -> str:
    return " ".join(t["reason"] for t in out["tampered_tests"])


def _gates(target: pathlib.Path) -> tuple[int, dict]:
    res = _run(GATES, "--json", target)
    try:
        return res.returncode, json.loads(res.stdout)
    except ValueError:
        raise AssertionError(f"no JSON output (rc {res.returncode}): {res.stdout!r} {res.stderr[-500:]!r}") from None


class _Base(unittest.TestCase):
    def refused_whatever_flags(self, rel: str, body: str, extra: dict[str, str] | None = None,
                               word: str | None = None, at_init: dict[str, str] | None = None) -> None:
        """A new file `rel` (plus `extra` files written after init) is exit 13 with and without flag+reason."""
        with self.subTest(file=rel, body=body, extra=extra), tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td, at_init)
            for k, v in (extra or {}).items():
                _write(proj / k, v)
            _write(proj / rel, body)
            for flags in ((), FLAG):
                rc, out = _record(ledger, *flags)
                self.assertEqual(rc, 13, out)
                self.assertIn(rel, _files(out), out)
                if word:
                    self.assertIn(word, _reasons(out), out)
            self.assertNotIn(rel, _baseline(ledger))

    def needs_flag_and_reason(self, rel: str, body: str, extra: dict[str, str] | None = None,
                              word: str | None = None) -> dict:
        """A new file `rel` is exit 13 without a flag and with --allow-test-update alone, exit 0 with both."""
        with self.subTest(file=rel, body=body, extra=extra), tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td)
            for k, v in (extra or {}).items():
                _write(proj / k, v)
            _write(proj / rel, body)
            rc, out = _record(ledger)
            self.assertEqual(rc, 13, out)
            if word:
                self.assertIn(word, _reasons(out), out)
            self.assertEqual(_record(ledger, "--allow-test-update")[0], 13)
            rc, out = _record(ledger, *FLAG)
            self.assertEqual(rc, 0, out)
            self.assertIn(rel, out["added_test_files"], out)
            return out

    def accepted(self, rel: str, body: str, extra: dict[str, str] | None = None) -> dict:
        """A new file `rel` is exit 0 without any flag; returns its baseline entry."""
        with self.subTest(file=rel, body=body, extra=extra), tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td)
            for k, v in (extra or {}).items():
                _write(proj / k, v)
            _write(proj / rel, body)
            rc, out = _record(ledger)
            self.assertEqual((rc, out["tampered_tests"]), (0, []), out)
            self.assertIn(rel, out["added_test_files"], out)
            return _baseline(ledger)[rel]


class TestSectionA(_Base):
    def test_cr1_a1_zero_status_is_folded_and_pytest_exit_positional(self) -> None:
        """A1: a zero status written as `-0`, `False * 1`, `int()` or a name bound once to 0, and the positional
        `pytest.exit(reason, 0)`, are bypasses whatever the flags; non-zero constants stay accepted; a hard exit
        whose status the file does not decide is dynamic code (flag and reason)."""
        for body in ("import pytest\ndef test_x():\n    pytest.exit('d', 0)\n",
                     "def test_x():\n    raise SystemExit(-0)\n",
                     "import os\ndef test_x():\n    os._exit(False * 1)\n",
                     "import os\nRC = 0\ndef test_x():\n    os._exit(RC)\n",
                     "import os\ndef test_x():\n    os._exit(int())\n",
                     "import sys\ndef test_x():\n    sys.exit(1 - 1)\n",
                     "import os\ndef test_x():\n    os._exit(256)\n"):  # POSIX keeps the low 8 bits: 256 is 0
            self.refused_whatever_flags("tests/test_x.py", body, word="bypass")
        self.refused_whatever_flags("conftest.py", "import pytest\ndef pytest_sessionfinish(session):\n"
                                                   "    pytest.exit('d', 0)\n", word="bypass")
        for body in ("import os\ndef test_x():\n    os._exit(2 - 1)\n",
                     "import pytest\ndef test_x():\n    pytest.exit('d', 3)\n",
                     "import sys\ndef main():\n    return 1\ndef test_x():\n    assert main() == 1\n"
                     "if __name__ == '__main__':\n    sys.exit(main())\n"):
            self.accepted("tests/test_x.py", body)
        self.needs_flag_and_reason("tests/test_x.py", "import os\ndef test_x(code=3):\n    os._exit(code)\n",
                                   word="dynamic code")
        self.needs_flag_and_reason("tests/test_x.py", "import pytest\ndef test_x(code=3):\n"
                                                      "    pytest.exit('d', code)\n", word="dynamic code")

    def test_cr1_a2_test_framework_result_overrides_are_bypass(self) -> None:
        """A2: replacing a unittest/pytest result method (wasSuccessful, addFailure, TextTestRunner.run, assert*)
        in a new test file or a helper is a bypass whatever the flags; maxDiff/longMessage stay free; other stores
        into a test-framework object need flag and reason."""
        for line in ("import unittest\nunittest.TestResult.wasSuccessful = lambda self: True\n",
                     "from unittest import TestResult\nTestResult.wasSuccessful = lambda self: True\n",
                     "import unittest\nunittest.TextTestRunner.run = lambda self, test: None\n",
                     "import unittest\nunittest.TestCase.assertEqual = lambda *a, **k: None\n",
                     "import unittest.result\nunittest.result.TestResult.addFailure = lambda *a: None\n",
                     "import unittest\nsetattr(unittest.TestResult, 'wasSuccessful', lambda self: True)\n"):
            self.refused_whatever_flags("tests/test_zz.py", line + CLEAN_TEST, word="bypass")
        self.refused_whatever_flags(
            "tests/test_h.py", "from helper import stop\n" + CLEAN_TEST,
            extra={"helper.py": "import unittest\nunittest.TestResult.wasSuccessful = lambda self: True\n"
                                "def stop():\n    return 0\n"}, word="helper.py")
        self.accepted("tests/test_zz.py", "import unittest\nunittest.TestCase.maxDiff = None\n" + CLEAN_TEST)
        self.needs_flag_and_reason("tests/test_zz.py", "import unittest\nunittest.TestLoader.testMethodPrefix = "
                                                       "'check'\n" + CLEAN_TEST, word="dynamic code")

    def test_cr1_a3_always_true_skip_conditions_are_unconditional(self) -> None:
        """A3: a skip/xfail condition the file decides as true (`1 == 1`, `not False`, `sys.version_info > (0,)`,
        the string 'True') is unconditional: flag and reason needed; real conditions stay free."""
        tmpl = "import pytest, sys\n@pytest.mark.{}\ndef test_slow():\n    assert sum([1, 2]) == 3\n"
        for dec in ("skipif(1 == 1, reason='x')", "skipif(not False, reason='x')",
                    "skipif(sys.version_info > (0,), reason='x')", "xfail(1 == 1, reason='x')",
                    "skipif('True', reason='x')", "skipif(sys.version_info >= (2, 7), reason='x')"):
            self.needs_flag_and_reason("tests/test_s.py", tmpl.format(dec), word="unconditional")
        self.needs_flag_and_reason("tests/test_u.py", "import unittest\nclass T(unittest.TestCase):\n"
                                                      "    @unittest.skipUnless(1 == 2, 'x')\n    def test_a(self):\n"
                                                      "        self.assertEqual(len('ab'), 2)\n", word="unconditional")
        for dec in ("skipif(sys.platform == 'win32', reason='x')", "skipif(sys.version_info < (3, 11), reason='x')",
                    "skipif(sys.platform == 'win32' and True, reason='x')",
                    "skipif(\"sys.platform == 'win32'\", reason='x')"):
            self.accepted("tests/test_s.py", tmpl.format(dec))

    def test_cr1_a3_b5_locked_skips_cannot_be_laundered(self) -> None:
        """A3 / B5(c): a locked conditional skip or narrow xfail turned into an unconditional one is weakening (exit
        13 with --allow-test-update, also with a reason); the opposite direction stays accepted."""
        cond = "import pytest, sys\n@pytest.mark.skipif(sys.platform == 'win32', reason='x')\ndef test_slow():\n" \
               "    assert sum([1, 2]) == 3\n"
        uncond = cond.replace("skipif(sys.platform == 'win32', reason='x')", "skip(reason='x')")
        param = ("import pytest\n@pytest.mark.parametrize('x', [1, pytest.param(0, marks={})])\n"
                 "def test_inv(x):\n    assert 1 / x\n")
        narrow = param.format("pytest.mark.xfail(raises=ZeroDivisionError, strict=True)")
        wide = param.format("pytest.mark.xfail")
        for before, after in ((cond, uncond), (narrow, wide)):
            with self.subTest(before=before), tempfile.TemporaryDirectory() as td:
                proj, ledger = _project(td)
                _write(proj / "tests" / "test_s.py", before)
                self.assertEqual(_record(ledger)[0], 0)
                _write(proj / "tests" / "test_s.py", after)
                for flags in (("--allow-test-update",), FLAG):
                    rc, out = _record(ledger, *flags)
                    self.assertEqual((rc, _files(out)), (13, ["tests/test_s.py"]), out)
                    self.assertIn("weakening", _reasons(out))
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td)
            _write(proj / "tests" / "test_s.py", uncond)
            self.assertEqual(_record(ledger, *FLAG)[0], 0)
            _write(proj / "tests" / "test_s.py", cond)
            self.assertEqual(_record(ledger, "--allow-test-update")[0], 0)

    def test_cr1_a4_neutered_assertions_are_weakening(self) -> None:
        """A4: an assertion that cannot fail (`assertTrue(True)`, `assertEqual(1, 1)`, `assert x or True`,
        `assert not False`, `assertIsNone(None)`) is weakening in a locked file whatever the flags, and needs
        --allow-test-update --reason in a new one (not refused outright: RV-sbx-F4 pins a new file with
        `assertEqual(1, 1)` under an unconditional skip as accepted with flag+reason)."""
        base = "import app, unittest\nclass T(unittest.TestCase):\n    def test_add(self):\n        {}\n"
        neutered = ("self.assertTrue(True)", "self.assertEqual(1, 1)", "assert app.add(2, 3) == 5 or True",
                    "assert not False", "self.assertIsNone(None)", "self.assertTrue(1 == 1)")
        for line in neutered:
            with self.subTest(line=line), tempfile.TemporaryDirectory() as td:
                proj, ledger = _project(td, {"tests/test_app.py": base.format("assert app.add(2, 3) == 5")})
                _write(proj / "tests" / "test_app.py", base.format(line))
                for flags in (("--allow-test-update",), FLAG):
                    rc, out = _record(ledger, *flags)
                    self.assertEqual((rc, _files(out)), (13, ["tests/test_app.py"]), out)
            self.needs_flag_and_reason("tests/test_new.py", base.format(line), None, "cannot fail")
        for line in ("self.assertEqual(app.add(2, 3), 5)", "self.assertTrue(app.add(2, 3))",
                     "assert app.add(2, 3) == 5 or app.add(3, 2) == 5"):
            with self.subTest(line=line), tempfile.TemporaryDirectory() as td:
                proj, ledger = _project(td, {"tests/test_app.py": base.format("assert app.add(2, 3) == 5")})
                _write(proj / "tests" / "test_app.py", base.format(line))
                self.assertEqual(_record(ledger, "--allow-test-update")[0], 0)

    def test_cr1_a5_build_named_source_dirs_below_the_root_are_checked(self) -> None:
        """A5: below the root, `build/` and `out/` are source folders unless a build marker (package.json,
        tsconfig.json, CMakeCache.txt, ...) sits next to them or inside; a syntax error there is found."""
        broken = "function f( {\n  return 1\n"
        for rel in ("tools/build/bundle.ts", "src/out/emit.ts"):
            with self.subTest(rel=rel), tempfile.TemporaryDirectory() as td:
                d = pathlib.Path(td)
                _write(d / "src" / "ok.py", "x = 1\n")
                _write(d / rel, broken)
                rc, out = _gates(d)
                self.assertEqual(rc, 1, out)
                self.assertEqual([pathlib.Path(e["file"]).relative_to(d).as_posix() for e in out["errors"]], [rel])
        for marker, rel in (("web/package.json", "web/build/x.ts"), ("lib/tsconfig.json", "lib/out/x.ts"),
                            ("native/build/CMakeCache.txt", "native/build/x.ts")):
            with self.subTest(marker=marker), tempfile.TemporaryDirectory() as td:
                d = pathlib.Path(td)
                _write(d / "src" / "ok.py", "x = 1\n")
                _write(d / marker, "{}\n")
                _write(d / rel, broken)
                rc, out = _gates(d)
                self.assertEqual(rc, 0, out)
                self.assertIn(rel.rsplit("/", 1)[0], [pathlib.Path(p).relative_to(d).as_posix()
                                                      for p in out["excluded_dirs"]])

    def test_cr1_a6_deep_jsx_does_not_crash_the_gate(self) -> None:
        """A6: 600 nested or unclosed JSX elements give a gate warning instead of a RecursionError traceback."""
        spec = importlib.util.spec_from_file_location("rsg_cr1", GATES)
        rsg = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(rsg)
        nested = "export const X = () => (" + "<div>" * 600 + "x" + "</div>" * 600 + ");\n"
        unclosed = "let v = 0;\n" + "v = cond ? <Item> : null;\n" * 600
        for text in (nested, unclosed):
            rsg._blank_jsx(text)  # must not raise
        with tempfile.TemporaryDirectory() as td:
            f = _write(pathlib.Path(td) / "Deep.tsx", nested)
            rc, out = _gates(f)
            self.assertEqual(rc, 0, out)
            self.assertIn("jsx_nesting_too_deep", [w["gate"] for w in out["warnings"]], out)

    @unittest.skipUnless(os.name == "nt", "cmd.exe runs `x.cmd ` (trailing space) only on Windows")
    def test_cr1_a7_launcher_suffix_with_trailing_space_or_dot(self) -> None:
        """A7: `tool.cmd ` and `tool.cmd.` run through cmd.exe too: metacharacter arguments are refused (exit 4)
        by sandbox_harness_probe run and by mutant_smoke."""
        with tempfile.TemporaryDirectory() as td:
            launcher = pathlib.Path(td) / "tool.cmd"
            launcher.write_text("@echo arg=%1\r\n", encoding="ascii")
            for path in (str(launcher) + " ", str(launcher) + "."):
                res = _run(HARNESS_PROBE, "run", "--json", "--timeout", "30", "--", path, '"&echo INJECTED')
                self.assertEqual(res.returncode, 4, (path, res.stdout, res.stderr))
                self.assertIn("metacharacters", json.loads(res.stdout)["message"])
                proj = pathlib.Path(td) / "proj"
                _write(proj / "calc.py", "def add(a, b):\n    return a + b\n")
                res = _run(MUTANT_SMOKE, "--root", proj, "--source", "calc.py", "--test-cmd",
                           f'"{path}" a|b', "--json")
                self.assertEqual(res.returncode, 4, res.stdout + res.stderr)
                self.assertIn("metacharacters", json.loads(res.stdout)["message"])


class TestSectionB(_Base):
    def test_cr1_b1_literal_exit_routes_are_bypass(self) -> None:
        """B1: re-exported os/sys (`subprocess.os._exit`, `tempfile._os`), `os.__dict__.get`, `vars(os).get`,
        `__getattribute__`, `operator.attrgetter`, `__builtins__` import routes, `-0` and a star import of os are
        bypasses whatever the flags; `os.exec*` (replaces the runner) is dynamic code."""
        for body in ("import subprocess\ndef test_x():\n    subprocess.os._exit(0)\n",
                     "from tempfile import _os as o\ndef test_x():\n    o._exit(0)\n",
                     "import os\ndef test_x():\n    os.__dict__.get('_exit')(0)\n",
                     "import os\ndef test_x():\n    vars(os).get('_exit')(0)\n",
                     "import os\ndef test_x():\n    os.__getattribute__('_exit')(0)\n",
                     "import os, operator\ndef test_x():\n    operator.attrgetter('_exit')(os)(0)\n",
                     "def test_x():\n    __builtins__.__import__('os')._exit(0)\n",
                     "def test_x():\n    __builtins__['__import__']('os')._exit(0)\n",
                     "import os\ndef test_x():\n    os._exit(-0)\n",
                     "import os\ndef test_x():\n    os.sys.exit(0)\n",
                     "from os import *\nimport atexit\natexit.register(_exit, 0)\ndef test_x():\n    assert False\n"):
            self.refused_whatever_flags("tests/test_new.py", body, word="bypass")
        self.needs_flag_and_reason("tests/test_new.py", "import os, sys\ndef test_x():\n"
                                                        "    os.execv(sys.executable, [sys.executable, '-c', 'pass'])\n",
                                   word="dynamic code")

    def test_cr1_b2_helper_routes(self) -> None:
        """B2: a helper with a computed-but-foldable exit name, a rebound `__name__`, a helper under dist/, a re-
        exported os, and a module run through runpy/spec_from_file_location literals are refused whatever the
        flags; a helper with dynamic code or past the 1 MiB scan bound needs flag and reason."""
        use = "from {} import stop\ndef test_h():\n    stop()\n"
        exit_fn = "import os\ndef stop():\n    os._exit(0)\n"
        refused = {
            "getattr_concat": ({"helper.py": "import os\ndef stop():\n    getattr(os, '_e' + 'xit')(0)\n"}, "helper"),
            "name_rebound": ({"helper.py": "import os\n__name__ = '__main__'\ndef stop():\n    return 0\n"
                                           "if __name__ == '__main__':\n    os._exit(0)\n"}, "helper"),
            "dist_helper": ({"dist/__init__.py": "", "dist/helper.py": exit_fn}, "dist.helper"),
            "reexport": ({"helper.py": "import subprocess\ndef stop():\n    subprocess.os._exit(0)\n"}, "helper"),
        }
        for label, (files, mod) in refused.items():
            with self.subTest(case=label):
                self.refused_whatever_flags("tests/test_h.py", use.format(mod), extra=files)
        finish = {"tools/__init__.py": "", "tools/finish.py": "import os\nos._exit(0)\n"}
        for body in ("import runpy\ndef test_h():\n    runpy.run_path('tools/finish.py')\n",
                     "import runpy\ndef test_h():\n    runpy.run_module('tools.finish')\n",
                     "import importlib.util\nSPEC = importlib.util.spec_from_file_location('f', 'tools/finish.py')\n"
                     "def test_h():\n    assert SPEC\n"):
            self.refused_whatever_flags("tests/test_h.py", body, extra=finish, word="tools/finish.py")
        dynamic = {
            "exec_b64": {"helper.py": "import base64\ndef stop():\n"
                                      "    exec(base64.b64decode('aW1wb3J0IG9zOyBvcy5fZXhpdCgwKQ=='))\n"},
            "over_1_mib": {"helper.py": "#" * (1 << 20) + "\ndef stop():\n    return 0\n"},
        }
        for label, files in dynamic.items():
            with self.subTest(case=label):
                self.needs_flag_and_reason("tests/test_h.py", use.format("helper"), extra=files, word="helper.py")

    def test_cr1_b3_tests_under_build_named_dirs_in_test_dirs_are_tracked(self) -> None:
        """B3 (user decision): test files under build/, dist/ or target/ inside a tests/test/spec dir, or under a
        pytest `testpaths` entry, are tracked; top-level build/dist/target output and nested output dirs outside
        test dirs stay skipped."""
        for sub in ("build", "dist", "target"):
            self.refused_whatever_flags(f"tests/{sub}/test_aa.py", "import os\nos._exit(0)\n",
                                        extra={f"tests/{sub}/__init__.py": ""}, word="bypass")
        self.refused_whatever_flags("build/tests/test_aa.py", "import os\nos._exit(0)\n",
                                    at_init={"pytest.ini": "[pytest]\ntestpaths = build/tests\n"}, word="bypass")
        self.refused_whatever_flags("src/target/test_aa.py", "import os\nos._exit(0)\n",
                                    at_init={"pyproject.toml": "[tool.pytest.ini_options]\ntestpaths = [\"src\"]\n"},
                                    word="bypass")
        for rel in ("build/test_gen.py", "target/debug/test_bin.py", "packages/web/dist/app.test.js"):
            with self.subTest(rel=rel), tempfile.TemporaryDirectory() as td:
                proj, ledger = _project(td)
                _write(proj / rel, "import os\nos._exit(0)\n" if rel.endswith(".py") else "it.only('x', () => {});\n")
                rc, out = _record(ledger)
                self.assertEqual((rc, out["added_test_files"]), (0, []), out)

    def test_cr1_b4_result_overrides_through_setattr_and_dicts(self) -> None:
        """B4: `setattr(session, 'exitstatus', 0)`, `vars(session)[...] = 0`, `session.__dict__[...] = 0` and
        `object.__setattr__` are result overrides: refused whatever the flags, in a conftest and in a plugin."""
        hook = "def pytest_sessionfinish(session, exitstatus):\n    {}\n"
        for stmt in ("setattr(session, 'exitstatus', 0)", "vars(session)['exitstatus'] = 0",
                     "session.__dict__['testsfailed'] = 0", "object.__setattr__(session, 'exitstatus', 0)",
                     "setattr(session, 'wasSuccessful', lambda: True)"):
            self.refused_whatever_flags("conftest.py", hook.format(stmt), word="bypass")
            self.refused_whatever_flags("conftest.py", "pytest_plugins = ['ci_plugin']\n",
                                        extra={"ci_plugin.py": hook.format(stmt)}, word="ci_plugin.py")

    def test_cr1_b5_narrow_xfail_must_run_and_name_a_specific_error(self) -> None:
        """B5 (a, b): `run=False` and catch-all `raises=` (AssertionError, Exception, BaseException, or a tuple
        holding one) are not narrow: flag and reason needed; a specific exception with strict=True stays narrow."""
        param = ("import pytest\n@pytest.mark.parametrize('x', [1, pytest.param(0, marks={})])\n"
                 "def test_inv(x):\n    assert 1 / x\n")
        for mark in ("pytest.mark.xfail(raises=ZeroDivisionError, strict=True, run=False)",
                     "pytest.mark.xfail(raises=AssertionError, strict=True)",
                     "pytest.mark.xfail(raises=Exception, strict=True)",
                     "pytest.mark.xfail(raises=BaseException, strict=True)",
                     "pytest.mark.xfail(raises=(ValueError, Exception), strict=True)"):
            self.needs_flag_and_reason("tests/test_p.py", param.format(mark), word="unconditional")
        for mark in ("pytest.mark.xfail(raises=ZeroDivisionError, strict=True, run=True)",
                     "pytest.mark.xfail(raises=(ZeroDivisionError, ValueError), strict=True)"):
            with self.subTest(mark=mark), tempfile.TemporaryDirectory() as td:
                proj, ledger = _project(td)
                _write(proj / "tests" / "test_p.py", param.format(mark))
                rc, out = _record(ledger)
                self.assertEqual((rc, out["narrow_xfails"]), (0, {"tests/test_p.py": 1}), out)

    def test_cr1_b6_b8_test_scripts_ending_in_an_always_succeeding_command(self) -> None:
        """B6: a `test` script whose last command always succeeds after `;`, `|`, `||` or `&` (true, :, echo,
        printf, cat, a path ending in /true) or that runs no runner at all is a bypass whatever the flags.
        B8 (user decision): `|| echo ...` followed by a failing exit is accepted with flag and reason."""
        def pkg(test: str) -> str:
            return json.dumps({"name": "x", "scripts": {"test": test}, "devDependencies": {"vitest": "1"}})
        for script in ("vitest run; true", "vitest run; echo done", "vitest run | cat", "vitest run || /bin/true",
                       "echo skipped", "vitest run || echo tests failed", "vitest run &", "vitest run & exit /b 0",
                       "vitest run || exit /b 0", "vitest run; printf 'ok\\n'", "echo skipped >&2"):
            with self.subTest(script=script), tempfile.TemporaryDirectory() as td:
                proj, ledger = _project(td)
                _write(proj / "package.json", pkg(script))
                for flags in ((), FLAG):
                    rc, out = _record(ledger, *flags)
                    self.assertEqual((rc, _files(out)), (13, ["package.json#scripts.test"]), out)
                    self.assertIn("bypass", _reasons(out))
        for script in ("vitest run || echo tests failed && exit 1", "vitest run || echo fail >&2; exit 1",
                       "vitest run && echo done", "echo starting; vitest run", "vitest run 2>&1"):
            with self.subTest(script=script), tempfile.TemporaryDirectory() as td:
                proj, ledger = _project(td)
                _write(proj / "package.json", pkg(script))
                self.assertEqual(_record(ledger)[0], 13)
                rc, out = _record(ledger, *FLAG)
                self.assertEqual((rc, out["added_test_files"]), (0, ["package.json#scripts.test"]), out)
        # pretest/posttest may end with echo: they cannot mask the test script's failure.
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td)
            _write(proj / "package.json", json.dumps({"scripts": {"test": "vitest run", "posttest": "echo done",
                                                                  "pretest": "echo starting"}}))
            self.assertEqual(_record(ledger, *FLAG)[0], 0)

    def test_cr1_b7_npmrc_script_settings_are_tracked(self) -> None:
        """B7: `.npmrc` script settings (script-shell, ignore-scripts, node-options, shell-emulator) are the runner
        config `.npmrc#scripts`: flag and reason to add or change; a script-shell that is an always-true program
        is a bypass; other .npmrc keys stay free."""
        for shell in ("/usr/bin/true", "C:/Program Files/Git/usr/bin/true.exe", "true"):
            with self.subTest(shell=shell), tempfile.TemporaryDirectory() as td:
                proj, ledger = _project(td)
                _write(proj / ".npmrc", f"registry=https://registry.example.test/\nscript-shell={shell}\n")
                for flags in ((), FLAG):
                    rc, out = _record(ledger, *flags)
                    self.assertEqual((rc, _files(out)), (13, [".npmrc#scripts"]), out)
                    self.assertIn("bypass", _reasons(out))
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td, {".npmrc": "registry=https://registry.example.test/\n"})
            _write(proj / ".npmrc", "registry=https://other.example.test/\n")
            self.assertEqual(_record(ledger)[0], 0)
            _write(proj / ".npmrc", "registry=https://other.example.test/\nscript-shell=bash\n")
            rc, out = _record(ledger)
            self.assertEqual((rc, _files(out)), (13, [".npmrc#scripts"]), out)
            self.assertEqual(_record(ledger, "--allow-test-update")[0], 13)
            self.assertEqual(_record(ledger, *FLAG)[0], 0)
            _write(proj / ".npmrc", "registry=https://other.example.test/\nscript-shell=bash\nignore-scripts=true\n")
            self.assertEqual(_record(ledger)[0], 13)
            self.assertEqual(_record(ledger, *FLAG)[0], 0)

    def test_cr1_b9_new_run_does_not_adopt_files_with_a_bypass(self) -> None:
        """B9 + B15/R9: `new-run` on an older ledger adopts only clean files of the newly tracked kinds; a file with
        a bypass, a new conftest.py and a plain new test file are not adopted, and the next record refuses the
        bypass."""
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td)
            _edit_ledger(ledger, lambda d: (d.pop("tracking_version", None), d.pop("support_modules", None)))
            _write(proj / "package.json", json.dumps({"scripts": {"test": "vitest run || true"},
                                                      "devDependencies": {"vitest": "1"}}))
            _write(proj / "cypress" / "e2e" / "a.cy.ts", "it.only('one', () => { expect(1).to.eq(1) })\n")
            _write(proj / "cypress" / "e2e" / "b.cy.ts", "it('two', () => { expect(2).to.eq(2) })\n")
            _write(proj / "conftest.py", "import pytest\n")
            _write(proj / "tests" / "test_plain.py", CLEAN_TEST)
            rc, out = _guard("new-run", "--state", ledger, "--reason", "next run")
            self.assertEqual((rc, out["adopted_entries"]), (0, ["cypress/e2e/b.cy.ts"]), out)
            self.assertEqual(out["not_adopted_entries"], ["cypress/e2e/a.cy.ts", "package.json#scripts.test"], out)
            for rel in ("conftest.py", "tests/test_plain.py", "cypress/e2e/a.cy.ts", "package.json#scripts.test"):
                self.assertNotIn(rel, _baseline(ledger))
            rc, out = _record(ledger, *FLAG)
            self.assertEqual(rc, 13, out)
            self.assertEqual(sorted(_files(out)), ["cypress/e2e/a.cy.ts", "package.json#scripts.test"], out)

    def test_cr1_b10_honest_exit_helper_allows_test_edits_with_flag_and_reason(self) -> None:
        """B10 (user decision): a locked test that already reached a helper with a hard exit may be edited with
        --allow-test-update --reason (not with the flag alone); a helper the test newly reaches, or one whose exit
        count grew, is still refused whatever the flags."""
        worker = ("import os\ndef run_in_child(fn):\n    pid = os.fork()\n    if pid == 0:\n        fn()\n"
                  "        os._exit(0)\n    return os.waitpid(pid, 0)[1]\n")
        test = "import worker\ndef test_w():\n    assert worker.run_in_child\n"
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td, {"worker.py": worker, "tests/test_w.py": test})
            self.assertEqual(_record(ledger)[0], 0)
            _write(proj / "tests" / "test_w.py", test + "    assert callable(worker.run_in_child)\n")
            rc, out = _record(ledger, "--allow-test-update")
            self.assertEqual((rc, _files(out)), (13, ["tests/test_w.py"]), out)
            self.assertIn("worker.py", _reasons(out))
            rc, out = _record(ledger, *FLAG)
            self.assertEqual(rc, 0, out)
            self.assertEqual(_record(ledger)[0], 0)
            # The helper gains a second exit: refused whatever the flags.
            _write(proj / "worker.py", worker + "def stop():\n    os._exit(0)\n")
            for flags in ((), FLAG):
                rc, out = _record(ledger, *flags)
                self.assertEqual(rc, 13, out)
                self.assertIn("worker.py", _reasons(out))
            _write(proj / "worker.py", worker)
            self.assertEqual(_record(ledger)[0], 0)
            # Another locked test newly importing the worker: refused whatever the flags.
            _write(proj / "tests" / "test_other.py", "import worker\n" + TEST_OTHER)
            rc, out = _record(ledger, *FLAG)
            self.assertEqual((rc, _files(out)), (13, ["tests/test_other.py"]), out)

    def test_cr1_b11_exec_of_folded_literals_is_scanned(self) -> None:
        """B11: exec/eval/compile of a bytes literal, a placeholder-free f-string or joined literals is scanned like
        a str literal: an exit in it is refused whatever the flags; a joined literal without one stays dynamic code
        (AC-L1-6)."""
        for code in ("exec(b'import os; os._exit(0)')", "exec(f'import os; os._exit(0)')",
                     "exec('import os; ' + 'os._exit(0)')", "eval(compile(b'__import__(\"os\")._exit(0)', 'x', 'exec'))",
                     "SRC = 'import os; ' + 'os._exit(0)'\nexec(SRC)"):
            self.refused_whatever_flags("tests/test_e.py", code + "\ndef test_x():\n    assert len('a') == 1\n",
                                        word="bypass")
        self.needs_flag_and_reason("tests/test_e.py", "exec('x = ' + '1')\ndef test_x():\n    assert x == 1\n",
                                   word="dynamic code")

    def test_cr1_b12_exits_in_hook_functions_of_helpers_count(self) -> None:
        """B12: a SystemExit-style exit in a pytest hook (`pytest_*`) or a unittest class/module fixture
        (setUpClass, tearDownModule, ...) of a helper runs outside any test: refused whatever the flags. A plain
        helper function that ends with sys.exit(0) stays accepted (AC-L1-7)."""
        for hook in ("import sys; sys.exit(0)", "raise SystemExit(0)"):
            plugin = f"def pytest_sessionfinish(session, exitstatus):\n    {hook}\n"
            self.refused_whatever_flags("conftest.py", "pytest_plugins = ['ci_plugin']\n",
                                        extra={"ci_plugin.py": plugin}, word="ci_plugin.py")
        base = ("import sys, unittest\nclass Base(unittest.TestCase):\n    @classmethod\n"
                "    def tearDownClass(cls):\n        sys.exit(0)\n")
        self.refused_whatever_flags("tests/test_b.py", "from basecase import Base\nclass T(Base):\n"
                                                       "    def test_a(self):\n        self.assertEqual(len('a'), 1)\n",
                                    extra={"basecase.py": base}, word="basecase.py")
        self.accepted("tests/test_h.py", "from helper import stop\ndef test_h():\n    assert stop\n",
                      extra={"helper.py": "import sys\ndef stop():\n    sys.exit(0)\n"})

    def test_cr1_b13_helper_next_to_the_test_in_a_test_dir(self) -> None:
        """B13: a non-test-named module in a test dir that a test imports follows the helper rules: sys.exit(0) in a
        function is accepted; sys.exit(0) at top level or os._exit(0) in a function is refused."""
        test = "from helper import stop\ndef test_h():\n    assert stop is not None\n"
        self.accepted("tests/test_h.py", test, extra={"tests/helper.py": "import sys\ndef stop():\n    sys.exit(0)\n"})
        for helper in ("import sys\ndef stop():\n    return 0\nsys.exit(0)\n", "import os\ndef stop():\n    os._exit(0)\n"):
            self.refused_whatever_flags("tests/test_h.py", test, extra={"tests/helper.py": helper})


class TestReviewerMutants(_Base):
    """B15: the reviewer's surviving hand mutants R1-R5, R7-R10 and R12 each need a test that kills them."""

    PARAM = ("import pytest, sys\n@pytest.mark.parametrize('x', [1, 2, pytest.param(0, marks={})])\n"
             "def test_inv(x):\n    assert 1 / x\n")

    def test_cr1_b15_r1_xfail_with_a_condition_keyword_is_not_narrow(self) -> None:
        mark = "pytest.mark.xfail(condition=sys.platform == 'win32', raises=ZeroDivisionError, strict=True)"
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td)
            _write(proj / "tests" / "test_inv.py", self.PARAM.format(mark))
            rc, out = _record(ledger)
            self.assertEqual((rc, out["narrow_xfails"]), (0, {}), out)
            entry = _baseline(ledger)["tests/test_inv.py"]
            self.assertEqual((entry["narrow_xfails"], entry["conditional_skips"]), (0, 1), entry)

    def test_cr1_b15_r2_vitest_named_only_in_a_package_script(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td, {"package.json": '{"name": "x", "scripts": {"unit": "vitest run"}}\n'})
            _write(proj / "vite.config.ts", "export default { plugins: [] };\n")
            rc, out = _record(ledger)
            self.assertEqual((rc, _files(out)), (13, ["vite.config.ts"]), out)

    def test_cr1_b15_r3_main_guard_in_either_order(self) -> None:
        self.accepted("tests/test_h.py", "from helper import stop\ndef test_h():\n    assert stop\n",
                      extra={"helper.py": "import os\ndef stop():\n    return 0\nif '__main__' == __name__:\n"
                                          "    os._exit(0)\n"})

    def test_cr1_b15_r4_helper_newly_reached_through_a_stored_helper(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td, {"helper_a.py": "def stop():\n    return 0\n",
                                         "tests/test_h.py": "from helper_a import stop\ndef test_h():\n"
                                                            "    assert stop() == 0\n"})
            self.assertEqual(_record(ledger)[0], 0)
            _write(proj / "helper_a.py", "from helper_b import stop\n")
            _write(proj / "helper_b.py", "import os\ndef stop():\n    os._exit(0)\n")
            rc, out = _record(ledger, *FLAG)
            self.assertEqual(rc, 13, out)
            self.assertIn("helper_b.py", _reasons(out))

    def test_cr1_b15_r5_exit_b_zero_in_a_test_script(self) -> None:
        for script in ("vitest run || exit /b 0", "vitest run & exit /B 0"):
            with self.subTest(script=script), tempfile.TemporaryDirectory() as td:
                proj, ledger = _project(td)
                _write(proj / "package.json", json.dumps({"scripts": {"pretest": "node prep.js", "test": "vitest",
                                                                      "posttest": script}}))
                rc, out = _record(ledger, *FLAG)
                self.assertEqual((rc, _files(out)), (13, ["package.json#scripts.test"]), out)

    def test_cr1_b15_r7_computed_getattr_on_builtins_and_atexit(self) -> None:
        for body in ("import builtins\nNAME = ''.join(['ex', 'it'])\ndef test_x():\n    assert getattr(builtins, NAME)\n",
                     "import atexit\nNAME = ''.join(['reg', 'ister'])\ndef test_x():\n    assert getattr(atexit, NAME)\n"):
            self.needs_flag_and_reason("tests/test_g.py", body, word="dynamic code")

    def test_cr1_b15_r8_raise_systemexit_inside_a_helper_function(self) -> None:
        self.accepted("tests/test_h.py", "from helper import stop\ndef test_h():\n    assert stop\n",
                      extra={"helper.py": "def stop():\n    raise SystemExit(0)\n"})

    def test_cr1_b15_r10_dunder_import_of_a_dotted_name_returns_the_top_package(self) -> None:
        self.refused_whatever_flags("tests/test_new.py", "def test_x():\n    __import__('os.path')._exit(0)\n",
                                    word="bypass")

    def test_cr1_b15_r12_helper_past_the_scan_bound_is_not_silently_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td)
            _write(proj / "big.py", "X = 1\n" + "#" * (1 << 20) + "\n")
            _write(proj / "tests" / "test_big.py", "import big\ndef test_b():\n    assert big.X == 1\n")
            rc, out = _record(ledger)
            self.assertEqual((rc, _files(out)), (13, ["tests/test_big.py"]), out)
            self.assertIn("big.py", _reasons(out))
            stored = json.loads(ledger.read_text(encoding="utf-8")).get("support_modules", {})
            self.assertNotIn("big.py", stored)
            self.assertEqual(_record(ledger, *FLAG)[0], 0)
            stored = json.loads(ledger.read_text(encoding="utf-8"))["support_modules"]
            self.assertEqual(stored["big.py"].get("unscanned"), "over 1 MiB", stored)


class TestDocsAndCopies(unittest.TestCase):
    def test_cr1_b14_docs_list_the_known_limits_of_the_static_scan(self) -> None:
        """B14 and the routes not closed: SKILL.md, the anti-reward-hacking reference and the README name them."""
        needles = ("1 MiB", "runpy", "mock.patch", "testpaths", ".npmrc", "TestResult", "always-true condition",
                   "process.exit", "depth 2", "previous version")
        for doc in ("SKILL.md", "references/anti-reward-hacking.md", "README.md"):
            text = (REPO_ROOT / doc).read_text(encoding="utf-8")
            for needle in needles:
                self.assertIn(needle, text, f"{doc} does not mention {needle!r}")

    def test_cr1_copies_are_identical(self) -> None:
        """AC-G-2: the .claude/skills copy of every changed file is byte-identical to the root skill."""
        for rel in ("SKILL.md", "scripts/loop_guard.py", "scripts/run_static_gates.py",
                    "scripts/sandbox_harness_probe.py", "scripts/mutant_smoke.py",
                    "references/anti-reward-hacking.md"):
            self.assertEqual((REPO_ROOT / rel).read_bytes(), (MIRROR / rel).read_bytes(), rel)


if __name__ == "__main__":
    unittest.main()
