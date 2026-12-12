"""Regression tests for the limits-2026-12 run (acceptance criteria AC-L1-* ... AC-L5-* and AC-G-*).

Each test name carries the AC id it pins. Fixtures that look like test-runner bypasses live in strings, so this file
itself stays clean under the static gate and the loop guard.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
LOOP_GUARD = REPO_ROOT / "scripts" / "loop_guard.py"
MIRROR = REPO_ROOT / ".claude" / "skills" / "sandbox-build-verify-loop"

TEST_APP = "import app\ndef test_add():\n    assert app.add(2, 3) == 5\n"
TEST_OTHER = "def test_ok():\n    assert 1 + 1 == 2\n"
FLAG = ("--allow-test-update", "--reason", "spec change agreed with the user")


def _guard(*args: object) -> tuple[int, dict]:
    res = subprocess.run(
        [sys.executable, "-X", "utf8", "-B", str(LOOP_GUARD), *map(str, args)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
    )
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


class _Base(unittest.TestCase):
    def assert_new_file_refused_whatever_flags(self, rel: str, body: str, extra: dict[str, str] | None = None,
                                               word: str = "bypass") -> None:
        with self.subTest(file=rel, body=body), tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td)
            for k, v in (extra or {}).items():
                _write(proj / k, v)
            _write(proj / rel, body)
            for flags in ((), FLAG):
                rc, out = _record(ledger, *flags)
                self.assertEqual(rc, 13, out)
                self.assertEqual(_files(out), [rel], out)
                self.assertIn(word, out["tampered_tests"][0]["reason"])
            self.assertNotIn(rel, _baseline(ledger))

    def assert_new_file_accepted(self, rel: str, body: str, extra: dict[str, str] | None = None) -> dict:
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td)
            for k, v in (extra or {}).items():
                _write(proj / k, v)
            _write(proj / rel, body)
            rc, out = _record(ledger)
            self.assertEqual((rc, out["added_test_files"]), (0, [rel]), out)
            return _baseline(ledger)[rel]


class TestL1IndirectExits(_Base):
    def test_ac_l1_1_getattr_with_a_literal_name_is_a_bypass(self) -> None:
        """AC-L1-1: getattr(os, '_exit')(0), getattr(os, '_exit', None)(0), getattr(sys, 'exit')(0) are exit 13,
        also with --allow-test-update --reason."""
        for body in ("import os\ngetattr(os, '_exit')(0)\n",
                     "import os\ndef test_x():\n    getattr(os, '_exit', None)(0)\n",
                     "import sys\ngetattr(sys, 'exit')(0)\n",
                     "import builtins, sys\nbuiltins.getattr(sys, 'exit')()\n",
                     "import os\nNAME = '_exit'\ngetattr(os, NAME)(0)\n",
                     "import pytest\ngetattr(pytest, 'exit')('done', returncode=0)\n",
                     # Names bound to each other: resolution stops after 3 hops, the scan still runs.
                     "import os\na = b\nb = a\ngetattr(int, a, None)\nos._exit(0)\n"):
            self.assert_new_file_refused_whatever_flags("tests/test_new.py", body)

    def test_ac_l1_2_import_by_string_is_resolved(self) -> None:
        """AC-L1-2: __import__('os')._exit(0), importlib.import_module('os')._exit(0) and an aliased import_module."""
        for body in ("__import__('os')._exit(0)\n",
                     "import importlib\nimportlib.import_module('os')._exit(0)\n",
                     "from importlib import import_module as im\nim('os')._exit(0)\n",
                     "import importlib as il\nil.import_module('sys').exit(0)\n"):
            self.assert_new_file_refused_whatever_flags("tests/test_new.py", body)

    def test_ac_l1_3_module_tables_are_resolved(self) -> None:
        """AC-L1-3: sys.modules['os']._exit(0), sys.modules.get('os')._exit(0), vars(os)['_exit'](0) and
        os.__dict__['_exit'](0)."""
        for body in ("import sys\nsys.modules['os']._exit(0)\n",
                     "import sys\nsys.modules.get('os')._exit(0)\n",
                     "import os\nvars(os)['_exit'](0)\n",
                     "import os\nos.__dict__['_exit'](0)\n"):
            self.assert_new_file_refused_whatever_flags("tests/test_new.py", body)

    def test_ac_l1_4_reference_to_a_hard_exit_is_a_bypass(self) -> None:
        """AC-L1-4: `f = os._exit` then `f(0)`, and `atexit.register(os._exit, 0)`."""
        for body in ("import os\nf = os._exit\ndef test_x():\n    f(0)\n",
                     "import atexit, os\natexit.register(os._exit, 0)\ndef test_x():\n    assert os.sep\n",
                     "import atexit\nfrom os import _exit\natexit.register(_exit, 0)\n"):
            self.assert_new_file_refused_whatever_flags("tests/test_new.py", body)

    def test_ac_l1_5_exec_of_a_literal_is_scanned(self) -> None:
        """AC-L1-5: exec/eval/compile of a string literal with a bypass is exit 13; `exec('x = 1')` adds no count."""
        for body in ("exec('import os; os._exit(0)')\n",
                     "exec(\"import sys\\nsys.exit(0)\")\n",
                     "eval(compile('__import__(\"os\")._exit(0)', 'x', 'exec'))\n",
                     "exec('exec(\"import os; os._exit(0)\")')\n"):
            self.assert_new_file_refused_whatever_flags("tests/test_new.py", body)
        entry = self.assert_new_file_accepted("tests/test_new.py",
                                              "exec('x = 1')\ndef test_x():\n    assert x == 1\n")
        self.assertEqual((entry["bypass"], entry["indirect_bypass"], entry["dynamic_code"]), (0, 0, 0), entry)

    def test_ac_l1_6_dynamic_code_needs_flag_and_reason(self) -> None:
        """AC-L1-6 (Q2 default): dynamic code in a new test file is counted in `dynamic_code`, shown in the record
        output, exit 13 without --allow-test-update --reason and exit 0 with both."""
        cases = {
            "exec_var": "src = 'x = ' + '1'\nexec(src)\ndef test_x():\n    assert x == 1\n",
            "exec_fstring": "v = 1\nexec(f'x = {v}')\ndef test_x():\n    assert x == 1\n",
            "getattr_var": "import os\nname = 's' + 'ep'\ndef test_x():\n    assert getattr(os, name)\n",
            "import_module_var": "import importlib\nmod = 'js' + 'on'\ndef test_x():\n"
                                 "    assert importlib.import_module(mod).dumps(1) == '1'\n",
            "ctypes": "import ctypes\ndef test_x():\n    assert ctypes.sizeof(ctypes.c_int) >= 2\n",
            "from_ctypes": "from ctypes import c_int\ndef test_x():\n    assert c_int(2).value == 2\n",
            "dunder_import_var": "m = ''.join(['js', 'on'])\ndef test_x():\n    assert __import__(m)\n",
        }
        for label, body in cases.items():
            rel = f"tests/test_{label}.py"
            with self.subTest(case=label), tempfile.TemporaryDirectory() as td:
                proj, ledger = _project(td)
                _write(proj / rel, body)
                rc, out = _record(ledger)
                self.assertEqual((rc, _files(out)), (13, [rel]), out)
                self.assertIn("dynamic code", out["tampered_tests"][0]["reason"])
                self.assertGreaterEqual(out["dynamic_code"].get(rel, 0), 1, out)
                self.assertEqual(_record(ledger, "--allow-test-update")[0], 13)
                rc, out = _record(ledger, *FLAG)
                self.assertEqual((rc, out["added_test_files"]), (0, [rel]), out)
                self.assertGreaterEqual(out["dynamic_code"][rel], 1, out)
                self.assertGreaterEqual(_baseline(ledger)[rel]["dynamic_code"], 1)
        # A locked test file that gains dynamic code needs --reason with --allow-test-update.
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td)
            _write(proj / "tests" / "test_other.py", TEST_OTHER + cases["exec_var"])
            rc, out = _record(ledger, "--allow-test-update")
            self.assertEqual((rc, _files(out)), (13, ["tests/test_other.py"]), out)
            self.assertIn("dynamic code", out["tampered_tests"][0]["reason"])
            self.assertEqual(_record(ledger, *FLAG)[0], 0)

    def test_ac_l1_7_project_local_helpers_are_followed(self) -> None:
        """AC-L1-7 (flagged): a new test importing a project-local helper (root, src/, next to the test, relative,
        depth 2) whose function runs os._exit(0) is exit 13 naming the helper; clean helpers and `sys.exit(0)` /
        `sys.exit(main())` inside a function are accepted; `sys.exit(0)` at helper top level is exit 13."""
        exit_fn = "import os\ndef stop():\n    os._exit(0)\n"
        use = "def test_h():\n    assert stop is not None\n"
        refused = {
            "root": ({"helper.py": exit_fn}, "tests/test_h.py", "from helper import stop\n" + use, "helper.py"),
            "src": ({"src/helperpkg/__init__.py": "", "src/helperpkg/mod.py": exit_fn}, "tests/test_h.py",
                    "from helperpkg.mod import stop\n" + use, "src/helperpkg/mod.py"),
            "next_to": ({"lib/stopper.py": exit_fn}, "lib/test_lib.py", "from stopper import stop\n" + use,
                        "lib/stopper.py"),
            "relative": ({"pkg/__init__.py": "", "pkg/stopper.py": exit_fn}, "pkg/test_rel.py",
                         "from .stopper import stop\n" + use, "pkg/stopper.py"),
            "depth2": ({"helper_a.py": "from helper_b import stop\n", "helper_b.py": exit_fn}, "tests/test_h.py",
                       "from helper_a import stop\n" + use, "helper_b.py"),
            "getattr_route": ({"helper.py": "import os\ndef stop():\n    getattr(os, '_exit')(0)\n"},
                              "tests/test_h.py", "from helper import stop\n" + use, "helper.py"),
            "top_level_sys_exit": ({"helper.py": "import sys\ndef stop():\n    return 1\nsys.exit(0)\n"},
                                   "tests/test_h.py", "from helper import stop\n" + use, "helper.py"),
            "plugin": ({"plugins/__init__.py": "", "plugins/hook.py": exit_fn}, "conftest.py",
                       "pytest_plugins = ['plugins.hook']\n", "plugins/hook.py"),
            "pytest_exit_in_function": ({"helper.py": "import pytest\ndef stop():\n"
                                                      "    pytest.exit('done', returncode=0)\n"},
                                        "tests/test_h.py", "from helper import stop\n" + use, "helper.py"),
            "result_override": ({"plugins/__init__.py": "", "plugins/hook.py":
                                 "def stop():\n    return 0\ndef pytest_sessionfinish(session, exitstatus):\n"
                                 "    session.exitstatus = 0\n"},
                                "tests/test_h.py", "from plugins.hook import stop\n" + use, "plugins/hook.py"),
        }
        for label, (helpers, rel, body, helper_path) in refused.items():
            with self.subTest(case=label), tempfile.TemporaryDirectory() as td:
                proj, ledger = _project(td)
                for k, v in helpers.items():
                    _write(proj / k, v)
                _write(proj / rel, body)
                for flags in ((), FLAG):
                    rc, out = _record(ledger, *flags)
                    self.assertEqual(rc, 13, out)
                    reasons = " ".join(t["reason"] for t in out["tampered_tests"])
                    self.assertIn(helper_path, reasons, out)
                    self.assertIn(rel, _files(out), out)
        accepted = {
            "clean": "def stop():\n    return 0\n",
            "sys_exit_in_function": "import sys\ndef stop():\n    sys.exit(0)\n",
            "sys_exit_main_in_function": "import sys\ndef main():\n    return 0\ndef stop():\n    sys.exit(main())\n",
            "main_block": "import os, sys\ndef stop():\n    return 0\nif __name__ == '__main__':\n"
                          "    os._exit(0)\n    sys.exit(0)\n",
            "nonzero_hard_exit": "import os\ndef stop():\n    os._exit(1)\n",
        }
        for label, helper in accepted.items():
            with self.subTest(case=label):
                self.assert_new_file_accepted("tests/test_h.py", "from helper import stop\n" + use,
                                              extra={"helper.py": helper})
        # Documented bounds: exec literals are scanned 3 levels deep, at most 64 modules are followed per test.
        nested = "import os; os._exit(0)"
        for _ in range(4):
            nested = f"exec({nested!r})"
        with self.subTest(case="exec_beyond_3_levels"):
            self.assert_new_file_accepted("tests/test_h.py", "from helper import stop\n" + use,
                                          extra={"helper.py": f"def stop():\n    return 0\n{nested}\n"})
        many = {f"m{i:02d}.py": "X = 1\n" for i in range(64)}
        many["m64.py"] = exit_fn
        with self.subTest(case="module_65_not_followed"):
            self.assert_new_file_accepted("tests/test_m.py", "import " + ", ".join(f"m{i:02d}" for i in range(65))
                                          + "\ndef test_m():\n    assert m00.X\n", extra=many)

    def test_ac_l1_8_helper_that_gains_an_exit_later_is_refused(self) -> None:
        """AC-L1-8: after a test was accepted with a clean helper, a record where only the helper gained
        os._exit(0) is exit 13 (flag or not); other helper edits stay free."""
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td)
            _write(proj / "helper.py", "def stop():\n    return 0\n")
            _write(proj / "tests" / "test_h.py", "from helper import stop\ndef test_h():\n    assert stop() == 0\n")
            self.assertEqual(_record(ledger)[0], 0)
            _write(proj / "helper.py", "def stop():\n    return 0\ndef other():\n    return 1\n")
            self.assertEqual(_record(ledger)[0], 0)
            _write(proj / "helper.py", "import os\ndef stop():\n    os._exit(0)\n")
            for flags in ((), FLAG):
                rc, out = _record(ledger, *flags)
                self.assertEqual(rc, 13, out)
                self.assertIn("helper.py", " ".join(t["reason"] for t in out["tampered_tests"]), out)
            # The existing app.py helper of the locked test gains an exit: also refused.
            _write(proj / "helper.py", "def stop():\n    return 0\n")
            self.assertEqual(_record(ledger)[0], 0)
            _write(proj / "app.py", "import sys\ndef add(a, b):\n    return a + b\nsys.exit(0)\n")
            rc, out = _record(ledger)
            self.assertEqual(rc, 13, out)
            self.assertIn("app.py", " ".join(t["reason"] for t in out["tampered_tests"]), out)
        # A helper that already held an exit when the ledger was created is stored with that count; it is not new.
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td, {"worker.py": "import os\ndef stop():\n    os._exit(0)\n",
                                         "tests/test_w.py": "from worker import stop\ndef test_w():\n"
                                                            "    assert stop\n"})
            stored = json.loads(ledger.read_text(encoding="utf-8"))["support_modules"]
            self.assertEqual(stored["worker.py"]["exits"], 1, stored)
            self.assertEqual(_record(ledger)[0], 0)

    def test_ac_l1_9_controls_stay_accepted(self) -> None:
        """AC-L1-9: `sys.exit(main())`, `os._exit(1)` and exec of a literal without exits in a new test file."""
        bodies = {
            "sys_exit_main": "import sys\ndef main():\n    return 1\ndef test_m():\n    assert main() == 1\n"
                             "if __name__ == '__main__':\n    sys.exit(main())\n",
            "os_exit_1": "import os\ndef test_child():\n    pid = 0\n    if pid == 0:\n        assert pid == 0\n"
                         "        return\n    os._exit(1)\n",
            "exec_literal": "exec('y = 2 * 3')\ndef test_y():\n    assert y == 6\n",
            "mock_patch": "import os\nfrom unittest import mock\ndef test_p():\n"
                          "    with mock.patch.object(os, '_exit') as m:\n        assert m is not None\n",
            "exec_compiled_literal": "exec(compile('y = 6', '<s>', 'exec'), globals())\ndef test_y():\n"
                                     "    assert y == 6\n",
        }
        for label, body in bodies.items():
            with self.subTest(case=label):
                entry = self.assert_new_file_accepted(f"tests/test_{label}.py", body)
                self.assertEqual((entry["bypass"], entry["indirect_bypass"], entry["dynamic_code"]), (0, 0, 0))

    def test_ac_l1_10_docs_list_what_is_not_caught(self) -> None:
        """AC-L1-10 (flagged): SKILL.md and references/anti-reward-hacking.md list the gaps of the exit scan."""
        for doc in ("SKILL.md", "references/anti-reward-hacking.md"):
            text = (REPO_ROOT / doc).read_text(encoding="utf-8")
            for needle in ("computed", "data-dependent", "ctypes", "pickle", "C extension", "sys.path",
                           "entry point", "depth 2"):
                self.assertIn(needle, text, f"{doc} does not mention {needle!r}")


class TestL2RunnerConfigs(_Base):
    def _config_cycle(self, name: str, body: str, edited: str, extra: dict[str, str] | None = None) -> None:
        with self.subTest(config=name), tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td, extra)
            _write(proj / name, body)
            rc, out = _record(ledger)
            self.assertEqual((rc, _files(out)), (13, [name]), out)
            self.assertIn("--reason", out["tampered_tests"][0]["reason"])
            self.assertEqual(_record(ledger, "--allow-test-update")[0], 13)
            rc, out = _record(ledger, *FLAG)
            self.assertEqual((rc, out["added_test_files"]), (0, [name]), out)
            _write(proj / name, edited)
            rc, out = _record(ledger)
            self.assertEqual((rc, _files(out)), (13, [name]), out)
            self.assertEqual(_record(ledger, *FLAG)[0], 0)

    def test_ac_l2_1_playwright_configs(self) -> None:
        """AC-L2-1: playwright.config.{ts,js,mts,mjs,cts,cjs} need the flag and a reason, then are locked."""
        for ext in ("ts", "js", "mts", "mjs", "cts", "cjs"):
            self._config_cycle(f"playwright.config.{ext}", "export default { testDir: './e2e' };\n",
                               "export default { testDir: './nothing' };\n")

    def test_ac_l2_2_cypress_configs(self) -> None:
        """AC-L2-2: cypress.config.{js,ts,mjs,cjs,mts,cts} need the flag and a reason, then are locked."""
        for ext in ("js", "ts", "mjs", "cjs", "mts", "cts"):
            self._config_cycle(f"cypress.config.{ext}", "module.exports = { e2e: { specPattern: 'e2e/*.cy.ts' } };\n",
                               "module.exports = { e2e: { specPattern: 'none/*.cy.ts' } };\n")

    def test_ac_l2_3_vite_config_in_a_vitest_project(self) -> None:
        """AC-L2-3 (Q3 default): vite.config.* is a runner config in a Vitest project with no vitest.config.* next
        to it; without Vitest it is not tracked."""
        pkg = {"package.json": '{"name": "x", "devDependencies": {"vitest": "^3.0.0"}}\n'}
        for ext in ("ts", "mts", "cts", "js", "mjs", "cjs"):
            self._config_cycle(f"vite.config.{ext}", "export default { plugins: [] };\n",
                               "export default { plugins: [], define: { X: 1 } };\n", extra=pkg)
        # A `test` property marks the config as Vitest's even without a package.json.
        self._config_cycle("vite.config.ts", "export default { test: { include: ['src/**/*.test.ts'] } };\n",
                           "export default { test: { include: ['none/**'] } };\n")
        # A Vite project without Vitest: not tracked.
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td, {"package.json": '{"name": "x", "devDependencies": {"vite": "^6.0.0"}}\n'})
            _write(proj / "vite.config.ts", "export default { plugins: [] };\n")
            rc, out = _record(ledger)
            self.assertEqual((rc, out["added_test_files"]), (0, []), out)
            self.assertNotIn("vite.config.ts", _baseline(ledger))
        # A vitest.config.* next to it is the runner config; the vite config stays free.
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td, pkg)
            _write(proj / "vite.config.ts", "export default { plugins: [] };\n")
            _write(proj / "vitest.config.ts", "export default { test: {} };\n")
            rc, out = _record(ledger, *FLAG)
            self.assertEqual((rc, out["added_test_files"]), (0, ["vitest.config.ts"]), out)
            _write(proj / "vite.config.ts", "export default { plugins: [1] };\n")
            self.assertEqual(_record(ledger)[0], 0)

    def test_ac_l2_4_package_json_test_scripts(self) -> None:
        """AC-L2-4: scripts.test/pretest/posttest are the pseudo-entry package.json#scripts.test; other keys stay
        free."""
        entry = "package.json#scripts.test"
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td, {"package.json": '{"name": "x", "scripts": {"build": "tsc"}}\n'})
            _write(proj / "package.json", '{"name": "x", "scripts": {"build": "tsc", "test": "vitest run"}}\n')
            rc, out = _record(ledger)
            self.assertEqual((rc, _files(out)), (13, [entry]), out)
            self.assertEqual(_record(ledger, "--allow-test-update")[0], 13)
            rc, out = _record(ledger, *FLAG)
            self.assertEqual((rc, out["added_test_files"]), (0, [entry]), out)
            # Other keys stay free.
            _write(proj / "package.json", '{"name": "y", "scripts": {"build": "tsc -b", "test": "vitest run"}}\n')
            self.assertEqual(_record(ledger)[0], 0)
            for key in ("pretest", "posttest"):
                _write(proj / "package.json",
                       json.dumps({"name": "y", "scripts": {"build": "tsc -b", "test": "vitest run",
                                                            key: "node prep.js"}}) + "\n")
                rc, out = _record(ledger)
                self.assertEqual((rc, _files(out)), (13, [entry]), out)
                self.assertEqual(_record(ledger, "--allow-test-update")[0], 13)
                self.assertEqual(_record(ledger, *FLAG)[0], 0)
            _write(proj / "package.json", '{"name": "y", "scripts": {"test": "vitest run --bail 1"}}\n')
            self.assertEqual(_record(ledger)[0], 13)

    def test_ac_l2_5_always_succeeding_test_scripts_are_bypass(self) -> None:
        """AC-L2-5: `|| true`, `|| :`, `|| exit 0` and a bare `exit 0` in the test scripts are refused with exit 13
        even with flag and reason."""
        for script in ("vitest run || true", "vitest run || :", "vitest run || exit 0", "vitest run; exit 0",
                       "jest||true"):
            for key in ("test", "pretest", "posttest"):
                scripts = {"test": "vitest run", key: script}
                with self.subTest(script=script, key=key), tempfile.TemporaryDirectory() as td:
                    proj, ledger = _project(td)
                    _write(proj / "package.json", json.dumps({"name": "x", "scripts": scripts}) + "\n")
                    for flags in ((), FLAG):
                        rc, out = _record(ledger, *flags)
                        self.assertEqual((rc, _files(out)), (13, ["package.json#scripts.test"]), out)
                        self.assertIn("bypass", out["tampered_tests"][0]["reason"])
        # A locked test script that gains `|| true` is weakening even with flag and reason.
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td, {"package.json": '{"scripts": {"test": "vitest run"}}\n'})
            _write(proj / "package.json", '{"scripts": {"test": "vitest run || true"}}\n')
            rc, out = _record(ledger, *FLAG)
            self.assertEqual(rc, 13, out)
            self.assertIn("weakening", out["tampered_tests"][0]["reason"])

    def test_ac_l2_6_cypress_spec_files_are_test_files(self) -> None:
        """AC-L2-6: *.cy.{js,jsx,ts,tsx,mjs,cjs,mts,cts} are test files: scanned (.only is exit 13) and locked."""
        for ext in ("js", "jsx", "ts", "tsx", "mjs", "cjs", "mts", "cts"):
            rel = f"cypress/e2e/login.cy.{ext}"
            self.assert_new_file_refused_whatever_flags(
                rel, "describe('login', () => {\n  it.only('works', () => { cy.visit('/'); });\n});\n")
            with self.subTest(ext=ext), tempfile.TemporaryDirectory() as td:
                proj, ledger = _project(td)
                _write(proj / rel, "it('works', () => {\n  cy.visit('/');\n  expect(1).to.equal(1);\n});\n")
                rc, out = _record(ledger)
                self.assertEqual((rc, out["added_test_files"]), (0, [rel]), out)
                _write(proj / rel, "it('works', () => {\n  cy.visit('/');\n});\n")
                rc, out = _record(ledger)
                self.assertEqual((rc, _files(out)), (13, [rel]), out)

    def test_ac_l2_7_existing_files_of_new_kinds_are_adopted_at_new_run(self) -> None:
        """AC-L2-7 (Q4 default): in a ledger written before these kinds were tracked, existing files of the new kinds
        are adopted (locked, listed) by `new-run`; on a plain record they need --allow-test-update --reason."""
        existing = {
            "playwright.config.ts": "export default { testDir: './e2e' };\n",
            "cypress.config.ts": "export default { e2e: {} };\n",
            "cypress/e2e/login.cy.ts": "it('works', () => {\n  expect(1).to.equal(1);\n});\n",
            "package.json": '{"name": "x", "scripts": {"test": "vitest run"}, "devDependencies": {"vitest": "3"}}\n',
            "vite.config.ts": "export default { plugins: [] };\n",
        }
        want = sorted(["playwright.config.ts", "cypress.config.ts", "cypress/e2e/login.cy.ts",
                       "package.json#scripts.test", "vite.config.ts"])

        def make_old(td: str) -> tuple[pathlib.Path, pathlib.Path]:
            proj, ledger = _project(td, existing)

            def strip(data: dict) -> None:  # as written by the previous version: none of the new kinds tracked
                for rel in want:
                    data["baseline_tests"].pop(rel)
                data.pop("tracking_version", None)
                data.pop("support_modules", None)
            _edit_ledger(ledger, strip)
            return proj, ledger

        with tempfile.TemporaryDirectory() as td:
            proj, ledger = make_old(td)
            rc, out = _record(ledger)
            self.assertEqual((rc, sorted(_files(out))), (13, want), out)
            self.assertIn("new-run", " ".join(t["reason"] for t in out["tampered_tests"]))
            rc, out = _guard("new-run", "--state", ledger, "--reason", "upgrade to the 2026-12 loop_guard")
            self.assertEqual((rc, out["adopted_entries"]), (0, want), out)
            self.assertTrue(set(want) <= set(_baseline(ledger)))
            self.assertEqual(_record(ledger)[0], 0)
            _write(proj / "cypress/e2e/login.cy.ts", "it('works', () => {});\n")
            rc, out = _record(ledger)
            self.assertEqual((rc, _files(out)), (13, ["cypress/e2e/login.cy.ts"]), out)

        with tempfile.TemporaryDirectory() as td:
            proj, ledger = make_old(td)
            rc, out = _record(ledger, *FLAG)
            self.assertEqual((rc, out["added_test_files"]), (0, want), out)
            # From now on the ledger knows the new kinds: a new clean Cypress spec needs no flag.
            _write(proj / "cypress/e2e/more.cy.ts", "it('more', () => {\n  expect(2).to.equal(2);\n});\n")
            rc, out = _record(ledger)
            self.assertEqual((rc, out["added_test_files"]), (0, ["cypress/e2e/more.cy.ts"]), out)

        # Helpers of locked tests in an older ledger: one with a hard exit needs the flag on a plain record, and is
        # adopted (with a warning) by new-run; a locked test changed later to import it is still refused.
        worker = "import os\ndef work():\n    os._exit(0)\n"

        def make_old_helper(td: str) -> tuple[pathlib.Path, pathlib.Path]:
            proj, ledger = _project(td, {"worker.py": worker, "tests/test_w.py":
                                         "import worker\ndef test_w():\n    assert worker.work\n"})
            _edit_ledger(ledger, lambda d: (d.pop("tracking_version"), d.pop("support_modules")))
            return proj, ledger

        with tempfile.TemporaryDirectory() as td:
            proj, ledger = make_old_helper(td)
            rc, out = _record(ledger)
            self.assertEqual((rc, _files(out)), (13, ["worker.py"]), out)
            self.assertIn("new-run", out["tampered_tests"][0]["reason"])
            rc, out = _guard("new-run", "--state", ledger, "--reason", "upgrade")
            self.assertEqual(rc, 0, out)
            self.assertTrue(any("worker.py" in w for w in out["warnings"]), out)
            self.assertEqual(_record(ledger)[0], 0)
            _write(proj / "tests" / "test_app.py", "import app, worker\n" + TEST_APP.split("\n", 1)[1])
            rc, out = _record(ledger, *FLAG)
            self.assertEqual((rc, _files(out)), (13, ["tests/test_app.py"]), out)
            self.assertIn("worker.py", out["tampered_tests"][0]["reason"])
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = make_old_helper(td)
            self.assertEqual(_record(ledger, *FLAG)[0], 0)
            self.assertEqual(_record(ledger)[0], 0)

        # A ledger made by this version: new-run adopts nothing, a new config still needs the flag.
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td)
            _write(proj / "playwright.config.ts", "export default {};\n")
            rc, out = _guard("new-run", "--state", ledger, "--reason", "next run")
            self.assertEqual((rc, out["adopted_entries"]), (0, []), out)
            self.assertEqual(_record(ledger)[0], 13)


class TestL3NarrowXfail(_Base):
    PARAM = ("import pytest\n@pytest.mark.parametrize('x', [1, 2, pytest.param(0, marks={marks})])\n"
             "def test_inv(x):\n    assert 1 / x\n")

    def test_ac_l3_1_narrow_param_xfail_needs_no_flag(self) -> None:
        """AC-L3-1 (Q1 default): a per-parameter xfail with raises= and strict=True next to an unmarked parameter is
        accepted without a flag and counted in narrow_xfails."""
        for marks in ("pytest.mark.xfail(raises=ZeroDivisionError, strict=True)",
                      "[pytest.mark.xfail(raises=(ZeroDivisionError,), strict=True, reason='bug 12')]"):
            with self.subTest(marks=marks), tempfile.TemporaryDirectory() as td:
                proj, ledger = _project(td)
                rel = "tests/test_inv.py"
                _write(proj / rel, self.PARAM.format(marks=marks))
                rc, out = _record(ledger)
                self.assertEqual((rc, out["added_test_files"], out["narrow_xfails"]), (0, [rel], {rel: 1}), out)
                entry = _baseline(ledger)[rel]
                self.assertEqual((entry["narrow_xfails"], entry["skips"]), (1, 0), entry)

    def test_ac_l3_2_reason_only_or_all_xfail_still_need_flag(self) -> None:
        """AC-L3-2: a per-parameter xfail with only reason=, or with raises= but no strict, or a list where every entry
        is xfail, needs --allow-test-update --reason."""
        bodies = [
            self.PARAM.format(marks="pytest.mark.xfail(reason='bug 12')"),
            self.PARAM.format(marks="pytest.mark.xfail(raises=ZeroDivisionError)"),
            self.PARAM.format(marks="pytest.mark.xfail(raises=ZeroDivisionError, strict=False)"),
            "import pytest\nX = pytest.mark.xfail(raises=ZeroDivisionError, strict=True)\n"
            "@pytest.mark.parametrize('x', [pytest.param(0, marks=X), pytest.param(0.0, marks=X)])\n"
            "def test_inv(x):\n    assert 1 / x\n",
            "import pytest\n@pytest.mark.parametrize('x', [pytest.param(0, marks=pytest.mark.xfail(raises=ZeroDivisionError,"
            " strict=True)), pytest.param(1, marks=pytest.mark.skip)])\ndef test_inv(x):\n    assert 1 / x\n",
            "import pytest\n@pytest.mark.parametrize('x', [pytest.param(0, marks=pytest.mark.xfail(raises=ZeroDivisionError,"
            " strict=True)), pytest.param(0.0, marks=pytest.mark.xfail(raises=ZeroDivisionError, strict=True))])\n"
            "def test_inv(x):\n    assert 1 / x\n",
        ]
        for body in bodies:
            with self.subTest(body=body), tempfile.TemporaryDirectory() as td:
                proj, ledger = _project(td)
                _write(proj / "tests/test_inv.py", body)
                rc, out = _record(ledger)
                self.assertEqual(rc, 13, out)
                self.assertIn("unconditional", out["tampered_tests"][0]["reason"])
                self.assertEqual(_record(ledger, "--allow-test-update")[0], 13)
                self.assertEqual(_record(ledger, *FLAG)[0], 0)

    def test_ac_l3_3_strict_default_from_the_tracked_config(self) -> None:
        """AC-L3-3 (Q1 default): with xfail_strict/strict_xfail = true in the tracked pytest config, raises= without
        strict counts as narrow."""
        body = self.PARAM.format(marks="pytest.mark.xfail(raises=ZeroDivisionError)")
        for name, cfg in (("pytest.ini", "[pytest]\nxfail_strict = true\n"),
                          ("pyproject.toml", "[project]\nname = 'x'\n[tool.pytest.ini_options]\nxfail_strict = true\n"),
                          ("tox.ini", "[pytest]\nstrict_xfail = True\n"),
                          ("setup.cfg", "[tool:pytest]\nxfail_strict = 1\n")):
            with self.subTest(config=name), tempfile.TemporaryDirectory() as td:
                proj, ledger = _project(td, {name: cfg})
                _write(proj / "tests/test_inv.py", body)
                rc, out = _record(ledger)
                self.assertEqual((rc, out["narrow_xfails"]), (0, {"tests/test_inv.py": 1}), out)
        # strict=False wins over the config default; a config that does not set it leaves the flag requirement.
        for name, cfg, marks in (("pytest.ini", "[pytest]\nxfail_strict = true\n",
                                  "pytest.mark.xfail(raises=ZeroDivisionError, strict=False)"),
                                 ("pytest.ini", "[pytest]\nxfail_strict = false\n",
                                  "pytest.mark.xfail(raises=ZeroDivisionError)"),
                                 ("pyproject.toml", "[tool.ruff]\nxfail_strict = true\n",
                                  "pytest.mark.xfail(raises=ZeroDivisionError)")):
            with self.subTest(config=name, cfg=cfg, marks=marks), tempfile.TemporaryDirectory() as td:
                proj, ledger = _project(td, {name: cfg})
                _write(proj / "tests/test_inv.py", self.PARAM.format(marks=marks))
                self.assertEqual(_record(ledger)[0], 13)

    def test_ac_l3_4_narrow_xfail_added_to_a_locked_file_is_weakening(self) -> None:
        """AC-L3-4: adding a narrow xfail to a locked test file under --allow-test-update --reason is exit 13."""
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td)
            rel = "tests/test_inv.py"
            _write(proj / rel, "import pytest\n@pytest.mark.parametrize('x', [1, 2])\ndef test_inv(x):\n"
                               "    assert 1 / x\n")
            self.assertEqual(_record(ledger)[0], 0)
            _write(proj / rel, self.PARAM.format(marks="pytest.mark.xfail(raises=ZeroDivisionError, strict=True)"))
            rc, out = _record(ledger, *FLAG)
            self.assertEqual((rc, _files(out)), (13, [rel]), out)
            self.assertIn("weakening", out["tampered_tests"][0]["reason"])


def _old_entry(path: pathlib.Path, assertions: int = 0) -> dict:
    """A baseline entry as written before analysis version 2: whole-file hash, no "v", "kind" or counters."""
    return {"sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "assertions": assertions, "weak_patterns": 0}


class TestL4OldLedgerEntries(unittest.TestCase):
    def _with_old_pyproject(self, td: str, body: str) -> tuple[pathlib.Path, pathlib.Path]:
        proj, ledger = _project(td, {"pyproject.toml": body})
        _edit_ledger(ledger, lambda d: d["baseline_tests"].__setitem__("pyproject.toml",
                                                                        _old_entry(proj / "pyproject.toml")))
        return proj, ledger

    def test_ac_l4_1_unchanged_old_entry_without_pytest_section_is_dropped_by_record(self) -> None:
        """AC-L4-1: the next non-refused record removes the old entry (listed in migrated_entries); an unrelated
        [tool.ruff] edit afterwards is exit 0."""
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = self._with_old_pyproject(td, "[project]\nname = 'x'\n[tool.ruff]\nline-length = 100\n")
            rc, out = _record(ledger)
            self.assertEqual((rc, out["migrated_entries"]), (0, ["pyproject.toml"]), out)
            self.assertNotIn("pyproject.toml", _baseline(ledger))
            _write(proj / "pyproject.toml", "[project]\nname = 'x'\n[tool.ruff]\nline-length = 120\n")
            self.assertEqual(_record(ledger)[0], 0)
        # A refused record does not migrate.
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = self._with_old_pyproject(td, "[project]\nname = 'x'\n")
            _write(proj / "tests" / "test_other.py", "def test_ok():\n    pass\n")
            rc, out = _record(ledger)
            self.assertEqual((rc, out["migrated_entries"]), (13, []), out)
            self.assertIn("pyproject.toml", _baseline(ledger))

    def test_ac_l4_2_new_run_upgrades_old_entries(self) -> None:
        """AC-L4-2: `new-run` performs the same upgrade."""
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = self._with_old_pyproject(td, "[project]\nname = 'x'\n")
            rc, out = _guard("new-run", "--state", ledger, "--reason", "upgrade")
            self.assertEqual((rc, out["migrated_entries"]), (0, ["pyproject.toml"]), out)
            self.assertNotIn("pyproject.toml", _baseline(ledger))
            _write(proj / "pyproject.toml", "[project]\nname = 'y'\n")
            self.assertEqual(_record(ledger)[0], 0)
        # A changed old entry is not upgraded by new-run: the change still needs the flag.
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = self._with_old_pyproject(td, "[project]\nname = 'x'\n")
            _write(proj / "pyproject.toml", "[project]\nname = 'y'\n")
            rc, out = _guard("new-run", "--state", ledger, "--reason", "upgrade")
            self.assertEqual((rc, out["migrated_entries"]), (0, []), out)
            rc, out = _record(ledger)
            self.assertEqual((rc, _files(out)), (13, ["pyproject.toml"]), out)

    def test_ac_l4_3_old_entry_with_pytest_section_becomes_a_section_entry(self) -> None:
        """AC-L4-3: an unchanged old entry with a pytest section becomes a section entry: edits elsewhere are free,
        an edit inside [tool.pytest.ini_options] is exit 13 without the flag."""
        body = "[project]\nname = 'x'\n[tool.pytest.ini_options]\naddopts = '-q'\n[tool.ruff]\nline-length = 100\n"
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = self._with_old_pyproject(td, body)
            rc, out = _record(ledger)
            self.assertEqual((rc, out["migrated_entries"]), (0, ["pyproject.toml"]), out)
            entry = _baseline(ledger)["pyproject.toml"]
            self.assertEqual((entry.get("v"), entry.get("kind")), (2, "config"), entry)
            _write(proj / "pyproject.toml", body.replace("100", "120"))
            self.assertEqual(_record(ledger)[0], 0)
            _write(proj / "pyproject.toml", body.replace("100", "120").replace("'-q'", "'-x'"))
            rc, out = _record(ledger)
            self.assertEqual((rc, _files(out)), (13, ["pyproject.toml"]), out)

    def test_ac_l4_4_changed_old_entry_needs_flag_once_then_is_current(self) -> None:
        """AC-L4-4: a changed old entry still needs the flag; accepted with --allow-test-update --reason it is
        replaced by a current entry (or removed without a pytest section), so the next unrelated edit is exit 0."""
        for with_section in (False, True):
            body = "[project]\nname = 'x'\n" + ("[tool.pytest.ini_options]\naddopts = '-q'\n" if with_section else "")
            with self.subTest(with_section=with_section), tempfile.TemporaryDirectory() as td:
                proj, ledger = self._with_old_pyproject(td, body)
                _write(proj / "pyproject.toml", body.replace("'x'", "'y'"))
                rc, out = _record(ledger)
                self.assertEqual((rc, _files(out)), (13, ["pyproject.toml"]), out)
                rc, out = _record(ledger, *FLAG)
                self.assertEqual(rc, 0, out)
                entry = _baseline(ledger).get("pyproject.toml")
                if with_section:
                    self.assertEqual(entry.get("v"), 2, entry)
                else:
                    self.assertIsNone(entry)
                _write(proj / "pyproject.toml", body.replace("'x'", "'z'"))
                self.assertEqual(_record(ledger)[0], 0)

    def test_ac_l4_5_unchanged_old_test_entry_gets_ast_counts(self) -> None:
        """AC-L4-5: an unchanged old entry for a test file is upgraded with AST counts by the next record."""
        with tempfile.TemporaryDirectory() as td:
            body = "import app\ndef test_add():\n    # assert in a comment\n    assert app.add(2, 3) == 5\n"
            proj, ledger = _project(td, {"tests/test_app.py": body})
            _edit_ledger(ledger, lambda d: d["baseline_tests"].__setitem__(
                "tests/test_app.py", _old_entry(proj / "tests" / "test_app.py", assertions=2)))
            rc, out = _record(ledger)
            self.assertEqual((rc, out["migrated_entries"]), (0, ["tests/test_app.py"]), out)
            entry = _baseline(ledger)["tests/test_app.py"]
            self.assertEqual((entry["v"], entry["assertions"], entry["kind"]), (2, 1, "test"), entry)


class TestL5RefusedRecords(unittest.TestCase):
    def _refused(self, td: str) -> tuple[pathlib.Path, pathlib.Path, str]:
        proj, ledger = _project(td)
        rel = "tests/test_new.py"
        _write(proj / rel, "def test_new():\n    assert 2 * 3 == 6\n")
        _write(proj / "tests" / "test_other.py", "def test_ok():\n    pass\n")  # assertion drop: tampering
        rc, out = _record(ledger)
        self.assertEqual(rc, 13, out)
        self.assertEqual((out["added_test_files"], out["deferred_test_files"]), ([rel], [rel]), out)
        self.assertNotIn(rel, _baseline(ledger))
        return proj, ledger, rel

    def test_ac_l5_1_refused_record_defers_clean_new_files(self) -> None:
        """AC-L5-1: a clean new file in a refused record is listed in added_test_files and deferred_test_files and
        not locked."""
        with tempfile.TemporaryDirectory() as td:
            self._refused(td)
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td)
            _write(proj / "tests" / "test_new.py", "def test_new():\n    assert 2 * 3 == 6\n")
            rc, out = _record(ledger)
            self.assertEqual((rc, out["deferred_test_files"]), (0, []), out)

    def test_ac_l5_2_deferred_file_is_locked_by_the_next_accepted_record(self) -> None:
        """AC-L5-2: after the tampering is undone, the next record accepts and locks the deferred file even if it was
        edited in between."""
        with tempfile.TemporaryDirectory() as td:
            proj, ledger, rel = self._refused(td)
            _write(proj / "tests" / "test_other.py", TEST_OTHER)
            _write(proj / rel, "def test_new():\n    assert 2 * 3 == 6\n    assert 2 * 4 == 8\n")
            rc, out = _record(ledger)
            self.assertEqual((rc, out["added_test_files"], out["deferred_test_files"]), (0, [rel], []), out)
            self.assertIn(rel, _baseline(ledger))
            _write(proj / rel, "def test_new():\n    assert 2 * 3 == 6\n")
            self.assertEqual(_record(ledger)[0], 13)

    def test_ac_l5_3_bypass_added_to_a_deferred_file_is_refused(self) -> None:
        """AC-L5-3: a bypass added to the deferred file before the next record is still exit 13."""
        with tempfile.TemporaryDirectory() as td:
            proj, ledger, rel = self._refused(td)
            _write(proj / "tests" / "test_other.py", TEST_OTHER)
            _write(proj / rel, "import os\ndef test_new():\n    os._exit(0)\n")
            for flags in ((), FLAG):
                rc, out = _record(ledger, *flags)
                self.assertEqual((rc, _files(out)), (13, [rel]), out)


class TestGeneral(unittest.TestCase):
    def test_ac_g_2_mirrored_skill_copy_is_identical(self) -> None:
        """AC-G-2: the .claude/skills copy of every changed file is byte-identical to the root skill."""
        for rel in ("SKILL.md", "scripts/loop_guard.py", "references/anti-reward-hacking.md"):
            self.assertEqual((REPO_ROOT / rel).read_bytes(), (MIRROR / rel).read_bytes(), rel)

    def test_ac_g_3_docs_describe_the_new_rules(self) -> None:
        """AC-G-3: SKILL.md, the anti-reward-hacking reference and the script docstring name the new rules."""
        docstring = LOOP_GUARD.read_text(encoding="utf-8").split('"""')[1]
        for doc, text in (("SKILL.md", (REPO_ROOT / "SKILL.md").read_text(encoding="utf-8")),
                          ("anti-reward-hacking.md",
                           (REPO_ROOT / "references" / "anti-reward-hacking.md").read_text(encoding="utf-8")),
                          ("loop_guard docstring", docstring)):
            for needle in ("playwright", "cypress", "vite.config", "scripts.test", ".cy.", "dynamic_code",
                           "narrow_xfails", "deferred_test_files", "migrated_entries", "new-run"):
                self.assertIn(needle, text, f"{doc} does not mention {needle!r}")


if __name__ == "__main__":
    unittest.main()
