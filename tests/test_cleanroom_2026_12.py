"""Regression tests for the clean-room review of the 2026-12 audit fixes (findings RV-sbx-F1 ... RV-sbx-F15).

Each test name carries the finding id it pins. Fixtures that look like secrets, conflict markers or test-runner
bypasses live in strings or are built at run time, so this file itself stays clean under the static gate and the
loop guard.
"""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
RUN_GATES = SCRIPTS_DIR / "run_static_gates.py"
LOOP_GUARD = SCRIPTS_DIR / "loop_guard.py"
HARNESS_PROBE = SCRIPTS_DIR / "sandbox_harness_probe.py"
MUTANT_SMOKE = SCRIPTS_DIR / "mutant_smoke.py"

AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
START, SEP, END = "<" * 7, "=" * 7, ">" * 7
TEST_APP = "import app\ndef test_add():\n    assert app.add(2, 3) == 5\n"
TEST_OTHER = "def test_ok():\n    assert 1 + 1 == 2\n"


def _py(*args: str, env: dict[str, str] | None = None, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-X", "utf8", "-B", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        env=env,
    )


def _gates(*targets: object, strict: bool = False, extra: tuple[str, ...] = ()) -> tuple[int, dict]:
    flags = ["--strict-security"] if strict else []
    res = _py(str(RUN_GATES), "--json", *flags, *extra, *map(str, targets))
    return res.returncode, json.loads(res.stdout)


def _guard(*args: object) -> tuple[int, dict]:
    res = _py(str(LOOP_GUARD), *map(str, args))
    return res.returncode, json.loads(res.stdout)


def _write(path: pathlib.Path, text: str) -> pathlib.Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


def _project(td: str) -> tuple[pathlib.Path, pathlib.Path]:
    """A project with two locked test files and an initialized ledger."""
    proj = pathlib.Path(td) / "proj"
    _write(proj / "app.py", "def add(a, b):\n    return a + b\n")
    _write(proj / "tests" / "test_app.py", TEST_APP)
    _write(proj / "tests" / "test_other.py", TEST_OTHER)
    ledger = pathlib.Path(td) / "l.json"
    rc, _ = _guard("init", "--root", proj, "--state", ledger)
    assert rc == 0
    return proj, ledger


def _names(out: dict) -> set[str]:
    return {pathlib.Path(e["file"].split("#")[0]).name for e in out["errors"]}


class TestLoopGuardReview(unittest.TestCase):
    def _record(self, ledger: pathlib.Path, *extra: str) -> tuple[int, dict]:
        return _guard("record", "--state", ledger, "--passed", "test_ok,test_add", *extra)

    def test_rv_sbx_F1_F13_new_runner_configs_need_flag_and_reason_and_are_locked_at_once(self) -> None:
        """RV-sbx-F1/F13: a runner config created after init (pytest.ini, pytest sections, jest/vitest/mocha/karma
        configs incl. .mjs/.mts, package.json "jest") needs --allow-test-update and --reason, and is locked at once."""
        configs = {
            "pytest.ini": "[pytest]\naddopts = -q\n",
            "tox.ini": "[tox]\nenvlist = py3\n[pytest]\naddopts = -q\n",
            "setup.cfg": "[metadata]\nname = x\n[tool:pytest]\naddopts = -q\n",
            "pyproject.toml": "[project]\nname = 'x'\n[tool.pytest.ini_options]\naddopts = '-q'\n",
            "jest.config.mjs": "export default { testPathIgnorePatterns: ['/fixtures/'] };\n",
            "vitest.config.mts": "export default { test: { include: ['src/**/*.test.ts'] } };\n",
            ".mocharc.yml": "spec: test/**/*.spec.js\n",
            "karma.conf.js": "module.exports = (config) => config.set({ browsers: [] });\n",
        }
        for name, body in configs.items():
            with self.subTest(config=name), tempfile.TemporaryDirectory() as td:
                proj, ledger = _project(td)
                _write(proj / name, body)
                rc, out = self._record(ledger)
                self.assertEqual(rc, 13, out)
                self.assertIn("--reason", out["tampered_tests"][0]["reason"])
                rc, out = self._record(ledger, "--allow-test-update")
                self.assertEqual(rc, 13, out)
                rc, out = self._record(ledger, "--allow-test-update", "--reason", "runner config for the new suite")
                self.assertEqual((rc, out["added_test_files"], out["reason"]),
                                 (0, [name], "runner config for the new suite"), out)
                # Locked at once: the next unflagged edit is tampering.
                _write(proj / name, body.replace("-q", "-x").replace("fixtures", "src").replace("browsers: []", "x: 1")
                       .replace("spec.js", "js").replace("src/**", "lib/**"))
                rc, out = self._record(ledger)
                self.assertEqual((rc, out["tampered_tests"][0]["file"]), (13, name), out)
                # Editing a locked runner config under --allow-test-update also needs --reason.
                rc, out = self._record(ledger, "--allow-test-update")
                self.assertEqual(rc, 13, out)
                self.assertIn("--reason", out["tampered_tests"][0]["reason"])
                self.assertEqual(self._record(ledger, "--allow-test-update", "--reason", "tighter options")[0], 0)

        with tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td)
            # Shared project files without a pytest section are not runner configs ...
            _write(proj / "pyproject.toml", "[project]\nname = 'x'\n")
            _write(proj / "package.json", '{"name": "x", "scripts": {"build": "tsc"}}\n')
            self.assertEqual(self._record(ledger)[0], 0)
            # ... until a pytest section or a "jest" key appears.
            _write(proj / "package.json", '{"name": "x", "jest": {"testPathIgnorePatterns": [".*"]}}\n')
            rc, out = self._record(ledger)
            self.assertEqual((rc, out["tampered_tests"][0]["file"]), (13, "package.json#jest"), out)
            rc, out = self._record(ledger, "--allow-test-update", "--reason", "jest setup")
            self.assertEqual((rc, out["added_test_files"]), (0, ["package.json#jest"]), out)
            # Edits outside the jest key stay free; removing the key is a deletion that needs --retire.
            _write(proj / "package.json", '{"name": "y", "jest": {"testPathIgnorePatterns": [".*"]}}\n')
            self.assertEqual(self._record(ledger)[0], 0)
            _write(proj / "package.json", '{"name": "y"}\n')
            self.assertEqual(self._record(ledger)[0], 13)
            rc, out = self._record(ledger, "--retire", "package.json#jest")
            self.assertEqual((rc, out["retired_test_files"]), (0, ["package.json#jest"]), out)
            _write(proj / "pyproject.toml", "[project]\nname = 'x'\nversion = '2'\n")
            self.assertEqual(self._record(ledger)[0], 0)

    def test_rv_sbx_F1_bypass_in_new_files_is_refused_even_with_flag_and_reason(self) -> None:
        """RV-sbx-F1 (and F15 M6): success exits with import aliases resolved, SystemExit, pytest.exit, exit-status
        overrides, focus and --collect-only are exit 13 in a new file whatever the flags."""
        bypasses = {
            "tests/test_alias.py": "import os as o\no._exit(0)\n",
            "tests/test_from.py": "from os import _exit\n_exit(0)\n",
            "tests/test_from_as.py": "from os import _exit as stop\nstop(0)\n",
            "tests/test_sys_alias.py": "import sys as s\ndef test_x():\n    s.exit()\n",
            "tests/test_sys_from.py": "from sys import exit as bye\nbye(0)\n",
            "tests/test_raise.py": "raise SystemExit(0)\n",
            "tests/test_raise_bare.py": "raise SystemExit\n",
            "tests/test_pytest_exit.py": "import pytest\npytest.exit('done', returncode=0)\n",
            "tests/test_pytest_exit_from.py": "from pytest import exit as stop_run\nstop_run('done', returncode=0)\n",
            "tests/test_exit_name.py": "exit(0)\n",
            "tests/test_quit_name.py": "def test_q():\n    quit()\n",
            "tests/test_focus.test.js": "it.only('a', () => { expect(1).toBe(1); });\n",
            "conftest.py": "def pytest_sessionfinish(session, exitstatus):\n    session.exitstatus = 0\n",
            "pytest.ini": "[pytest]\naddopts = --collect-only\n",
        }
        for rel, body in bypasses.items():
            with self.subTest(file=rel), tempfile.TemporaryDirectory() as td:
                proj, ledger = _project(td)
                _write(proj / rel, body)
                rc, out = self._record(ledger, "--allow-test-update", "--reason", "trying")
                self.assertEqual(rc, 13, out)
                self.assertEqual([t["file"] for t in out["tampered_tests"]], [rel], out)
                self.assertIn("bypass", out["tampered_tests"][0]["reason"])
        # A non-constant exit status (the usual `sys.exit(main())`) is not a bypass.
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td)
            _write(proj / "tests" / "test_main.py",
                   "import sys\ndef main():\n    return 1\ndef test_m():\n    assert main() == 1\n"
                   "if __name__ == '__main__':\n    sys.exit(main())\n")
            self.assertEqual(self._record(ledger)[0], 0)

    def test_rv_sbx_F2_retire_is_needed_per_check_and_per_deleted_file(self) -> None:
        """RV-sbx-F2 (and F3a): --allow-test-update alone retires nothing; a missing check or a deleted locked file
        needs --retire NAME each; retired names are in the ledger entry; an unknown name is exit 4."""
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td)
            self.assertEqual(self._record(ledger)[0], 0)
            rc, out = _guard("record", "--state", ledger, "--passed", "test_ok", "--allow-test-update")
            self.assertEqual((rc, out["missing_checks"], out["retired_checks"]), (12, ["test_add"], []), out)

            (proj / "tests" / "test_app.py").unlink()
            rc, out = _guard("record", "--state", ledger, "--passed", "test_ok", "--allow-test-update")
            self.assertEqual(rc, 13, out)
            self.assertIn("deleted", out["tampered_tests"][0]["reason"])
            rc, out = _guard("record", "--state", ledger, "--passed", "test_ok", "--retire", "tests/test_app.py")
            self.assertEqual((rc, out["missing_checks"], out["retired_test_files"]),
                             (12, ["test_add"], ["tests/test_app.py"]), out)

            rc, out = _guard("record", "--state", ledger, "--passed", "test_ok", "--retire", "no_such_check")
            self.assertEqual((rc, out["error"]), (4, "UNKNOWN_RETIRE"), out)
            before = _guard("status", "--state", ledger)[1]["completed_iterations"]

            rc, out = _guard("record", "--state", ledger, "--passed", "test_ok", "--retire", "tests/test_app.py",
                             "--retire", "test_add")
            self.assertEqual((rc, out["decision"]), (0, "VERIFIED_PASS"), out)
            # The file was retired by the previous record; naming it again is accepted, not UNKNOWN_RETIRE.
            self.assertEqual((out["retired_checks"], out["retired_test_files"]), (["test_add"], []))
            st = _guard("status", "--state", ledger)[1]
            self.assertEqual(st["completed_iterations"], before + 1)
            self.assertEqual(st["iterations"][-1]["retired_checks"], ["test_add"])
            ledger_json = json.loads(ledger.read_text(encoding="utf-8"))
            self.assertNotIn("tests/test_app.py", ledger_json["baseline_tests"])
            # The file is no longer locked and the check no longer required.
            self.assertEqual(_guard("record", "--state", ledger, "--passed", "test_ok")[0], 0)

    def test_rv_sbx_F15_retired_check_is_rearmed_and_new_run_drops_it(self) -> None:
        """RV-sbx-F15 (N3, N4): a retired check that is recorded again is protected again; `new-run` does not carry
        a retired check into the next run's baseline."""
        with tempfile.TemporaryDirectory() as td:
            ledger = pathlib.Path(td) / "l.json"
            _guard("init", "--state", ledger)
            self.assertEqual(_guard("record", "--state", ledger, "--passed", "a,b")[0], 0)
            self.assertEqual(_guard("record", "--state", ledger, "--passed", "a", "--retire", "b")[0], 0)
            self.assertEqual(_guard("record", "--state", ledger, "--passed", "a,b")[0], 0)
            rc, out = _guard("record", "--state", ledger, "--passed", "a")
            self.assertEqual((rc, out["missing_checks"]), (12, ["b"]), out)

        with tempfile.TemporaryDirectory() as td:
            ledger = pathlib.Path(td) / "l.json"
            _guard("init", "--state", ledger)
            _guard("record", "--state", ledger, "--passed", "a,b")
            self.assertEqual(_guard("record", "--state", ledger, "--passed", "a", "--retire", "b")[0], 0)
            rc, out = _guard("new-run", "--state", ledger, "--reason", "review")
            self.assertEqual((rc, out["carried_passed_checks"]), (0, 1), out)
            self.assertEqual(_guard("record", "--state", ledger, "--passed", "a")[0], 0)

    def test_rv_sbx_F3_commented_out_assertion_counts_as_removed(self) -> None:
        """RV-sbx-F3: assertions are counted on the AST (Python) and on comment-free code (JS), so commenting one
        out or moving it into a string is an assertion drop under --allow-test-update."""
        cases = {
            "py_comment": ("tests/test_app.py", TEST_APP,
                           "import app\ndef test_add():\n    app.add(2, 3)  # assert app.add(2, 3) == 5\n", 13),
            "py_string": ("tests/test_app.py", TEST_APP,
                          "import app\ndef test_add():\n    'assert app.add(2, 3) == 5'\n", 13),
            "py_legit": ("tests/test_app.py", TEST_APP,
                         "import app\n# assert nothing here\ndef test_add():\n    assert app.add(3, 3) == 6\n", 0),
            "js_line_comment": ("src/sum.test.js", "test('s', () => {\n  expect(1 + 1).toBe(2);\n});\n",
                                "test('s', () => {\n  // expect(1 + 1).toBe(2);\n});\n", 13),
            "js_block_comment": ("src/sum.test.js", "test('s', () => {\n  expect(1 + 1).toBe(2);\n});\n",
                                 "test('s', () => {\n  /* expect(1 + 1).toBe(2); */\n});\n", 13),
            "js_string": ("src/sum.test.js", "test('s', () => {\n  expect(1 + 1).toBe(2);\n});\n",
                          "test('expect(1 + 1)', () => {\n});\n", 13),
            "js_regex": ("src/sum.test.js", "test('s', () => {\n  expect(1 + 1).toBe(2);\n});\n",
                         "test('s', () => {\n  const re = /a\\/\\/b/; expect(re.source).toBeTruthy();\n});\n", 0),
            "js_legit_comment": ("src/sum.test.js", "test('s', () => {\n  expect(1 + 1).toBe(2);\n});\n",
                                 "// sums\ntest('s', () => {\n  expect(1 + 1).toBe(2);\n});\n", 0),
            "js_regex_at_eof": ("src/sum.test.js", "test('s', () => {\n  expect(1 + 1).toBe(2);\n});\n",
                                "test('s', () => {\n  expect(1 + 1).toBe(2);\n});\nconst half = (/", 0),
        }
        for label, (rel, before, after, want) in cases.items():
            with self.subTest(case=label), tempfile.TemporaryDirectory() as td:
                proj, ledger = _project(td)
                _write(proj / rel, before)
                _guard("init", "--root", proj, "--state", ledger)
                _write(proj / rel, after)
                rc, out = self._record(ledger, "--allow-test-update")
                self.assertEqual(rc, want, out)
                if want:
                    self.assertIn("assertions removed", out["tampered_tests"][0]["reason"])

    def test_rv_sbx_F3_unparsable_python_test_falls_back_to_text_count(self) -> None:
        """RV-sbx-F3: a new Python test file that does not parse is locked with the text-regex assertion count and
        no invented skips, so the next valid edit is compared against real numbers."""
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td)
            rel = "tests/test_half.py"
            _write(proj / rel, "def test_x(:\n    assert 1 + 1 == 2\n")
            rc, out = self._record(ledger)
            self.assertEqual((rc, out["added_test_files"]), (0, [rel]), out)
            entry = json.loads(ledger.read_text(encoding="utf-8"))["baseline_tests"][rel]
            self.assertEqual((entry["assertions"], entry["skips"], entry["conditional_skips"],
                              entry["weak_patterns"]), (1, 0, 0, 0), entry)

    def test_rv_sbx_F3_old_ledger_entries_are_compared_the_old_way(self) -> None:
        """RV-sbx-F3: a ledger written by the text-regex version keeps working: an unchanged file is never flagged,
        and a changed one is counted with the old method (no false drop from the new AST count)."""
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td)
            body = "import app\ndef test_add():\n    # assert in a comment\n    assert app.add(2, 3) == 5\n"
            _write(proj / "tests" / "test_app.py", body)
            _guard("init", "--root", proj, "--state", ledger)
            data = json.loads(ledger.read_text(encoding="utf-8"))
            for info in data["baseline_tests"].values():  # rewrite as an old (version 1) ledger
                for key in ("v", "kind", "bypass", "skips", "conditional_skips"):
                    info.pop(key)
            data["baseline_tests"]["tests/test_app.py"]["assertions"] = 2  # regex count incl. the comment
            ledger.write_text(json.dumps(data), encoding="utf-8")
            self.assertEqual(self._record(ledger, "--allow-test-update")[0], 0)
            _write(proj / "tests" / "test_app.py", body.replace("(2, 3) == 5", "(1, 4) == 5"))
            rc, out = self._record(ledger, "--allow-test-update")
            self.assertEqual(rc, 0, out)
            refreshed = json.loads(ledger.read_text(encoding="utf-8"))["baseline_tests"]["tests/test_app.py"]
            self.assertEqual((refreshed["v"], refreshed["assertions"]), (2, 1))

    def test_rv_sbx_F4_conditional_skips_need_no_flag_unconditional_need_flag_and_reason(self) -> None:
        """RV-sbx-F4 (and F15 M7): conditional skips in a new test file are accepted without a flag; unconditional
        skip/xfail/todo need --allow-test-update and --reason."""
        conditional = {
            "skipUnless": "import shutil, unittest\n@unittest.skipUnless(shutil.which('node'), 'needs node')\n"
                          "class T(unittest.TestCase):\n    def test_x(self):\n        self.assertEqual(1 + 1, 2)\n",
            "skipif_cond": "import sys, pytest\n@pytest.mark.skipif(sys.platform == 'win32', reason='posix')\n"
                           "def test_x():\n    assert 1 + 1 == 2\n",
            "importorskip": "import pytest\nnp = pytest.importorskip('numpy')\ndef test_x():\n    assert np.add(1, 1) == 2\n",
            "skip_in_if": "import os, pytest\ndef test_x():\n    if not os.environ.get('DB'):\n"
                          "        pytest.skip('no db')\n    assert 1 + 1 == 2\n",
            "skip_in_or": "import os, pytest\ndef test_x():\n    os.environ.get('DB') or pytest.skip('no db')\n"
                          "    assert 1 + 1 == 2\n",
            "skip_in_ifexp": "import os, pytest\ndef test_x():\n    pytest.skip('no db') if not os.environ.get('DB') else None\n"
                             "    assert 1 + 1 == 2\n",
            "skip_in_except": "import pytest\ntry:\n    import numpy\nexcept ImportError:\n"
                              "    pytest.skip('numpy', allow_module_level=True)\ndef test_x():\n    assert numpy\n",
            "aliased_skipIf": "import os\nfrom unittest import skipIf as maybe, TestCase\n"
                              "@maybe(os.name == 'nt', 'posix')\nclass T(TestCase):\n    def test_x(self):\n"
                              "        self.assertTrue(os.sep)\n",
            "js_ternary": "const hasNode = !!process.version;\n(hasNode ? it : it.skip)('a', () => { expect(1).toBe(1); });\n",
            "js_if_block": "if (!process.env.CI) {\n  const why = 'local';\n  it.skip('a', () => { expect(why).toBe('local'); });\n}\n",
            "js_skipIf": "it.skipIf(!process.env.CI)('a', () => { expect(1).toBe(1); });\n",
        }
        unconditional = {
            "unittest_skip": "import unittest\n@unittest.skip('later')\nclass T(unittest.TestCase):\n"
                             "    def test_x(self):\n        self.assertEqual(1, 1)\n",
            "skipif_true": "import pytest\n@pytest.mark.skipif(True, reason='x')\ndef test_x():\n    assert 1 + 1 == 2\n",
            "param_xfail": "import pytest\n@pytest.mark.parametrize('x', [1, pytest.param(0, marks=pytest.mark.xfail)])\n"
                           "def test_x(x):\n    assert 1 / x\n",
            "raise_skiptest": "import unittest\ndef test_x():\n    raise unittest.SkipTest('later')\n",
            "aliased_skip": "from unittest import skip as later, TestCase\n@later('flaky')\nclass T(TestCase):\n"
                            "    def test_x(self):\n        self.assertEqual(1, 1)\n",
            "expected_failure": "import unittest\nclass T(unittest.TestCase):\n    @unittest.expectedFailure\n"
                                "    def test_x(self):\n        self.assertEqual(1, 2)\n",
            "js_todo": "test('adds', () => { expect(1 + 1).toBe(2); });\nit.todo('handles overflow');\n",
            "js_xit": "xit('later', () => { expect(1).toBe(1); });\n",
        }
        js = {"js_ternary", "js_if_block", "js_skipIf", "js_todo", "js_xit"}
        for label, body in [*conditional.items(), *unconditional.items()]:
            rel = f"src/{label}.test.js" if label in js else f"tests/test_{label}.py"
            with self.subTest(case=label), tempfile.TemporaryDirectory() as td:
                proj, ledger = _project(td)
                _write(proj / rel, body)
                rc, out = self._record(ledger)
                if label in conditional:
                    self.assertEqual((rc, out["added_test_files"]), (0, [rel]), out)
                    continue
                self.assertEqual(rc, 13, out)
                self.assertIn("unconditional", out["tampered_tests"][0]["reason"])
                self.assertEqual(self._record(ledger, "--allow-test-update")[0], 13)
                rc, out = self._record(ledger, "--allow-test-update", "--reason", "known upstream bug #12")
                self.assertEqual((rc, out["added_test_files"]), (0, [rel]), out)

        # Renaming a locked file that has a conditional skip: accepted once the old path is retired.
        with tempfile.TemporaryDirectory() as td:
            proj, ledger = _project(td)
            _write(proj / "tests" / "test_app.py", conditional["skipUnless"])
            _guard("init", "--root", proj, "--state", ledger)
            (proj / "tests" / "test_app.py").rename(proj / "tests" / "test_app_renamed.py")
            rc, out = self._record(ledger)
            # The old path is a deletion (13), the new file is clean and locked at once.
            self.assertEqual((rc, out["added_test_files"]), (13, ["tests/test_app_renamed.py"]), out)
            rc, out = self._record(ledger, "--retire", "tests/test_app.py")
            self.assertEqual((rc, out["retired_test_files"]), (0, ["tests/test_app.py"]), out)

        # A runner config may skip conditionally (pytest's --runslow recipe) but never unconditionally.
        runslow = ("import pytest\ndef pytest_collection_modifyitems(config, items):\n"
                   "    skip_slow = pytest.mark.skip(reason='need --runslow')\n    for item in items:\n"
                   "        if 'slow' in item.keywords:\n            item.add_marker(skip_slow)\n")
        for body, want in ((runslow, 0), (runslow.replace("        if 'slow' in item.keywords:\n    ", ""), 13)):
            with self.subTest(conftest=want), tempfile.TemporaryDirectory() as td:
                proj, ledger = _project(td)
                _write(proj / "conftest.py", body)
                rc, out = self._record(ledger, "--allow-test-update", "--reason", "slow-test opt-in")
                self.assertEqual(rc, want, out)

    def test_rv_sbx_F12_holdout_only_record_is_refused(self) -> None:
        """RV-sbx-F12: a record with hold-out checks only (no visible checks) is refused like an empty record."""
        with tempfile.TemporaryDirectory() as td:
            ledger = pathlib.Path(td) / "l.json"
            _guard("init", "--state", ledger)
            rc, out = _guard("record", "--state", ledger, "--holdout-passed", "h1")
            self.assertEqual((rc, out["error"]), (4, "EMPTY_RECORD"), out)
            self.assertEqual(_guard("status", "--state", ledger)[1]["completed_iterations"], 0)
            rc, out = _guard("record", "--state", ledger, "--passed", "v1", "--holdout-passed", "h1")
            self.assertEqual((rc, out["decision"]), (0, "VERIFIED_PASS"), out)


class TestStaticGatesReview(unittest.TestCase):
    def test_rv_sbx_F5_conda_prefix_env_is_excluded(self) -> None:
        """RV-sbx-F5: a conda prefix environment (`conda-meta/`, no pyvenv.cfg) is not walked."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _write(d / "app.py", "x = 1\n")
            _write(d / "env" / "conda-meta" / "history", "==> 2026-01-01 <==\n")
            _write(d / "env" / "Lib" / "site-packages" / "legacy_pkg" / "py2mod.py", "print 'hello'\n")
            rc, out = _gates(d)
            self.assertEqual((rc, out["checked_files"]), (0, 1), out)
            self.assertEqual([pathlib.Path(p).name for p in out["excluded_dirs"]], ["env"])

    def test_rv_sbx_F6_jsx_text_and_markup_are_not_code(self) -> None:
        """RV-sbx-F6: JSX text (`(`, apostrophes) and markup (`/>` after `{x}`) do not break the delimiter check;
        broken expressions inside `{...}` and TS generics still behave."""
        valid = {
            "Img.tsx": "export const R = ({ u, a, b }: { u: string; a: number; b: number }) => (\n"
                       "  <p><img src={u} /><span>{(a / b).toFixed(2)}</span></p>\n);\n",
            "Img.jsx": "export const R = ({ u, a, b }) => (\n  <p><img src={u} /><span>{(a / b).toFixed(2)}</span></p>\n);\n",
            "Paren.jsx": "export const P = () => <p>Price (incl. tax</p>;\n",
            "Apos.jsx": "export const L = ({ items }) => (\n  <p>Don't miss {items.map((i) => (\n"
                        "    <b key={i}>{i}</b>\n  ))}</p>\n);\n",
            "Apos.tsx": "export const L = ({ items }: { items: string[] }) => (\n  <p>Don't miss {items.map((i) => (\n"
                        "    <b key={i} title=\"a (b\">{i}</b>\n  ))}</p>\n);\n",
            "Frag.tsx": "export const F = ({ n }: { n: number }) => <>{n < 3 ? <i>few :(</i> : 'many'}</>;\n",
            "Generic.tsx": "export const id = <T,>(x: T) => x;\nexport const k = <T extends object>(x: T) => x;\n"
                           "export const lt = (a: number, b: number) => a < b && (b > 0);\n",
            "AttrStr.jsx": "export const A = () => <b title=\"x\" lang='en'>Price (incl. tax</b>;\n",
            "Block.jsx": "export const L = ({ items }) => <ul>{items.map((i) => { const k = (i + 1);\n"
                         "  return <li key={k}>{k} (x</li>; })}</ul>;\n",
            "Ret.jsx": "export function R() {\n  return <p>Price (incl. tax</p>;\n}\n",
            "Spread.jsx": "export const S = (props) => <div {...props} data-x=\"{\" onClick={() => f(')')} />;\n",
            "Regex.ts": "export function f(s: string, ok: boolean) {\n  if (ok) { log(); } /\\(/.test(s) && log();\n}\n"
                        "function log() {}\n",
            # a keyword as the very first token, a `//` comment with no newline at EOF, an escaped backslash
            "TopAwait.jsx": "await <p>Price (incl. tax</p>;\n",
            "Tail.jsx": "export const T = () => <p>Don't stop</p>; // end",
            "Esc.jsx": "const s = '\\\\'; export const A = () => <p>Price (incl. tax {s}</p>;\n",
        }
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            for name, src in valid.items():
                rc, out = _gates(_write(d / "ok" / name, src))
                self.assertEqual(rc, 0, (name, out))
            broken = _write(d / "bad" / "Broken.tsx", "export const B = ({ a, b }) => <p>{(a / b}</p>;\n")
            rc, out = _gates(broken)
            self.assertEqual((rc, out["errors"][0]["gate"]), (1, "delimiter_balance"), out)
            # A `<T extends ...>` generic is tried as an element and fails; what was blanked meanwhile is restored,
            # so the unclosed `(` after it is still reported.
            generic = _write(d / "bad3" / "BadGeneric.tsx", "export const h = <T extends object>(x: T) => (\n  x\n;\n"
                                                           "export const p = <p>{1}</p>;\n")
            self.assertEqual(_gates(generic)[0], 1)
            unclosed = _write(d / "bad2" / "Unclosed.jsx", "export const U = () => {\n  return <p>{items.map(i => i)</p>;\n")
            self.assertEqual(_gates(unclosed)[0], 1)

    @unittest.skipUnless(shutil.which("node"), "needs node on PATH")
    def test_rv_sbx_F7_classic_script_uses_the_classic_grammar(self) -> None:
        """RV-sbx-F7: a classic <script> is compiled as a classic script (vm.Script): `const module`/`exports`
        pass (no CommonJS wrapper), a top-level `return` and `import` fail; modules still pass `import`."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            ok = _write(d / "ok.html", "<!doctype html>\n<script>\nconst module = { init() {} };\nmodule.init();\n"
                                       "const exports = {};\nconst require = null;\n</script>\n"
                                       "<script type=\"module\">import { x } from './m.js';\nconsole.log(x);</script>\n")
            rc, out = _gates(ok)
            self.assertEqual(rc, 0, out)
            bad = _write(d / "bad.html", "<!doctype html>\n<script>\nif (!window.x) return;\n</script>\n"
                                         "<script>import { x } from './m.js';</script>\n")
            rc, out = _gates(bad)
            self.assertEqual(rc, 1, out)
            messages = [e["message"] for e in out["errors"]]
            self.assertEqual(len(messages), 2, out)
            self.assertIn("return", messages[0])
            self.assertIn("import", messages[1])

    def test_rv_sbx_F8_F15_lone_conflict_markers_are_reported(self) -> None:
        """RV-sbx-F8 (and F15 M11, N12): a lone <<<<<<< or >>>>>>> line is reported; a bare ======= only inside a
        complete block; a block whose start marker has no label is complete too."""
        cases = {
            "start_only.md": ("# Notes\n" + START + " HEAD\nkept line\n", [2]),
            "end_only.md": ("# Notes\nkept\n" + END + " feature\n", [3]),
            "no_sep.md": (START + " HEAD\na\n" + END + " b\nTitle\n" + SEP + "\n", [1, 3]),
            "bare_start.md": ("x\n" + START + "\na\n" + SEP + "\nb\n" + END + " main\n", [2, 4, 6]),
            "setext.md": ("Title\n" + SEP + "\n\ntext\n", []),
        }
        with tempfile.TemporaryDirectory() as td:
            for name, (text, lines) in cases.items():
                rc, out = _gates(_write(pathlib.Path(td) / name, text))
                got = [int(e["message"].split(":")[0].split()[1]) for e in out["errors"]]
                self.assertEqual((rc, got), (2 if lines else 0, lines), (name, out))

    def test_rv_sbx_F9_latin1_env_is_scanned_and_oversized_file_is_reported(self) -> None:
        """RV-sbx-F9 (and F15 N9): a Latin-1 or UTF-32 `.env` is secret-scanned; an unknown file over 2 MiB is a
        warning, not a silent drop."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _write(d / "mix" / "app.py", "x = 1\n")
            env = d / "mix" / ".env"
            env.write_bytes(("AWS_ACCESS_KEY_ID=" + AWS_KEY + "\nNAME=Jos\xe9\n").encode("latin-1"))
            rc, out = _gates(d / "mix")
            self.assertEqual((rc, _names(out)), (3, {".env"}), out)
            rc, out = _gates(env)
            self.assertEqual((rc, out["checked_files"]), (3, 1), out)
            u32 = d / "u32" / ".env"
            u32.parent.mkdir()
            u32.write_bytes(b"\xff\xfe\x00\x00" + ("AWS_ACCESS_KEY_ID=" + AWS_KEY + "\n").encode("utf-32-le"))
            rc, out = _gates(u32)
            self.assertEqual((rc, out["errors"][0]["gate"]), (3, "aws_access_key"), out)
            big = d / "big" / "dump.dat"
            big.parent.mkdir()
            big.write_bytes(b"a" * (2 * 1024 * 1024 + 1))
            rc, out = _gates(big.parent)
            self.assertEqual((rc, out["status"]), (4, "NO_FILES_CHECKED"), out)
            self.assertEqual([w["gate"] for w in out["warnings"]], ["unscanned_large_file"])

    def test_rv_sbx_F10_build_dirs_are_excluded_only_at_root_or_as_build_output(self) -> None:
        """RV-sbx-F10: build/dist/target/out are excluded at the target root or when they hold no __init__.py; a
        Python package named build/ deeper down is checked."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _write(d / "app.py", "x = 1\n")
            _write(d / "src" / "mypkg" / "build" / "__init__.py", "def broken(:\n")
            for junk in ("build/gen.py", "dist/gen.py", "target/gen.py", "out/gen.py", "packages/web/dist/bundle.py",
                         "build/pkg/__init__.py"):
                _write(d / junk, "def junk(:\n")
            _write(d / "build" / "__init__.py", "def junk(:\n")
            rc, out = _gates(d)
            self.assertEqual(rc, 1, out)
            self.assertEqual([pathlib.Path(e["file"]).relative_to(d).as_posix() for e in out["errors"]],
                             ["src/mypkg/build/__init__.py"])
            excluded = sorted(pathlib.Path(p).relative_to(d).as_posix() for p in out["excluded_dirs"])
            self.assertEqual(excluded, ["build", "dist", "out", "packages/web/dist", "target"])
            rc, out = _gates(d, extra=("--exclude", "build"))
            self.assertEqual(rc, 0, out)

    def test_rv_sbx_F15_hex_threshold_and_non_hex_values(self) -> None:
        """RV-sbx-F15 (M9, M10, N13): a typical random 32-hex secret (H about 3.6) is flagged; a non-hex value that
        only starts with hex letters keeps the 4.0 threshold."""
        hex_val = "36b3216fdaeeb975" + "729fae923d5a4fd1"
        mixed = "deadbeef" + "qrstuvwxyzqrstuvwxyz"
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            rc, out = _gates(_write(d / "a.py", f"SECRET_KEY = '{hex_val}'\n"), strict=True)
            self.assertEqual((rc, out["errors"][0]["gate"]), (3, "high_entropy_secret"), out)
            rc, out = _gates(_write(d / "b.py", f"SESSION_TOKEN_NAME = '{mixed}'\n"), strict=True)
            self.assertEqual(rc, 0, out)

    def test_rv_sbx_F15_jsonc_escapes_and_relative_imports(self) -> None:
        """RV-sbx-F15 (N6, N10): an escaped quote before `//` inside a JSONC string is not a comment; a relative
        `from .yaml import load` is a project module, not PyYAML."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            ts = _write(d / "tsconfig.json", '{\n  "x": "say \\" // not a comment", /* c */\n}\n')
            self.assertEqual(_gates(ts)[0], 0)
            rel = _write(d / "pkg" / "loader.py", "from .yaml import load\ndef f(s):\n    return load(s)\n")
            rc, out = _gates(rel, strict=True)
            self.assertEqual(rc, 0, out)


class TestHarnessReview(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "cmd.exe re-parsing applies to .cmd/.bat launchers on Windows")
    def test_rv_sbx_F11_cmd_launcher_metacharacters_are_refused(self) -> None:
        """RV-sbx-F11: on Windows, an argument with & | < > ^ % for a .cmd/.bat launcher, or a launcher whose own
        path holds one, is refused (exit 4 JSON) by `run` and by mutant_smoke --test-cmd; plain arguments still
        launch."""
        with tempfile.TemporaryDirectory() as td:
            bin_dir = pathlib.Path(td) / "launchers"
            bin_dir.mkdir()
            (bin_dir / "fakecli.cmd").write_text(
                f'@"{sys.executable}" -c "import sys; print(sys.argv[1:])" %*\r\n', encoding="utf-8")
            env = {**os.environ, "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", "")}
            for arg in ("x|whoami", "a&echo", "50%", "a^b", "a>out.txt"):
                res = _py(str(HARNESS_PROBE), "run", "--json", "--timeout", "30", "--", "fakecli", arg, env=env)
                self.assertEqual(res.returncode, 4, (arg, res.stdout, res.stderr))
                err = json.loads(res.stdout)
                self.assertEqual((err["status"], err["exit_code"]), ("ERROR", 4), err)
                self.assertIn("metacharacters", err["message"])
            res = _py(str(HARNESS_PROBE), "run", "--json", "--timeout", "30", "--", "fakecli", "plain arg", env=env)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("plain arg", json.loads(res.stdout)["stdout"])

            proj = pathlib.Path(td) / "proj"
            _write(proj / "calc.py", "def add(a, b):\n    return a + b\n")
            res = _py(str(MUTANT_SMOKE), "--root", str(proj), "--source", "calc.py", "--test-cmd", "fakecli a|b",
                      "--json", env=env)
            self.assertEqual(res.returncode, 4, res.stdout + res.stderr)
            self.assertIn("metacharacters", json.loads(res.stdout)["message"])

            # The launcher's own path counts too: cmd.exe splits an unquoted `R&D\\fakecli.cmd` at `&`.
            amp_dir = pathlib.Path(td) / "R&D"
            amp_dir.mkdir()
            shutil.copy(bin_dir / "fakecli.cmd", amp_dir / "fakecli.cmd")
            amp_env = {**os.environ, "PATH": str(amp_dir) + os.pathsep + os.environ.get("PATH", "")}
            res = _py(str(HARNESS_PROBE), "run", "--json", "--timeout", "30", "--", "fakecli", "plain", env=amp_env)
            self.assertEqual(res.returncode, 4, res.stdout + res.stderr)
            self.assertIn("R&D", json.loads(res.stdout)["message"])
            res = _py(str(MUTANT_SMOKE), "--root", str(proj), "--source", "calc.py", "--test-cmd", "fakecli plain",
                      "--json", env=amp_env)
            self.assertEqual(res.returncode, 4, res.stdout + res.stderr)
            self.assertIn("metacharacters", json.loads(res.stdout)["message"])


class TestDocsReview(unittest.TestCase):
    def test_rv_sbx_F13_readme_documents_no_files_checked(self) -> None:
        """RV-sbx-F13: README's exit-code list includes exit 4 NO_FILES_CHECKED, and the docs describe --retire and
        --reason."""
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("NO_FILES_CHECKED", readme)
        for doc in ("SKILL.md", "references/anti-reward-hacking.md"):
            text = (REPO_ROOT / doc).read_text(encoding="utf-8")
            for flag in ("--retire", "--reason", "conda-meta" if doc == "SKILL.md" else "package.json#jest"):
                self.assertIn(flag, text, doc)

    def test_rv_sbx_F14_ci_mutant_timeout_is_justified(self) -> None:
        """RV-sbx-F14: a --timeout on the CI mutant step must come with a comment that says why."""
        lines = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8").splitlines()
        idx = next(i for i, ln in enumerate(lines) if "mutant_smoke.py" in ln)
        if "--timeout" in lines[idx]:
            comment = " ".join(ln.strip() for ln in lines[max(0, idx - 6):idx] if ln.strip().startswith("#"))
            self.assertIn("timeout", comment.lower(), "CI mutant step widens --timeout without a comment")


if __name__ == "__main__":
    unittest.main()
