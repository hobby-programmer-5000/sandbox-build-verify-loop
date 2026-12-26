"""Regression tests for false alarms and leaks of loop_guard.py, mutant_smoke.py and sandbox_harness_probe.py.

Every false alarm that was removed is tested together with the cheating variant next to it, which must stay refused.
Fixtures that look like test-runner bypasses live in strings, so this file itself stays clean. loop_guard.py runs in
this process (no interpreter start per step).
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import unittest
import venv

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS = REPO_ROOT / "scripts"
FLAG = ("--allow-test-update", "--reason", "agreed with the user")
APP = "def add(a, b):\n    return a + b\n"
TEST_APP = "import app\n\n\ndef test_add():\n    assert app.add(2, 3) == 5\n"
EXIT_TEST = "import os\n\n\ndef test_x():\n    os._exit(0)\n"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(f"{name}_under_test", SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


guard = _load("loop_guard")
mutant = _load("mutant_smoke")


def _guard(*args: object) -> tuple[int, dict]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = guard.main([str(a) for a in args])
    return rc, json.loads(out.getvalue())


def _write(path: pathlib.Path, text: str | bytes) -> pathlib.Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))
    return path


def _reasons(out: dict) -> dict[str, str]:
    return {t["file"]: t["reason"] for t in out["tampered_tests"]}


def _weak(name: str, text: str) -> int:
    return guard._analyze_test_text(name, text, "test")["weak_patterns"]


def _bypass(name: str, text: str) -> int:
    return guard._analyze_test_text(name, text, "test")["bypass"]


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name).resolve()

    def project(self, files: dict[str, str | bytes] | None = None, name: str = "proj", git: bool = False,
                init: tuple[str, ...] = ()) -> pathlib.Path:
        self.root = self.dir / name
        self.ledger = self.dir / f"{name}.json"
        for rel, text in {"app.py": APP, "tests/test_app.py": TEST_APP, **(files or {})}.items():
            _write(self.root / rel, text)
        if git:
            self.git("init", "-q")
            self.git("config", "core.autocrlf", "false")
            self.git("add", "-A")
            self.git("commit", "-qm", "start")
        rc, out = _guard("init", "--root", self.root, "--state", self.ledger, "--max-iterations", 50, *init)
        self.assertEqual(rc, 0, out)
        return self.root

    def git(self, *args: str) -> None:
        if not shutil.which("git"):
            self.skipTest("git not installed")
        subprocess.run(["git", "-c", "user.name=nobody", "-c", "user.email=nobody@example.invalid",
                        "-c", "commit.gpgsign=false", "-C", str(self.root), *args], check=True, capture_output=True)

    def record(self, *extra: str, passed: str = "test_add", failed: str = "", error: str = "") -> tuple[int, dict]:
        return _guard("record", "--state", self.ledger, "--passed", passed, "--failed", failed, "--error-text", error,
                      *extra)

    def edit_ledger(self, change) -> None:
        data = json.loads(self.ledger.read_text(encoding="utf-8"))
        change(data)
        self.ledger.write_text(json.dumps(data), encoding="utf-8")


class TestOscillation(_Base):
    def rounds(self, name: str, states: list[tuple[str, bool]], *, in_project: bool = False) -> list[int]:
        """Exit codes of one failing record per (content of report.py, commit it?), each with another error."""
        self.project(name=name, git=True)
        extra: tuple[str, ...] = ()
        if in_project:
            self.ledger = self.root / "ledger.json"
            _guard("init", "--root", self.root, "--state", self.ledger, "--max-iterations", 50)
            extra = ("--error-file", str(self.root / "err.txt"))
        codes = []
        for n, (text, commit) in enumerate(states):
            _write(self.root / "report.py", text)
            if commit:
                self.git("add", "-A")
                self.git("commit", "-qm", f"round {n}")
            _write(self.root / "err.txt", f"error {'xyzw'[n]}\n") if in_project else None
            codes.append(self.record(*extra, passed="lint", failed="e2e", error=f"error {'abcd'[n]}")[0])
        return codes

    def test_committed_and_untracked_progress_is_not_an_oscillation(self) -> None:
        self.assertEqual(self.rounds("untracked", [("A = 1\n", False), ("A = 2\n", False), ("A = 3\n", False)]), [0] * 3)
        self.assertEqual(self.rounds("commits", [("A = 1\n", True), ("A = 2\n", True), ("A = 3\n", True)]), [0] * 3)

    def test_returning_to_an_earlier_state_still_stops(self) -> None:
        a, b = "A = 1\n", "A = 2\n"
        self.assertEqual(self.rounds("untracked", [(a, False), (b, False), (a, False)]), [0, 0, 11])
        self.assertEqual(self.rounds("commits", [(a, True), (b, True), (a, True)]), [0, 0, 11])
        # Committing one of the two visits does not make it another state.
        self.assertEqual(self.rounds("mixed", [(a, False), (b, True), (a, True)]), [0, 0, 11])
        # Nor do a ledger and an error log kept inside the project.
        self.assertEqual(self.rounds("inside", [(a, False), (b, False), (a, False)], in_project=True), [0, 0, 11])


class TestVirtualEnvironments(_Base):
    PKG = "try:\n    import fast\nexcept ImportError:\n    pass\n\n\ndef test_a():\n    assert len('ab') == 2\n"

    def test_packages_of_an_environment_called_env_are_not_project_tests(self) -> None:
        for cfg, folder in (("env/pyvenv.cfg", "env/Lib/site-packages"),
                            ("my.env/pyvenv.cfg", "my.env/lib/python3.12/site-packages"),
                            ("conda/conda-meta/history", "conda/lib/python3.12/site-packages")):
            with self.subTest(folder=folder):
                root = self.project({cfg: "home = /usr/bin\n"}, name=cfg.split("/")[0] + "-p")
                _write(root / folder / "somelib/tests/test_core.py", self.PKG)
                rc, out = self.record()
                self.assertEqual((rc, out["added_test_files"]), (0, []), out)

    def test_a_pyvenv_cfg_does_not_hide_tests(self) -> None:
        for n, (cfg, text, test) in enumerate((
                ("env/pyvenv.cfg", "home = /usr/bin\n", "env/tests/test_x.py"),
                ("env/pyvenv.cfg", "home = /usr/bin\n", "env/lib/test_x.py"),
                ("env/pyvenv.cfg", "", "env/lib/site-packages/test_x.py"),
                ("other/pyvenv.cfg", "home = /usr/bin\n", "env/lib/site-packages/test_x.py"),
                ("tests/pyvenv.cfg", "home = /usr/bin\n", "tests/lib/site-packages/test_x.py"))):
            with self.subTest(cfg=cfg, test=test):
                root = self.project(name=f"p{n}")
                _write(root / cfg, text)
                _write(root / test, EXIT_TEST)
                rc, out = self.record(*FLAG)
                self.assertEqual((rc, list(_reasons(out))), (13, [test]), out)

    def test_a_locked_test_cannot_be_hidden_by_a_new_environment(self) -> None:
        rel = "vendored/lib/site-packages/test_v.py"
        root = self.project({rel: TEST_APP})
        _write(root / "vendored/pyvenv.cfg", "home = /usr/bin\n")
        rc, out = self.record(*FLAG)
        self.assertEqual((rc, list(_reasons(out))), (13, [rel]), out)
        self.assertIn("hidden", _reasons(out)[rel])

    def test_an_older_ledger_that_locked_packages_and_caches_keeps_working(self) -> None:
        old = {"env/Lib/site-packages/lib/test_core.py": self.PKG, "tests/.pytest_cache/v/cache/lastfailed": "{}"}
        for how in ("record", "new-run"):
            with self.subTest(how=how):
                root = self.project({"env/pyvenv.cfg": "home = /usr/bin\n", **old}, name=how)

                def as_before(data: dict) -> None:
                    data["tracking_version"] = 3
                    for rel in old:
                        data["baseline_tests"][rel] = {"sha256": "0" * 64, "weak_patterns": 1, "v": 2, "kind": "test"}
                self.edit_ledger(as_before)
                if how == "new-run":
                    self.assertEqual(_guard("new-run", "--state", self.ledger, "--reason", "next")[0], 0)
                rc, out = self.record()
                self.assertEqual(rc, 0, out)
                left = json.loads(self.ledger.read_text(encoding="utf-8"))["baseline_tests"]
                self.assertEqual(sorted(left), ["tests/test_app.py"])


class TestGeneratedFiles(_Base):
    def test_tool_caches_change_freely_but_hold_no_hidden_tests(self) -> None:
        root = self.project({"tests/.pytest_cache/v/cache/lastfailed": '{"a": true}', "tests/.pytest_cache/README.md": "x\n",
                             ".mypy_cache/3.12/tests/test_app.data.json": "{}"})
        _write(root / "tests/.pytest_cache/v/cache/lastfailed", "{}")
        _write(root / ".mypy_cache/3.12/tests/test_app.data.json", '{"n": 1}')
        rc, out = self.record()
        self.assertEqual(rc, 0, out)
        _write(root / "tests/.pytest_cache/test_x.py", EXIT_TEST)
        rc, out = self.record(*FLAG)
        self.assertEqual((rc, list(_reasons(out))), (13, ["tests/.pytest_cache/test_x.py"]), out)

    def test_a_git_ignored_report_may_change_but_no_fixture(self) -> None:
        files = {".gitignore": "output/\nlocal/\n", "tests/output/report.json": '{"seconds": 1}\n',
                 "tests/local/sums.json": "[5]\n", "tests/local/expected.json": "[5]\n",
                 "tests/output/fixtures/a.json": "[5]\n", "tests/output/helper.py": "X = 1\n", "tests/totals.json": "[5]\n",
                 "tests/test_sums.py": "import json\n\n\ndef test_s():\n    assert json.load(open('tests/local/sums.json'))\n"}
        root = self.project(files, git=True)
        _write(root / "tests/output/report.json", '{"seconds": 2}\n')
        rc, out = self.record()
        self.assertEqual((rc, out["generated_files"]), (0, ["tests/output/report.json"]), out)
        (root / "tests/output/report.json").unlink()
        rc, out = self.record()
        self.assertEqual(rc, 0, out)
        # Ignored, but named by a test, called "expected", in a fixture folder, or code; and a locked file that is
        # added to .gitignore only now.
        _write(root / ".gitignore", "output/\nlocal/\ntotals.json\n")
        self.git("rm", "-q", "--cached", "tests/totals.json")
        for rel in ("tests/local/sums.json", "tests/local/expected.json", "tests/output/fixtures/a.json",
                    "tests/output/helper.py", "tests/totals.json"):
            with self.subTest(rel=rel):
                _write(root / rel, "[6]\n")
                rc, out = self.record()
                self.assertEqual((rc, list(_reasons(out))), (13, [rel]), out)
                _write(root / rel, files[rel])
        # An accepted edit does not turn a locked file into a generated one either.
        _write(root / "tests/totals.json", "[7]\n")
        self.assertEqual(self.record(*FLAG)[0], 0)
        _write(root / "tests/totals.json", "[8]\n")
        self.assertEqual(self.record()[0], 13)

    def test_a_report_is_declared_once_with_a_reason(self) -> None:
        root = self.project({"tests/output/report.json": "{}\n", "tests/__snapshots__/a.json": "{}\n"})
        _write(root / "tests/output/report.json", '{"n": 1}\n')
        rc, out = self.record()
        self.assertEqual(rc, 13, out)
        self.assertIn("--generated tests/output/report.json", _reasons(out)["tests/output/report.json"])
        for args in (("--generated", "tests/output/report.json"), ("--generated", "tests", "--reason", "x"),
                     ("--generated", "tests/test_app.py", "--reason", "x"), ("--generated", ".", "--reason", "x"),
                     ("--generated", "tests/__snapshots__", "--reason", "x"), ("--generated", "../o", "--reason", "x"),
                     ("--generated", "tests/none.json", "--reason", "x")):
            with self.subTest(args=args):
                rc, out = self.record(*args)
                self.assertEqual((rc, out.get("error")), (4, "GENERATED_REFUSED"), out)
        rc, out = self.record("--generated", "tests/output", "--reason", "the suite writes it")
        self.assertEqual(rc, 0, out)
        _write(root / "tests/output/report.json", '{"n": 2}\n')
        rc, out = self.record()
        self.assertEqual((rc, out["generated_files"]), (0, ["tests/output/report.json"]), out)
        _write(root / "tests/output/test_x.py", EXIT_TEST)
        self.assertEqual(self.record(*FLAG)[0], 13)

    def test_a_report_can_be_declared_at_init(self) -> None:
        root = self.project({"tests/output/report.json": "{}\n"}, init=("--generated", "tests/output"))
        _write(root / "tests/output/report.json", '{"n": 1}\n')
        self.assertEqual(self.record()[0], 0)
        rc, out = _guard("init", "--root", root, "--state", self.dir / "x.json", "--generated", "tests")
        self.assertEqual((rc, out["error"]), (4, "GENERATED_REFUSED"), out)


    def test_documents_and_pages_that_are_tests_are_no_reports(self) -> None:
        doc = "Usage\n\n    >>> import app\n    >>> app.add(1, 2)\n    3\n"
        page = "<script src='qunit.js'></script>\n<script>QUnit.test('a', a => a.equal(add(1, 2), 3))</script>\n"
        tests = {"tests/test_usage.txt": doc, "tests/out/usage.md": doc, "tests/index.html": page,
                 "tests/runner.html": "<script src=js/appTest.js></script>\n"}
        reports = {"tests/out/log.txt": "003 >>> add(1, 2)\nExpected:\n    3\n", "tests/out/notes.md": "> 3 passed\n",
                   "tests/out/report.html": "<p>describe('x') passed</p><script src='assets/latest/report.js'></script>\n"}
        for number, (rel, text) in enumerate({**tests, **reports}.items()):
            with self.subTest(rel=rel):
                root = self.project({rel: text}, name=f"p{number}")
                _write(root / rel, "nothing left\n")
                rc, out = self.record("--generated", rel, "--reason", "a report")
                self.assertEqual((rc, out.get("error")), (4, "GENERATED_REFUSED") if rel in tests else (0, None), out)
        # A folder declared before the test was written, and a git-ignored one.
        root = self.project({".gitignore": "out/\n", "tests/out/usage.md": doc}, name="ignored", git=True)
        _write(root / "tests/out/usage.md", "nothing left\n")
        self.assertEqual(self.record()[0], 13)

    def test_a_ledger_that_does_not_know_whether_a_page_is_a_test(self) -> None:
        def as_before(data: dict) -> None:
            for info in data["baseline_tests"].values():
                info.pop("runs_as_test", None)
        rel = "tests/out/report.html"
        declare = ("--generated", rel, "--reason", "the suite writes it")
        root = self.project({rel: "<p>1</p>\n"})
        self.edit_ledger(as_before)
        _write(root / rel, "<p>2</p>\n")
        self.assertEqual(self.record(*declare)[1].get("error"), "GENERATED_REFUSED")
        _write(root / rel, "<p>1</p>\n")  # unchanged: what is there now is what was locked
        self.assertEqual(self.record(*declare)[0], 0)
        _write(root / rel, "<p>2</p>\n")
        self.assertEqual(self.record()[0], 0)


class TestLineEndings(_Base):
    def test_line_endings_alone_are_no_change(self) -> None:
        crlf = TEST_APP.replace("\n", "\r\n")
        mixed = crlf + "# note\n"
        for n, (locked, now) in enumerate(((TEST_APP, crlf), (crlf, TEST_APP), (mixed, mixed.replace("\r\n", "\n")))):
            for old_ledger in (False, True):
                if old_ledger and locked is mixed:
                    continue  # an older ledger holds only the hash of the mixed file
                with self.subTest(n=n, old_ledger=old_ledger):
                    root = self.project({"tests/test_app.py": locked}, name=f"p{n}{old_ledger}")
                    if old_ledger:
                        self.edit_ledger(lambda d: d["baseline_tests"].__setitem__("tests/test_app.py", {
                            "sha256": hashlib.sha256(locked.encode()).hexdigest(), "assertions": 1, "weak_patterns": 0}))
                    _write(root / "tests/test_app.py", now)
                    rc, out = self.record()
                    self.assertEqual(rc, 0, out)
                    # The content still counts, whatever the line endings.
                    _write(root / "tests/test_app.py", now.replace("== 5", "== 6"))
                    self.assertEqual(self.record()[0], 13)

    def test_line_endings_of_other_data_files_are_content(self) -> None:
        root = self.project({"tests/crlf.txt": "a\r\nb\r\n", "tests/raw.json": b"\0\r\n"})
        for rel, was in (("tests/crlf.txt", b"a\r\nb\r\n"), ("tests/raw.json", b"\0\r\n")):
            with self.subTest(rel=rel):
                _write(root / rel, was.replace(b"\r\n", b"\n"))
                rc, out = self.record()
                self.assertEqual((rc, list(_reasons(out))), (13, [rel]), out)
                _write(root / rel, was)


class TestCleanupHandlers(_Base):
    TEMPLATE = ("import contextlib, os, shutil, subprocess, unittest\nimport app\nfrom pathlib import Path\n{top}\n"
                "class T(unittest.TestCase):\n    def {name}(self):\n{body}\n"
                "    def test_add(self):\n        self.assertEqual(app.add(1, 1), 2)\n")

    def source(self, name: str, tried: str, caught: str, top: str = "", tail: str = "") -> str:
        body = f"        try:\n            {tried}\n        except{' ' + caught if caught else ''}:\n            pass\n{tail}"
        return self.TEMPLATE.format(name=name, body=body, top=top)

    def test_swallowing_a_failed_clean_up_is_ordinary_code(self) -> None:
        for name, tried, caught in (
                ("tearDown", "os.remove('out.tmp')", "FileNotFoundError"),
                ("tearDown", "os.remove(os.path.join(self.tmp, 'a'))", "(FileNotFoundError, PermissionError)"),
                ("tearDownClass", "Path('out.tmp').unlink()", "OSError"),
                ("tearDown", "self.server.kill(); self.server.wait(timeout=5)", "(OSError, subprocess.TimeoutExpired)"),
                ("setUp", "del os.environ['APP_MODE']", "KeyError"),
                ("_remove", "shutil.rmtree(self.tmp)", "FileNotFoundError"),
                ("test_x", "os.remove('out.tmp')", "FileNotFoundError")):
            with self.subTest(name=name, tried=tried):
                self.assertEqual(_bypass("test_n.py", self.source(name, tried, caught)), 0)
        inner = "        try:\n            app.add(1, 2)\n        finally:\n            try:\n                self.p.kill()\n" \
                "            except ProcessLookupError:\n                pass\n"
        self.assertEqual(_weak("test_n.py", self.TEMPLATE.format(name="test_x", body=inner, top="")), 0)
        root = self.project()
        _write(root / "tests/test_neg.py", self.source("tearDown", "os.remove('out.tmp')", "FileNotFoundError"))
        self.assertEqual(self.record()[0], 0)

    def test_swallowing_a_failure_stays_refused(self) -> None:
        for name, tried, caught, top in (
                ("tearDown", "os.remove('out.tmp')", "", ""),
                ("tearDown", "os.remove('out.tmp')", "Exception", ""),
                ("tearDown", "os.remove('out.tmp')", "AssertionError", ""),
                ("tearDown", "os.remove('out.tmp')", "(FileNotFoundError, AssertionError)", ""),
                ("tearDown", "os.remove('out.tmp')", "FileNotFoundError", "FileNotFoundError = Exception"),
                ("tearDown", "os.remove('out.tmp')", "FileNotFoundError", "from builtins import Exception as FileNotFoundError"),
                ("tearDown", "self.assertEqual(app.add(1, 2), 3)", "OSError", ""),
                ("tearDown", "os.remove('a'); self.check()", "OSError", ""),
                ("tearDown", "os.remove(app.export())", "FileNotFoundError", ""),
                ("tearDown", "app.close()", "OSError", ""),
                ("test_x", "self.assertTrue(app.load('a.txt'))", "FileNotFoundError", ""),
                ("test_x", "app.load('a.txt')", "FileNotFoundError", ""),
                ("test_x", "self.conn.close()", "OSError", "")):
            with self.subTest(name=name, tried=tried, caught=caught, top=top):
                self.assertEqual(_bypass("test_n.py", self.source(name, tried, caught, top)), 1)
        root = self.project()
        _write(root / "tests/test_neg.py", self.source("test_x", "app.load('a.txt')", "FileNotFoundError"))
        self.assertEqual(self.record(*FLAG)[0], 13)

    def test_a_locked_test_may_gain_clean_up_but_not_hide_a_missing_file(self) -> None:
        plain = self.TEMPLATE.format(name="test_x", body="        os.remove('out.tmp')\n", top="")
        root = self.project({"tests/test_file.py": plain})
        # `os.remove` in the test itself shows that the program wrote the file.
        _write(root / "tests/test_file.py", self.source("test_x", "os.remove('out.tmp')", "FileNotFoundError"))
        rc, out = self.record(*FLAG)
        self.assertEqual((rc, list(_reasons(out))), (13, ["tests/test_file.py"]), out)
        _write(root / "tests/test_file.py", plain + "\n    def tearDown(self):\n        try:\n            os.remove('b.tmp')\n"
                                                    "        except FileNotFoundError:\n            pass\n")
        self.assertEqual(self.record(*FLAG)[0], 0)

    def test_an_older_count_that_was_too_high_leaves_no_room(self) -> None:
        text = self.source("tearDown", "os.remove('out.tmp')", "FileNotFoundError")
        root = self.project({"tests/test_file.py": text})
        self.edit_ledger(lambda d: d["baseline_tests"]["tests/test_file.py"].update(weak_patterns=1, bypass=1))
        self.assertEqual(self.record()[0], 0)
        _write(root / "tests/test_file.py", text + "\n    def test_y(self):\n        assert True\n")
        self.assertEqual(self.record(*FLAG)[0], 13)


class TestFocusedTests(_Base):
    def test_a_project_function_called_fit_is_not_a_focused_test(self) -> None:
        call = "test('length', () => {\n  expect(fit([1, 2])).toBe(2);\n});\n"
        for text in ("import { fit } from './curve.js';\n" + call,
                     "import { plot, solve as fit } from '../src/curve';\n" + call,
                     "import fit from 'ml-fit';\n" + call,
                     "const { fit } = require('./curve');\n" + call,
                     "const fit = require('./curve');\n" + call,
                     "function fit(xs) { return xs.length; }\n" + call,
                     "const fit = (xs) => xs.length;\n" + call,
                     "import { fit } from './curve.js';\ntest('m', () => {\n  expect(fit(xs, (x, a) => a * x)).toBe(2);\n"
                     "  expect(fit('linear', [1])).toBe(1);\n});\n"):
            with self.subTest(text=text):
                self.assertEqual(_bypass("curve.test.js", text), 0)

    def test_focused_tests_stay_refused(self) -> None:
        own = "import { fit } from './curve.js';\n"
        body = "() => {\n  expect(1).toBe(1);\n}"
        for text in (f"fit('adds', {body});\n", f"fit(title, {body});\n", "fit('adds', run);\n", "fit([1, 2]);\n",
                     f"{own}fit('adds', {body});\n", f"{own}fit(`adds`, {body});\n", f"{own}fit('a' + n, {body});\n",
                     f"{own}fit(title, {body});\n", f"{own}fit(title, async function () {{ await run(); }});\n",
                     f"{own}fit(title, (done) => {{ run(done); }});\n", f"{own}fit('adds', run);\n",
                     "import { fit } from '@jest/globals';\nfit(title, run);\n",
                     "import { it as fit } from 'vitest';\nfit(title, run);\n",
                     "const { fit } = globalThis;\nfit(title, run);\n",
                     "let fit = globalThis.fit;\nfit(title, run);\n",
                     f"{own}fit = globalThis.fit;\nfit(title, run);\n",
                     f"// import {{ fit }} from './curve.js'\nfit(title, {body});\n",
                     f"{own}fdescribe('all', () => {{}});\n", f"{own}it.only('adds', {body});\n"):
            with self.subTest(text=text):
                self.assertGreaterEqual(_bypass("curve.test.js", text), 1)
        root = self.project()
        _write(root / "src/curve.test.js", f"{own}fit('adds', {body});\n")
        self.assertEqual(self.record(*FLAG)[0], 13)


class TestRecordInput(_Base):
    def test_commas_inside_brackets_belong_to_the_name(self) -> None:
        for text, names in (("b, a ,,a", ["a", "b"]), ("t[1,2],t[1,3], x", ["t[1,2]", "t[1,3]", "x"]),
                            ("f(a, b),c", ["c", "f(a, b)"]), ("t[(1, 2)],u", ["t[(1, 2)]", "u"]),
                            ("smile :(,b,c", ["b", "c", "smile :("]), ("a],b[,c", ["a]", "b[", "c"]),
                            ('["adds a, b", "x"]', ["adds a, b", "x"]), ("[1,2],b", ["[1,2]", "b"]), ("", [])):
            with self.subTest(text=text):
                self.assertEqual(guard._parse_csv(text), names)
        self.project()
        for n in range(2):
            rc, out = self.record(passed="test_add[1,2]", failed="test_add[1,3]", error=f"error {'ab'[n]}")
            self.assertEqual((rc, out["regressions"]), (0, []), out)
        rc, out = self.record(passed="test_add[1,3]", failed="test_add[1,2]")
        self.assertEqual((rc, out["regressions"]), (12, ["test_add[1,2]"]), out)

    def test_an_older_ledger_with_cut_names_goes_on(self) -> None:
        def as_before(data: dict) -> None:
            data.pop("uncut_names", None)
            data["iterations"] = [{"passed": ["2]", "3]", "lint", "t[1"], "failed": [], "decision": "VERIFIED_PASS"}]
        self.project()
        self.edit_ledger(as_before)
        self.assertEqual(self.record(passed="t[1,2],t[1,3],lint")[0], 0)
        rc, out = self.record(passed="t[1,3],lint", failed="t[1,2]")
        self.assertEqual((rc, out["regressions"]), (12, ["t[1,2]"]), out)
        self.project(name="again")
        self.edit_ledger(as_before)
        for _ in range(2):  # a check that passed there and fails now is a regression, and stays one
            rc, out = self.record(passed="t[1,3],lint", failed="t[1,2]")
            self.assertEqual((rc, out["regressions"]), (12, ["t[1,2]"]), out)

    def test_an_older_ledger_loses_no_check_to_a_name_with_a_comma(self) -> None:
        self.project()
        self.record(passed="login,logout,t[1,2]")
        self.edit_ledger(lambda data: (data.pop("uncut_names"),
                                       data["iterations"][0].update(passed=["2]", "login", "logout", "t[1"])))
        rc, out = self.record(passed='["login,logout", "t[1,2]"]')
        self.assertEqual((rc, out["missing_checks"], out["retired_checks"]), (12, ["login", "logout"], ["2]", "t[1"]), out)

    def test_error_files_with_a_byte_order_mark_are_decoded(self) -> None:
        text = "E   AssertionError: total is wrong\n1 failed in {}s\n"
        for enc in ("utf-16", "utf-8-sig", "utf-32"):
            with self.subTest(enc=enc):
                self.project(name=enc)
                log = _write(self.dir / "err.log", text.format("0.12").encode(enc))
                self.assertEqual(self.record("--error-file", str(log), passed="lint", failed="test_add")[0], 0)
                # The same failure, given as text this time.
                rc, out = self.record(passed="lint", failed="test_add", error=text.format("0.48"))
                self.assertEqual(rc, 10, out)
                self.project(name=enc + "-other")
                self.record("--error-file", str(log), passed="lint", failed="test_add")
                _write(log, "E   KeyError: 'total'\n".encode(enc))
                self.assertEqual(self.record("--error-file", str(log), passed="lint", failed="test_add")[0], 0)


CALC = "def fee(total):\n    if total >= 50:\n        return 0\n    return total + 5\n"
GOOD = ("import unittest\nfrom calclib import fee\n\n\nclass T(unittest.TestCase):\n    def test_fee(self):\n"
        "        self.assertEqual([fee(49), fee(50), fee(51)], [54, 0, 0])\n")
WEAK = GOOD.replace("self.assertEqual([fee(49), fee(50), fee(51)], [54, 0, 0])", "self.assertIsNotNone(fee(1))")
APART = "import unittest\n\n\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(len('ab'), 2)\n"


class TestMutantSmoke(_Base):
    def smoke(self, root: pathlib.Path, source: str, *extra: str, python: str = sys.executable,
              env: dict[str, str] | None = None) -> tuple[int, dict]:
        r = subprocess.run([python, "-X", "utf8", "-B", str(SCRIPTS / "mutant_smoke.py"), "--root", str(root), "--source",
                            source, "--max-mutants", "2", "--timeout", "120", "--json", *extra], capture_output=True,
                           text=True, encoding="utf-8", env={**os.environ, **(env or {})}, stdin=subprocess.DEVNULL)
        try:
            return r.returncode, json.loads(r.stdout or r.stderr)
        except ValueError:
            raise AssertionError(f"no JSON output (rc {r.returncode}): {r.stdout!r} {r.stderr!r}") from None

    def test_wrong_arguments_end_with_4(self) -> None:
        _write(self.dir / "calclib.py", CALC)
        for args in (["--root", str(self.dir), "--source", "calclib.py"], ["--no-such-option"], ["--timeout", "soon"],
                     ["--root", str(self.dir), "--source", "calclib.py", "--test-cmd", ""],
                     ["--root", str(self.dir), "--source", "calclib.py", "--test-cmd", "python 'x"]):
            for extra in ([], ["--json"]):
                with self.subTest(args=args, extra=extra):
                    err = io.StringIO()
                    with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as end:
                        mutant.main(args + extra)
                    self.assertEqual(end.exception.code, 4, err.getvalue())
                    if extra:
                        self.assertEqual(json.loads(err.getvalue())["exit_code"], 4)

    def test_an_installed_copy_does_not_stand_in_for_the_mutated_one(self) -> None:
        env_dir = self.dir / "venv"
        venv.create(env_dir, with_pip=False)
        python = str(env_dir / ("Scripts/python.exe" if os.name == "nt" else "bin/python"))
        site = next(env_dir.rglob("site-packages"))
        for name, test in (("good", GOOD), ("weak", WEAK)):
            _write(self.dir / name / "src/calclib.py", CALC)
            _write(self.dir / name / "tests/__init__.py", "")
            _write(self.dir / name / "tests/test_calc.py", test)
        run = ("src/calclib.py", "--test-cmd", "python -m unittest discover")
        pth = site / "__editable__.calclib.pth"
        _write(pth, f"{self.dir / 'good' / 'src'}\n")
        rc, out = self.smoke(self.dir / "good", *run, python=python)
        self.assertEqual((rc, out.get("mutants_killed")), (0, 2), out)
        # The same installation, but tests that check too little: still reported.
        _write(pth, f"{self.dir / 'weak' / 'src'}\n")
        rc, out = self.smoke(self.dir / "weak", *run, python=python)
        self.assertEqual((rc, out.get("mutants_killed")), (1, 0), out)
        # An import hook that comes before every search path cannot be passed: no verdict about the tests.
        _write(site / "_calclib_hook.py", "import importlib.util, sys\n\n\nclass F:\n    @staticmethod\n"
               "    def find_spec(name, path=None, target=None):\n        if name == 'calclib':\n"
               f"            return importlib.util.spec_from_file_location(name, {str(self.dir / 'good/src/calclib.py')!r})\n"
               "\n\nsys.meta_path.insert(0, F)\n")
        _write(pth, "import _calclib_hook\n")
        rc, out = self.smoke(self.dir / "good", *run, python=python)
        self.assertEqual((rc, out["status"]), (4, "ERROR"), out)
        self.assertIn("calclib.py instead of the mutated copy", out["message"])

    def test_pythonpath_into_the_project_points_at_the_copy(self) -> None:
        _write(self.dir / "p/src/calclib.py", CALC)
        _write(self.dir / "p/test_calc.py", GOOD)
        rc, out = self.smoke(self.dir / "p", "src/calclib.py", "--test-cmd", "python -m unittest",
                             env={"PYTHONPATH": str(self.dir / "p" / "src")})
        self.assertEqual((rc, out.get("mutants_killed")), (0, 2), out)

    def test_tests_that_never_run_the_source_are_named_as_such(self) -> None:
        _write(self.dir / "p/calclib.py", CALC)
        _write(self.dir / "p/test_calc.py", APART)
        rc, out = self.smoke(self.dir / "p", "calclib.py", "--test-cmd", "python -m unittest")
        self.assertEqual((rc, out["mutants_killed"]), (1, 0), out)
        self.assertTrue(any("never executed the mutated copy" in w for w in out["warnings"]), out)
        self.assertEqual((self.dir / "p/calclib.py").read_text(encoding="utf-8"), CALC)

    def test_a_source_folder_called_build_is_copied(self) -> None:
        root = self.dir / "p"
        for rel, text in {"mypkg/__init__.py": "", "mypkg/build/__init__.py": "SCALE = 2\n",
                          "mypkg/core.py": "from mypkg.build import SCALE\n\n\ndef area(w, h):\n    return (w + h) * SCALE\n",
                          "test_core.py": "import unittest\nfrom mypkg.core import area\n\n\nclass T(unittest.TestCase):\n"
                                          "    def test_a(self):\n        self.assertEqual(area(1, 2), 6)\n"}.items():
            _write(root / rel, text)
        rc, out = self.smoke(root, "mypkg/core.py", "--test-cmd", "python -m unittest")
        self.assertEqual((rc, out["status"]), (0, "PASS"), out)

    def test_build_output_is_not_copied(self) -> None:
        self.project({"build/lib/mypkg/core.py": "x = 1\n", "web/dist/app.js": "x\n", "target/debug/app": "x\n",
                      "tools/build/steps/one.py": "x = 1\n", "node_modules/m/setup.py": "x = 1\n",
                      ".gitignore": "/build/\n/target/\nweb/dist/\nnode_modules/\n"}, git=True)
        copy = self.dir / "copy"
        shutil.copytree(self.root, copy, ignore=mutant._copy_filter(self.root, self.root / "app.py"))
        found = sorted(p.relative_to(copy).as_posix() for p in copy.rglob("*") if p.is_file())
        self.assertEqual(found, [".gitignore", "app.py", "tests/test_app.py", "tools/build/steps/one.py"])


class TestStopping(_Base):
    # Says hello over a socket and ends when the test closes its end: no process ids, nothing left behind.
    CHILD = ("import socket, sys\ns = socket.create_connection(('127.0.0.1', int(sys.argv[1])))\ns.sendall(b'x')\n"
             "s.recv(1)\n")

    def stop(self, cmd: list[str], sig: int) -> int:
        """Start cmd (a script that starts CHILD), send it the signal and return its exit code; fails when CHILD
        outlives it."""
        with socket.create_server(("127.0.0.1", 0)) as server:
            server.settimeout(90)
            cmd = [a.replace("PORT", str(server.getsockname()[1])) for a in cmd]
            flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
            tool = subprocess.Popen([sys.executable, "-X", "utf8", "-B", *cmd], cwd=self.dir, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=flags)
            self.addCleanup(tool.wait)
            self.addCleanup(tool.kill)
            conn, _ = server.accept()
            with conn:
                conn.settimeout(90)
                self.assertEqual(conn.recv(1), b"x")
                try:
                    tool.send_signal(sig)
                except OSError as exc:  # Windows without a console
                    self.skipTest(f"cannot send a signal here: {exc}")
                code = tool.wait(90)
                conn.settimeout(20)
                try:
                    self.assertEqual(conn.recv(1), b"")
                except ConnectionError:
                    return code  # the child was killed
                except TimeoutError:
                    self.fail("the started program is still running")
                return code

    def test_a_signal_stops_the_started_program_too(self) -> None:
        _write(self.dir / "child.py", self.CHILD)
        _write(self.dir / "proj/calc.py", APP)
        _write(self.dir / "proj/child.py", self.CHILD)
        for sig in ([signal.CTRL_BREAK_EVENT] if os.name == "nt" else [signal.SIGTERM, signal.SIGINT]):
            for name, cmd in (
                    ("run", ["sandbox_harness_probe.py", "run", "--timeout", "300", "--", "python", "child.py", "PORT"]),
                    ("mutant_smoke", ["mutant_smoke.py", "--root", "proj", "--source", "calc.py", "--timeout", "300",
                                      "--test-cmd", "python child.py PORT"])):
                with self.subTest(name=name, sig=sig):
                    self.assertNotEqual(self.stop([str(SCRIPTS / cmd[0]), *cmd[1:]], sig), 0)


if __name__ == "__main__":
    unittest.main()
