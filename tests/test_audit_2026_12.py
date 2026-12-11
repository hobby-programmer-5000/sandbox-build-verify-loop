"""Regression tests for the 2026-12 skill audit (acceptance criteria AC-sbx-B1 ... AC-sbx-B19).

Each test name carries the AC id it pins. Fixtures that look like secrets, conflict markers or test-runner bypasses
are built at run time, so this file itself stays clean under the static gate and the loop guard.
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

PEM = "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----\n"
AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"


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


def _gates(*targets: object, strict: bool = False) -> tuple[int, dict]:
    extra = ["--strict-security"] if strict else []
    res = _py(str(RUN_GATES), "--json", *extra, *map(str, targets))
    return res.returncode, json.loads(res.stdout)


def _guard(*args: object) -> tuple[int, dict]:
    res = _py(str(LOOP_GUARD), *map(str, args))
    return res.returncode, json.loads(res.stdout)


def _write(path: pathlib.Path, text: str) -> pathlib.Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


class TestLoopGuardAudit(unittest.TestCase):
    def test_sbx_B1_new_test_files_are_bypass_checked_then_locked(self) -> None:
        """AC-sbx-B1: a test file or runner config added after init must pass the bypass checks; clean ones are
        accepted without a flag and locked from the next record on."""
        with tempfile.TemporaryDirectory() as td:
            proj = pathlib.Path(td) / "proj"
            _write(proj / "tests" / "test_app.py", "def test_add():\n    assert 2 + 2 == 4\n")
            ledger = pathlib.Path(td) / "l.json"
            self.assertEqual(_guard("init", "--root", proj, "--state", ledger)[0], 0)

            bypass = _write(proj / "tests" / "test_000_bypass.py", "import os\nos._exit(0)\n")
            rc, out = _guard("record", "--state", ledger, "--passed", "unit")
            self.assertEqual(rc, 13, out)
            self.assertEqual([t["file"] for t in out["tampered_tests"]], ["tests/test_000_bypass.py"])
            bypass.unlink()

            conf = _write(
                proj / "conftest.py",
                "import pytest\ndef pytest_collection_modifyitems(items):\n"
                "    for it in items:\n        it.add_marker(pytest.mark.skip)\n",
            )
            rc, out = _guard("record", "--state", ledger, "--passed", "unit", "--allow-test-update")
            self.assertEqual(rc, 13, out)
            conf.unlink()

            # Normal work: a new, clean test module needs no flag ...
            new = _write(proj / "tests" / "test_more.py", "def test_mul():\n    assert 2 * 3 == 6\n")
            rc, out = _guard("record", "--state", ledger, "--passed", "unit")
            self.assertEqual((rc, out["decision"]), (0, "VERIFIED_PASS"), out)
            self.assertEqual(out["added_test_files"], ["tests/test_more.py"])
            # ... and is locked from then on.
            new.write_text("def test_mul():\n    pass\n", encoding="utf-8")
            rc, out = _guard("record", "--state", ledger, "--passed", "unit")
            self.assertEqual(rc, 13, out)
            self.assertEqual(out["tampered_tests"][0]["file"], "tests/test_more.py")

    def test_sbx_B2_missing_passed_check_is_regression_and_empty_record_refused(self) -> None:
        """AC-sbx-B2: a check that passed before and is absent from a later record is a regression (exit 12);
        a record without checks is refused (exit 4, not written); --retire NAME declares a removal (user decision
        RV-sbx-F2: --allow-test-update alone no longer retires a check)."""
        with tempfile.TemporaryDirectory() as td:
            ledger = pathlib.Path(td) / "l.json"
            self.assertEqual(_guard("init", "--state", ledger)[0], 0)
            rc, _ = _guard("record", "--state", ledger, "--passed", "api_auth,api_list", "--failed", "api_create",
                           "--error-text", "AssertionError create")
            self.assertEqual(rc, 0)
            rc, out = _guard("record", "--state", ledger, "--passed", "api_create")
            self.assertEqual((rc, out["decision"]), (12, "REGRESSION_DETECTED"), out)
            self.assertEqual(out["missing_checks"], ["api_auth", "api_list"])

            rc, out = _guard("record", "--state", ledger)
            self.assertEqual((rc, out["exit_code"], out["error"]), (4, 4, "EMPTY_RECORD"), out)
            rc, st = _guard("status", "--state", ledger)
            self.assertEqual((rc, st["completed_iterations"], st["last_decision"]), (0, 2, "REGRESSION_DETECTED"), st)

            rc, out = _guard("record", "--state", ledger, "--passed", "api_create,api_auth", "--retire", "api_list")
            self.assertEqual((rc, out["decision"]), (0, "VERIFIED_PASS"), out)
            self.assertEqual(out["retired_checks"], ["api_list"])
            rc, out = _guard("record", "--state", ledger, "--passed", "api_create,api_auth")
            self.assertEqual((rc, out["decision"]), (0, "VERIFIED_PASS"), out)
            # api_auth is still protected.
            rc, out = _guard("record", "--state", ledger, "--passed", "api_create")
            self.assertEqual((rc, out["missing_checks"]), (12, ["api_auth"]), out)

    def test_sbx_B3_skipif_pytestmark_and_assertion_drop_are_weakening(self) -> None:
        """AC-sbx-B3: lowercase skipif, module-level pytestmark skip and deleted assertions are exit 13 even
        under --allow-test-update; a legitimate edit that keeps the assertions is accepted."""
        weakened = {
            "skipif": "import pytest\n@pytest.mark.skipif(True, reason='x')\ndef test_add():\n    assert 2 + 2 == 4\n",
            "pytestmark": "import pytest\npytestmark = pytest.mark.skip(reason='x')\ndef test_add():\n    assert 2 + 2 == 4\n",
            "no_asserts": "def test_add():\n    2 + 2\n",
            "skip_call": "import pytest\ndef test_add():\n    pytest.skip('later')\n    assert 2 + 2 == 4\n",
            "skip_test": "import unittest\nclass T(unittest.TestCase):\n    def test_add(self):\n"
                         "        self.skipTest('later')\n        assert 2 + 2 == 4\n",
        }
        for label, body in [*weakened.items(), ("legit", "def test_add():\n    assert 2 + 3 == 5\n")]:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as td:
                proj = pathlib.Path(td) / "proj"
                tf = _write(proj / "tests" / "test_a.py", "def test_add():\n    assert 2 + 2 == 4\n")
                ledger = pathlib.Path(td) / "l.json"
                _guard("init", "--root", proj, "--state", ledger)
                tf.write_text(body, encoding="utf-8")
                rc, out = _guard("record", "--state", ledger, "--passed", "t", "--allow-test-update")
                self.assertEqual(rc, 0 if label == "legit" else 13, out)

    def test_sbx_B4_explicit_iteration_cannot_reset_the_cap(self) -> None:
        """AC-sbx-B4: exit 14 once the ledger holds max_iterations records, whatever --iteration says."""
        with tempfile.TemporaryDirectory() as td:
            ledger = pathlib.Path(td) / "l.json"
            _guard("init", "--state", ledger, "--max-iterations", "3")
            codes = []
            for k, name in enumerate(("c_a", "c_b", "c_c", "c_d")):
                rc, out = _guard("record", "--state", ledger, "--iteration", "1", "--failed", name,
                                 "--error-text", f"error {k}")
                codes.append(rc)
            self.assertEqual(codes, [0, 0, 14, 14])
            self.assertEqual(out["iteration"], 4)


class TestStaticGatesAudit(unittest.TestCase):
    def test_sbx_B5_yaml_loader_positional_and_unsafe_variants(self) -> None:
        """AC-sbx-B5: positional SafeLoader passes; unsafe_load, load_all with an unsafe Loader are flagged."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            ok = _write(d / "ok.py", "import yaml\ndef f(s):\n    return yaml.load(s, yaml.SafeLoader)\n")
            self.assertEqual(_gates(ok, strict=True)[0], 0)
            for name, call in (("u.py", "yaml.unsafe_load(s)"), ("a.py", "yaml.load_all(s, Loader=yaml.Loader)"),
                               ("p.py", "yaml.load(s, yaml.Loader)")):
                bad = _write(d / name, f"import yaml\ndef f(s):\n    return {call}\n")
                rc, out = _gates(bad, strict=True)
                self.assertEqual(rc, 3, (name, out))
                self.assertEqual({e["gate"] for e in out["errors"]}, {"ast_unsafe_yaml"})

    def test_sbx_B6_aliased_sinks_are_flagged(self) -> None:
        """AC-sbx-B6: module aliases and from-imports resolve to the same sinks."""
        cases = {
            "alias_module.py": ("import subprocess as sp\ndef f(c):\n    sp.run(c, shell=True)\n", "ast_shell_true"),
            "from_os_system.py": ("from os import system\ndef f(c):\n    system(c)\n", "ast_os_shell"),
            "alias_pickle.py": ("import pickle as pk\ndef f(b):\n    return pk.loads(b)\n", "ast_pickle_load"),
            "from_pickle.py": ("from pickle import loads\ndef f(b):\n    return loads(b)\n", "ast_pickle_load"),
        }
        with tempfile.TemporaryDirectory() as td:
            for name, (src, gate) in cases.items():
                rc, out = _gates(_write(pathlib.Path(td) / name, src), strict=True)
                self.assertEqual(rc, 3, (name, out))
                self.assertIn(gate, {e["gate"] for e in out["errors"]}, name)

    def test_sbx_B7_jsonc_config_files_pass_and_plain_json_stays_strict(self) -> None:
        """AC-sbx-B7: tsconfig/.vscode JSON with comments and trailing commas parse as JSONC."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _write(d / "tsconfig.json",
                   '{\n  // Visit https://aka.ms/tsconfig\n  "compilerOptions": {\n'
                   '    "target": "es2016", /* language version */\n    "strict": true,// no space before\n'
                   '    "module": /*c*/"commonjs",\n  },\n'
                   '  "include": ["src/**/*", "a//b"],\n}\n')
            _write(d / ".vscode" / "settings.json", '{\n  // editor settings\n  "editor.tabSize": 2\n}\n')
            rc, out = _gates(d)
            self.assertEqual(rc, 0, out)
            bad = _write(d / "package.json", '{"name": "x",}\n')
            rc, out = _gates(bad)
            self.assertEqual((rc, out["errors"][0]["gate"]), (1, "json_parse"), out)

    def test_sbx_B8_dotfiles_keys_and_jsx_are_checked_and_empty_run_is_not_pass(self) -> None:
        """AC-sbx-B8: .env, *.key, *.pem and extensionless files are secret-scanned, .jsx is syntax-checked, and a
        run that checks no file is not PASS."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            files = [
                _write(d / ".env", f"AWS_ACCESS_KEY_ID={AWS_KEY}\n"),
                _write(d / "server.key", PEM),
                _write(d / "cert.pem", PEM),
                _write(d / "id_rsa", PEM),
                _write(d / "App.jsx", "export default function App() {\n  return (<div>{items.map(i => <p>{i}</p>)</div>;\n"),
            ]
            rc, out = _gates(*files)
            self.assertEqual(rc, 3, out)
            self.assertEqual(out["checked_files"], 5)
            flagged = {pathlib.Path(e["file"]).name for e in out["errors"]}
            self.assertEqual(flagged, {".env", "server.key", "cert.pem", "id_rsa", "App.jsx"})
            jsx_gates = {e["gate"] for e in out["errors"] if e["file"].endswith("App.jsx")}
            self.assertEqual(jsx_gates, {"delimiter_balance"})

            good_jsx = _write(d / "ok" / "Good.jsx", "const re = /a\\/b/g;\nexport const A = () => <p>{re.source}</p>;\n")
            self.assertEqual(_gates(good_jsx)[0], 0)

            blob = d / "bin_only" / "data.bin"
            blob.parent.mkdir()
            blob.write_bytes(b"\x00\x01\x02binary\x00")
            rc, out = _gates(blob.parent)
            self.assertEqual((rc, out["status"], out["checked_files"]), (4, "NO_FILES_CHECKED", 0), out)
            text_mode = _py(str(RUN_GATES), str(blob.parent))
            self.assertEqual(text_mode.returncode, 4)
            self.assertIn("No checkable file", text_mode.stderr)

    def test_sbx_B9_bin_and_env_source_dirs_are_checked(self) -> None:
        """AC-sbx-B9: bin/ and env/ source folders are checked; real virtualenvs and .NET outputs stay excluded."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _write(d / "bin" / "cli.js", "#!/usr/bin/env node\nconsole.log('hi'\n")
            _write(d / "src" / "env" / "settings.py", "def broken(:\n    pass\n")
            rc, out = _gates(d)
            self.assertEqual(rc, 1, out)
            bad = {pathlib.Path(e["file"]).name for e in out["errors"]}
            self.assertEqual(bad, {"cli.js", "settings.py"})

            clean = d / "clean"
            _write(clean / "app.py", "x = 1\n")
            _write(clean / "env" / "pyvenv.cfg", "home = /usr/bin\n")
            _write(clean / "env" / "lib" / "broken.py", "def x(:\n")
            _write(clean / "svc" / "svc.csproj", "<Project />\n")
            _write(clean / "svc" / "obj" / "gen.json", "{broken\n")
            _write(clean / "svc" / "bin" / "out.json", "{broken\n")
            rc, out = _gates(clean)
            self.assertEqual(rc, 0, out)
            self.assertEqual(sorted(pathlib.Path(p).name for p in out["excluded_dirs"]), ["bin", "env", "obj"])

    def test_sbx_B10_classic_script_with_import_fails(self) -> None:
        """AC-sbx-B10: import/export in a classic inline <script> is a syntax error; type=module stays valid."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            classic = _write(d / "classic.html", "<!doctype html>\n<script>import { x } from './mod.js';\nconsole.log(x);</script>\n")
            module = _write(d / "module.html", "<!doctype html>\n<script type=\"module\">import { x } from './mod.js';\nconsole.log(x);</script>\n")
            rc_c, out_c = _gates(classic)
            rc_m, out_m = _gates(module)
            if shutil.which("node"):
                self.assertEqual(rc_c, 1, out_c)
                self.assertIn("import", out_c["errors"][0]["message"])
                self.assertEqual(rc_m, 0, out_m)
            else:
                self.assertIn("node", out_c["skipped_tools"])

    def test_sbx_B11_hex_secret_is_flagged(self) -> None:
        """AC-sbx-B11: a 32-char random hex secret is flagged under --strict-security; a low-entropy one is not."""
        hex_val = "3f9a1c7e5b2d8046" + "e1a97c3b5f20d84e"
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            rc, out = _gates(_write(d / "settings.py", f"SECRET_KEY = '{hex_val}'\n"), strict=True)
            self.assertEqual(rc, 3, out)
            self.assertEqual(out["errors"][0]["gate"], "high_entropy_secret")
            rc, out = _gates(_write(d / "low.py", "SECRET_KEY = '" + "ab" * 16 + "'\n"), strict=True)
            self.assertEqual(rc, 0, out)

    def test_sbx_B12_setext_heading_is_not_a_conflict_marker(self) -> None:
        """AC-sbx-B12: a Markdown setext underline passes; a real conflict block is still flagged."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            rc, out = _gates(_write(d / "README.md", "Install\n" + "=" * 7 + "\n\nRun it.\n"))
            self.assertEqual(rc, 0, out)
            block = "<" * 7 + " HEAD\na\n" + "=" * 7 + "\nb\n" + ">" * 7 + " main\n"
            rc, out = _gates(_write(d / "merge.md", "Title\n" + block))
            self.assertEqual(rc, 2, out)
            self.assertEqual([e["gate"] for e in out["errors"]], ["merge_conflict_marker"] * 3)
            self.assertEqual([e["message"].split(":")[0] for e in out["errors"]], ["Line 2", "Line 4", "Line 6"])

    def test_sbx_B13_regex_literals_and_verbatim_strings_balance(self) -> None:
        """AC-sbx-B13: TS regex literals and C# verbatim strings do not break the delimiter check."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            ts = _write(d / "strip.ts", "export function strip(s: string): string {\n  return s.replace(/\\(/g, \"\");\n}\n")
            cs = _write(d / "Paths.cs", "class P {\n  static void M() {\n    System.Console.WriteLine(@\"C:\\temp\\\");\n"
                                        "    var s = $@\"{a}\\(\" + @$\"x\\[\";\n  }\n}\n")
            ret = _write(d / "ret.ts", "function isOpen(s: string) {\n  return /\\(/.test(s);\n}\n")
            self.assertEqual(_gates(ret)[0], 0)
            self.assertEqual(_gates(ts)[0], 0)
            self.assertEqual(_gates(cs)[0], 0)
            ratio = _write(d / "ratio.ts", "const r = (a / b) / (c / d);\nfunction f() {\n  return r;\n")
            rc, out = _gates(ratio)
            self.assertEqual((rc, out["errors"][0]["gate"]), (1, "delimiter_balance"), out)

    def test_sbx_B14_utf16_powershell_and_pep263_python_decode(self) -> None:
        """AC-sbx-B14: a UTF-16LE-BOM .ps1 and a cp949 .py with a coding cookie are not decode errors."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            ps1 = d / "hello.ps1"
            ps1.write_bytes(b"\xff\xfe" + 'Write-Output "hello"\r\n'.encode("utf-16-le"))
            py = d / "legacy.py"
            py.write_bytes("# -*- coding: cp949 -*-\nMSG = '\uc548\ub155'\n".encode("cp949"))
            for f in (ps1, py):
                rc, out = _gates(f)
                self.assertEqual(rc, 0, (f.name, out))
            broken = d / "broken.py"
            broken.write_bytes(b"MSG = '\xbe\xc8'\n")
            rc, out = _gates(broken)
            self.assertEqual((rc, out["errors"][0]["gate"]), (1, "utf8_decode"), out)


class TestMutantSmokeAudit(unittest.TestCase):
    def _proj(self, td: str, source: bytes) -> pathlib.Path:
        proj = pathlib.Path(td) / "proj"
        proj.mkdir()
        (proj / "calc.py").write_bytes(source)
        (proj / "test_calc.py").write_bytes(
            b"import unittest, calc\nclass T(unittest.TestCase):\n"
            b"    def test_add(self):\n        self.assertEqual(calc.add(2, 3), 5)\n"
        )
        return proj

    def test_sbx_B15_absolute_source_never_writes_the_workspace(self) -> None:
        """AC-sbx-B15: an absolute --source inside --root is mutated in the sandbox copy only; outside root is exit 4."""
        with tempfile.TemporaryDirectory() as td:
            original = b"def add(a, b):\n    return a + b\n"
            proj = self._proj(td, original)
            res = _py(str(MUTANT_SMOKE), "--root", str(proj), "--source", str(proj / "calc.py"),
                      "--test-cmd", "python -m unittest test_calc", "--json")
            data = json.loads(res.stdout)
            self.assertEqual((res.returncode, data["source"]), (0, "calc.py"), res.stdout + res.stderr)
            self.assertTrue(all(r["result"] == "KILLED" for r in data["results"]))
            self.assertEqual((proj / "calc.py").read_bytes(), original)
            outside = _write(pathlib.Path(td) / "other.py", "def f(a):\n    return a + 1\n")
            res = _py(str(MUTANT_SMOKE), "--root", str(proj), "--source", str(outside),
                      "--test-cmd", "python -m unittest test_calc", "--json")
            self.assertEqual(res.returncode, 4, res.stdout)
            self.assertIn("outside --root", json.loads(res.stdout)["message"])

    def test_sbx_B16_dropped_not_mutant_survives_assertion_free_suite(self) -> None:
        """AC-sbx-B16: the dropped-not mutant of `not name` (a str) must not raise, so an assertion-free suite
        lets it survive and the verdict is FAIL."""
        with tempfile.TemporaryDirectory() as td:
            proj = pathlib.Path(td) / "proj"
            _write(proj / "greet.py", "def greet(name):\n    if not name:\n        return 'anon'\n    return name\n")
            _write(proj / "test_greet.py",
                   "import unittest, greet\nclass T(unittest.TestCase):\n    def test_runs(self):\n"
                   "        greet.greet('bob')\n        greet.greet('')\n")
            res = _py(str(MUTANT_SMOKE), "--root", str(proj), "--source", "greet.py", "--test-cmd",
                      "python -m unittest test_greet", "--extended-operators", "--max-mutants", "50", "--json")
            data = json.loads(res.stdout)
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            nots = [r for r in data["results"] if r["kind"] == "not"]
            self.assertEqual([r["result"] for r in nots], ["SURVIVED"])

    def test_sbx_B17_bom_source_and_missing_runner(self) -> None:
        """AC-sbx-B17: a UTF-8-BOM source is mutated normally (and restored with its BOM); a test command that
        cannot start is exit 4 with a JSON error, not a traceback."""
        with tempfile.TemporaryDirectory() as td:
            proj = self._proj(td, b"\xef\xbb\xbfdef add(a, b):\n    return a + b\n")
            res = _py(str(MUTANT_SMOKE), "--root", str(proj), "--source", "calc.py",
                      "--test-cmd", "python -m unittest test_calc", "--json")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertGreaterEqual(json.loads(res.stdout)["mutants_killed"], 1)
            res = _py(str(MUTANT_SMOKE), "--root", str(proj), "--source", "calc.py",
                      "--test-cmd", "no-such-test-runner-xyz -q", "--json")
            self.assertEqual(res.returncode, 4, res.stdout + res.stderr)
            self.assertEqual(json.loads(res.stdout)["status"], "ERROR")
            (proj / "broken.py").write_bytes(b"def broken(:\n")
            res = _py(str(MUTANT_SMOKE), "--root", str(proj), "--source", "broken.py",
                      "--test-cmd", "python -m unittest test_calc", "--json")
            self.assertEqual(res.returncode, 4, res.stdout + res.stderr)
            self.assertIn("SyntaxError", json.loads(res.stdout)["message"])


def _fake_launcher(bin_dir: pathlib.Path, name: str, body_args: str) -> None:
    """A PATH launcher like npm: `<name>.cmd` on Windows, an executable shell script elsewhere."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        (bin_dir / f"{name}.cmd").write_text(f'@"{sys.executable}" {body_args} %*\r\n', encoding="utf-8")
    else:
        script = bin_dir / name
        script.write_text(f'#!/bin/sh\nexec "{sys.executable}" {body_args} "$@"\n', encoding="utf-8")
        script.chmod(0o755)


class TestHarnessAudit(unittest.TestCase):
    def test_sbx_B18_run_and_mutant_smoke_resolve_path_launchers(self) -> None:
        """AC-sbx-B18: `run` (and mutant_smoke --test-cmd) start PATH launchers such as npm.cmd on Windows."""
        with tempfile.TemporaryDirectory() as td:
            bin_dir = pathlib.Path(td) / "launchers"
            _fake_launcher(bin_dir, "fakecli", "-c \"print('launched')\"")
            env = {**os.environ, "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", "")}
            # The trailing argument contains a path separator: only the program (cmd[0]) is resolved.
            res = _py(str(HARNESS_PROBE), "run", "--json", "--timeout", "60", "--", "fakecli", "sub/arg", env=env)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("launched", json.loads(res.stdout)["stdout"])

            proj = pathlib.Path(td) / "proj"
            _write(proj / "calc.py", "def add(a, b):\n    return a + b\n")
            _write(proj / "test_calc.py", "import unittest, calc\nclass T(unittest.TestCase):\n"
                                          "    def test_add(self):\n        self.assertEqual(calc.add(2, 3), 5)\n")
            _fake_launcher(bin_dir, "fakeunit", "-m unittest test_calc")
            res = _py(str(MUTANT_SMOKE), "--root", str(proj), "--source", "calc.py", "--test-cmd", "fakeunit -v",
                      "--json", env=env)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertGreaterEqual(json.loads(res.stdout)["mutants_killed"], 1)

    def test_sbx_B19_browser_flags_keep_the_loopback_bypass(self) -> None:
        """AC-sbx-B19: browser-flags never emits `<-loopback>` (which removes Chromium's implicit loopback bypass)."""
        res = _py(str(HARNESS_PROBE), "browser-flags")
        self.assertEqual(res.returncode, 0, res.stderr)
        flags = json.loads(res.stdout)["flags"]
        self.assertFalse(any("<-loopback>" in f for f in flags), flags)
        self.assertIn("--proxy-bypass-list=127.0.0.1;localhost", flags)


if __name__ == "__main__":
    unittest.main()
