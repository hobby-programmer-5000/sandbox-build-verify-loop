"""Regression tests for the 2026-12 bug hunt in scripts/run_static_gates.py.

Every false alarm that was removed is tested next to the true alarm that must stay. Fixtures that look like secrets
are built at run time, so this file itself stays clean under the static gate.
"""
from __future__ import annotations

import importlib.util
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
RUN_GATES = REPO_ROOT / "scripts" / "run_static_gates.py"
KEY = "q8Zr4TfL0vXw2NbY" + "7cJd5HgK"  # made up, belongs to nothing
TQ = '"' * 3
HAS_NODE = shutil.which("node") is not None
HAS_YAML = importlib.util.find_spec("yaml") is not None


def _load():
    """A fresh copy of the script as a module, so that nothing it caches passes from test to test."""
    spec = importlib.util.spec_from_file_location("rsg_fixes", RUN_GATES)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _write(path: pathlib.Path, text: str) -> pathlib.Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self.rsg = _load()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name).resolve()

    def errors(self, name: str, text: str, **kwargs: object) -> list[dict]:
        return self.rsg.check_file(_write(self.dir / name, text), timeout=60, **kwargs)[0]

    def assert_ok(self, name: str, *texts: str) -> None:
        for text in texts:
            with self.subTest(ok=name, text=text):
                self.assertEqual(self.errors(name, text), [])

    def assert_refused(self, name: str, *texts: str) -> None:
        for text in texts:
            with self.subTest(refused=name, text=text):
                self.assertEqual([e["category"] for e in self.errors(name, text)], ["syntax"])


class TestDelimiters(_Base):
    def test_css_unquoted_url(self) -> None:
        self.assert_ok("a.css",
                       "@import url(https://fonts.example.test/css2?family=Roboto:wght@400;700);\nbody { margin: 0; }\n",
                       ".a { background: url( //cdn.example.test/x.png ) no-repeat; }\n",
                       ".a { --x: http://a.test; } // don't (\n.w-\\[10px\\] { width: 10px; } .\\( { top: 0; }\n",
                       ".a { background: url(data:image/png;base64,iVBO//w==), url('a(b'); }\n")
        self.assert_ok("a.html", "<!doctype html>\n<style>\n@import url(https://a.test/b.css);\n</style>\n")
        self.assert_refused("a.css", ".a { background: url(https://a.test/x.png;\n}\n",
                            ".a { background: url(//a.test/x.png;\n}\n", "body { margin: calc(1px; }\n")

    def test_multi_line_strings(self) -> None:
        self.assert_ok("A.java", f'class A {{ String s = f({TQ}\n  {{"a": (1 \\{TQ} \n  {TQ}); char c = \'(\'; }}\n')
        self.assert_refused("A.java", f"class A {{ String s = f({TQ}\n  a\n  {TQ}; }}\n", f"class A {{ String s = {TQ}\n a; }}\n")
        self.assert_ok("a.kt", f'val s = f({TQ}\n  hello ( ${{g(")")}}\n{TQ}.trimIndent())\n', 'val t = "${f("(")} \\" ("\n',
                       "/* a /* ( */ ( */ val x = 1\n")
        self.assert_refused("a.kt", f"val s = f({TQ}\n  a\n{TQ}\n", 'val t = "${f(1}"\n')
        self.assert_ok("a.cs", f'class A {{ string s = F({TQ}\n  {{"a": (1\n  {TQ}); }}\n',
                       'class A { string s = $"{{ {(n == 1 ? "" : "s)")}"; string p = $@"C:\\{F("(")}\\"; }\n')
        self.assert_refused("a.cs", f"class A {{ string s = F({TQ}\n  a\n  {TQ}; }}\n", 'class A { string s = $"{F(1}"; }\n')
        self.assert_ok("a.rs", 'fn main() { run("SELECT (\n  FROM t", r#""("#, \'(\', b\'\\\'\'); }\n', "/* /* ( */ ( */ fn f<'a>(x: &'a str) {}\n")
        self.assert_refused("a.rs", 'fn main() { run("a\n b"; }\n', 'fn main() { run("a); }\n')
        self.assert_ok("a.sql", "INSERT INTO n(b) VALUES ('first (\nit''s second');\n", "INSERT INTO n VALUES ('it\\'s (');\n",
                       "INSERT INTO n VALUES ('C:\\');\n", "# don't\nCOPY t (a) FROM stdin;\n1\tdon't :)\n\\.\nSELECT (1);\n")
        self.assert_refused("a.sql", "INSERT INTO n VALUES ('a\nb';\n", "INSERT INTO n VALUES ('a);\n",
                            "DO $$ BEGIN\n  PERFORM f((1);\nEND $$;\n")

    def test_regex_after_an_arrow(self) -> None:
        self.assert_ok("a.ts", "export const q = (xs: string[]) => xs.some((s) => /\\(/.test(s));\n",
                       "const q = (s: string) => /^[\"']/.test(s);\n", "f(/* a */ /\\(/);\nconst r = a\n  / (b + c) / 2;\n")
        self.assert_refused("a.ts", "const q = xs.some((s) => /\\(/.test(s);\n", "const r = (a / b / (c / d);\n")

    def test_nested_template_strings(self) -> None:
        good = ("const f = (h: string) => g(`${h ? `https://${h}` : \"\"}/api (`);\n",
                "const f = (h: string) => g(`<div>${h ? `<p>Don't</p>` : ''}</div>`);\n", "const s = `${{ a: `}` }.a}`;\n")
        for name in ("a.ts", "a.tsx"):
            self.assert_ok(name, *good)
            self.assert_refused(name, "const f = (h: string) => g(`a${`b${h}`}`;\n", "const s = `a${f(1}`;\n", "const s = `a${1}\n")

    def test_other_literals_and_c_conditionals(self) -> None:
        self.assert_ok("a.go", "package p\n\nvar a = f(`\\`, '(', `\n(`)\n")
        self.assert_refused("a.go", "package p\n\nvar a = f(`\\`\n", "package p\n\nvar a = `\n")
        self.assert_ok("a.cpp", "int x = f(1'000) + 0xFF'FF;\nauto s = R\"x( )\" ( )x\";\n")
        self.assert_refused("a.cpp", "int x = f(1'000;\n")
        self.assert_ok("a.sql", "INSERT INTO n VALUES ('a -- b'); -- don't (\n")
        self.assert_refused("a.sql", "INSERT INTO n VALUES ('a -- b';\n")
        self.assert_ok(
            "a.c",
            "int f(int a) {\n#ifdef X\n  if (a > 1) {\n#elif Y\n  if (a > 2) {\n#else\n  if (a) {\n#endif\n  }\n  return 0;\n}\n",
            "#if 0\n don't ( {\n#else\nint a;\n#endif\n",
            "#ifdef __cplusplus\nextern \"C\" {\n#endif\nint a;\n#ifdef __cplusplus\n}\n#endif\n",
            "#if A\nif (x) {\n#else\nfor (;;) { if (y) {\n#endif\nz();\n#if A\n}\n#else\n} }\n#endif\n",
        )
        self.assert_refused("a.c", "#ifdef X\n  if (a > 1) {\n#else\n  if (a > 2) {\n#endif\n", "#if A\nf(1);\n#else\nf(1;\n#endif\n",
                            "#if A\nif (a) {\n#else\nif (a {\n#endif\n}\n", "f(\n#if 0\n)\n#endif\n;\n")

    def test_large_input_is_read_once(self) -> None:
        """No pattern goes back over the text it has read: these took minutes or more with a quadratic scan."""
        n = 100_000
        for lang, text in (("js", "`${a}`;" * n), ("js", "' a\n" * n), ("css", "url(" + " " * n), ("c", "#if A\n{\n" * 20_000 + "}\n#endif\n" * 20_000)):
            self.rsg._check_balanced_delimiters(text, lang)
        self.assertIsNone(self.rsg._check_sql_delimiters("COPY t FROM stdin;\n" * n))


class TestSecretForms(_Base):
    def flagged(self, name: str, text: str) -> bool:
        gates = [e["gate"] for e in self.errors(name, text, strict_security=True) if e["category"] == "security"]
        self.assertIn(gates, ([], ["high_entropy_secret"]))
        return bool(gates)

    def test_env_json_yaml_dict_and_typed_secrets_are_found(self) -> None:
        for name, text in {
            "config.json": f'{{"name": "x", "api_key": "{KEY}"}}\n', ".env": f"export API_KEY={KEY} # prod\n",
            ".env.production": f"DB_PASSWORD={KEY}\n", "conf.yml": f"client-secret: {KEY}\n", "compose.yaml": f"env:\n  - API_KEY={KEY}\n",
            "settings.py": f'CONF = {{"api_key": "{KEY}"}}\n', "typed.py": f'api_key: str | None = "{KEY}"\n',
            "environ.py": f'env["API_KEY"] = "{KEY}"\n', "conf.ts": f'export const apiKey: string = "{KEY}";\n',
            "conf.go": f'package p\n\nvar _ = func() {{ apiKey := "{KEY}"; _ = apiKey }}\n', "app.properties": f"db.password={KEY}\n",
        }.items():
            with self.subTest(name=name):
                self.assertTrue(self.flagged(name, text))

    def test_what_only_looks_like_a_secret_is_not(self) -> None:
        uuid = "3f9a1c7e-5b2d-4046-91a9-" + "7c3b5f20d84e"
        for name, text in {
            ".env": "API_KEY=${VAULT_API_KEY_FOR_PROD_1}\nTOKEN=your-api-token-goes-here-123\n", ".env.example": f"API_KEY={KEY}\n",
            "package-lock.json": f'{{"token": "{KEY}"}}\n', "pnpm-lock.yaml": f"token: {KEY}\n",
            "id.json": f'{{"token": "{uuid}", "publicApiKey": "{KEY}", "tokenHash": "{KEY}"}}\n',
            "integrity.json": f'{{"token": "sha512-{KEY}"}}\n',
            "k8s.yml": "secretName: letsencrypt-prod-2026-wildcard-tls-cert\npassword: correct-horse-battery-staple-2026\n",
            "ci.yml": "token: ${{ secrets.DEPLOY_TOKEN_FOR_STAGING_2 }}\n",
            "conf.ts": f'const o = {{ token: getToken, other: "{KEY}" }};\nconst apiKey: string = process.env.API_KEY_FOR_SERVICE_1;\n',
            "ref.py": f"api_key = {KEY}\n",
        }.items():
            with self.subTest(name=name):
                self.assertFalse(self.flagged(name, text))


class TestTools(_Base):
    @unittest.skipUnless(os.name == "nt", "bash.exe of WSL exists only on Windows")
    def test_wsl_bash_is_not_used(self) -> None:
        wsl = _write(self.dir / "Windows" / "System32" / "bash.exe", "").parent
        store = _write(self.dir / "Microsoft" / "WindowsApps" / "bash.exe", "").parent
        git = _write(self.dir / "PortableGit" / "usr" / "bin" / "bash.exe", "").parent
        nowhere = str(self.dir / "nowhere")
        env = {"SystemRoot": str(self.dir / "Windows"), "ProgramFiles": nowhere, "ProgramW6432": nowhere, "LocalAppData": nowhere}
        script = _write(self.dir / "ok.sh", "#!/bin/sh\necho hi\n")
        for folders, expected in (((wsl, store, git), git / "bash.exe"), ((wsl, store), None)):
            rsg = _load()
            skipped: set[str] = set()
            with mock.patch.dict(os.environ, {**env, "PATH": os.pathsep.join(map(str, folders))}), \
                    mock.patch.object(rsg, "_run_tool", return_value=(0, "", "")) as run:
                errors, _ = rsg.check_file(script, skipped_tools=skipped)
            self.assertEqual(errors, [])
            if expected is None:
                run.assert_not_called()
                self.assertEqual(skipped, {"bash/sh"})
            else:
                self.assertEqual(os.path.normcase(run.call_args[0][0][0]), os.path.normcase(expected))

    def _project(self, name: str, output: str, code: int) -> pathlib.Path:
        """A TypeScript project whose own `tsc` prints `output` and ends with `code`."""
        project = _write(self.dir / name / "tsconfig.json", "{}\n").parent
        if os.name == "nt":
            _write(project / "node_modules" / ".bin" / "tsc.cmd", f"@echo {output}\r\n@exit /b {code}\r\n")
        else:
            _write(project / "node_modules" / ".bin" / "tsc", f"#!/bin/sh\necho '{output}'\nexit {code}\n").chmod(0o755)
        return project

    def test_tsc_of_the_project_and_a_tsc_that_does_not_run(self) -> None:
        for name, output, code, expected in (("ok", "fine", 0, []), ("bad", "a.ts(1,1): error TS2322: no", 2, ["syntax"]),
                                             ("broken", "Cannot find module", 1, ["env"])):
            with self.subTest(name=name), mock.patch.object(self.rsg, "_safe_which", return_value=None):
                skipped: set[str] = set()
                project = self._project(name, output, code)
                errors = self.rsg._run_project_checks([project], 100, skipped)
                self.assertEqual([e["category"] for e in errors], expected, errors)
                self.assertEqual(skipped, set())
                _write(project / "packages" / "web" / "tsconfig.json", "{}\n")  # a monorepo keeps tsc at its root
                errors = self.rsg._run_project_checks([project / "packages" / "web"], 100, skipped)
                self.assertEqual([e["category"] for e in errors], expected, errors)

    def test_missing_tsc_is_skipped_and_npx_is_not_asked(self) -> None:
        project = _write(self.dir / "p" / "tsconfig.json", "{}\n").parent
        if any((d / "node_modules").exists() for d in (*project.parents, pathlib.Path.cwd(), *pathlib.Path.cwd().parents)):
            self.skipTest("a node_modules folder above the temporary or current folder")
        skipped: set[str] = set()
        with mock.patch.object(self.rsg, "_safe_which", side_effect=lambda name: name if name == "npx" else None), \
                mock.patch.object(self.rsg, "_run_tool", return_value=(1, "", "npx canceled")) as run:
            self.assertEqual(self.rsg._run_project_checks([project], 30, skipped), [])
        run.assert_not_called()
        self.assertEqual(skipped, {"tsc"})

    def test_time_limit_ends_the_program_behind_a_launcher(self) -> None:
        done = self.dir / "done.txt"
        child = _write(self.dir / "child.py", f"import time\ntime.sleep(60)\nopen({str(done)!r}, 'w').close()\n")
        if os.name == "nt":
            tool = _write(self.dir / "tool.cmd", f'@"{sys.executable}" "{child}"\r\n@exit /b 0\r\n')
        else:
            tool = _write(self.dir / "tool", f'#!/bin/sh\n"{sys.executable}" "{child}"\nexit 0\n')
            tool.chmod(0o755)
        rc, _, err = self.rsg._run_tool([str(tool)], 3)
        self.assertFalse(done.exists(), "the gate waited for the program to end by itself")
        self.assertEqual(rc, 124)
        self.assertIn("timed out after 3s", err)

    def test_tool_output_and_exit_code(self) -> None:
        code = "import sys; print('out'); print('caf\\u00e9', file=sys.stderr); sys.exit(sys.stdin.read() == '' and 7)"
        self.assertEqual(self.rsg._run_tool([sys.executable, "-c", code], 100), (7, "out", "caf\u00e9"))

    def test_bad_arguments_exit_4(self) -> None:
        target = str(_write(self.dir / "ok.py", "x = 1\n"))
        for args in (["--strict-secrity", target], [], ["--timeout", "soon", target]):
            res = subprocess.run([sys.executable, "-B", str(RUN_GATES), "--json", *args], capture_output=True, text=True, timeout=120)
            self.assertEqual(res.returncode, 4, res.stderr)
            self.assertIn("error:", res.stderr)

    def test_dockerignore_of_a_dockerfile_is_no_dockerfile(self) -> None:
        self.assert_ok("Dockerfile.dockerignore", "node_modules\n.git\n")
        self.assertEqual([e["gate"] for e in self.errors("Dockerfile.prod", "RUN true\n")], ["dockerfile_from"])


JSX = "import React from 'react';\nexport default function App({ xs }) {\n  return <div a=\"x\">Don't (<>{xs.map((x) => <li key={x}>{`${x}`}</li>)}</></div>;\n}\n"


class TestJsxInJs(_Base):
    BROKEN = (JSX.replace("</div>;\n}", "</div>;\n"), JSX.replace("</li>)", "</li>"), JSX.replace("</li>", "</b>"),
              "function f( {\n  return 1;\n}\n", "const a = b < c\nif (a {\n}\n")

    @unittest.skipUnless(HAS_NODE, "needs node on PATH")
    def test_jsx_in_a_js_file(self) -> None:
        self.assert_ok("App.js", JSX, "const R = require('react');\nmodule.exports = () => <R.A b={{ c: 1 }} {...d}/>;\n")
        self.assert_refused("App.js", *self.BROKEN, JSX.replace("{xs.map", "{a xs.map"), "<html><body>Not found</body></html>\n")

    def test_jsx_in_a_js_file_without_node(self) -> None:
        with mock.patch.object(self.rsg, "_which_cached", return_value=None):
            self.assert_ok("App.js", JSX, "export const P = () => <p>Price (incl. tax</p>;\n")
            self.assert_refused("App.js", self.BROKEN[0], self.BROKEN[1].replace("Don't", "Do"), self.BROKEN[3])


class TestModulesNode22Skips(_Base):
    """Node 22 accepts any .js file with module syntax in `node --check`; the gate checks such a file itself."""

    ESM_ERRORS = ("Cannot use import statement", "Unexpected token 'export'", "Cannot use 'import.meta'")

    def setUp(self) -> None:
        super().setUp()
        real = self.rsg._run_tool

        def like_node_22(cmd: list[str], *args: object, **kwargs: object) -> tuple[int, str, str]:
            if cmd[1:2] != ["--check"] or not cmd[2].endswith(".js"):
                return real(cmd, *args, **kwargs)
            with tempfile.TemporaryDirectory() as tmp:
                copy = shutil.copyfile(cmd[2], os.path.join(tmp, "a.cjs"))
                rc, out, err = real([cmd[0], "--check", copy], *args, **kwargs)
            return (0, "", "") if any(e in err for e in self.ESM_ERRORS) else (rc, out, err)

        patcher = mock.patch.object(self.rsg, "_run_tool", like_node_22)
        patcher.start()
        self.addCleanup(patcher.stop)

    @unittest.skipUnless(HAS_NODE, "needs node on PATH")
    def test_broken_module_is_refused(self) -> None:
        self.assertTrue(self.rsg._node_skips_modules(shutil.which("node")))
        self.assert_refused("App.js", *TestJsxInJs.BROKEN, "export default function f( {\n}\n",
                            "import a from 'a';\nif (a {\n}\n")
        error = self.errors("App.js", "export default function f( {\n}\n")[0]
        self.assertIn(str(self.dir / "App.js"), error["message"])

    @unittest.skipUnless(HAS_NODE, "needs node on PATH")
    def test_valid_module_and_commonjs_pass(self) -> None:
        self.assert_ok("App.js", JSX, "import a from 'a';\nexport default await a(import.meta.url);\n",
                       "/*\nexport x\n*/\nwith (module) { exports = 010; }\nreturn;\n")


class TestTemplates(_Base):
    PAGE = "<!doctype html>\n<title>x</title>\n<script{}>\n{}\n</script>\n"

    @unittest.skipUnless(HAS_NODE, "needs node on PATH")
    def test_placeholders_in_inline_scripts(self) -> None:
        self.assert_ok("a.html", *(self.PAGE.format("", code) for code in (
            "const items = {{ items|tojson }};\nvar u = '{{ url_for('x', a=1) }}', x_{{ id }} = {a: {{ b }}};",
            "{# don't #}\n{% block js %}\nconst a = {% if x %}1{% else %}2{% endif %};\n{% endblock %}",
            "var l = [{% for i in l %}{% if not loop.first %},{% endif %}{{ i }}{% endfor %}];",
            "{{ if .X }}var a = {{ .X }};{{ else }}var a = 2;{{ end }}",
        )))
        self.assert_refused("a.html", *(self.PAGE.format("", code) for code in (
            "const items = {{ items|tojson }};\nfunction f( {", "{% if a %}f(1);{% else %}g(;{% endif %}", "const x = {a: 1;",
            "x = {{a: 1}};", "if (x) {{ foo(; }}",
        )))
        error = self.errors("a.html", self.PAGE.format("", "\n{% if a\n %}var a = {{ b }};{% endif %}\nfoo(;"))[0]
        self.assertIn("foo(;", error["message"])

    def test_placeholders_in_inline_json(self) -> None:
        kind = ' type="application/ld+json"'
        self.assert_ok("a.html", self.PAGE.format(kind, '{"a": {{ a }}, "b": [{% for x in l %}{"n": {{ x }}}'
                                                        '{% if not loop.last %},{% endif %}{% endfor %}]}'))
        self.assert_refused("a.html", self.PAGE.format(kind, '{"a": {{ a }}'), self.PAGE.format(kind, '{"a": 1,}'))


class TestYaml(_Base):
    TABS_IN_TEXT = ("run: |\n  all:\n  \tgcc a\tb\n\nkey: value\t# note\n", "key:\tvalue\n", "a: \"x\n\ty\"\nb: 1\n", "a: 1\n\t# note\nb: 2\n")
    TAB_INDENT = ("a:\n\tb: 1\n", "a: |\n  x\n\ty\n", "a:\n  - b\n \t- c\n", "a: don't\nb:\n\tc: 1\n")

    def test_only_tab_indentation_is_an_error_without_pyyaml(self) -> None:
        self.rsg.yaml = None
        self.assert_ok("a.yml", *self.TABS_IN_TEXT)
        self.assert_refused("a.yml", *self.TAB_INDENT)

    @unittest.skipUnless(HAS_YAML, "needs PyYAML")
    def test_tabs_and_custom_tags_with_pyyaml(self) -> None:
        marker = self.dir / "made.txt"
        self.assert_ok("a.yml", *self.TABS_IN_TEXT, "Bucket: !Ref Name\nArn: !Sub\n  - x\n  - {y: !GetAtt a.b}\n",
                       "e: !!python/name:material.extensions.emoji.twemoji\n", f"e: !!python/object/apply:os.mkdir ['{marker.as_posix()}']\n")
        self.assertFalse(marker.exists(), "a tag built an object")
        self.assert_refused("a.yml", *self.TAB_INDENT, "a: !Ref [b\n", "a: b: c\n")


if __name__ == "__main__":
    unittest.main()
