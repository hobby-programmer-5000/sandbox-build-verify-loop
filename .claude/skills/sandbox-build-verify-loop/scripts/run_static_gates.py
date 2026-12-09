#!/usr/bin/env python3
"""Multi-stack deterministic static, syntax, structural, and security gate runner.

Zero-dependency Python 3.10+ stdlib baseline with optional auto-detected
ecosystem linters/compilers. Outputs human-readable diagnostics or structured
JSON (--json) and uses distinct exit codes for automated agent branching.

Exit codes:
  0  All executed checks passed (0 errors; skipped tools noted cleanly)
  1  Syntax / parse / compile error
  2  Structural / hygiene error (duplicate HTML IDs, CRLF/BOM shebang, conflict markers)
  3  Security / secret / Trojan Source finding
  4  Invalid CLI usage or target path not found
  5  Subprocess timeout or execution environment error
"""
from __future__ import annotations

import argparse
import ast
import functools
import html.parser
import json
import math
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from typing import Any

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

try:
    import yaml  # type: ignore[import-untyped]
except ImportError:
    yaml = None

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

DEFAULT_EXCLUDE_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".next",
        ".nuxt",
        ".vite",
        "dist",
        "build",
        "target",
        "bin",
        "obj",
        "coverage",
        ".tox",
    }
)

# High-confidence secret & security patterns (line-level; skip lines with 'gate:ignore')
PRIVATE_KEY_RX = re.compile(
    r"-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|PGP\s+)?PRIVATE\s+KEY-----"
)
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key_header", PRIVATE_KEY_RX),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe_live_key", re.compile(r"\bsk_live_[0-9A-Za-z]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
]

# Bidirectional Unicode override characters (Trojan Source, CVE-2021-42574)
BIDI_CONTROL_RX = re.compile(r"[\u202A-\u202E\u2066-\u2069]")

# Git merge conflict markers at line start
CONFLICT_MARKER_RX = re.compile(r"^(?:<<<<<<<\s|=======\s*$|>>>>>>>\s)", re.MULTILINE)

TEXT_SUFFIXES = frozenset(
    {
        ".py",
        ".pyw",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".mts",
        ".cts",
        ".html",
        ".htm",
        ".css",
        ".svg",
        ".xml",
        ".csproj",
        ".fsproj",
        ".vbproj",
        ".props",
        ".targets",
        ".json",
        ".toml",
        ".yml",
        ".yaml",
        ".sql",
        ".sh",
        ".bash",
        ".ps1",
        ".psm1",
        ".go",
        ".rs",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".cc",
        ".cs",
        ".java",
        ".kt",
        ".md",
    }
)


@functools.lru_cache(maxsize=32)
def _which_cached(name: str) -> str | None:
    return shutil.which(name)


def _clean_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _run_tool(cmd: list[str], timeout: int) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=_clean_env(),
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except subprocess.TimeoutExpired:
        return 124, "", f"Command timed out after {timeout}s: {' '.join(cmd)}"


def _check_balanced_delimiters(text: str, *, allow_angle: bool = False, lang: str = "") -> str | None:
    """Fast lexer-aware brace/bracket/paren balance checker ignoring strings, Rust lifetimes & // /* */ comments."""
    stack: list[tuple[str, int]] = []
    pairs = {")": "(", "]": "[", "}": "{"}
    openers = set(pairs.values())
    is_rust = lang == "rust"
    i = 0
    n = len(text)
    line = 1
    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        # Line comment //
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            i = n if nl == -1 else nl
            continue
        # Block comment /* ... */
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            if end == -1:
                return f"Unclosed block comment starting at line {line}"
            line += text.count("\n", i, end + 2)
            i = end + 2
            continue
        # Rust lifetimes ('a, 'static, '_) vs char literals ('x', '\n', '\x7f')
        if is_rust and ch == "'":
            if i + 2 < n and text[i + 1] == "\\":
                # Escaped char literal like '\n' or '\u{...}'
                end_q = text.find("'", i + 2)
                nl = text.find("\n", i + 2)
                if end_q != -1 and (nl == -1 or end_q < nl):
                    i = end_q + 1
                    continue
            elif i + 2 < n and text[i + 2] == "'":
                # Single-char literal like 'x'
                i += 3
                continue
            else:
                # Lifetime identifier like 'a or 'static -> consume identifier only
                i += 1
                while i < n and (text[i].isalnum() or text[i] == "_"):
                    i += 1
                continue
        # Quoted strings (' " `)
        if ch in ('"', "'", "`"):
            quote = ch
            start_line = line
            i += 1
            closed = False
            while i < n:
                c = text[i]
                if c == "\\":
                    i += 2
                    continue
                if c == "\n":
                    if quote in ('"', "'"):
                        # Unescaped newline inside single/double string
                        break
                    line += 1
                if c == quote:
                    closed = True
                    i += 1
                    break
                i += 1
            if not closed and quote == "`":
                return f"Unclosed template literal starting at line {start_line}"
            continue
        if ch in openers:
            stack.append((ch, line))
        elif ch in pairs:
            if not stack:
                return f"Unexpected closing '{ch}' at line {line}"
            top, top_line = stack.pop()
            if top != pairs[ch]:
                return f"Mismatched '{ch}' at line {line} (expected closing for '{top}' from line {top_line})"
        i += 1
    if stack:
        top, top_line = stack[-1]
        return f"Unclosed '{top}' opened at line {top_line}"
    _ = allow_angle
    return None


class _HTMLInspector(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.ids: dict[str, list[int]] = {}
        self.scripts: list[dict[str, Any]] = []
        self.styles: list[dict[str, Any]] = []
        self._in_script: dict[str, Any] | None = None
        self._in_style: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        line, _ = self.getpos()
        if "id" in attr_map and attr_map["id"].strip():
            dom_id = attr_map["id"].strip()
            self.ids.setdefault(dom_id, []).append(line)
        if t == "script":
            if "src" not in attr_map:
                self._in_script = {
                    "type": attr_map.get("type", "").strip().lower(),
                    "line": line,
                    "chunks": [],
                }
        elif t == "style":
            self._in_style = {"line": line, "chunks": []}

    def handle_data(self, data: str) -> None:
        if self._in_script is not None:
            self._in_script["chunks"].append(data)
        elif self._in_style is not None:
            self._in_style["chunks"].append(data)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "script" and self._in_script is not None:
            self._in_script["content"] = "".join(self._in_script.pop("chunks"))
            self.scripts.append(self._in_script)
            self._in_script = None
        elif t == "style" and self._in_style is not None:
            self._in_style["content"] = "".join(self._in_style.pop("chunks"))
            self.styles.append(self._in_style)
            self._in_style = None


def _check_node_script(
    code: str,
    *,
    is_module: bool,
    label: str,
    timeout: int,
    node_bin: str | None,
    skipped_tools: set[str],
) -> list[dict[str, Any]]:
    if not node_bin:
        skipped_tools.add("node")
        return []
    suffix = ".mjs" if is_module else ".js"
    with tempfile.NamedTemporaryFile(
        "w", suffix=suffix, encoding="utf-8", delete=False
    ) as tf:
        tf.write(code)
        tmp_path = tf.name
    try:
        rc, _, err = _run_tool([node_bin, "--check", tmp_path], timeout)
        if rc == 124:
            return [{"file": label, "category": "timeout", "gate": "node --check", "message": err}]
        if rc != 0:
            cleaned = err.replace(tmp_path, label)
            return [{"file": label, "category": "syntax", "gate": "node --check", "message": cleaned}]
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
    return []


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(s))
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


ENTROPY_ASSIGN_RX = re.compile(
    r"\b[A-Za-z0-9_]*(?:SECRET|TOKEN|API_?KEY|PASSWORD|PASSWD|PRIVATE_?KEY)[A-Za-z0-9_]*\s*[:=]\s*['\"]([A-Za-z0-9+/=_\-]{20,})['\"]",
    re.I,
)


def _scan_python_ast_sinks(pstr: str, tree: ast.AST, lines: list[str], strict: bool) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Detect dangerous Python execution sinks via AST (suppressible per line with `# gate:ignore`)."""
    errs: list[dict[str, Any]] = []
    warns: list[dict[str, Any]] = []
    bucket = errs if strict else warns

    # Track direct imports from subprocess (e.g. `from subprocess import run as sp_run`)
    subprocess_aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "subprocess":
            for alias in node.names:
                if alias.name in {"run", "Popen", "call", "check_call", "check_output"}:
                    subprocess_aliases.add(alias.asname or alias.name)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        lno = getattr(node, "lineno", 1)
        if 1 <= lno <= len(lines) and "gate:ignore" in lines[lno - 1]:
            continue
        func_name = ""
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            owner = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
            func_name = f"{owner}.{node.func.attr}" if owner else node.func.attr

        if func_name in {"eval", "exec"}:
            bucket.append({"file": pstr, "category": "security", "gate": f"ast_{func_name}", "message": f"Line {lno}: dangerous dynamic execution call '{func_name}()'"})
        elif func_name in {"os.system", "os.popen"}:
            bucket.append({"file": pstr, "category": "security", "gate": "ast_os_shell", "message": f"Line {lno}: shell command execution sink '{func_name}()'"})
        elif func_name in {"pickle.loads", "pickle.load", "marshal.loads", "marshal.load"}:
            bucket.append({"file": pstr, "category": "security", "gate": "ast_pickle_load", "message": f"Line {lno}: unsafe deserialization '{func_name}()'"})
        elif func_name == "yaml.load":
            has_safe = any(
                kw.arg == "Loader" and isinstance(kw.value, (ast.Name, ast.Attribute)) and "Safe" in (getattr(kw.value, "id", "") or getattr(kw.value, "attr", ""))
                for kw in node.keywords
            )
            if not has_safe:
                bucket.append({"file": pstr, "category": "security", "gate": "ast_unsafe_yaml", "message": f"Line {lno}: yaml.load() without SafeLoader"})
        elif func_name.startswith("subprocess.") or func_name in subprocess_aliases:
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    bucket.append({"file": pstr, "category": "security", "gate": "ast_shell_true", "message": f"Line {lno}: '{func_name}(..., shell=True)' command-injection risk"})
    return errs, warns


def _run_project_checks(targets: list[pathlib.Path], timeout: int, skipped_tools: set[str]) -> list[dict[str, Any]]:
    """Auto-detect project manifests (tsconfig, Cargo.toml, go.mod, *.csproj) and run native build/type checks."""
    errors: list[dict[str, Any]] = []
    seen_dirs: set[pathlib.Path] = set()
    for t in targets:
        d = t.resolve() if t.is_dir() else t.resolve().parent
        if d in seen_dirs or not d.is_dir():
            continue
        seen_dirs.add(d)

        # TypeScript
        if (d / "tsconfig.json").exists():
            tsc = shutil.which("tsc")
            npx = shutil.which("npx")
            cmd = [tsc, "--noEmit", "-p", str(d / "tsconfig.json")] if tsc else ([npx, "--no-install", "tsc", "--noEmit", "-p", str(d / "tsconfig.json")] if npx else None)
            if cmd:
                rc, out, err = _run_tool(cmd, timeout)
                if rc == 124:
                    errors.append({"file": str(d / "tsconfig.json"), "category": "timeout", "gate": "project_tsc", "message": err})
                elif rc != 0:
                    errors.append({"file": str(d / "tsconfig.json"), "category": "syntax", "gate": "project_tsc", "message": (out or err)[:400]})
            else:
                skipped_tools.add("tsc")

        # Rust
        if (d / "Cargo.toml").exists():
            cargo = shutil.which("cargo")
            if cargo:
                rc, out, err = _run_tool([cargo, "check", "--manifest-path", str(d / "Cargo.toml"), "--all-targets"], timeout)
                if rc != 0:
                    errors.append({"file": str(d / "Cargo.toml"), "category": "timeout" if rc == 124 else "syntax", "gate": "project_cargo_check", "message": (err or out)[:400]})
            else:
                skipped_tools.add("cargo")

        # Go
        if (d / "go.mod").exists():
            go_bin = shutil.which("go")
            if go_bin:
                try:
                    proc = subprocess.run([go_bin, "vet", "./..."], cwd=str(d), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, env=_clean_env())
                    if proc.returncode != 0:
                        errors.append({"file": str(d / "go.mod"), "category": "syntax", "gate": "project_go_vet", "message": (proc.stderr or proc.stdout).strip()[:400]})
                except subprocess.TimeoutExpired:
                    errors.append({"file": str(d / "go.mod"), "category": "timeout", "gate": "project_go_vet", "message": f"go vet timed out after {timeout}s"})
            else:
                skipped_tools.add("go")

        # C# / .NET
        csprojs = list(d.glob("*.csproj"))
        if csprojs:
            dotnet = shutil.which("dotnet")
            if dotnet:
                for cs in csprojs:
                    rc, out, err = _run_tool([dotnet, "build", str(cs), "--no-restore", "-nologo"], timeout)
                    if rc != 0:
                        errors.append({"file": str(cs), "category": "timeout" if rc == 124 else "syntax", "gate": "project_dotnet_build", "message": (out or err)[:400]})
            else:
                skipped_tools.add("dotnet")
    return errors


def _scan_security_and_hygiene(
    path: pathlib.Path, raw_bytes: bytes, text: str, *, strict_security: bool = False
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (errors, warnings) for security, Trojan Source, entropy secrets, BOM/CRLF shebangs, and conflict markers."""
    errors: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    pstr = str(path)
    lines = text.splitlines()

    # 1. Trojan Source bidi controls
    for m in BIDI_CONTROL_RX.finditer(text):
        line_no = text.count("\n", 0, m.start()) + 1
        line_text = lines[line_no - 1] if line_no <= len(lines) else ""
        if "gate:ignore" in line_text:
            continue
        errors.append(
            {
                "file": pstr,
                "category": "security",
                "gate": "trojan_source_bidi",
                "message": f"Line {line_no}: disallowed bidirectional Unicode control U+{ord(m.group(0)):04X}",
            }
        )

    # 2. High-confidence secret literals & high-entropy secret assignments
    for line_no, line in enumerate(lines, 1):
        if "gate:ignore" in line:
            continue
        for rule_name, rx in SECRET_PATTERNS:
            if rx.search(line):
                errors.append(
                    {
                        "file": pstr,
                        "category": "security",
                        "gate": rule_name,
                        "message": f"Line {line_no}: high-confidence secret pattern '{rule_name}' detected",
                    }
                )
        em = ENTROPY_ASSIGN_RX.search(line)
        if em:
            val = em.group(1)
            if not any(ph in val.lower() for ph in ("example", "placeholder", "dummy", "changeme", "your_")):
                ent = _shannon_entropy(val)
                if ent >= 4.0:
                    bucket = errors if strict_security else warnings
                    bucket.append(
                        {
                            "file": pstr,
                            "category": "security",
                            "gate": "high_entropy_secret",
                            "message": f"Line {line_no}: suspicious high-entropy credential literal (H={ent:.2f} bits/char)",
                        }
                    )

    # 3. Git merge conflict markers
    for m in CONFLICT_MARKER_RX.finditer(text):
        line_no = text.count("\n", 0, m.start()) + 1
        line_text = lines[line_no - 1] if line_no <= len(lines) else ""
        if "gate:ignore" in line_text:
            continue
        errors.append(
            {
                "file": pstr,
                "category": "structural",
                "gate": "merge_conflict_marker",
                "message": f"Line {line_no}: unresolved git merge conflict marker '{line_text.strip()[:20]}'",
            }
        )

    # 4. UTF-8 BOM & CRLF shebang checks
    has_bom = raw_bytes.startswith(b"\xef\xbb\xbf")
    if has_bom and path.suffix.lower() in {".json", ".sh", ".bash", ".py"}:
        errors.append(
            {
                "file": pstr,
                "category": "structural",
                "gate": "utf8_bom",
                "message": "UTF-8 BOM detected (breaks strict JSON parsers and Unix shebang execution)",
            }
        )
    if raw_bytes.startswith(b"#!"):
        first_nl = raw_bytes.find(b"\n")
        if first_nl > 0 and raw_bytes[first_nl - 1 : first_nl] == b"\r":
            errors.append(
                {
                    "file": pstr,
                    "category": "structural",
                    "gate": "crlf_shebang",
                    "message": "CRLF (\\r\\n) line ending on shebang line breaks Linux/container execution",
                }
            )

    return errors, warnings


def check_file(
    path: pathlib.Path,
    *,
    timeout: int = 15,
    enable_security: bool = True,
    strict_security: bool = False,
    enable_external: bool = False,
    skipped_tools: set[str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Check a single file and return (errors, warnings)."""
    if skipped_tools is None:
        skipped_tools = set()
    errors: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    pstr = str(path)
    suffix = path.suffix.lower()
    name = path.name
    is_dockerfile = name == "Dockerfile" or name.startswith("Dockerfile.") or suffix == ".dockerfile"

    if suffix not in TEXT_SUFFIXES and not is_dockerfile:
        return errors, warnings

    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        errors.append({"file": pstr, "category": "env", "gate": "read_file", "message": str(exc)})
        return errors, warnings

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        errors.append(
            {
                "file": pstr,
                "category": "syntax",
                "gate": "utf8_decode",
                "message": f"Invalid UTF-8 encoding: {exc}",
            }
        )
        return errors, warnings

    if enable_security:
        sec_err, sec_warn = _scan_security_and_hygiene(path, raw_bytes, text, strict_security=strict_security)
        errors.extend(sec_err)
        warnings.extend(sec_warn)

    node_bin = _which_cached("node") if suffix in {".js", ".mjs", ".cjs", ".html", ".htm"} else None

    # --- Python (in-memory AST + compile: zero __pycache__ pollution!) ---
    if suffix in {".py", ".pyw"}:
        src_clean = text.lstrip("\ufeff")
        try:
            tree = ast.parse(src_clean, filename=pstr)
            compile(tree, pstr, "exec")
        except (SyntaxError, ValueError) as exc:
            errors.append(
                {
                    "file": pstr,
                    "category": "syntax",
                    "gate": "python_compile",
                    "message": f"{type(exc).__name__}: {exc}",
                }
            )
        else:
            if enable_security:
                ast_err, ast_warn = _scan_python_ast_sinks(pstr, tree, src_clean.splitlines(), strict_security)
                errors.extend(ast_err)
                warnings.extend(ast_warn)
        if enable_external:
            ruff_bin = _which_cached("ruff")
            if ruff_bin:
                rc, out, err = _run_tool([ruff_bin, "check", "--quiet", pstr], timeout)
                if rc == 124:
                    errors.append({"file": pstr, "category": "timeout", "gate": "ruff", "message": err})
                elif rc != 0:
                    errors.append(
                        {"file": pstr, "category": "structural", "gate": "ruff", "message": out or err}
                    )
            else:
                skipped_tools.add("ruff")

    # --- JavaScript ---
    elif suffix in {".js", ".mjs", ".cjs"}:
        if node_bin:
            rc, _, err = _run_tool([node_bin, "--check", pstr], timeout)
            if rc == 124:
                errors.append({"file": pstr, "category": "timeout", "gate": "node --check", "message": err})
            elif rc != 0:
                errors.append({"file": pstr, "category": "syntax", "gate": "node --check", "message": err})
        else:
            skipped_tools.add("node")
            bal = _check_balanced_delimiters(text)
            if bal:
                errors.append({"file": pstr, "category": "syntax", "gate": "js_balance", "message": bal})

    # --- HTML (duplicate IDs + inline <script> node --check + inline JSON + <style> balance) ---
    elif suffix in {".html", ".htm"}:
        inspector = _HTMLInspector()
        try:
            inspector.feed(text)
            inspector.close()
        except Exception as exc:
            errors.append({"file": pstr, "category": "syntax", "gate": "html_parse", "message": str(exc)})
        else:
            for dom_id, lines in inspector.ids.items():
                if len(lines) > 1:
                    errors.append(
                        {
                            "file": pstr,
                            "category": "structural",
                            "gate": "html_duplicate_id",
                            "message": f"Duplicate DOM id='{dom_id}' on lines {lines}",
                        }
                    )
            for idx, sc in enumerate(inspector.scripts, 1):
                stype = sc["type"]
                body = sc["content"].strip()
                if not body:
                    continue
                if stype in {"application/json", "importmap", "application/ld+json"}:
                    try:
                        json.loads(body)
                    except json.JSONDecodeError as exc:
                        errors.append(
                            {
                                "file": pstr,
                                "category": "syntax",
                                "gate": f"html_inline_json#{idx}",
                                "message": f"<script type='{stype}'> at line {sc['line']}: {exc}",
                            }
                        )
                elif stype in {"", "text/javascript", "application/javascript", "module"}:
                    is_mod = stype == "module" or bool(
                        re.search(r"^\s*(?:import|export)\s", body, re.MULTILINE)
                    )
                    label = f"{pstr}#inline-script-{idx}(line:{sc['line']})"
                    errors.extend(
                        _check_node_script(
                            body,
                            is_module=is_mod,
                            label=label,
                            timeout=timeout,
                            node_bin=node_bin,
                            skipped_tools=skipped_tools,
                        )
                    )
            for idx, st in enumerate(inspector.styles, 1):
                bal = _check_balanced_delimiters(st["content"])
                if bal:
                    errors.append(
                        {
                            "file": pstr,
                            "category": "syntax",
                            "gate": f"html_inline_css#{idx}",
                            "message": f"<style> at line {st['line']}: {bal}",
                        }
                    )

    # --- JSON ---
    elif suffix == ".json":
        try:
            json.loads(text.lstrip("\ufeff"))
        except json.JSONDecodeError as exc:
            errors.append({"file": pstr, "category": "syntax", "gate": "json_parse", "message": str(exc)})

    # --- TOML ---
    elif suffix == ".toml":
        if tomllib is not None:
            try:
                tomllib.loads(text)
            except Exception as exc:
                errors.append({"file": pstr, "category": "syntax", "gate": "toml_parse", "message": str(exc)})
        else:
            skipped_tools.add("tomllib(py>=3.11)")

    # --- XML / SVG / MSBuild project files ---
    elif suffix in {".xml", ".svg", ".csproj", ".fsproj", ".vbproj", ".props", ".targets"}:
        try:
            ET.fromstring(text.lstrip("\ufeff"))
        except ET.ParseError as exc:
            errors.append({"file": pstr, "category": "syntax", "gate": "xml_parse", "message": str(exc)})

    # --- YAML ---
    elif suffix in {".yml", ".yaml"}:
        if yaml is not None:
            try:
                list(yaml.safe_load_all(text))
            except Exception as exc:
                errors.append({"file": pstr, "category": "syntax", "gate": "yaml_parse", "message": str(exc)})
        else:
            skipped_tools.add("PyYAML")
            for lno, ln in enumerate(text.splitlines(), 1):
                if "\t" in ln and not ln.lstrip().startswith("#"):
                    errors.append(
                        {
                            "file": pstr,
                            "category": "syntax",
                            "gate": "yaml_tabs",
                            "message": f"Line {lno}: tab character found in YAML indentation",
                        }
                    )
                    break

    # --- CSS ---
    elif suffix == ".css":
        bal = _check_balanced_delimiters(text)
        if bal:
            errors.append({"file": pstr, "category": "syntax", "gate": "css_balance", "message": bal})

    # --- TypeScript / Go / Rust / C / C++ / C# / Java / Kotlin ---
    elif suffix in {".ts", ".tsx", ".mts", ".cts", ".go", ".rs", ".c", ".h", ".cpp", ".hpp", ".cc", ".cs", ".java", ".kt"}:
        bal = _check_balanced_delimiters(text, lang="rust" if suffix == ".rs" else "")
        if bal:
            errors.append({"file": pstr, "category": "syntax", "gate": "delimiter_balance", "message": bal})
        if enable_external:
            if suffix == ".go":
                gofmt = _which_cached("gofmt")
                if gofmt:
                    rc, _, err = _run_tool([gofmt, "-e", pstr], timeout)
                    if rc != 0:
                        errors.append({"file": pstr, "category": "syntax", "gate": "gofmt", "message": err})
                else:
                    skipped_tools.add("gofmt")
            elif suffix in {".c", ".cpp", ".cc"}:
                cc = _which_cached("clang") or _which_cached("gcc")
                if cc:
                    rc, _, err = _run_tool([cc, "-fsyntax-only", pstr], timeout)
                    if rc != 0:
                        errors.append({"file": pstr, "category": "syntax", "gate": cc, "message": err})
                else:
                    skipped_tools.add("clang/gcc")

    # --- SQL ---
    elif suffix == ".sql":
        # Strip -- line comments before delimiter check
        cleaned = re.sub(r"--[^\n]*", "", text)
        bal = _check_balanced_delimiters(cleaned)
        if bal:
            errors.append({"file": pstr, "category": "syntax", "gate": "sql_balance", "message": bal})

    # --- Shell scripts ---
    elif suffix in {".sh", ".bash"}:
        sh_bin = _which_cached("bash") or _which_cached("sh")
        if sh_bin:
            rc, _, err = _run_tool([sh_bin, "-n", pstr], timeout)
            if rc == 124:
                errors.append({"file": pstr, "category": "timeout", "gate": "sh -n", "message": err})
            elif rc != 0:
                errors.append({"file": pstr, "category": "syntax", "gate": "sh -n", "message": err})
        else:
            skipped_tools.add("bash/sh")

    # --- PowerShell scripts ---
    elif suffix in {".ps1", ".psm1"}:
        ps_bin = _which_cached("pwsh") or _which_cached("powershell")
        if ps_bin:
            ps_cmd = (
                "$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile("
                f"'{pstr.replace(chr(39), chr(39)*2)}', [ref]$null, [ref]$e); "
                "if ($e.Count -gt 0) { $e | ForEach-Object { [Console]::Error.WriteLine($_.ToString()) }; exit 1 }"
            )
            rc, _, err = _run_tool([ps_bin, "-NoProfile", "-Command", ps_cmd], timeout)
            if rc == 124:
                errors.append({"file": pstr, "category": "timeout", "gate": "ps_parse", "message": err})
            elif rc != 0:
                errors.append({"file": pstr, "category": "syntax", "gate": "ps_parse", "message": err})
        else:
            skipped_tools.add("powershell/pwsh")

    # --- Dockerfile ---
    elif is_dockerfile:
        non_comment = [
            ln.strip()
            for ln in text.splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        if not non_comment or not any(ln.upper().startswith("FROM ") for ln in non_comment):
            errors.append(
                {
                    "file": pstr,
                    "category": "structural",
                    "gate": "dockerfile_from",
                    "message": "Dockerfile is missing a valid FROM instruction",
                }
            )
        if enable_external:
            hadolint = _which_cached("hadolint")
            if hadolint:
                rc, out, err = _run_tool([hadolint, "--failure-threshold", "warning", pstr], timeout)
                if rc != 0:
                    errors.append(
                        {"file": pstr, "category": "structural", "gate": "hadolint", "message": out or err}
                    )
            else:
                skipped_tools.add("hadolint")

    return errors, warnings


def _compute_exit_code(errors: list[dict[str, Any]]) -> int:
    if not errors:
        return 0
    cats = {e["category"] for e in errors}
    if "security" in cats:
        return 3
    if "syntax" in cats:
        return 1
    if "structural" in cats:
        return 2
    if "timeout" in cats or "env" in cats:
        return 5
    return 1


def _iter_files(targets: list[pathlib.Path], exclude_dirs: set[str]) -> tuple[list[pathlib.Path], list[str]]:
    files: list[pathlib.Path] = []
    missing: list[str] = []
    for target in targets:
        if not target.exists():
            missing.append(str(target))
            continue
        if target.is_file():
            files.append(target)
        elif target.is_dir():
            for root, dirs, filenames in os.walk(target):
                dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
                for fn in sorted(filenames):
                    files.append(pathlib.Path(root) / fn)
    return files, missing


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=(
            "Multi-stack deterministic static, syntax, inline-HTML, and security gate runner. "
            "Exit codes: 0=pass, 1=syntax, 2=structural, 3=security, 4=bad-args/missing, 5=timeout/env."
        )
    )
    p.add_argument("targets", nargs="+", help="Files or directories to verify.")
    p.add_argument("--json", action="store_true", help="Emit machine-readable JSON report to stdout.")
    p.add_argument("--no-security", action="store_true", help="Disable secret/Trojan-Source/AST-sink/conflict checks.")
    p.add_argument(
        "--strict-security",
        action="store_true",
        help="Promote Python AST dangerous sinks (eval/exec/shell=True/pickle/unsafe yaml) and high-entropy secret warnings to exit-3 errors.",
    )
    p.add_argument(
        "--external",
        action="store_true",
        help="Also invoke auto-detected external per-file linters/compilers (ruff, gofmt, clang/gcc, hadolint).",
    )
    p.add_argument(
        "--project-check",
        action="store_true",
        help="Auto-detect project manifests (tsconfig.json, Cargo.toml, go.mod, *.csproj) and run native build/type checks.",
    )
    p.add_argument("--timeout", type=int, default=15, help="Per-tool subprocess timeout in seconds (default: 15).")
    p.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Additional directory name(s) to exclude (may be repeated).",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    targets = [pathlib.Path(t) for t in args.targets]
    exclude_dirs = set(DEFAULT_EXCLUDE_DIRS) | set(args.exclude)
    files, missing = _iter_files(targets, exclude_dirs)

    if missing:
        payload = {
            "status": "ERROR",
            "exit_code": 4,
            "missing_targets": missing,
            "checked_files": 0,
            "errors": [{"file": m, "category": "env", "gate": "target_exists", "message": "Path not found"} for m in missing],
            "warnings": [],
            "skipped_tools": [],
        }
        if args.json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            for m in missing:
                print(f"[FAIL] Target not found: {m}", file=sys.stderr)
        return 4

    all_errors: list[dict[str, Any]] = []
    all_warnings: list[dict[str, Any]] = []
    skipped_tools: set[str] = set()
    checked = 0

    for fp in files:
        suffix = fp.suffix.lower()
        name = fp.name
        is_df = name == "Dockerfile" or name.startswith("Dockerfile.") or suffix == ".dockerfile"
        if suffix not in TEXT_SUFFIXES and not is_df:
            continue
        checked += 1
        errs, warns = check_file(
            fp,
            timeout=args.timeout,
            enable_security=not args.no_security,
            strict_security=args.strict_security,
            enable_external=args.external,
            skipped_tools=skipped_tools,
        )
        all_errors.extend(errs)
        all_warnings.extend(warns)

    if args.project_check:
        all_errors.extend(_run_project_checks(targets, max(args.timeout, 30), skipped_tools))

    exit_code = _compute_exit_code(all_errors)
    payload = {
        "status": "PASS" if exit_code == 0 else "FAIL",
        "exit_code": exit_code,
        "checked_files": checked,
        "error_count": len(all_errors),
        "warning_count": len(all_warnings),
        "skipped_tools": sorted(skipped_tools),
        "errors": all_errors,
        "warnings": all_warnings,
    }

    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        for w in all_warnings:
            print(f"[WARN][{w['gate']}] {w['file']}: {w['message']}", file=sys.stderr)
        for e in all_errors:
            print(f"[FAIL][{e['category']}:{e['gate']}] {e['file']}: {e['message']}", file=sys.stderr)
        if exit_code == 0:
            skip_note = f" (skipped optional tools: {', '.join(sorted(skipped_tools))})" if skipped_tools else ""
            print(f"[PASS] Checked {checked} file(s) across {len(targets)} target(s) with 0 errors.{skip_note}")
        else:
            print(
                f"[FAIL] {len(all_errors)} error(s) across {checked} checked file(s) (exit={exit_code}).",
                file=sys.stderr,
            )

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
