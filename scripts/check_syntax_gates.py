#!/usr/bin/env python3
"""Fast deterministic static & syntax gate helper for sandbox-build-verify-loop."""
import pathlib
import py_compile
import subprocess
import sys


def check_file(path: pathlib.Path) -> list[str]:
    errors: list[str] = []
    if path.suffix == ".py":
        try:
            py_compile.compile(str(path), doraise=True)
        except py_compile.PyCompileError as exc:
            errors.append(f"{path}: {exc}")
    elif path.suffix in {".js", ".mjs", ".cjs"}:
        res = subprocess.run(["node", "--check", str(path)], capture_output=True, text=True)
        if res.returncode != 0:
            errors.append(f"{path}: {res.stderr.strip()}")
    return errors


def main() -> int:
    targets = [pathlib.Path(p) for p in sys.argv[1:]]
    all_errors: list[str] = []
    for target in targets:
        if target.is_dir():
            for child in target.rglob("*"):
                if child.is_file():
                    all_errors.extend(check_file(child))
        elif target.is_file():
            all_errors.extend(check_file(target))
    if all_errors:
        for err in all_errors:
            print(f"[FAIL] {err}", file=sys.stderr)
        return 1
    print(f"[PASS] Checked {len(targets)} target(s) with 0 syntax errors.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
