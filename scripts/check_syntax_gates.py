#!/usr/bin/env python3
"""Backward-compatible wrapper around run_static_gates.py for sandbox-build-verify-loop."""
from __future__ import annotations

import pathlib
import sys

_HERE = pathlib.Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import run_static_gates as _gates  # noqa: E402


def check_file(path: pathlib.Path) -> list[str]:
    """Check a single file and return a list of formatted error strings."""
    errors, _ = _gates.check_file(path)
    return [f"{e['file']} [{e['gate']}]: {e['message']}" for e in errors]


def main(argv: list[str] | None = None) -> int:
    return _gates.main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
