"""Assemble sdk/<v>/context.md: the Python documentation of the commit + the generated API reference.

Usage: python3 make_context.py <before|after|after-2|after-3|after-4|after-5>

Same template and order for both versions:
  1. docs/sdk/python.md of the commit, verbatim (only its YAML front matter is removed);
  2. the Python quick start of the crate doc-comment (crates/passbolt-ffi/src/lib.rs), verbatim;
  3. sdk/<v>/api.md, written by introspect.py from the installed module.
Nothing else: no mention of the version, of the other version or of the benchmark.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent


def strip_front_matter(text: str) -> str:
    return re.sub(r"\A---\n.*?\n---\n+", "", text, flags=re.S)


def quick_start(lib_rs: str) -> str:
    lines = [line[4:] if line.startswith("//! ") else line[3:] for line in lib_rs.splitlines() if line.startswith("//!")]
    text = "\n".join(lines)
    match = re.search(r"## Quick start \(Python\)\n(```python\n.*?\n```)", text, flags=re.S)
    if not match:
        raise SystemExit("no Python quick start in lib.rs")
    return match.group(1)


def main() -> None:
    version = sys.argv[1]
    root = HERE / version
    guide = strip_front_matter((root / "src/docs/sdk/python.md").read_text()).strip()
    start = quick_start((root / "src/crates/passbolt-ffi/src/lib.rs").read_text())
    api = (root / "api.md").read_text().strip()
    parts = [
        "# Passbolt SDK for Python: documentation",
        "",
        "Three parts: the Python guide of the SDK documentation, the Python quick start of the "
        "crate documentation, and the API reference of the installed module.",
        "",
        "## Part 1: Python guide (docs/sdk/python.md)",
        "",
        guide,
        "",
        "## Part 2: Quick start (Python) of the crate documentation",
        "",
        start,
        "",
        "## Part 3: API reference",
        "",
        api,
        "",
    ]
    (root / "context.md").write_text("\n".join(parts))


if __name__ == "__main__":
    main()
