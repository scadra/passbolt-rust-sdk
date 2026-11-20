"""Compile every module of the installed passbolt package with warnings turned into errors.

pip byte-compiles a wheel at install time and hides what the compiler warns about: a
generated docstring with an invalid escape then warns at the first import of each user
whose interpreter recompiles it, as a SyntaxWarning on stderr. This check compiles the
sources again, so such a warning fails the build instead.

Usage: python packaging/python/no_compile_warnings.py
"""

import pathlib
import sys
import warnings

import passbolt


def main() -> int:
    """Compile the package sources and report each warning.

    @returns 0 when every module compiles silently, 1 otherwise.
    """
    root = pathlib.Path(passbolt.__file__).parent
    problems = 0
    for source in sorted(root.rglob("*.py")):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            compile(source.read_text(encoding="utf-8"), str(source), "exec")
        for warning in caught:
            print(f"{source.relative_to(root.parent)}:{warning.lineno}: {warning.category.__name__}: "
                  f"{warning.message}", file=sys.stderr)
            problems += 1
    print(f"{problems} compile warning(s) in {root}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
