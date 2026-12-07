"""Error classification for sdk-agent-bench attempts.

The rules are deterministic and work only on what the harness recorded for one
attempt (extraction status, timeout flag, exit code, stderr, checker verdict).
They are applied in this order, the first match wins:

1. ``format``        no Python code block could be extracted from the reply.
2. ``timeout``       the script was killed after the execution timeout.
2b. ``infra``        the server answered a 5xx at login ("Login initiation failed (500):
                     An Internal Error Has Occurred"): flaky test server, not the model.
                     run.py replays the same code (up to 3 times) before keeping this class.
3. a Python traceback is present in stderr: its final exception line
   (``ExcType: message``, last traceback of the stream) decides:
   - ``import``      ImportError / ModuleNotFoundError
   - ``attribute``   AttributeError (method, class or field that does not exist)
   - ``name``        NameError / UnboundLocalError
   - ``signature``   TypeError whose message is about arguments (missing/unexpected
                     argument, wrong arity, wrong argument type, not callable...)
   - ``sdk_error``   unhandled exception raised by the SDK: the qualified type name
                     contains "passbolt" (``passbolt_ffi.passbolt_ffi.PassboltFfiError.Auth``
                     before, ``passbolt.PassboltError...`` after, uniffi ``InternalError``)
   - ``other_exception`` any other traceback (ValueError, KeyError, other TypeError...)
4. ``exit_nonzero``  non-zero exit without traceback (script caught the error itself).
5. ``wrong_output``  exit code 0 but the checker rejected the server state / output.
6. ``none``          the checker passed.

Fine classes are folded into the five coarse groups of SPEC.md by ``COARSE``.

CLI: ``python classify.py results/*.jsonl[.gz] [--overrides overrides.csv] [--per-attempt]``
prints the count table (model x sdk x class). Raw result files are never modified;
human review goes in an overrides CSV with columns
``model,sdk,task,rep,attempt,error_class`` (attempt = 1-based, or ``final``).
"""

from __future__ import annotations

import argparse
import csv
import gzip
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Iterable

FINE_CLASSES = [
    "signature",
    "attribute",
    "import",
    "name",
    "sdk_error",
    "wrong_output",
    "timeout",
    "format",
    "other_exception",
    "exit_nonzero",
    "infra",
]

COARSE = {
    "signature": "signature/arguments",
    "attribute": "import/nom inexistant",
    "import": "import/nom inexistant",
    "name": "import/nom inexistant",
    "sdk_error": "erreur incomprise",
    "wrong_output": "mauvais résultat",
    "timeout": "autre",
    "format": "autre",
    "other_exception": "autre",
    "exit_nonzero": "autre",
    "infra": "infra (serveur, pas le modèle)",
}

_ARGUMENT_TYPEERROR = re.compile(
    r"(positional argument|keyword argument|required argument|missing \d+ required"
    r"|takes (no|\d+|from \d+ to \d+) (positional )?arguments?|got multiple values"
    r"|unexpected keyword|argument '?\w*'?\s*(must be|:)|expected .* got"
    r"|object is not callable|is not a valid|cannot be converted|not an? (str|int|bytes|list|dict|bool)"
    r"|arguments? (must|should)|invalid argument|__init__\(\))",
    re.IGNORECASE,
)

_EXC_LINE = re.compile(r"^(?P<type>[A-Za-z_][\w.]*)(?::\s?(?P<msg>.*))?$")


def final_exception(stderr: str | None) -> tuple[str, str] | None:
    """Return (exception type, message) of the last traceback in stderr, or None.

    @param stderr Captured standard error of the script.
    @returns The fully qualified exception type and its message, or None when
             stderr holds no Python traceback.
    """
    if not stderr or "Traceback (most recent call last):" not in stderr:
        return None
    tail = stderr[stderr.rfind("Traceback (most recent call last):"):]
    lines = tail.splitlines()[1:]
    candidate = None
    for line in lines:
        if not line.strip() or line.startswith((" ", "\t")):
            continue
        if line.startswith(("During handling", "The above exception")):
            continue
        match = _EXC_LINE.match(line.rstrip())
        if match:
            candidate = (match.group("type"), match.group("msg") or "")
    return candidate


def root_exception(stderr: str | None) -> tuple[str, str] | None:
    """Return (exception type, message) of the original exception of a chain.

    Python prints a chained traceback oldest first, so the first exception line
    of the stderr is the cause; a NameError raised in an except or finally block
    must not hide it.

    @param stderr Captured standard error of the script.
    @returns The fully qualified exception type and its message, or None when
             stderr holds no Python traceback.
    """
    if not stderr or "Traceback (most recent call last):" not in stderr:
        return None
    tail = stderr[stderr.find("Traceback (most recent call last):"):]
    for line in tail.splitlines()[1:]:
        if not line.strip() or line.startswith((" ", "\t")):
            continue
        if line.startswith(("During handling", "The above exception", "Traceback")):
            continue
        match = _EXC_LINE.match(line.rstrip())
        if match:
            return (match.group("type"), match.group("msg") or "")
    return None


_SWALLOWED = (
    (re.compile(r"unexpected keyword argument|positional argument|missing \d+ required|takes \d+ positional"), "signature"),
    (re.compile(r"has no attribute|object is not subscriptable"), "attribute"),
    (re.compile(r"No module named|cannot import name"), "import"),
    (re.compile(r"PassboltFfiError|PassboltError|\breason="), "sdk_error"),
)


def classify_swallowed(stderr: str | None) -> str | None:
    """Classify an exception the script caught and printed itself, without a traceback.

    @param stderr Captured standard error of the script.
    @returns A fine class when stderr carries a recognisable error text, else None.
    """
    for pattern, error_class in _SWALLOWED:
        if stderr and pattern.search(stderr):
            return error_class
    return None


def classify_exception(exc_type: str, message: str) -> str:
    """Map an exception type and message to a fine error class.

    @param exc_type Exception type as printed in the traceback (may be qualified).
    @param message Exception message.
    @returns One of the fine classes.
    """
    short = exc_type.rsplit(".", 1)[-1]
    if "passbolt" in exc_type.lower():
        return "sdk_error"
    if short in ("ImportError", "ModuleNotFoundError"):
        return "import"
    if short == "AttributeError":
        return "attribute"
    if short in ("NameError", "UnboundLocalError"):
        return "name"
    if short == "TypeError":
        return "signature" if _ARGUMENT_TYPEERROR.search(message) else "other_exception"
    return "other_exception"


_INFRA = re.compile(r"login[^\n]{0,80}?(\(5\d\d\)|\bstatus[ =:]*5\d\d\b)|\bstatus[ =:]*5\d\d\b[^\n]{0,120}login",
                    re.IGNORECASE)


def is_infra_failure(stderr: str | None, stdout: str | None = None) -> bool:
    """Detect a server-side 5xx at login (flaky test server), which is not the model's fault.

    @param stderr Script standard error.
    @param stdout Script standard output (a script may print the error itself).
    @returns True when the output shows a server 5xx during login.
    """
    text = f"{stderr or ''}\n{stdout or ''}"
    return bool(_INFRA.search(text))


def classify_attempt(attempt: dict) -> str:
    """Classify one recorded attempt.

    @param attempt Attempt record as written by run.py (keys: code, timed_out,
                   exit_code, stderr, check).
    @returns The fine error class, or "none" when the attempt passed.
    """
    if attempt.get("code") is None:
        return "format"
    check = attempt.get("check") or {}
    if check.get("pass"):
        return "none"
    if attempt.get("timed_out"):
        return "timeout"
    if is_infra_failure(attempt.get("stderr"), attempt.get("stdout")):
        return "infra"
    exc = root_exception(attempt.get("stderr"))
    if exc is not None:
        return classify_exception(*exc)
    swallowed = classify_swallowed(attempt.get("stderr"))
    if swallowed is not None:
        return swallowed
    if attempt.get("exit_code", 0) != 0:
        return "exit_nonzero"
    return "wrong_output"


def load_runs(paths: Iterable[Path]) -> list[dict]:
    """Read JSONL result files, plain or gzip-compressed (``.jsonl.gz``).

    @param paths Result files.
    @returns All run records, in file order.
    """
    runs = []
    for path in paths:
        opener = gzip.open if str(path).endswith(".gz") else open
        with opener(path, "rt", encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    runs.append(json.loads(line))
    return runs


def load_overrides(path: Path | None) -> dict[tuple, str]:
    """Read human review overrides.

    @param path CSV with columns model,sdk,task,rep,attempt,error_class.
    @returns Mapping (model, sdk, task, rep, attempt) -> class.
    """
    if path is None:
        return {}
    out = {}
    with open(path, encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            key = (row["model"], row["sdk"], row["task"], int(row["rep"]), row["attempt"])
            out[key] = row["error_class"]
    return out


def reclassify(run: dict, overrides: dict[tuple, str] | None = None) -> dict:
    """Recompute attempt and run level classes with the current rules and overrides.

    @param run One run record.
    @param overrides Human review overrides.
    @returns A shallow copy with error_class / first_error_class / attempt classes refreshed.
    """
    overrides = overrides or {}
    run = dict(run)
    base = (run["model"], run["sdk"], run["task"], int(run["rep"]))
    classes = []
    for index, attempt in enumerate(run.get("attempts_detail", []), start=1):
        cls = overrides.get(base + (str(index),), classify_attempt(attempt))
        classes.append(cls)
    run["attempt_classes"] = classes
    run["first_error_class"] = classes[0] if classes and classes[0] != "none" else None
    final = None if run.get("success") else (classes[-1] if classes else None)
    run["error_class"] = overrides.get(base + ("final",), final)
    return run


def count_table(runs: list[dict], per_attempt: bool = False) -> tuple[list[str], dict]:
    """Count error classes per (model, sdk).

    @param runs Reclassified runs.
    @param per_attempt Count every failed attempt instead of the final class of failed runs.
    @returns (sorted classes, {(model, sdk): Counter}).
    """
    table: dict[tuple, Counter] = defaultdict(Counter)
    for run in runs:
        key = (run["model"], run["sdk"])
        if per_attempt:
            for cls in run["attempt_classes"]:
                if cls != "none":
                    table[key][cls] += 1
        elif run.get("error_class"):
            table[key][run["error_class"]] += 1
        table[key]["_runs"] += 1
    seen = {cls for counter in table.values() for cls in counter if cls != "_runs"}
    classes = [c for c in FINE_CLASSES if c in seen] + sorted(seen - set(FINE_CLASSES))
    return classes, table


def render_markdown(classes: list[str], table: dict) -> str:
    """Render the count table as Markdown.

    @param classes Column order.
    @param table Output of count_table.
    @returns Markdown table.
    """
    header = "| model | sdk | runs | " + " | ".join(classes) + " |"
    sep = "|" + "---|" * (3 + len(classes))
    rows = [header, sep]
    for (model, sdk), counter in sorted(table.items()):
        cells = [str(counter.get(c, 0)) for c in classes]
        rows.append(f"| {model} | {sdk} | {counter['_runs']} | " + " | ".join(cells) + " |")
    return "\n".join(rows)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point.

    @param argv Command line arguments.
    @returns Process exit code.
    """
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("results", nargs="+", type=Path)
    parser.add_argument("--overrides", type=Path)
    parser.add_argument("--per-attempt", action="store_true", help="count every failed attempt")
    parser.add_argument("--coarse", action="store_true", help="fold into the SPEC.md groups")
    parser.add_argument("--dump", metavar="CLASS", help="print the final exception lines of a class, for review")
    args = parser.parse_args(argv)

    overrides = load_overrides(args.overrides)
    runs = [reclassify(r, overrides) for r in load_runs(args.results)]
    if args.coarse:
        for run in runs:
            run["attempt_classes"] = [COARSE.get(c, c) if c != "none" else c for c in run["attempt_classes"]]
            run["error_class"] = COARSE.get(run["error_class"], run["error_class"]) if run["error_class"] else None
    if args.dump:
        for run in runs:
            for index, (cls, attempt) in enumerate(zip(run["attempt_classes"], run.get("attempts_detail", [])), 1):
                if cls == args.dump:
                    exc = final_exception(attempt.get("stderr"))
                    reason = (attempt.get("check") or {}).get("reason", "")
                    print(f"{run['model']}\t{run['sdk']}\t{run['task']}\trep={run['rep']}\tattempt={index}\t{exc or reason}")
        return 0
    classes, table = count_table(runs, args.per_attempt)
    print(render_markdown(classes, table))
    return 0


if __name__ == "__main__":
    sys.exit(main())
