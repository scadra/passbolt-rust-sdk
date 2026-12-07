"""Run every reference solution against the live server, in both SDK versions, and grade it.

    python3 tasks/run_references.py [--sdk before after] [--tasks id ...] [--out file.jsonl]

For each run: infra/reset.sh, check.setup, the reference in sdk/<v>/venv, check.check.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import check  # noqa: E402


LOCK_PATH = os.path.join(check.ROOT, ".server.lock")


def run_one(version: str, task_id: str) -> dict:
    """Reset, setup, run and grade under an exclusive lock on the shared server
    (<root>/.server.lock, flock): a reset by another process mid-run breaks the run."""
    with open(LOCK_PATH, "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return _run_one(version, task_id)


def _run_one(version: str, task_id: str) -> dict:
    reset = subprocess.run([os.path.join(check.ROOT, "infra", "reset.sh")],
                           capture_output=True, text=True)
    if reset.returncode != 0:
        return {"sdk": version, "task": task_id, "pass": False, "grader_error": True,
                "reason": f"reset failed: {reset.stderr.strip()[-400:]}"}
    check.setup(task_id)
    python = os.path.join(check.ROOT, "sdk", version, "venv", "bin", "python")
    script = os.path.join(check.HERE, "reference", f"{task_id}.py")
    start = time.monotonic()
    result = subprocess.run([python, "-I", script], capture_output=True, text=True, timeout=300,
                            env=os.environ | check.task_env(task_id))
    seconds = round(time.monotonic() - start, 2)
    verdict = check.check(task_id, None, result.stdout, result.returncode)
    return {"sdk": version, "task": task_id, "exit_code": result.returncode, "seconds": seconds,
            "stdout": result.stdout[-400:], "stderr": result.stderr[-600:], **verdict}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sdk", nargs="+", default=["before", "after"])
    parser.add_argument("--tasks", nargs="+", default=[t["id"] for t in check.load_tasks()])
    parser.add_argument("--out")
    args = parser.parse_args()
    rows = []
    for version in args.sdk:
        for task_id in args.tasks:
            row = run_one(version, task_id)
            rows.append(row)
            flag = "PASS" if row["pass"] else "FAIL"
            print(f"{version:6} {task_id:20} {flag} {row['reason']}", flush=True)
    if args.out:
        with open(args.out, "w") as handle:
            for row in rows:
                handle.write(json.dumps(row) + "\n")
    sys.exit(0 if all(r["pass"] for r in rows) else 1)


if __name__ == "__main__":
    main()
