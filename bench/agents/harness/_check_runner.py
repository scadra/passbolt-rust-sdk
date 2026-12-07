"""Bridge to tasks/check.py, run in a separate interpreter so a crash never kills the harness.

Usage: <python> _check_runner.py <tasks_dir> <mode>   (stdin: JSON payload, stdout: one JSON line)
  mode "check": {"task_id","env","stdout","exit_code"} -> {"pass","reason","grader_error"}
  mode "env":   {"task_id","env"} -> {"env": {...}} or {"env": null} if check.py has no task_env
  mode "setup": {"task_id","env"} -> {"ok": true} (no-op if check.py has no setup)
"""

import json
import sys


def main() -> int:
    """Dispatch one call to check.py and print the result as one JSON line.

    @returns Process exit code.
    """
    sys.path.insert(0, sys.argv[1])
    import check as module

    mode = sys.argv[2]
    payload = json.load(sys.stdin)
    if mode == "check":
        result = module.check(payload["task_id"], payload["env"], payload["stdout"], payload["exit_code"])
        out = {"pass": bool(result["pass"]), "reason": str(result.get("reason", "")),
               "grader_error": bool(result.get("grader_error", False))}
    elif mode == "env":
        task_env = getattr(module, "task_env", None)
        out = {"env": task_env(payload["task_id"], payload["env"]) if task_env else None}
    elif mode == "setup":
        setup = getattr(module, "setup", None)
        if setup:
            setup(payload["task_id"], payload["env"])
        out = {"ok": True}
    else:
        raise SystemExit(f"unknown mode {mode}")
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
