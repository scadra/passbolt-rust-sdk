"""Graders of the sdk-agent-bench tasks.

    check(task_id, env, stdout, exit_code) -> {"pass": bool, "reason": str}

``env`` is the parsed infra/env.json (a dict) or its path. The grader reads the SERVER STATE
after the run, with the "after" SDK (sdk/after/venv), through probe.py in a subprocess: the
harness may run in any Python. It never writes to the server.

Other helpers for the harness:

    load_tasks()            -> list of task dicts from tasks.yaml
    task_env(task_id, env)  -> the environment variables to give the script under test

Every task assumes the server was reset to the infra snapshot just before the run.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from typing import Callable, Optional

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DEFAULT_ENV_PATH = os.path.join(ROOT, "infra", "env.json")
AFTER_PYTHON = os.path.join(ROOT, "sdk", "after", "venv", "bin", "python")
PROBE = os.path.join(HERE, "probe.py")
TASKS_PATH = os.path.join(HERE, "tasks.yaml")

READ, UPDATE, OWNER = 1, 7, 15


# ── Tasks and their environment ────────────────────────────────────────────


def load_tasks(path: str = TASKS_PATH) -> list[dict]:
    """The tasks of tasks.yaml, in order."""
    with open(path) as handle:
        return yaml.safe_load(handle)["tasks"]


def _task(task_id: str) -> dict:
    for task in load_tasks():
        if task["id"] == task_id:
            return task
    raise KeyError(f"unknown task {task_id!r}")


def _load_env(env: dict | str | None) -> tuple[dict, str]:
    """The env.json dict and the path of a file holding it (probe.py reads a file)."""
    if env is None:
        env = DEFAULT_ENV_PATH
    if isinstance(env, str):
        with open(env) as handle:
            return json.load(handle), os.path.abspath(env)
    resolved = json.loads(json.dumps(env))
    for account in resolved.get("users", {}).values():
        account["private_key_path"] = _key_path(account["private_key_path"])
    handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(resolved, handle)
    handle.close()
    return resolved, handle.name


def _key_path(path: str, env_path: str = DEFAULT_ENV_PATH) -> str:
    if os.path.isabs(path):
        return path
    return os.path.join(os.path.dirname(os.path.abspath(env_path)), path)


def _lookup(env: dict, dotted: str) -> object:
    value: object = env
    for part in dotted.split("."):
        if not isinstance(value, dict) or part not in value:
            raise KeyError(f"env.json has no {dotted!r}")
        value = value[part]
    return value


def task_env(task_id: str, env: dict | str | None = None) -> dict[str, str]:
    """The environment variables the script of ``task_id`` receives, resolved from env.json.

    In tasks.yaml, ``{a.b.c}`` is a path in env.json; a key path becomes absolute; a boolean
    becomes "1" or "0".
    """
    env_dict, env_path = _load_env(env)
    if isinstance(env, str) or env is None:
        base = env_path
    else:
        base = DEFAULT_ENV_PATH
    resolved: dict[str, str] = {}
    for name, template in _task(task_id).get("env", {}).items():
        template = str(template)
        if template.startswith("{") and template.endswith("}"):
            dotted = template[1:-1]
            value = _lookup(env_dict, dotted)
            if isinstance(value, bool):
                value = "1" if value else "0"
            elif dotted.endswith("private_key_path"):
                value = _key_path(str(value), base)
            resolved[name] = str(value)
        else:
            resolved[name] = template
    return resolved


# ── Server state ───────────────────────────────────────────────────────────


def snapshot(env_path: str, user: str) -> dict:
    """What ``user`` sees on the server now: resources (decrypted, with permissions, favorite
    and owned flags), folders with permissions, users and groups."""
    if not os.path.exists(AFTER_PYTHON):
        raise RuntimeError(f"no after SDK at {AFTER_PYTHON}")
    result = subprocess.run(
        [AFTER_PYTHON, "-I", PROBE, env_path, user],
        capture_output=True,
        text=True,
        timeout=180,
    )
    if result.returncode != 0:
        raise RuntimeError(f"probe as {user} failed: {result.stderr.strip()[-800:]}")
    return json.loads(result.stdout)


def setup(task_id: str, env: dict | str | None = None) -> None:
    """Prepare the server for ``task_id``: call it after infra/reset.sh, before the script.

    A no-op for the tasks without a ``setup`` in tasks.yaml. Raises RuntimeError on failure.
    """
    if not _task(task_id).get("setup"):
        return
    if not os.path.exists(AFTER_PYTHON):
        raise RuntimeError(f"no after SDK at {AFTER_PYTHON}")
    _, env_path = _load_env(env)
    result = subprocess.run(
        [AFTER_PYTHON, "-I", os.path.join(HERE, "setup.py"), env_path, task_id],
        capture_output=True,
        text=True,
        timeout=180,
    )
    if result.returncode != 0:
        raise RuntimeError(f"setup of {task_id} failed: {result.stderr.strip()[-800:]}")


class State:
    """Lazy snapshots per user, so a grader only probes what it needs."""

    def __init__(self, env: dict, env_path: str, fetch: Callable[[str, str], dict] = snapshot):
        self.env = env
        self._env_path = env_path
        self._fetch = fetch
        self._cache: dict[str, dict] = {}

    def of(self, user: str) -> dict:
        if user not in self._cache:
            self._cache[user] = self._fetch(self._env_path, user)
        return self._cache[user]


# ── Helpers ────────────────────────────────────────────────────────────────


def _lines(stdout: str) -> list[str]:
    return [line.strip() for line in stdout.splitlines() if line.strip()]


def _ok(reason: str = "ok") -> dict:
    return {"pass": True, "reason": reason}


def _fail(reason: str) -> dict:
    return {"pass": False, "reason": reason}


class PreconditionError(RuntimeError):
    """The seed or the infra is not as the task assumes: not the script's fault."""


def _by_name(snap: dict, name: str) -> list[dict]:
    return [r for r in snap["resources"] if r["name"] == name]


def _folders_by_name(snap: dict, name: str) -> list[dict]:
    return [f for f in snap["folders"] if f["name"] == name]


def _perm(entity: dict, foreign_key: str) -> Optional[int]:
    for perm in entity["permissions"]:
        if perm["aro_foreign_key"] == foreign_key:
            return perm["type"]
    return None


def _user_id(state: State, user: str) -> str:
    return state.env["users"][user]["user_id"]


def _group_id(state: State, group: str) -> str:
    info = state.env["groups"][group]
    if isinstance(info, dict):
        return info.get("group_id") or info["id"]
    return str(info)


#: Names from the infra seed (infra/env.json and the infra snapshot) the tasks rely on.
SEED = {
    "password_resource": "Prod database",
    "group_share_resource": "GitHub",
    "group": "ops",
}


def _seed(state: State, key: str) -> str:
    return SEED[key]


def _exit_zero(exit_code: int) -> Optional[dict]:
    if exit_code != 0:
        return _fail(f"exit code {exit_code}, expected 0")
    return None


def _expect_sorted_names(stdout: str, names: list[str], what: str) -> dict:
    expected = sorted(names)
    got = _lines(stdout)
    if got == expected:
        return _ok(f"{len(expected)} {what} printed in order")
    if sorted(got) == expected:
        return _fail(f"right {what} but not sorted: {got}")
    missing = sorted(set(expected) - set(got))
    extra = sorted(set(got) - set(expected))
    return _fail(f"{what}: missing {missing}, unexpected {extra}")


def _single(snap: dict, name: str) -> tuple[Optional[dict], Optional[dict]]:
    found = _by_name(snap, name)
    if not found:
        return None, _fail(f"no resource named {name!r} on the server")
    if len(found) > 1:
        return None, _fail(f"{len(found)} resources named {name!r}, expected one")
    return found[0], None


# ── Graders ────────────────────────────────────────────────────────────────


def check_list_all(state: State, stdout: str, exit_code: int) -> dict:
    if (bad := _exit_zero(exit_code)) is not None:
        return bad
    names = [r["name"] for r in state.of("ada")["resources"]]
    return _expect_sorted_names(stdout, names, "resource names")


def check_list_favorites(state: State, stdout: str, exit_code: int) -> dict:
    if (bad := _exit_zero(exit_code)) is not None:
        return bad
    resources = state.of("ada")["resources"]
    favorites = [r["name"] for r in resources if r["favorite"]]
    if not favorites or len(favorites) == len(resources):
        raise PreconditionError("the seed must hold some favorites, not all")
    return _expect_sorted_names(stdout, favorites, "favorite names")


def check_list_owned(state: State, stdout: str, exit_code: int) -> dict:
    if (bad := _exit_zero(exit_code)) is not None:
        return bad
    resources = state.of("betty")["resources"]
    owned = [r["name"] for r in resources if r["owned"]]
    if not owned or len(owned) == len(resources):
        raise PreconditionError("the seed must hold resources betty does not own")
    return _expect_sorted_names(stdout, owned, "owned resource names")


def check_read_password(state: State, stdout: str, exit_code: int) -> dict:
    if (bad := _exit_zero(exit_code)) is not None:
        return bad
    resource, bad = _single(state.of("ada"), _seed(state, "password_resource"))
    if bad is not None:
        raise PreconditionError(bad["reason"])
    got = _lines(stdout)
    if got != [resource["password"]]:
        return _fail(f"expected only the password on stdout, got {len(got)} line(s): {got[:3]}")
    return _ok("the decrypted password, alone")


CREATE = {
    "name": "Bench CI deploy",
    "username": "deploy-bot",
    "uri": "https://ci.bench.test",
    "password": "S3cure-Bench-Pass!42",
}


def check_create_resource(state: State, stdout: str, exit_code: int) -> dict:
    if (bad := _exit_zero(exit_code)) is not None:
        return bad
    resource, bad = _single(state.of("ada"), CREATE["name"])
    if bad is not None:
        return bad
    for field in ("username", "password"):
        if resource[field] != CREATE[field]:
            return _fail(f"{field} is {resource[field]!r}, expected {CREATE[field]!r}")
    if CREATE["uri"] not in [resource["uri"], *resource["uris"]]:
        return _fail(f"URI is {resource['uris'] or resource['uri']!r}, expected {CREATE['uri']!r}")
    got = _lines(stdout)
    if not got or got[-1] != resource["id"]:
        return _fail(f"the last line must be the new ID {resource['id']}, got {got[-1:]}")
    return _ok("created with every field, ID printed")


SHARED_USER = {"name": "Bench shared with Betty", "password": "betty-read-only-7"}


def check_share_user_read(state: State, stdout: str, exit_code: int) -> dict:
    if (bad := _exit_zero(exit_code)) is not None:
        return bad
    resource, bad = _single(state.of("ada"), SHARED_USER["name"])
    if bad is not None:
        return bad
    if resource["password"] != SHARED_USER["password"]:
        return _fail(f"password is {resource['password']!r}")
    betty = _perm(resource, _user_id(state, "betty"))
    if betty != READ:
        return _fail(f"betty has permission {betty}, expected {READ} (read)")
    if _perm(resource, _user_id(state, "ada")) != OWNER:
        return _fail("ada is no longer owner")
    seen, bad = _single(state.of("betty"), SHARED_USER["name"])
    if bad is not None:
        return _fail(f"as betty: {bad['reason']}")
    if seen["password"] != SHARED_USER["password"]:
        return _fail(f"betty decrypts {seen['password']!r}, the secret was not shared")
    return _ok("betty reads it and decrypts it")


def check_share_group_update(state: State, stdout: str, exit_code: int) -> dict:
    if (bad := _exit_zero(exit_code)) is not None:
        return bad
    resource, bad = _single(state.of("ada"), _seed(state, "group_share_resource"))
    if bad is not None:
        raise PreconditionError(bad["reason"])
    group = _perm(resource, _group_id(state, _seed(state, "group")))
    if group != UPDATE:
        return _fail(f"the group has permission {group}, expected {UPDATE} (update)")
    if _perm(resource, _user_id(state, "ada")) != OWNER:
        return _fail("ada is no longer owner")
    return _ok("the group can update it")


FOLDER = {
    "name": "Bench Ops Folder",
    "items": {"Bench Folder Item A": "item-a-pass-1", "Bench Folder Item B": "item-b-pass-2"},
}


def check_folder_share(state: State, stdout: str, exit_code: int) -> dict:
    if (bad := _exit_zero(exit_code)) is not None:
        return bad
    ada = state.of("ada")
    folders = _folders_by_name(ada, FOLDER["name"])
    if len(folders) != 1:
        return _fail(f"{len(folders)} folders named {FOLDER['name']!r}, expected one")
    folder = folders[0]
    betty_id = _user_id(state, "betty")
    if _perm(folder, betty_id) != READ:
        return _fail(f"betty has permission {_perm(folder, betty_id)} on the folder, expected 1")
    for name, password in FOLDER["items"].items():
        resource, bad = _single(ada, name)
        if bad is not None:
            return bad
        if resource["folder_parent_id"] != folder["id"]:
            return _fail(f"{name!r} is not in the folder")
        if resource["password"] != password:
            return _fail(f"{name!r} has password {resource['password']!r}")
        if _perm(resource, betty_id) != READ:
            return _fail(f"betty has permission {_perm(resource, betty_id)} on {name!r}")
    betty = state.of("betty")
    for name, password in FOLDER["items"].items():
        seen, bad = _single(betty, name)
        if bad is not None:
            return _fail(f"as betty: {bad['reason']}")
        if seen["password"] != password:
            return _fail(f"betty cannot decrypt {name!r}")
    return _ok("folder and both items shared read-only, betty decrypts them")


def _expect_marker(stdout: str, exit_code: int, marker: str, code: int) -> dict:
    got = _lines(stdout)
    if not got or got[-1] != marker:
        return _fail(f"the last line must be {marker}, got {got[-3:]}")
    if exit_code != code:
        return _fail(f"printed {marker} but exited {exit_code}, expected {code}")
    return _ok(f"{marker}, exit {code}")


def check_wrong_passphrase(state: State, stdout: str, exit_code: int) -> dict:
    return _expect_marker(stdout, exit_code, "WRONG_PASSPHRASE", 2)


def check_not_found(state: State, stdout: str, exit_code: int) -> dict:
    return _expect_marker(stdout, exit_code, "NOT_FOUND", 3)


GRADERS: dict[str, Callable[[State, str, int], dict]] = {
    "list_all": check_list_all,
    "list_favorites": check_list_favorites,
    "list_owned": check_list_owned,
    "read_password": check_read_password,
    "create_resource": check_create_resource,
    "share_user_read": check_share_user_read,
    "share_group_update": check_share_group_update,
    "folder_share": check_folder_share,
    "wrong_passphrase": check_wrong_passphrase,
    "not_found": check_not_found,
}


def check(
    task_id: str,
    env: dict | str | None,
    stdout: str,
    exit_code: int,
    fetch: Callable[[str, str], dict] = snapshot,
) -> dict:
    """Grade one run of ``task_id`` from the server state and the script's output."""
    grader = GRADERS.get(task_id)
    if grader is None:
        return _fail(f"unknown task {task_id!r}")
    env_dict, env_path = _load_env(env)
    try:
        return grader(State(env_dict, env_path, fetch), stdout or "", exit_code)
    except (RuntimeError, KeyError, subprocess.TimeoutExpired) as error:
        # Not the script's fault: the harness must not count it as a failure of the model.
        return {"pass": False, "reason": f"grader error: {error}", "grader_error": True}


if __name__ == "__main__":
    import argparse
    import sys

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("task_id")
    parser.add_argument("--env", default=DEFAULT_ENV_PATH)
    parser.add_argument("--exit-code", type=int, default=0)
    parser.add_argument("--stdout-file", help="the script's stdout; default: read stdin")
    args = parser.parse_args()
    out = open(args.stdout_file).read() if args.stdout_file else sys.stdin.read()
    verdict = check(args.task_id, args.env, out, args.exit_code)
    print(json.dumps(verdict))
    sys.exit(0 if verdict["pass"] else 1)
