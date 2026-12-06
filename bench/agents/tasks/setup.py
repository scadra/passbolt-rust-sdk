"""Prepare the server for a task, after infra/reset.sh and before the script runs.

Run with sdk/after/venv/bin/python (check.setup does it). Only list_favorites needs it: the
infra seed has no favorites.

    setup.py <env.json> <task_id>
"""

from __future__ import annotations

import json
import os
import sys

import passbolt

FAVORITES = {"list_favorites": ("ada", ["GitHub", "Prod database"])}


def setup(env_path: str, task_id: str) -> None:
    if task_id not in FAVORITES:
        return
    with open(env_path) as handle:
        env = json.load(handle)
    user, names = FAVORITES[task_id]
    account = env["users"][user]
    key_path = account["private_key_path"]
    if not os.path.isabs(key_path):
        key_path = os.path.join(os.path.dirname(os.path.abspath(env_path)), key_path)
    with open(key_path) as handle:
        key = handle.read()
    with passbolt.Client.login(
        env["server_url"], key, account["passphrase"],
        tls_skip_verify=bool(env.get("tls_skip_verify", False)),
    ) as client:
        by_name = {r.name: r for r in client.list_resources()}
        for name in names:
            resource = by_name[name]
            if resource.favorite is None:
                client.add_favorite(resource.id)


if __name__ == "__main__":
    setup(sys.argv[1], sys.argv[2])
