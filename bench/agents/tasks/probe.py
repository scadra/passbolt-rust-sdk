"""Read the server state as one user, with the "after" SDK, and print it as JSON.

Run with sdk/after/venv/bin/python (check.py does it). Read-only: it never writes.

    probe.py <env.json> <user>
"""

from __future__ import annotations

import json
import os
import sys

import passbolt


def _key_path(env_path: str, path: str) -> str:
    if os.path.isabs(path):
        return path
    return os.path.join(os.path.dirname(os.path.abspath(env_path)), path)


def _permissions(perms) -> list[dict]:
    return [
        {
            "aro": p.aro,
            "aro_foreign_key": p.aro_foreign_key,
            "type": p.permission_type,
        }
        for p in perms
    ]


def snapshot(env_path: str, user: str) -> dict:
    with open(env_path) as handle:
        env = json.load(handle)
    account = env["users"][user]
    with open(_key_path(env_path, account["private_key_path"])) as handle:
        key = handle.read()
    with passbolt.Client.login(
        env["server_url"],
        key,
        account["passphrase"],
        tls_skip_verify=bool(env.get("tls_skip_verify", False)),
    ) as client:
        favorites = {r.id for r in client.list_resources(favorites_only=True)}
        owned = {r.id for r in client.list_resources(owned_by_me=True)}
        resources = []
        for view in client.list_resource_views(with_secrets=True):
            resources.append(
                {
                    "id": view.id,
                    "name": view.name,
                    "username": view.username,
                    "uri": view.uri,
                    "uris": list(view.uris),
                    "description": view.description,
                    "password": view.password,
                    "folder_parent_id": view.folder_parent_id,
                    "error": view.error,
                    "favorite": view.id in favorites,
                    "owned": view.id in owned,
                    "permissions": _permissions(client.get_resource_permissions(view.id)),
                }
            )
        folders = [
            {
                "id": f.id,
                "name": f.name,
                "folder_parent_id": f.folder_parent_id,
                "permissions": _permissions(client.get_folder_permissions(f.id)),
            }
            for f in client.list_folders()
        ]
        users = [{"id": u.id, "username": u.username} for u in client.list_users()]
        groups = [{"id": g.id, "name": g.name} for g in client.list_groups()]
        return {
            "user": user,
            "user_id": client.user_id(),
            "resources": resources,
            "folders": folders,
            "users": users,
            "groups": groups,
        }


if __name__ == "__main__":
    json.dump(snapshot(sys.argv[1], sys.argv[2]), sys.stdout)
