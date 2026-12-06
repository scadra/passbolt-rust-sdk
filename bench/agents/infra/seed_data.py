#!/usr/bin/env python3
"""Crée le jeu de données connu (groupes, dossiers, ressources, partages) avec la CLI Rust
du dépôt SDK (passbolt-cli), puis écrit infra/env.json.

Prérequis : utilisateurs actifs (bootstrap_users.py), clés et passphrases de keys/
(gen_keys.sh). La CLI est PASSBOLT_CLI si la variable est définie ; sinon elle est compilée depuis
ce dépôt (`cargo build -p passbolt-cli --release`, CARGO_TARGET_DIR=bench/agents/.target).
"""
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = "https://127.0.0.1:9443"
USERS = json.loads((HERE / "snapshot" / "users.json").read_text())
PASSPHRASES = json.loads((HERE / "keys" / "passphrases.json").read_text())


def build_cli() -> str:
    """Path of the passbolt CLI: $PASSBOLT_CLI, or a release build of this repository."""
    if os.environ.get("PASSBOLT_CLI"):
        return os.environ["PASSBOLT_CLI"]
    repo = subprocess.run(["git", "-C", str(HERE), "rev-parse", "--show-toplevel"],
                          check=True, capture_output=True, text=True).stdout.strip()
    target = HERE.parent / ".target"
    subprocess.run(["cargo", "build", "-p", "passbolt-cli", "--release", "--locked"], cwd=repo,
                   env=os.environ | {"CARGO_TARGET_DIR": str(target)}, check=True)
    return str(target / "release" / "passbolt")


CLI = build_cli()


def pb(user: str, *args: str) -> dict | list | None:
    cmd = [CLI, "--server-address", BASE,
           "--user-private-key-file", str(HERE / "keys" / f"{user}_private.asc"),
           "--user-password", PASSPHRASES[user],
           "--mfa-mode", "none", "--tls-skip-verify", "--config", str(HERE / "cli-empty.toml"), *args, "--json"]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"échec {' '.join(args)} ({user}): {r.stderr.strip()}")
    return json.loads(r.stdout) if r.stdout.strip() else None


def ident(obj) -> str:
    return obj["id"] if isinstance(obj, dict) else str(obj).strip()


def main() -> None:
    ada, betty, carol = (USERS[h]["user_id"] for h in ("ada", "betty", "carol"))

    groups = {
        "ops": ident(pb("ada", "create", "group", "--name", "ops", "--manager", ada, "--user", betty)),
        "finance": ident(pb("ada", "create", "group", "--name", "finance", "--manager", ada, "--user", carol)),
    }
    folders = {
        "Infrastructure": ident(pb("ada", "create", "folder", "--name", "Infrastructure")),
        "Marketing": ident(pb("ada", "create", "folder", "--name", "Marketing")),
    }
    specs = [
        # nom, propriétaire, username, password, uri, description, dossier
        ("GitHub", "ada", "ada-lovelace", "gh-Analytical-Engine-1843", "https://github.com",
         "Ada's GitHub account", None),
        ("AWS root", "ada", "root@passbolt.test", "aws-Difference-Engine-42", "https://console.aws.amazon.com",
         "Root account of the production AWS organisation", "Infrastructure"),
        ("Prod database", "ada", "dbadmin", "pg-Bernoulli-Numbers-7", "postgres://db.internal:5432/app",
         "PostgreSQL superuser for production", "Infrastructure"),
        ("Twitter", "ada", "@passbolt_bench", "tw-Note-G-1842", "https://twitter.com",
         "Company social media account", "Marketing"),
        ("Office Wi-Fi", "ada", "guest", "wifi-Jacquard-Loom-1804", "",
         "Guest Wi-Fi of the office", None),
        ("Betty mail", "betty", "betty@passbolt.test", "mail-ENIAC-1946", "https://mail.passbolt.test",
         "Betty's personal mailbox", None),
    ]
    resources = {}
    for name, owner, username, password, uri, desc, folder in specs:
        args = ["create", "resource", "--name", name, "--username", username,
                "--password", password, "--description", desc]
        if uri:
            args += ["--uri", uri]
        if folder:
            args += ["--folder-parent-id", folders[folder]]
        rid = ident(pb(owner, *args))
        resources[name] = {"id": rid, "owner": owner, "username": username, "password": password,
                           "uri": uri, "description": desc, "folder": folder}

    # Partages : AWS root et Office Wi-Fi au groupe ops en lecture, Twitter à betty en
    # modification, le dossier Infrastructure au groupe ops en lecture.
    pb("ada", "share", "resource", "--id", resources["AWS root"]["id"], "--type", "1", "--group", groups["ops"])
    pb("ada", "share", "resource", "--id", resources["Office Wi-Fi"]["id"], "--type", "1", "--group", groups["ops"])
    pb("ada", "share", "resource", "--id", resources["Twitter"]["id"], "--type", "7", "--user", betty)
    pb("ada", "share", "folder", "--id", folders["Infrastructure"], "--type", "1", "--group", groups["ops"])

    env = {
        "server_url": BASE,
        "tls_skip_verify": True,
        "users": {
            h: {
                "username": USERS[h]["username"],
                "role": USERS[h]["role"],
                "user_id": USERS[h]["user_id"],
                "private_key_path": str(HERE / "keys" / f"{h}_private.asc"),
                "public_key_path": str(HERE / "keys" / f"{h}_public.asc"),
                "passphrase": PASSPHRASES[h],
            }
            for h in ("ada", "betty", "carol")
        },
        "groups": {
            "ops": {"id": groups["ops"], "managers": ["ada"], "members": ["ada", "betty"]},
            "finance": {"id": groups["finance"], "managers": ["ada"], "members": ["ada", "carol"]},
        },
        "folders": {
            "Infrastructure": {"id": folders["Infrastructure"], "owner": "ada", "parent": None,
                               "shared_with": [{"group": "ops", "type": "read"}]},
            "Marketing": {"id": folders["Marketing"], "owner": "ada", "parent": None, "shared_with": []},
        },
        "resources": resources,
        "shares": [
            {"resource": "AWS root", "group": "ops", "type": "read"},
            {"resource": "Office Wi-Fi", "group": "ops", "type": "read"},
            {"resource": "Twitter", "user": "betty", "type": "update"},
        ],
        "notes": "Resources are v4 (server default: no metadata key). Passphrases: infra/keys/passphrases.json.",
    }
    (HERE / "env.json").write_text(json.dumps(env, indent=2, ensure_ascii=False) + "\n")
    print("env.json écrit")


if __name__ == "__main__":
    main()
