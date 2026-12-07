#!/usr/bin/env python3
"""Crée les utilisateurs de test et termine leur enregistrement sans navigateur.

Pour chaque utilisateur : `cake passbolt register_user` dans le conteneur (donne l'URL
/setup/start/<user_id>/<token>), puis POST /setup/complete/<user_id>.json avec la clé
publique connue de infra/keys. Stdlib uniquement.
"""
import json
import re
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = "https://127.0.0.1:9443"
CONTAINER = "sdk-bench-passbolt"
USERS = [
    # (handle, prénom, nom, rôle)
    ("ada", "Ada", "Lovelace", "admin"),
    ("betty", "Betty", "Holberton", "user"),
    ("carol", "Carol", "Shaw", "user"),
]
CTX = ssl._create_unverified_context()


def cake(*args: str) -> str:
    cmd = ["docker", "exec", CONTAINER, "su", "-s", "/bin/bash", "-c",
           "/usr/share/php/passbolt/bin/cake " + " ".join(args), "www-data"]
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout


def post_json(path: str, body: dict) -> dict:
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, context=CTX) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        sys.exit(f"{path}: HTTP {e.code} {e.read().decode()[:800]}")


def main() -> None:
    out = {}
    for handle, first, last, role in USERS:
        email = f"{handle}@passbolt.test"
        text = cake("passbolt", "register_user", "-u", email, "-f", first, "-l", last, "-r", role)
        m = re.search(r"/setup/start/([0-9a-f-]{36})/([0-9a-f-]{36})", text)
        if not m:
            sys.exit(f"register_user {email}: URL introuvable\n{text}")
        user_id, token = m.groups()
        armored = (HERE / "keys" / f"{handle}_public.asc").read_text()
        post_json(f"/setup/complete/{user_id}.json", {
            "authenticationtoken": {"token": token},
            "gpgkey": {"armored_key": armored},
            "user": {"locale": "en-UK"},
        })
        out[handle] = {"user_id": user_id, "username": email, "role": role}
        print(f"{handle}: {user_id} actif ({role})")
    (HERE / "snapshot" / "users.json").write_text(json.dumps(out, indent=2) + "\n")


if __name__ == "__main__":
    main()
