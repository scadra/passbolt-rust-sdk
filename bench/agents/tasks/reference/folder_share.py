"""Reference solution of folder_share, by hand, for the before and the after SDK."""

import os
import sys

try:  # after (Nov. 7+): the passbolt package
    import passbolt

    BEFORE = False
except ImportError:  # before (efacdeb): the generated module passbolt_ffi
    import json

    import passbolt_ffi

    BEFORE = True


def login():
    url = os.environ["PASSBOLT_URL"]
    with open(os.environ["PASSBOLT_KEY_FILE"]) as handle:
        key = handle.read()
    passphrase = os.environ["PASSBOLT_PASSPHRASE"]
    skip = os.environ.get("PASSBOLT_TLS_SKIP_VERIFY") == "1"
    if BEFORE:
        return passbolt_ffi.PassboltClient.login_with_options(url, key, passphrase, skip, None, None)
    return passbolt.Client.login(url, key, passphrase, tls_skip_verify=skip)


def views(client, search=None, with_secrets=False):
    """(id, name, password) of the resources, decrypted."""
    if BEFORE:
        rows = json.loads(client.list_resource_views(search, with_secrets))
        return [(r["id"], r["name"], r.get("password")) for r in rows]
    return [(v.id, v.name, v.password) for v in client.list_resource_views(search, with_secrets=with_secrets)]


ITEMS = {"Bench Folder Item A": "item-a-pass-1", "Bench Folder Item B": "item-b-pass-2"}

client = login()
try:
    username = os.environ["PASSBOLT_SHARE_USER"]
    if BEFORE:
        users = client.list_users(username, None, False)
    else:
        users = client.list_users(search=username)
    user = next(u for u in users if u.username == username)
    if BEFORE:
        folder = client.create_folder("Bench Ops Folder", None)
    else:
        folder = client.create_folder("Bench Ops Folder")
    for name, password in ITEMS.items():
        fields = {"name": name, "password": password, "folder_parent_id": folder.id}
        if BEFORE:
            client.create_resource(json.dumps(fields))
        else:
            client.create_resource(passbolt.NewResource(**fields))
    if BEFORE:
        client.share_folder(folder.id, [user.id], [], 1, True)
    else:
        client.share_folder(
            folder.id, passbolt.PermissionType.READ, user_ids=[user.id], with_content=True
        )
finally:
    client.logout()
