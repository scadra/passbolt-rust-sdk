"""Reference solution of share_group_update, by hand, for the before and the after SDK."""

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


NAME = "GitHub"

client = login()
try:
    group = next(g for g in client.list_groups() if g.name == os.environ["PASSBOLT_GROUP"])
    (resource_id,) = [rid for rid, name, _ in views(client, NAME) if name == NAME]
    if BEFORE:
        client.share_resource(resource_id, [], [group.id], 7)
    else:
        client.share_resource(resource_id, passbolt.PermissionType.UPDATE, group_ids=[group.id])
finally:
    client.logout()
