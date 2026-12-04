"""Reference solution of upsert_password (hard set), by hand, for the before and the after SDK."""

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


FIELDS = {"name": "Bench Upsert", "username": "svc-upsert", "password": os.environ["PASSBOLT_NEW_PASSWORD"]}

client = login()
try:
    found = [rid for rid, name, _ in views(client, FIELDS["name"]) if name == FIELDS["name"]]
    if found:
        changes = {k: v for k, v in FIELDS.items() if k != "name"}
        if BEFORE:
            client.update_resource(found[0], json.dumps(changes))
        else:
            client.update_resource(found[0], passbolt.ResourceChanges(**changes))
        print(found[0])
    elif BEFORE:
        print(client.create_resource(json.dumps(FIELDS)).id)
    else:
        print(client.create_resource(passbolt.NewResource(**FIELDS)).id)
finally:
    client.logout()
