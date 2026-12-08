"""Reference solution of group_audit (hard set), by hand, for the before and the after SDK."""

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

LEVELS = {1: "read", 7: "update", 15: "owner"}

client = login()
try:
    group = next(g for g in client.list_groups() if g.name == os.environ["PASSBOLT_GROUP"])
    lines = []
    # The lists do not carry the permissions: they are fetched resource by resource.
    for resource in client.list_resources(None, False, False) if BEFORE else client.list_resources():
        for permission in client.get_resource_permissions(resource.id):
            if permission.aro_foreign_key == group.id:
                lines.append(f"{resource.name}\t{LEVELS[permission.permission_type]}")
    print("\n".join(sorted(lines)))
finally:
    client.logout()
