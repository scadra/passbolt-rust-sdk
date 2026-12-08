"""Reference solution of nested_folder (hard set), by hand, for the before and the after SDK."""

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

import json

client = login()
try:
    folders = client.list_folders(None) if BEFORE else client.list_folders()
    parent = next(f for f in folders if f.name == "Infrastructure")
    folder = client.create_folder("Bench Nested", parent.id)
    for item in json.loads(os.environ["PASSBOLT_ITEMS"]):
        fields = {**item, "folder_parent_id": folder.id}
        if BEFORE:
            client.create_resource(json.dumps(fields))
        else:
            client.create_resource(passbolt.NewResource(**fields))
    print(folder.id)
finally:
    client.logout()
