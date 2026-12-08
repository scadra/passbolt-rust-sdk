"""Reference solution of read_many (hard set), by hand, for the before and the after SDK."""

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

Errors = passbolt_ffi.PassboltFfiError if BEFORE else passbolt.PassboltError

client = login()
try:
    for resource_id in os.environ["PASSBOLT_RESOURCE_IDS"].split(","):
        resource_id = resource_id.strip()
        try:
            view = client.get_resource_view(resource_id)
        except (Errors.Api, Errors.NotFound) as error:
            # A missing resource is a 404 from the server.
            if isinstance(error, Errors.Api) and error.status != 404:
                raise
            print(f"{resource_id}\tMISSING")
            continue
        print(f"{resource_id}\t{json.loads(view)['password'] if BEFORE else view.password}")
finally:
    client.logout()
