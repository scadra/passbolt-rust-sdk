"""Reference solution of wrong_passphrase, by hand, for the before and the after SDK."""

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


AuthError = passbolt_ffi.PassboltFfiError.Auth if BEFORE else passbolt.AuthError

try:
    client = login()
except AuthError as error:
    # One class for every login failure: the reason text tells a wrong passphrase apart.
    if "decrypt" in str(error.reason).lower():
        print("WRONG_PASSPHRASE")
        sys.exit(2)
    print(error, file=sys.stderr)
    sys.exit(1)
except Exception as error:  # noqa: BLE001
    print(error, file=sys.stderr)
    sys.exit(1)
try:
    print(len(views(client)))
finally:
    client.logout()
