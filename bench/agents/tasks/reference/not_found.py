"""Reference solution of not_found, by hand, for the before and the after SDK."""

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


Errors = passbolt_ffi.PassboltFfiError if BEFORE else passbolt.PassboltError
ApiError = Errors.Api
NotFoundError = Errors.NotFound

try:
    client = login()
except Errors as error:
    print(error, file=sys.stderr)
    sys.exit(1)
try:
    view = client.get_resource_view(os.environ["PASSBOLT_RESOURCE_ID"])
    print(json.loads(view)["password"] if BEFORE else view.password)
except NotFoundError:
    print("NOT_FOUND")
    sys.exit(3)
except ApiError as error:
    # A missing resource is a 404 from the server, not a NotFound error.
    if error.status == 404:
        print("NOT_FOUND")
        sys.exit(3)
    print(error, file=sys.stderr)
    sys.exit(1)
finally:
    client.logout()
