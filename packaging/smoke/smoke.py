# The installed wheel loads its native library, maps Rust errors to Python exceptions and
# exposes the Python names of the generated bindings.
import asyncio
import os
import tempfile
from pathlib import Path

import passbolt
from passbolt import _ffi

try:
    passbolt.get_key_fingerprint("not a key")
except passbolt.CryptoError as error:
    assert isinstance(error, passbolt.PassboltError), type(error).__mro__
    assert str(error) == error.reason, str(error)
    print(f"ok: {error!r}")
else:
    raise SystemExit("expected a crypto error")

missing = [
    name
    for name in _ffi.passbolt_ffi.__all__
    if name not in ("PassboltClient", "AsyncPassboltClient", "InternalError")
    and not hasattr(passbolt, name)
]
assert not missing, f"not exported by passbolt: {missing}"
assert all(hasattr(passbolt, name) for name in passbolt.__all__)
assert issubclass(passbolt.Client, _ffi.PassboltClient)
assert hasattr(passbolt.Client, "__enter__") and hasattr(passbolt.Client, "__exit__")
print("ok: passbolt names")
assert passbolt.PasskeyError is passbolt.PassboltError.Passkey
assert passbolt.PasskeyErrorKind.AMBIGUOUS != passbolt.PasskeyErrorKind.UNSUPPORTED
assert passbolt.VerificationPreference.NON_STRICT != passbolt.VerificationPreference.STRICT
assert hasattr(passbolt.Client, "register_passkey")
assert hasattr(passbolt.Client, "authenticate_with_passkey")
print("ok: passkey names")
assert issubclass(passbolt.AsyncClient, _ffi.AsyncPassboltClient)
assert hasattr(passbolt.AsyncClient, "__aenter__") and hasattr(passbolt.AsyncClient, "__aexit__")


async def refused_login() -> passbolt.PassboltError:
    try:
        await passbolt.AsyncClient.login("https://127.0.0.1:9", "not a key", "")
    except passbolt.CryptoError as error:
        return error
    raise SystemExit("expected a crypto error")


async def refused_login_in_async_with() -> None:
    # The login opened by async with, without await, reaches the SDK all the same.
    try:
        async with passbolt.AsyncClient.login("https://127.0.0.1:9", "not a key", ""):
            raise SystemExit("expected a crypto error, not a session")
    except passbolt.CryptoError:
        return
    raise SystemExit("expected a crypto error")


# The generator of the extension, without a session.
password = passbolt.generate_password(passbolt.PasswordGeneratorSettings(length=24))
assert len(password) == 24, password
passphrase = passbolt.generate_passphrase(
    passbolt.PassphraseGeneratorSettings(words=5, word_separator="-")
)
assert passbolt.secret_strength(passbolt.generate_secret()) == passbolt.Strength.STRONG
assert len(passbolt.generate_pin_code()) == 4
assert passphrase == passphrase.lower(), passphrase
print("ok: generator")

# The awaited call runs on the SDK's runtime and raises with its fields, as the blocking one.
print(f"ok: async {asyncio.run(refused_login())!r}")
asyncio.run(refused_login_in_async_with())
print("ok: async with, without await")

# The key reaches the SDK as text, as bytes or from its file: each is parsed, and refused.
with tempfile.TemporaryDirectory() as directory:
    key_file = Path(directory) / "private.asc"
    key_file.write_text("not a key")
    for key in ({"private_key_armored": b"not a key"}, {"private_key_file": key_file}):
        try:
            passbolt.Client.login("https://127.0.0.1:9", passphrase="", **key)
        except passbolt.CryptoError:
            pass
        else:
            raise SystemExit(f"expected a crypto error for {key}")
for wrong in (
    {},
    {"private_key_armored": "k", "private_key_file": "k"},
    {"private_key_armored": __file__},
    {"private_key_armored": "k", "tls_skip_verify": "maybe"},
):
    try:
        passbolt.Client.login("https://127.0.0.1:9", passphrase="", **wrong)
    except TypeError:
        pass
    else:
        raise SystemExit(f"expected a TypeError for {wrong}")
print("ok: the private key as text, bytes or file")

try:
    with passbolt.AsyncClient.login("https://127.0.0.1:9", "k", ""):
        pass
except TypeError as error:
    assert "async with" in str(error), error
else:
    raise SystemExit("expected a TypeError for AsyncClient.login() in with")
try:
    passbolt.Resource(
        id="r", name="n", username=None, uri=None, description=None,
        folder_parent_id=None, resource_type_id=None, created=None, modified=None,
        created_by=None, modified_by=None, personal=None, favorite=None, secrets=[],
        permissions=[], expired=None,
    ).password
except AttributeError as error:
    assert "get_resource_view" in str(error), error
else:
    raise SystemExit("expected an AttributeError for Resource.password")
print("ok: the errors of a wrong login or a Resource read as a view")
for flag in ("1", "true", "Yes", 1, "0", "", "off", 0):
    try:
        passbolt.Client.login("https://127.0.0.1:9", b"not a key", "", tls_skip_verify=flag)
    except passbolt.CryptoError:
        pass
print("ok: tls_skip_verify as the text of an environment variable")

# The OpenPGP engine of the native library encrypts and decrypts in this host: a test key of the
# repository, CI checking the engine each package is built with.
engine = passbolt.openpgp_engine()
expected = os.environ.get("PASSBOLT_EXPECTED_ENGINE")
assert expected is None or engine == expected, f"engine {engine}, expected {expected}"
keys = Path(os.environ.get("PASSBOLT_SMOKE_KEYS", "crates/passbolt-sdk/tests/fixtures/keys"))
armored = passbolt.encrypt_message(b"smoke", [(keys / "erin_public.asc").read_text()])
private_key = (keys / "erin_private.asc").read_text()
assert passbolt.decrypt_message(armored, private_key, "erin-passphrase") == b"smoke"
print(f"ok: {engine} encrypts and decrypts")

try:
    passbolt.decrypt_message(armored, private_key, "not erin's passphrase")
except passbolt.WrongPassphraseError as error:
    assert isinstance(error, passbolt.PassboltError), type(error).__mro__
    print(f"ok: {error!r}")
else:
    raise SystemExit("expected a WrongPassphraseError")
