"""Passbolt SDK: the Rust SDK, with Python names.

    import passbolt

    with passbolt.Client.login(url, private_key, passphrase) as client:
        for view in client.list_resource_views("github"):
            print(view.name, view.username)

The calls block; ``passbolt.AsyncClient`` has the same methods to ``await``::

    async with passbolt.AsyncClient.login(url, private_key, passphrase) as client:
        views = await client.list_resource_views("github")

The generated UniFFI module is ``passbolt._ffi``; this package adds keyword login options,
context managers and Python names for its errors.
"""

from __future__ import annotations

import os
from enum import IntEnum
from typing import Any, Awaitable, Generator, Optional, Union, cast

from ._ffi.passbolt_ffi import (
    AsyncPassboltClient,
    Aro,
    Comment,
    DeleteBlockers,
    Favorite,
    Folder,
    FolderTreeNode,
    GeneratorType,
    GpgKey,
    Group,
    GroupDeleteDryRun,
    GroupUser,
    LoginOptions,
    ManagedGroup,
    MetadataKeysSettings,
    MetadataTypesSettings,
    NewResource,
    OwnedItem,
    PassboltClient,
    PassboltError,
    PasskeyAuthentication,
    PasskeyErrorKind,
    PasskeyMetadata,
    PasskeyRegistration,
    PasskeySettings,
    PassphraseGeneratorSettings,
    PasswordExpirySettings,
    PasswordGeneratorSettings,
    PasswordPolicies,
    Permission,
    Resource,
    ResourceChanges,
    ResourceType,
    ResourceView,
    Role,
    Secret,
    SecretData,
    ServerKey,
    Strength,
    Tag,
    TotpData,
    User,
    UserDeleteDryRun,
    UserProfile,
    UserVerificationPolicy,
    VerificationPreference,
    WordCase,
    decrypt_message,
    default_password_policies,
    encrypt_message,
    fetch_server_key,
    generate_pin_code,
    get_key_fingerprint,
    openpgp_engine,
    secret_entropy,
    secret_strength,
)
from ._ffi.passbolt_ffi import generate_passphrase as _generate_passphrase
from ._ffi.passbolt_ffi import generate_password as _generate_password
from ._ffi.passbolt_ffi import generate_secret as _generate_secret

__all__ = [
    "ApiError",
    "Aro",
    "AsyncClient",
    "AuthError",
    "Client",
    "Comment",
    "ConfigError",
    "CryptoError",
    "DeleteBlockers",
    "Favorite",
    "Folder",
    "FolderTreeNode",
    "GeneratorType",
    "GpgKey",
    "Group",
    "GroupDeleteDryRun",
    "GroupUser",
    "InvalidArgumentError",
    "LoginOptions",
    "ManagedGroup",
    "MetadataKeysSettings",
    "MetadataTypesSettings",
    "NewResource",
    "NotFoundError",
    "OwnedItem",
    "PassboltError",
    "PasskeyAuthentication",
    "PasskeyError",
    "PasskeyErrorKind",
    "PasskeyMetadata",
    "PasskeyRegistration",
    "PasskeySettings",
    "PassphraseGeneratorSettings",
    "PasswordExpirySettings",
    "PasswordGeneratorSettings",
    "PasswordPolicies",
    "Permission",
    "PermissionType",
    "Resource",
    "ResourceChanges",
    "ResourceType",
    "ResourceView",
    "Role",
    "Secret",
    "SecretData",
    "ServerKey",
    "Strength",
    "Tag",
    "TotpData",
    "TransportError",
    "User",
    "UserDeleteDryRun",
    "UserProfile",
    "UserVerificationPolicy",
    "VerificationPreference",
    "WordCase",
    "WrongPassphraseError",
    "decrypt_message",
    "default_password_policies",
    "encrypt_message",
    "fetch_server_key",
    "generate_passphrase",
    "generate_password",
    "generate_pin_code",
    "generate_secret",
    "get_key_fingerprint",
    "openpgp_engine",
    "secret_entropy",
    "secret_strength",
]

#: Base class of every error the SDK raises; its subclasses say what failed.
TransportError = PassboltError.Transport
AuthError = PassboltError.Auth
CryptoError = PassboltError.Crypto
#: The server answered with an error: ``status`` is the HTTP status.
ApiError = PassboltError.Api
NotFoundError = PassboltError.NotFound
ConfigError = PassboltError.Config
InvalidArgumentError = PassboltError.InvalidArgument
WrongPassphraseError = PassboltError.WrongPassphrase
# Its `kind`, a PasskeyErrorKind, says why the ceremony did not take place.
PasskeyError = PassboltError.Passkey


def _error_message(error: PassboltError) -> str:
    reason = str(getattr(error, "reason", ""))
    status = getattr(error, "status", None)
    return f"{reason} (HTTP {status})" if status is not None else reason


# The generated message is "reason='…'": show the reason itself.
PassboltError.__str__ = _error_message  # type: ignore[assignment]


def generate_password(settings: Optional[PasswordGeneratorSettings] = None) -> str:
    """A password drawn as the browser extension draws it, from ``settings``: by default 18
    characters of every set but emoji. ``PasswordGeneratorSettings(length=24)`` keeps the other
    defaults."""
    return _generate_password(settings or PasswordGeneratorSettings())


def generate_passphrase(settings: Optional[PassphraseGeneratorSettings] = None) -> str:
    """A passphrase of words of the EFF list, from ``settings``: by default 9 lowercase words
    joined by spaces."""
    return _generate_passphrase(settings or PassphraseGeneratorSettings())


def generate_secret(policies: Optional[PasswordPolicies] = None) -> str:
    """A secret from the default generator of ``policies``, those of
    ``client.get_password_policies()``; without them, the defaults of Passbolt."""
    return _generate_secret(policies or default_password_policies())


class PermissionType(IntEnum):
    """Passbolt's permission types, for ``share_resource`` and ``share_folder``."""

    READ = 1
    UPDATE = 7
    OWNER = 15
    #: Removes the access of the users and groups given.
    REVOKE = -1


def _armored_key(
    private_key_armored: Union[str, bytes, None],
    private_key_file: Union[str, os.PathLike[str], None],
) -> str:
    """The armored private key as text, given as is (bytes when read in binary mode) or as the
    path of the file that holds it."""
    if (private_key_armored is None) == (private_key_file is None):
        raise TypeError(
            "login() takes the private key once: private_key_armored, or private_key_file"
        )
    if private_key_file is not None:
        with open(private_key_file, encoding="utf-8") as key_file:
            return key_file.read()
    if isinstance(private_key_armored, bytes):
        private_key_armored = private_key_armored.decode("utf-8")
    armored = cast(str, private_key_armored)
    if "-----BEGIN PGP" not in armored and os.path.isfile(armored):
        raise TypeError(
            f"login() got the path {armored!r} as the armored key: pass private_key_file="
        )
    return armored


_TRUE = frozenset({"1", "true", "yes", "on"})
_FALSE = frozenset({"", "0", "false", "no", "off"})


def _checked_flag(name: str, value: object) -> bool:
    """``value`` as a bool: a bool, 0 or 1, or the text of an environment variable (``"1"``,
    ``"true"``, ``"yes"``, ``"on"``, or ``"0"``, ``"false"``, ``"no"``, ``"off"``, empty), case
    ignored. Anything else raises a TypeError naming the option."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str) and value.strip().lower() in _TRUE | _FALSE:
        return value.strip().lower() in _TRUE
    raise TypeError(
        f"login() takes {name} as a bool, not the {type(value).__name__} {value!r}"
    )


def _required_passphrase(passphrase: Optional[str]) -> str:
    """The passphrase, which login needs even though the key may come by keyword."""
    if passphrase is None:
        raise TypeError("login() missing the passphrase of the private key")
    return passphrase


class Client(PassboltClient):
    """A logged-in session. Use it as a context manager to log out at the end::

        with passbolt.Client.login(url, private_key, passphrase) as client:
            ...

    The other methods are those of the generated ``PassboltClient``.
    """

    @classmethod
    def login(  # type: ignore[override]
        cls,
        server_url: str,
        private_key_armored: Union[str, bytes, None] = None,
        passphrase: Optional[str] = None,
        *,
        private_key_file: Union[str, os.PathLike[str], None] = None,
        server_public_key: Optional[str] = None,
        metadata_key_fingerprint: Optional[str] = None,
        mfa_totp_token: Optional[str] = None,
        timeout_seconds: Optional[int] = None,
        tls_skip_verify: bool = False,
        proxy: Optional[str] = None,
        client_certificate_pem: Optional[str] = None,
        client_key_pem: Optional[str] = None,
    ) -> Client:
        """Log in with GPGAuth, with the armored private key or ``private_key_file``, the path
        of the file that holds it.

        ``server_public_key`` and ``metadata_key_fingerprint`` pin the keys saved earlier;
        ``mfa_totp_token`` is the base32 TOTP secret of an account with TOTP;
        ``timeout_seconds`` is 60 by default, 0 waits forever.
        """
        options = LoginOptions(
            tls_skip_verify=_checked_flag("tls_skip_verify", tls_skip_verify),
            proxy=proxy,
            mfa_totp_token=mfa_totp_token,
            server_public_key=server_public_key,
            metadata_key_fingerprint=metadata_key_fingerprint,
            timeout_seconds=timeout_seconds,
            client_certificate_pem=client_certificate_pem,
            client_key_pem=client_key_pem,
        )
        client = cls.login_with_config(
            server_url,
            _armored_key(private_key_armored, private_key_file),
            _required_passphrase(passphrase),
            options,
        )
        return cast(Client, client)

    def __enter__(self) -> Client:
        return self

    def __exit__(self, exc_type: object, *exc_info: object) -> None:
        # A failed logout raises, unless it would hide the exception that left the block.
        try:
            self.logout()
        except PassboltError:
            if exc_type is None:
                raise


class _AsyncLogin(Awaitable["AsyncClient"]):
    """The login of ``AsyncClient``: awaited, it gives the client; used by ``async with``
    directly, it logs in on entry and out on exit."""

    def __init__(self, login: Awaitable[AsyncClient]) -> None:
        self._login = login
        self._client: Optional[AsyncClient] = None

    def __await__(self) -> Generator[Any, None, AsyncClient]:
        return self._login.__await__()

    def __enter__(self) -> None:
        self._login.close()  # type: ignore[attr-defined]
        raise TypeError(
            "AsyncClient.login() is opened with async with, in a coroutine; "
            "Client.login() is the one opened with with"
        )

    def __exit__(self, *exc_info: object) -> None:
        pass

    async def __aenter__(self) -> AsyncClient:
        self._client = await self._login
        return self._client

    async def __aexit__(self, exc_type: object, *exc_info: object) -> None:
        if self._client is not None:
            await self._client.__aexit__(exc_type, *exc_info)


class AsyncClient(AsyncPassboltClient):
    """A logged-in session whose calls are awaited, for asyncio. Use it as an async context
    manager to log out at the end::

        async with passbolt.AsyncClient.login(url, private_key, passphrase) as client:
            ...

    The methods are those of ``Client``, as coroutines; the network calls run on the SDK's own
    threads, the event loop goes on meanwhile.
    """

    @classmethod
    def login(  # type: ignore[override]
        cls,
        server_url: str,
        private_key_armored: Union[str, bytes, None] = None,
        passphrase: Optional[str] = None,
        *,
        private_key_file: Union[str, os.PathLike[str], None] = None,
        server_public_key: Optional[str] = None,
        metadata_key_fingerprint: Optional[str] = None,
        mfa_totp_token: Optional[str] = None,
        timeout_seconds: Optional[int] = None,
        tls_skip_verify: bool = False,
        proxy: Optional[str] = None,
        client_certificate_pem: Optional[str] = None,
        client_key_pem: Optional[str] = None,
    ) -> _AsyncLogin:
        """Log in with GPGAuth; the options are those of ``Client.login``. Await it for the
        client, or open it with ``async with`` to log out at the end, ``await`` or not."""
        options = LoginOptions(
            tls_skip_verify=_checked_flag("tls_skip_verify", tls_skip_verify),
            proxy=proxy,
            mfa_totp_token=mfa_totp_token,
            server_public_key=server_public_key,
            metadata_key_fingerprint=metadata_key_fingerprint,
            timeout_seconds=timeout_seconds,
            client_certificate_pem=client_certificate_pem,
            client_key_pem=client_key_pem,
        )
        armored_key = _armored_key(private_key_armored, private_key_file)
        checked_passphrase = _required_passphrase(passphrase)

        async def logged_in() -> AsyncClient:
            client = await AsyncPassboltClient.login_with_config(
                server_url, armored_key, checked_passphrase, options
            )
            # The generated constructor makes an AsyncPassboltClient, whatever the class.
            client.__class__ = cls
            return cast(AsyncClient, client)

        return _AsyncLogin(logged_in())

    async def __aenter__(self) -> AsyncClient:
        return self

    async def __aexit__(self, exc_type: object, *exc_info: object) -> None:
        # The same rule as Client.__exit__.
        try:
            await self.logout()
        except PassboltError:
            if exc_type is None:
                raise


_SECRET_FIELDS = frozenset(
    {"password", "secret", "totp", "pin_code", "note", "custom_fields", "uris"}
)


def _resource_getattr(resource: Resource, name: str) -> Any:
    """Name the call that gives a secret, for a field ``Resource`` does not have."""
    hint = ""
    if name in _SECRET_FIELDS:
        hint = (
            ": a Resource holds no decrypted secret, "
            "client.get_resource_view(resource.id) gives it"
        )
    raise AttributeError(f"'Resource' object has no attribute {name!r}{hint}")


Resource.__getattr__ = _resource_getattr  # type: ignore[attr-defined]
