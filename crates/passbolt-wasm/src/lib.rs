// Passbolt ~ Open source password manager for teams
// Copyright (c) Passbolt SA (https://www.passbolt.com)
//
// Licensed under GNU Affero General Public License version 3 of the or any later version.
// For full copyright and license information, please see the LICENSE
// Redistributions of files must retain the above copyright notice.
//
// @copyright     Copyright (c) Passbolt SA (https://www.passbolt.com)
// @license       https://opensource.org/licenses/AGPL-3.0 AGPL License
// @link          https://www.passbolt.com Passbolt(tm)
// @since         0.1.0

// WASM is single-threaded — futures don't need Send, and wasm_bindgen requires owned params.
#![allow(clippy::future_not_send, clippy::needless_pass_by_value)]

//! Passbolt SDK — WASM binding for browser extensions.
//!
//! Exports `PassboltSession` for authenticated API operations and
//! stateless crypto functions for progressive openpgp.js replacement.

mod crypto;
mod features;
mod http;

pub use crate::crypto::*;

use passbolt_sdk::config::SdkConfig;
use passbolt_sdk::error::PassboltError;
use passbolt_sdk::generator::{PasswordPolicies, Strength, PIN_CODE_MIN_LENGTH};
use passbolt_sdk::passkey::webauthn::{CreationOptions, RequestOptions};
use passbolt_sdk::types::{SecretData, TotpData};
use passbolt_sdk::PassboltSdk;
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

use crate::http::{JsFunctions, WasmHttpClient};

type Client = PassboltSdk<WasmHttpClient>;

#[wasm_bindgen(typescript_custom_section)]
const TYPESCRIPT_TYPES: &str = include_str!("types.d.ts");

#[wasm_bindgen]
extern "C" {
    /// The `LoginOptions` of `types.d.ts`; optional, so its own type rather than a `JsValue`.
    #[wasm_bindgen(typescript_type = "LoginOptions")]
    pub type LoginOptions;

    /// The `FetchServerKeyOptions` of `types.d.ts`.
    #[wasm_bindgen(typescript_type = "FetchServerKeyOptions")]
    pub type FetchServerKeyOptions;

    /// The `ResumeOptions` of `types.d.ts`.
    #[wasm_bindgen(typescript_type = "ResumeOptions")]
    pub type ResumeOptions;
}

// ── Error conversion ─────────────────────────────────────────────────────────

/// The `name` of the errors the SDK throws, which `isPassboltError` checks.
const ERROR_NAME: &str = "PassboltError";

/// The `code` of the `PassboltError` thrown for `error`: one of `PassboltErrorCode` in
/// `types.d.ts`. An API 404 is `NOT_FOUND`, as a resource the SDK did not find.
const fn error_code(error: &PassboltError) -> &'static str {
    use passbolt_sdk::error::{AuthError, CryptoError, TransportError};

    match error {
        PassboltError::Transport(TransportError::Timeout(_)) => "TIMEOUT",
        PassboltError::Transport(_) => "NETWORK",
        PassboltError::Auth(auth) => match auth {
            AuthError::WrongPassphrase => "WRONG_PASSPHRASE",
            AuthError::MfaRequired => "MFA_REQUIRED",
            AuthError::MfaFailed { .. } => "MFA_FAILED",
            AuthError::MfaUnsupported { .. } => "MFA_UNSUPPORTED",
            AuthError::MfaLockedOut(_) => "MFA_LOCKED_OUT",
            AuthError::SessionExpired => "SESSION_EXPIRED",
            AuthError::Locked => "LOCKED",
            AuthError::MfaChallenge { .. } => "MFA_CHALLENGE",
            AuthError::ServerIdentityMismatch(_) | AuthError::KeyCrossCheckFailed => {
                "SERVER_IDENTITY_MISMATCH"
            }
            _ => "LOGIN_FAILED",
        },
        PassboltError::Crypto(crypto) => match crypto {
            CryptoError::KeyParse(_) => "INVALID_KEY",
            CryptoError::WrongPassphrase(_) => "WRONG_PASSPHRASE",
            CryptoError::Decrypt(_) => "DECRYPTION_FAILED",
            CryptoError::Encrypt(_) => "ENCRYPTION_FAILED",
            CryptoError::Verify(_) => "SIGNATURE_INVALID",
            CryptoError::UntrustedMetadataKey { .. } => "UNTRUSTED_METADATA_KEY",
            _ => "CRYPTO",
        },
        PassboltError::Api(api) if api.status == 404 => "NOT_FOUND",
        PassboltError::Api(_) => "API",
        PassboltError::NotFound(_) => "NOT_FOUND",
        PassboltError::Json(_) => "INVALID_RESPONSE",
        PassboltError::Config(_) => "CONFIG",
        PassboltError::InvalidArgument(_) => "INVALID_ARGUMENT",
        PassboltError::Passkey(passkey) => passkey_error_code(passkey),
        _ => "UNKNOWN",
    }
}

const fn passkey_error_code(error: &passbolt_sdk::PasskeyError) -> &'static str {
    use passbolt_sdk::PasskeyError;

    match error {
        PasskeyError::UserVerificationRequired => "PASSKEY_USER_VERIFICATION_REQUIRED",
        PasskeyError::Excluded(_) => "PASSKEY_EXCLUDED",
        PasskeyError::NoCredential(_) => "PASSKEY_NO_CREDENTIAL",
        PasskeyError::Ambiguous { .. } => "PASSKEY_AMBIGUOUS",
        PasskeyError::Unavailable(_) => "PASSKEY_UNAVAILABLE",
        PasskeyError::NotRegistered(_) => "PASSKEY_NOT_REGISTERED",
        _ => "PASSKEY_UNSUPPORTED",
    }
}

/// A JS `Error` named `PassboltError`, with its `code`, and for an API error the HTTP `status`
/// and the `validationErrors` of the server.
fn to_js_error(error: impl Into<PassboltError>) -> JsValue {
    let error = error.into();
    let js_error = js_sys::Error::new(&error.to_string());
    js_error.set_name(ERROR_NAME);
    let set = |name: &str, value: &JsValue| {
        let _ = js_sys::Reflect::set(&js_error, &JsValue::from_str(name), value);
    };
    set("code", &JsValue::from_str(error_code(&error)));
    if let PassboltError::Api(api) = &error {
        set("status", &JsValue::from(api.status));
        if let Some(validation_errors) = &api.validation_errors {
            if let Ok(value) = to_js_value(validation_errors) {
                set("validationErrors", &value);
            }
        }
    }
    js_error.into()
}

fn invalid_argument(message: String) -> JsValue {
    to_js_error(PassboltError::InvalidArgument(message))
}

/// Whether `error` is an error the SDK threw, a `PassboltError` with a `code`.
#[must_use]
#[wasm_bindgen(
    js_name = "isPassboltError",
    unchecked_return_type = "error is PassboltError"
)]
pub fn is_passbolt_error(#[wasm_bindgen(unchecked_param_type = "unknown")] error: JsValue) -> bool {
    error
        .dyn_ref::<js_sys::Error>()
        .is_some_and(|error| error.name() == ERROR_NAME)
}

/// Plain JS objects, not `Map`s: what JSON gives, so `metadata` and `secret` read as objects.
fn to_js_value<T: serde::Serialize>(val: &T) -> Result<JsValue, JsValue> {
    val.serialize(&serde_wasm_bindgen::Serializer::json_compatible())
        .map_err(|error| to_js_error(PassboltError::Other(error.to_string())))
}

/// The `T` a JS argument gives.
fn from_js<T: serde::de::DeserializeOwned>(value: JsValue, what: &str) -> Result<T, JsValue> {
    serde_wasm_bindgen::from_value(value)
        .map_err(|error| invalid_argument(format!("Invalid {what}: {error}")))
}

/// The `T` an options object gives, through JSON: `serde_wasm_bindgen` reads the fields of `T`
/// only, so a misspelled option would be dropped rather than refused by `deny_unknown_fields`.
fn object_from_js<T: serde::de::DeserializeOwned>(
    value: JsValue,
    what: &str,
) -> Result<T, JsValue> {
    let json: serde_json::Value = from_js(value, what)?;
    serde_json::from_value(json)
        .map_err(|error| invalid_argument(format!("Invalid {what}: {error}")))
}

/// The options object of a method: `undefined` or `null` give the defaults.
fn options_from_js<T: serde::de::DeserializeOwned + Default>(
    value: JsValue,
    what: &str,
) -> Result<T, JsValue> {
    if value.is_undefined() || value.is_null() {
        return Ok(T::default());
    }
    object_from_js(value, what)
}

/// The MFA code given at login: verified once, when the server asks.
struct GivenTotpCode(String);

impl passbolt_sdk::MfaProvider for GivenTotpCode {
    fn get_totp_code(&self) -> Result<String, PassboltError> {
        Ok(self.0.clone())
    }
}

/// `options[name]`, if `options` is an object holding it.
/// The `csrfTokenProvider` and `fetch` of `options`.
fn js_functions(options: &JsValue) -> JsFunctions {
    let function = |name: &str| option(options, name).and_then(|value| value.dyn_into().ok());
    JsFunctions {
        csrf_token_provider: function("csrfTokenProvider"),
        fetch: function("fetch"),
    }
}

fn option(options: &JsValue, name: &str) -> Option<JsValue> {
    if !options.is_object() {
        return None;
    }
    js_sys::Reflect::get(options, &JsValue::from_str(name))
        .ok()
        .filter(|value| !value.is_undefined() && !value.is_null())
}

/// Decrypted secret as exposed to JS.
///
/// `SecretData.raw` is not serialized by the SDK, so the password of a
/// "password-string" resource is folded into `password` here.
/// The engine of the `openpgp` option: the OpenPGP.js it gives, else rpgp.
fn openpgp_of(options: &JsValue) -> passbolt_sdk::OpenPgp {
    #[cfg(all(target_arch = "wasm32", feature = "openpgpjs"))]
    if let Some(openpgp) = option(options, "openpgp") {
        return passbolt_sdk::OpenPgp::openpgpjs(&openpgp);
    }
    let _ = options;
    passbolt_sdk::OpenPgp::default()
}

#[derive(Serialize)]
struct JsSecretData {
    password: Option<String>,
    description: Option<String>,
    totp: Option<TotpData>,
}

impl From<SecretData> for JsSecretData {
    fn from(secret: SecretData) -> Self {
        Self {
            password: secret.password.or(secret.raw),
            description: secret.description,
            totp: secret.totp,
        }
    }
}

/// `listResources(filter)`.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ResourceFilter {
    search: Option<String>,
    favorites_only: Option<bool>,
    owned_by_me: Option<bool>,
}

/// `listResourceViews(filter)`.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ResourceViewFilter {
    search: Option<String>,
    with_secrets: Option<bool>,
    favorites_only: Option<bool>,
    owned_by_me: Option<bool>,
}

/// `listFolders(filter)`.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FolderFilter {
    search: Option<String>,
}

/// `listUsers(filter)`.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UserFilter {
    search: Option<String>,
    group_id: Option<String>,
    admin_only: Option<bool>,
}

/// `shareResource(id, share)`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Share {
    user_ids: Option<Vec<String>>,
    group_ids: Option<Vec<String>>,
    permission_type: i32,
}

/// `shareFolder(id, share)`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FolderShare {
    user_ids: Option<Vec<String>>,
    group_ids: Option<Vec<String>>,
    permission_type: i32,
    with_content: Option<bool>,
}

/// `createUser(newUser)`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NewUser {
    username: String,
    first_name: String,
    last_name: String,
    role: Option<String>,
}

/// `updateUser(id, changes)`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UserChanges {
    first_name: Option<String>,
    last_name: Option<String>,
    role: Option<String>,
}

/// `createGroup(newGroup)`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NewGroup {
    name: String,
    member_ids: Option<Vec<String>>,
    manager_ids: Option<Vec<String>>,
}

/// `updateGroup(id, changes)`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GroupChanges {
    name: Option<String>,
    add_member_ids: Option<Vec<String>>,
    add_manager_ids: Option<Vec<String>>,
    remove_member_ids: Option<Vec<String>>,
}

/// The pins are the armored server key and the metadata key fingerprint; empty for none.
fn build_sdk_config(
    server_url: String,
    private_key_armored: String,
    passphrase: String,
    server_public_key: String,
    metadata_key_fingerprint: String,
) -> SdkConfig {
    SdkConfig {
        server_url,
        private_key_armored,
        passphrase: secrecy::SecretString::from(passphrase),
        mfa_mode: String::new(),
        mfa_totp_token: String::new(),
        mfa_totp_offset: 0,
        mfa_retrys: 0,
        tls_skip_verify: false,
        tls_client_cert: String::new(),
        tls_client_private_key: String::new(),
        proxy: String::new(),
        server_public_key,
        metadata_key_fingerprint,
        server_verify_enc_token: String::new(),
        server_verify_token: String::new(),
        openpgp: passbolt_sdk::OpenPgp::default(),
    }
}

// ── PassboltSession ──────────────────────────────────────────────────────────

/// Authenticated Passbolt session for CRUD operations.
///
/// Usage from JS:
/// ```js
/// const session = await PassboltSession.login(serverUrl, privateKey, passphrase, {
///   csrfTokenProvider: async () => (await browser.cookies.get({ name: "csrfToken", url: serverUrl }))?.value,
///   totpCode: "123456",
/// });
/// const resources = await session.listResources();
/// await session.logout();
/// ```
/// The passphrase of a locked session, asked to a JS function: `() => string | Promise<string>`.
struct JsPassphraseProvider(send_wrapper::SendWrapper<js_sys::Function>);

impl passbolt_sdk::PassphraseProvider for JsPassphraseProvider {
    fn passphrase(&self) -> passbolt_sdk::PassphraseFuture<'_> {
        let answer = self.0.call0(&JsValue::NULL);
        Box::pin(send_wrapper::SendWrapper::new(async move {
            let refused =
                |reason: String| PassboltError::Auth(passbolt_sdk::AuthError::LoginFailed(reason));
            let mut value = answer
                .map_err(|error| refused(format!("the passphrase provider failed: {error:?}")))?;
            if let Some(promise) = value.dyn_ref::<js_sys::Promise>() {
                value = wasm_bindgen_futures::JsFuture::from(promise.clone())
                    .await
                    .map_err(|error| {
                        refused(format!("the passphrase provider failed: {error:?}"))
                    })?;
            }
            value
                .as_string()
                .map(secrecy::SecretString::from)
                .ok_or_else(|| refused("the passphrase provider gave no passphrase".into()))
        }))
    }
}

fn request_method(method: &str) -> Result<passbolt_sdk::RequestMethod, JsValue> {
    match method.to_ascii_uppercase().as_str() {
        "GET" => Ok(passbolt_sdk::RequestMethod::Get),
        "POST" => Ok(passbolt_sdk::RequestMethod::Post),
        "PUT" => Ok(passbolt_sdk::RequestMethod::Put),
        "DELETE" => Ok(passbolt_sdk::RequestMethod::Delete),
        _ => Err(invalid_argument(format!(
            "unsupported method {method}: GET, POST, PUT or DELETE"
        ))),
    }
}

#[wasm_bindgen]
pub struct PassboltSession {
    client: Client,
}

#[wasm_bindgen]
impl PassboltSession {
    /// Authenticate against a Passbolt server and return a session.
    ///
    /// `options` (optional):
    /// - `csrfTokenProvider`: function returning the `csrfToken` cookie, or a promise of it,
    ///   e.g. with `browser.cookies.get` in an extension. Default: `document.cookie`, readable
    ///   by pages served by Passbolt only, or in Node the cookie the server set.
    /// - `fetch`: the function sending the requests, called as `fetch(url, init)`, e.g.
    ///   undici's with a proxy or a TLS setting. Default: the global `fetch`.
    /// - `totpCode`: the TOTP code to answer the MFA challenge with.
    /// - `serverPublicKey`: the armored server key pinned with `fetchServerKey`; each login
    ///   then checks the server holds its private key.
    /// - `metadataKeyFingerprint`: the shared metadata key pinned with
    ///   `metadataKeyFingerprint()`; shared metadata is then only encrypted for that key.
    /// - `openpgp`: the OpenPGP.js module (`import * as openpgp from "openpgp"`), to read and
    ///   write messages with it, as the browser extension does. Default: rpgp.
    #[wasm_bindgen]
    pub async fn login(
        #[wasm_bindgen(js_name = "serverUrl")] server_url: String,
        #[wasm_bindgen(js_name = "privateKeyArmored")] private_key_armored: String,
        passphrase: String,
        options: Option<LoginOptions>,
    ) -> Result<Self, JsValue> {
        let options = options.map_or(JsValue::UNDEFINED, JsValue::from);
        let mfa_provider = option(&options, "totpCode")
            .and_then(|code| code.as_string())
            .map(|code| Box::new(GivenTotpCode(code)) as Box<dyn passbolt_sdk::MfaProvider>);
        let http = WasmHttpClient::with_functions(js_functions(&options));
        let pin = |name: &str| {
            option(&options, name)
                .and_then(|value| value.as_string())
                .unwrap_or_default()
        };
        let mut config = build_sdk_config(
            server_url,
            private_key_armored,
            passphrase,
            pin("serverPublicKey"),
            pin("metadataKeyFingerprint"),
        );
        config.openpgp = openpgp_of(&options);

        let client = Client::login(http, &config, mfa_provider, 1)
            .await
            .map_err(to_js_error)?;

        Ok(Self { client })
    }

    /// The server public key to pin, `{ fingerprint, armoredKey }`, the fingerprint computed
    /// from the key: show it to the user, then pass `armoredKey` as `serverPublicKey`.
    /// `options.fetch` sends the request, as for `login`.
    #[wasm_bindgen(js_name = "fetchServerKey", unchecked_return_type = "ServerKey")]
    pub async fn fetch_server_key(
        #[wasm_bindgen(js_name = "serverUrl")] server_url: String,
        options: Option<FetchServerKeyOptions>,
    ) -> Result<JsValue, JsValue> {
        let options = options.map_or(JsValue::UNDEFINED, JsValue::from);
        let http = WasmHttpClient::with_functions(js_functions(&options));
        let (fingerprint, armored_key) = passbolt_sdk::auth::fetch_server_key(
            &http,
            server_url.trim_end_matches('/'),
            &passbolt_sdk::OpenPgp::default(),
        )
        .await
        .map_err(to_js_error)?;
        to_js_value(&serde_json::json!({ "fingerprint": fingerprint, "armoredKey": armored_key }))
    }

    /// The fingerprint of the active shared metadata key, to pin as `metadataKeyFingerprint`;
    /// `undefined` without one.
    #[wasm_bindgen(js_name = "metadataKeyFingerprint")]
    pub async fn metadata_key_fingerprint(&self) -> Result<Option<String>, JsValue> {
        let metadata_keys = self.client.metadata_keys().await.map_err(to_js_error)?;
        Ok(metadata_keys.active_fingerprint())
    }

    /// The ID of the logged-in user.
    #[wasm_bindgen(getter, js_name = "userId")]
    pub fn user_id(&self) -> String {
        self.client.user_id.clone()
    }

    /// The server URL.
    #[wasm_bindgen(getter, js_name = "baseUrl")]
    pub fn base_url(&self) -> String {
        self.client.base_url.clone()
    }

    /// A session on the one the browser already holds for `serverUrl` (its cookies), opened by
    /// another component, as the browser extension opens its own: no login, and nothing ends
    /// the session but `logout()`. The user is the one of the session, checked to own
    /// `privateKeyArmored`. Without `passphrase`, the session is locked: it asks the passphrase
    /// provider, or waits for `unlock`. Rejects with `SESSION_EXPIRED` when the server no
    /// longer knows the session, with `MFA_REQUIRED` while it waits for MFA.
    ///
    /// `options`: `csrfTokenProvider`, `fetch`, `metadataKeyFingerprint` and `openpgp`, as for
    /// `login`.
    #[wasm_bindgen]
    pub async fn resume(
        #[wasm_bindgen(js_name = "serverUrl")] server_url: String,
        #[wasm_bindgen(js_name = "privateKeyArmored")] private_key_armored: String,
        passphrase: Option<String>,
        options: Option<ResumeOptions>,
    ) -> Result<Self, JsValue> {
        let options = options.map_or(JsValue::UNDEFINED, JsValue::from);
        let http = WasmHttpClient::with_functions(js_functions(&options));
        let mut config = build_sdk_config(
            server_url,
            private_key_armored,
            passphrase.unwrap_or_default(),
            String::new(),
            option(&options, "metadataKeyFingerprint")
                .and_then(|value| value.as_string())
                .unwrap_or_default(),
        );
        config.openpgp = openpgp_of(&options);
        let client = Client::resume(http, &config).await.map_err(to_js_error)?;
        Ok(Self { client })
    }

    /// Send `method` (`GET`, `POST`, `PUT`, `DELETE`) to `path`, a path of the server with its
    /// query (`/rbacs/me.json`), with the JSON `body`; the `body` of the answer, with the CSRF
    /// token, the MFA handling and the errors of the session.
    #[wasm_bindgen]
    pub async fn request(
        &self,
        method: String,
        path: String,
        #[wasm_bindgen(unchecked_param_type = "unknown")] body: JsValue,
    ) -> Result<JsValue, JsValue> {
        let method = request_method(&method)?;
        let body: Option<serde_json::Value> = if body.is_undefined() || body.is_null() {
            None
        } else {
            Some(from_js(body, "body")?)
        };
        let answer: serde_json::Value = self
            .client
            .request(method, &path, body.as_ref())
            .await
            .map_err(to_js_error)?;
        to_js_value(&answer)
    }

    /// Send `method` to `path` with `body` of `contentType` (a file, a form): the answer as the
    /// server sent it, `{ status, headers, body }`, whatever its status.
    #[wasm_bindgen(js_name = "requestRaw", unchecked_return_type = "RawResponse")]
    pub async fn request_raw(
        &self,
        method: String,
        path: String,
        body: Option<Vec<u8>>,
        #[wasm_bindgen(js_name = "contentType")] content_type: Option<String>,
    ) -> Result<JsValue, JsValue> {
        let method = request_method(&method)?;
        let content_type = content_type.unwrap_or_else(|| "application/json".into());
        let body = body
            .as_deref()
            .map(|data| passbolt_sdk::RequestBody::Bytes {
                content_type: &content_type,
                data,
            });
        let response = self
            .client
            .request_raw(method, &path, body)
            .await
            .map_err(to_js_error)?;
        let answer = js_sys::Object::new();
        let set = |name: &str, value: &JsValue| {
            let _ = js_sys::Reflect::set(&answer, &JsValue::from_str(name), value);
        };
        set("status", &JsValue::from(response.status));
        let headers = js_sys::Object::new();
        for (name, value) in &response.headers {
            let _ = js_sys::Reflect::set(
                &headers,
                &JsValue::from_str(&name.to_ascii_lowercase()),
                &JsValue::from_str(value),
            );
        }
        set("headers", &headers);
        set("body", &js_sys::Uint8Array::from(response.body.as_slice()));
        Ok(answer.into())
    }

    /// Forget the passphrase and what was decrypted with it, without logging out.
    #[wasm_bindgen]
    pub fn lock(&self) {
        self.client.lock();
    }

    /// Unlock with `passphrase`, checked without the network; rejects with `WRONG_PASSPHRASE`.
    #[wasm_bindgen]
    pub async fn unlock(&self, passphrase: String) -> Result<(), JsValue> {
        self.client
            .unlock(secrecy::SecretString::from(passphrase))
            .await
            .map_err(to_js_error)
    }

    /// Whether the session holds no passphrase.
    #[wasm_bindgen(js_name = "isLocked")]
    pub fn is_locked(&self) -> bool {
        self.client.is_locked()
    }

    /// Ask `provider` for the passphrase whenever the locked session needs it (the browser
    /// extension reads it from its `storage.session`); `undefined` to stop asking.
    #[wasm_bindgen(js_name = "setPassphraseProvider")]
    pub fn set_passphrase_provider(
        &self,
        #[wasm_bindgen(unchecked_param_type = "PassphraseProvider | undefined")] provider: JsValue,
    ) -> Result<(), JsValue> {
        let provider = if provider.is_undefined() || provider.is_null() {
            None
        } else {
            let function: js_sys::Function = provider.dyn_into().map_err(|_| {
                invalid_argument("the passphrase provider is not a function".into())
            })?;
            Some(
                std::sync::Arc::new(JsPassphraseProvider(send_wrapper::SendWrapper::new(
                    function,
                ))) as std::sync::Arc<dyn passbolt_sdk::PassphraseProvider>,
            )
        };
        self.client.set_passphrase_provider(provider);
        Ok(())
    }

    /// What the session decrypted (the shared metadata keys, the session keys), as a string to
    /// give `importSessionCache` in the next session of the user: secrets in the clear, to keep
    /// where the passphrase is kept (`storage.session`), and to drop with it.
    #[wasm_bindgen(js_name = "exportSessionCache")]
    pub fn export_session_cache(&self) -> Result<String, JsValue> {
        self.client
            .export_session_cache()
            .map(|cache| cache.to_string())
            .map_err(to_js_error)
    }

    /// Hold again what `exportSessionCache` gave; rejects for another user, and with `LOCKED`
    /// while the session is locked.
    #[wasm_bindgen(js_name = "importSessionCache")]
    pub fn import_session_cache(&self, cache: String) -> Result<(), JsValue> {
        self.client
            .import_session_cache(&cache)
            .map_err(to_js_error)
    }

    /// Terminate the server-side session.
    #[wasm_bindgen]
    pub async fn logout(&self) -> Result<(), JsValue> {
        self.client.logout().await.map_err(to_js_error)
    }

    /// Keep the session alive, as the browser extension does every few minutes.
    #[wasm_bindgen(js_name = "keepAlive")]
    pub async fn keep_alive(&self) -> Result<(), JsValue> {
        self.client.keep_alive().await.map_err(to_js_error)
    }

    /// Check if the session is still valid.
    #[wasm_bindgen(js_name = "checkAuth")]
    pub async fn check_auth(&self) -> Result<bool, JsValue> {
        self.client.check_auth_status().await.map_err(to_js_error)
    }

    // ── Resources ────────────────────────────────────────────────────────

    /// List all resources (with secrets and permissions), or those whose name holds `search`,
    /// among the favorites with `favoritesOnly`, among those the user owns with `ownedByMe`.
    #[wasm_bindgen(js_name = "listResources", unchecked_return_type = "Resource[]")]
    pub async fn list_resources(
        &self,
        #[wasm_bindgen(unchecked_optional_param_type = "ResourceFilter")] filter: JsValue,
    ) -> Result<JsValue, JsValue> {
        let filter: ResourceFilter = options_from_js(filter, "filter")?;
        let query = passbolt_sdk::ResourceQuery {
            search: filter.search,
            favorites_only: filter.favorites_only.unwrap_or_default(),
            owned_by_me: filter.owned_by_me.unwrap_or_default(),
            ..Default::default()
        };
        let resources = self
            .client
            .get_resources(query)
            .await
            .map_err(to_js_error)?;
        to_js_value(&resources)
    }

    /// Get a single resource by ID.
    #[wasm_bindgen(js_name = "getResource", unchecked_return_type = "Resource")]
    pub async fn get_resource(&self, id: String) -> Result<JsValue, JsValue> {
        let resource = self.client.get_resource(&id).await.map_err(to_js_error)?;
        to_js_value(&resource)
    }

    /// Get the resources of these IDs.
    #[wasm_bindgen(js_name = "getResourcesByIds", unchecked_return_type = "Resource[]")]
    pub async fn get_resources_by_ids(&self, ids: Vec<String>) -> Result<JsValue, JsValue> {
        let resources = self
            .client
            .get_resources_by_ids(&ids)
            .await
            .map_err(to_js_error)?;
        to_js_value(&resources)
    }

    /// Get permissions for a resource.
    #[wasm_bindgen(
        js_name = "getResourcePermissions",
        unchecked_return_type = "Permission[]"
    )]
    pub async fn get_resource_permissions(&self, id: String) -> Result<JsValue, JsValue> {
        let permissions = self
            .client
            .get_resource_permissions(&id)
            .await
            .map_err(to_js_error)?;
        to_js_value(&permissions)
    }

    /// Decrypt a resource's secret. Returns the plaintext secret data as JSON.
    #[wasm_bindgen(
        js_name = "decryptResourceSecret",
        unchecked_return_type = "SecretData"
    )]
    pub async fn decrypt_resource_secret(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Resource")] resource: JsValue,
    ) -> Result<JsValue, JsValue> {
        let resource: passbolt_sdk::types::Resource = from_js(resource, "resource")?;
        let secret = self
            .client
            .decrypt_resource_secret(&resource)
            .await
            .map_err(to_js_error)?;
        to_js_value(&JsSecretData::from(secret))
    }

    /// A resource with its v5 metadata and its secret decrypted, for every resource type:
    /// `name`, `username`, `uris`, `description`, `password`, `metadata`, `secret`…
    #[wasm_bindgen(js_name = "getResourceView", unchecked_return_type = "ResourceView")]
    pub async fn get_resource_view(&self, id: String) -> Result<JsValue, JsValue> {
        let view = passbolt_sdk::resource::get::get_resource_view(&self.client, &id)
            .await
            .map_err(to_js_error)?;
        to_js_value(&view)
    }

    /// Resources with their v5 metadata decrypted, searched by their decrypted name; their
    /// secrets too with `withSecrets`, else their `password` is null. `favoritesOnly` and
    /// `ownedByMe` filter as in `listResources`. A resource that cannot be decrypted has an
    /// `error`.
    #[wasm_bindgen(
        js_name = "listResourceViews",
        unchecked_return_type = "ResourceView[]"
    )]
    pub async fn list_resource_views(
        &self,
        #[wasm_bindgen(unchecked_optional_param_type = "ResourceViewFilter")] filter: JsValue,
    ) -> Result<JsValue, JsValue> {
        let filter: ResourceViewFilter = options_from_js(filter, "filter")?;
        let with_secrets = filter.with_secrets.unwrap_or_default();
        let query = passbolt_sdk::ResourceQuery {
            search: filter.search,
            favorites_only: filter.favorites_only.unwrap_or_default(),
            owned_by_me: filter.owned_by_me.unwrap_or_default(),
            ..Default::default()
        };
        let views = passbolt_sdk::resource::list::list_resources(
            &self.client,
            query,
            &[],
            with_secrets.then_some(1),
        )
        .await
        .map_err(to_js_error)?;
        to_js_value(&views)
    }

    /// Whether the server keeps passkeys: it lists their resource type.
    #[wasm_bindgen(js_name = "passkeysAvailable")]
    pub async fn passkeys_available(&self) -> Result<bool, JsValue> {
        passbolt_sdk::passkey::passkeys_available(&self.client)
            .await
            .map_err(to_js_error)
    }

    /// The passkey settings of the organization: `{enabled, userVerificationPolicy,
    /// interceptionEnabled}`.
    #[wasm_bindgen(js_name = "passkeySettings", unchecked_return_type = "PasskeySettings")]
    pub async fn passkey_settings(&self) -> Result<JsValue, JsValue> {
        let settings = passbolt_sdk::passkey::settings::passkey_settings(&self.client)
            .await
            .map_err(to_js_error)?;
        to_js_value(&serde_json::json!({
            "enabled": settings.enabled,
            "userVerificationPolicy": match settings.user_verification_policy {
                passbolt_sdk::passkey::settings::UserVerificationPolicy::UserChoice => "user_choice",
                passbolt_sdk::passkey::settings::UserVerificationPolicy::Strict => "strict",
            },
            "interceptionEnabled": settings.interception_enabled,
        }))
    }

    /// How the user chose to be verified when a website requires it: `strict`, `non_strict`, or
    /// null until they choose.
    #[wasm_bindgen(
        js_name = "passkeyVerificationPreference",
        unchecked_return_type = "PasskeyVerificationPreference | null"
    )]
    pub async fn passkey_verification_preference(&self) -> Result<JsValue, JsValue> {
        let preference =
            passbolt_sdk::passkey::settings::passkey_verification_preference(&self.client)
                .await
                .map_err(to_js_error)?;
        to_js_value(&preference)
    }

    /// Choose how the user is verified when a website requires it, when the organization lets
    /// users choose; an `API` error 403 otherwise.
    #[wasm_bindgen(js_name = "setPasskeyVerificationPreference")]
    pub async fn set_passkey_verification_preference(
        &self,
        #[wasm_bindgen(unchecked_param_type = "PasskeyVerificationPreference")] preference: JsValue,
    ) -> Result<(), JsValue> {
        let preference = from_js(preference, "passkey verification preference")?;
        passbolt_sdk::passkey::settings::set_passkey_verification_preference(
            &self.client,
            preference,
        )
        .await
        .map_err(to_js_error)
    }

    /// The passkeys of the user answering the request options of the website at `origin`
    /// (`https://example.com`), in their JSON form, for the user to choose one. Without their
    /// secrets: the secret of a passkey is never disclosed.
    #[wasm_bindgen(
        js_name = "findPasskeysForRequest",
        unchecked_return_type = "ResourceView[]"
    )]
    pub async fn find_passkeys_for_request(
        &self,
        origin: String,
        #[wasm_bindgen(unchecked_param_type = "PasskeyRequestOptions")] options: JsValue,
    ) -> Result<JsValue, JsValue> {
        let options: RequestOptions = object_from_js(options, "passkey request options")?;
        let views =
            passbolt_sdk::passkey::find_passkeys_for_request(&self.client, &origin, &options)
                .await
                .map_err(to_js_error)?;
        to_js_value(&views)
    }

    /// Register a new passkey with the website at `origin`, from the creation options it gave
    /// `navigator.credentials.create()` in their JSON form, and keep it as a personal passkey
    /// resource. `userVerified`: the user was verified for it; `name` of the resource, by
    /// default the site name. `response` is what `create()` resolves to.
    #[wasm_bindgen(
        js_name = "registerPasskey",
        unchecked_return_type = "PasskeyRegistration"
    )]
    pub async fn register_passkey(
        &self,
        origin: String,
        #[wasm_bindgen(unchecked_param_type = "PasskeyCreationOptions")] options: JsValue,
        #[wasm_bindgen(js_name = "userVerified")] user_verified: bool,
        name: Option<String>,
    ) -> Result<JsValue, JsValue> {
        let options: CreationOptions = object_from_js(options, "passkey creation options")?;
        let registration = passbolt_sdk::passkey::register_passkey(
            &self.client,
            &origin,
            &options,
            name.as_deref(),
            user_verified,
        )
        .await
        .map_err(to_js_error)?;
        to_js_value(&serde_json::json!({
            "resourceId": registration.resource.id,
            "response": registration.response,
        }))
    }

    /// Sign in to the website at `origin` with a passkey, from the request options it gave
    /// `navigator.credentials.get()` in their JSON form. `resourceId`: the passkey the user
    /// chose, none for the only one. `response` is what `get()` resolves to.
    #[wasm_bindgen(
        js_name = "authenticateWithPasskey",
        unchecked_return_type = "PasskeyAuthentication"
    )]
    pub async fn authenticate_with_passkey(
        &self,
        origin: String,
        #[wasm_bindgen(unchecked_param_type = "PasskeyRequestOptions")] options: JsValue,
        #[wasm_bindgen(js_name = "userVerified")] user_verified: bool,
        #[wasm_bindgen(js_name = "resourceId")] resource_id: Option<String>,
    ) -> Result<JsValue, JsValue> {
        let options: RequestOptions = object_from_js(options, "passkey request options")?;
        let authentication = passbolt_sdk::passkey::authenticate_with_passkey(
            &self.client,
            &origin,
            &options,
            resource_id.as_deref(),
            user_verified,
        )
        .await
        .map_err(to_js_error)?;
        to_js_value(&serde_json::json!({
            "resourceId": authentication.resource_id,
            "response": authentication.response,
        }))
    }

    /// Create a resource of any type from `{name, resource_type?, username?, uris?, password?,
    /// totp?, note?, pin_code?, custom_fields?, metadata_fields?, secret_fields?, …}`.
    /// The type follows the fields and the server's default version when not given.
    #[wasm_bindgen(js_name = "createResource", unchecked_return_type = "Resource")]
    pub async fn create_resource(
        &self,
        #[wasm_bindgen(js_name = "newResource", unchecked_param_type = "NewResource")]
        new_resource: JsValue,
    ) -> Result<JsValue, JsValue> {
        let new_resource: passbolt_sdk::resource::create::NewResource =
            from_js(new_resource, "resource")?;
        let resource = passbolt_sdk::resource::create::create_resource(&self.client, &new_resource)
            .await
            .map_err(to_js_error)?;
        to_js_value(&resource)
    }

    /// Update a resource from the fields to change: `{name?, password?, totp?, remove_totp?,
    /// expired?, …}`; `expired: null` clears the expiry.
    #[wasm_bindgen(js_name = "updateResource", unchecked_return_type = "Resource")]
    pub async fn update_resource(
        &self,
        id: String,
        #[wasm_bindgen(unchecked_param_type = "ResourceChanges")] changes: JsValue,
    ) -> Result<JsValue, JsValue> {
        let changes: passbolt_sdk::resource::update::ResourceChanges = from_js(changes, "changes")?;
        let resource = passbolt_sdk::resource::update::update_resource(&self.client, &id, &changes)
            .await
            .map_err(to_js_error)?;
        to_js_value(&resource)
    }

    /// Share a resource with users and groups (`permissionType` 1, 7 or 15), or revoke with -1.
    #[wasm_bindgen(js_name = "shareResource")]
    pub async fn share_resource(
        &self,
        id: String,
        #[wasm_bindgen(unchecked_param_type = "Share")] share: JsValue,
    ) -> Result<(), JsValue> {
        let share: Share = object_from_js(share, "share")?;
        passbolt_sdk::resource::share::share_resource(
            &self.client,
            &id,
            &share.user_ids.unwrap_or_default(),
            &share.group_ids.unwrap_or_default(),
            share.permission_type,
        )
        .await
        .map_err(to_js_error)
    }

    /// Share a folder, and with `withContent` the sub-folders and resources the user owns.
    #[wasm_bindgen(js_name = "shareFolder")]
    pub async fn share_folder(
        &self,
        id: String,
        #[wasm_bindgen(unchecked_param_type = "FolderShare")] share: JsValue,
    ) -> Result<(), JsValue> {
        let share: FolderShare = object_from_js(share, "share")?;
        passbolt_sdk::folder::share::share_folder(
            &self.client,
            &id,
            &share.user_ids.unwrap_or_default(),
            &share.group_ids.unwrap_or_default(),
            share.permission_type,
            share.with_content.unwrap_or_default(),
        )
        .await
        .map_err(to_js_error)
    }

    /// Move a resource into a folder, or to the root without one.
    #[wasm_bindgen(js_name = "moveResource")]
    pub async fn move_resource(
        &self,
        id: String,
        #[wasm_bindgen(js_name = "folderId")] folder_id: Option<String>,
    ) -> Result<(), JsValue> {
        self.client
            .move_resource(&id, folder_id.as_deref())
            .await
            .map_err(to_js_error)
    }

    /// Move a folder into another one, or to the root without one.
    #[wasm_bindgen(js_name = "moveFolder")]
    pub async fn move_folder(
        &self,
        id: String,
        #[wasm_bindgen(js_name = "folderId")] folder_id: Option<String>,
    ) -> Result<(), JsValue> {
        self.client
            .move_folder(&id, folder_id.as_deref())
            .await
            .map_err(to_js_error)
    }

    /// Delete a resource.
    #[wasm_bindgen(js_name = "deleteResource")]
    pub async fn delete_resource(&self, id: String) -> Result<(), JsValue> {
        self.client.delete_resource(&id).await.map_err(to_js_error)
    }

    /// Delete several resources.
    #[wasm_bindgen(js_name = "deleteResources")]
    pub async fn delete_resources(&self, ids: Vec<String>) -> Result<(), JsValue> {
        self.client
            .delete_resources(&ids)
            .await
            .map_err(to_js_error)
    }

    // ── Favorites ────────────────────────────────────────────────────────

    /// Add a resource to the favorites; the favorite's `id` removes it.
    #[wasm_bindgen(js_name = "addFavorite", unchecked_return_type = "Favorite")]
    pub async fn add_favorite(
        &self,
        #[wasm_bindgen(js_name = "resourceId")] resource_id: String,
    ) -> Result<JsValue, JsValue> {
        let favorite = self
            .client
            .add_favorite(&resource_id)
            .await
            .map_err(to_js_error)?;
        to_js_value(&favorite)
    }

    /// Remove a favorite.
    #[wasm_bindgen(js_name = "removeFavorite")]
    pub async fn remove_favorite(
        &self,
        #[wasm_bindgen(js_name = "favoriteId")] favorite_id: String,
    ) -> Result<(), JsValue> {
        self.client
            .remove_favorite(&favorite_id)
            .await
            .map_err(to_js_error)
    }

    // ── Folders ──────────────────────────────────────────────────────────

    /// List all folders, or those whose name holds `search`.
    #[wasm_bindgen(js_name = "listFolders", unchecked_return_type = "Folder[]")]
    pub async fn list_folders(
        &self,
        #[wasm_bindgen(unchecked_optional_param_type = "FolderFilter")] filter: JsValue,
    ) -> Result<JsValue, JsValue> {
        let filter: FolderFilter = options_from_js(filter, "filter")?;
        let query = passbolt_sdk::FolderQuery {
            search: filter.search,
            ..Default::default()
        };
        let folders = self.client.get_folders(query).await.map_err(to_js_error)?;
        to_js_value(&folders)
    }

    /// Get a single folder by ID.
    #[wasm_bindgen(js_name = "getFolder", unchecked_return_type = "Folder")]
    pub async fn get_folder(&self, id: String) -> Result<JsValue, JsValue> {
        let folder = self.client.get_folder(&id).await.map_err(to_js_error)?;
        to_js_value(&folder)
    }

    /// Create a folder, at the root or in `parentId`; in a parent folder it gets the
    /// parent's permissions.
    #[wasm_bindgen(js_name = "createFolder", unchecked_return_type = "Folder")]
    pub async fn create_folder(
        &self,
        name: String,
        #[wasm_bindgen(js_name = "parentId")] folder_parent_id: Option<String>,
    ) -> Result<JsValue, JsValue> {
        let folder = passbolt_sdk::folder::create::create_folder(
            &self.client,
            &name,
            folder_parent_id.as_deref(),
        )
        .await
        .map_err(to_js_error)?;
        to_js_value(&folder)
    }

    /// Rename a folder.
    #[wasm_bindgen(js_name = "renameFolder", unchecked_return_type = "Folder")]
    pub async fn rename_folder(&self, id: String, name: String) -> Result<JsValue, JsValue> {
        let payload = passbolt_sdk::types::UpdateFolderPayload { name };
        let folder = self
            .client
            .update_folder(&id, &payload)
            .await
            .map_err(to_js_error)?;
        to_js_value(&folder)
    }

    /// Delete a folder; its content moves to the root.
    #[wasm_bindgen(js_name = "deleteFolder")]
    pub async fn delete_folder(&self, id: String) -> Result<(), JsValue> {
        self.client.delete_folder(&id).await.map_err(to_js_error)
    }

    /// Delete a folder with its sub-folders and the resources the user may delete in them.
    #[wasm_bindgen(js_name = "deleteFolderWithContent")]
    pub async fn delete_folder_with_content(&self, id: String) -> Result<(), JsValue> {
        self.client
            .delete_folder_with_content(&id)
            .await
            .map_err(to_js_error)
    }

    /// Get permissions for a folder.
    #[wasm_bindgen(
        js_name = "getFolderPermissions",
        unchecked_return_type = "Permission[]"
    )]
    pub async fn get_folder_permissions(&self, id: String) -> Result<JsValue, JsValue> {
        let permissions = self
            .client
            .get_folder_permissions(&id)
            .await
            .map_err(to_js_error)?;
        to_js_value(&permissions)
    }

    /// The folders as a tree: `[{ folder, children: [...] }]`, the root folders first.
    #[wasm_bindgen(js_name = "getFolderTree", unchecked_return_type = "FolderTreeNode[]")]
    pub async fn get_folder_tree(&self) -> Result<JsValue, JsValue> {
        let folders = self
            .client
            .get_folders(passbolt_sdk::FolderQuery::default())
            .await
            .map_err(to_js_error)?;
        to_js_value(&passbolt_sdk::build_folder_tree(&folders))
    }

    // ── Users ────────────────────────────────────────────────────────────

    /// List all users, or those matching `search`, members of `groupId`, admins with `adminOnly`.
    #[wasm_bindgen(js_name = "listUsers", unchecked_return_type = "User[]")]
    pub async fn list_users(
        &self,
        #[wasm_bindgen(unchecked_optional_param_type = "UserFilter")] filter: JsValue,
    ) -> Result<JsValue, JsValue> {
        let filter: UserFilter = options_from_js(filter, "filter")?;
        let query = passbolt_sdk::UserQuery {
            search: filter.search,
            group_ids: filter.group_id.into_iter().collect(),
            admin_only: filter.admin_only.unwrap_or_default(),
            ..Default::default()
        };
        let users = self.client.get_users(query).await.map_err(to_js_error)?;
        to_js_value(&users)
    }

    /// Get a user by ID.
    #[wasm_bindgen(js_name = "getUser", unchecked_return_type = "User")]
    pub async fn get_user(&self, id: String) -> Result<JsValue, JsValue> {
        let user = self.client.get_user(&id).await.map_err(to_js_error)?;
        to_js_value(&user)
    }

    /// Create a user from `{ username, firstName, lastName, role? }`, the role `user` (default)
    /// or `admin`.
    #[wasm_bindgen(js_name = "createUser", unchecked_return_type = "User")]
    pub async fn create_user(
        &self,
        #[wasm_bindgen(js_name = "newUser", unchecked_param_type = "NewUser")] new_user: JsValue,
    ) -> Result<JsValue, JsValue> {
        let new_user: NewUser = object_from_js(new_user, "user")?;
        let user = passbolt_sdk::user::create::create_user(
            &self.client,
            &new_user.username,
            &new_user.first_name,
            &new_user.last_name,
            new_user.role.as_deref().unwrap_or("user"),
        )
        .await
        .map_err(to_js_error)?;
        to_js_value(&user)
    }

    /// Update a user's names or role from `{ firstName?, lastName?, role? }`; a missing field
    /// keeps its value.
    #[wasm_bindgen(js_name = "updateUser", unchecked_return_type = "User")]
    pub async fn update_user(
        &self,
        id: String,
        #[wasm_bindgen(unchecked_param_type = "UserChanges")] changes: JsValue,
    ) -> Result<JsValue, JsValue> {
        let changes: UserChanges = object_from_js(changes, "changes")?;
        let user = passbolt_sdk::user::update::update_user(
            &self.client,
            &id,
            changes.first_name.as_deref(),
            changes.last_name.as_deref(),
            changes.role.as_deref(),
        )
        .await
        .map_err(to_js_error)?;
        to_js_value(&user)
    }

    /// Delete a user.
    #[wasm_bindgen(js_name = "deleteUser")]
    pub async fn delete_user(&self, id: String) -> Result<(), JsValue> {
        self.client.delete_user(&id).await.map_err(to_js_error)
    }

    /// Preview the impact of deleting a user.
    #[wasm_bindgen(
        js_name = "deleteUserDryRun",
        unchecked_return_type = "UserDeleteDryRun"
    )]
    pub async fn delete_user_dry_run(&self, id: String) -> Result<JsValue, JsValue> {
        let dry_run = self
            .client
            .delete_user_dry_run(&id)
            .await
            .map_err(to_js_error)?;
        to_js_value(&dry_run)
    }

    /// Get the currently logged-in user.
    #[wasm_bindgen(js_name = "getMe", unchecked_return_type = "User")]
    pub async fn get_me(&self) -> Result<JsValue, JsValue> {
        let me = self.client.get_me().await.map_err(to_js_error)?;
        to_js_value(&me)
    }

    /// What blocks deleting the user: what they alone own or manage, as `{ resources, folders, groups,
    /// groups_to_delete }`.
    #[wasm_bindgen(
        js_name = "userDeleteBlockers",
        unchecked_return_type = "DeleteBlockers"
    )]
    pub async fn user_delete_blockers(&self, id: String) -> Result<JsValue, JsValue> {
        let blockers = self
            .client
            .user_delete_blockers(&id)
            .await
            .map_err(to_js_error)?;
        to_js_value(&blockers)
    }

    /// Delete a user, giving what they alone own or manage to `successorId`, a user or a group that
    /// already has access to it.
    #[wasm_bindgen(js_name = "deleteUserWithTransfer")]
    pub async fn delete_user_with_transfer(
        &self,
        id: String,
        #[wasm_bindgen(js_name = "successorId")] successor_id: String,
    ) -> Result<(), JsValue> {
        let blockers = self
            .client
            .user_delete_blockers(&id)
            .await
            .map_err(to_js_error)?;
        if blockers.is_empty() {
            return self.client.delete_user(&id).await.map_err(to_js_error);
        }
        let transfer = blockers.transfer_to(&successor_id).map_err(to_js_error)?;
        self.client
            .delete_user_with_transfer(&id, &transfer)
            .await
            .map_err(to_js_error)
    }

    // ── Groups ───────────────────────────────────────────────────────────

    /// List all groups.
    #[wasm_bindgen(js_name = "listGroups", unchecked_return_type = "Group[]")]
    pub async fn list_groups(&self) -> Result<JsValue, JsValue> {
        let groups = self
            .client
            .get_groups(passbolt_sdk::GroupQuery::default())
            .await
            .map_err(to_js_error)?;
        to_js_value(&groups)
    }

    /// Get a group by ID.
    #[wasm_bindgen(js_name = "getGroup", unchecked_return_type = "Group")]
    pub async fn get_group(&self, id: String) -> Result<JsValue, JsValue> {
        let group = self.client.get_group(&id).await.map_err(to_js_error)?;
        to_js_value(&group)
    }

    /// Create a group from `{ name, memberIds?, managerIds? }`; a manager is also a member.
    #[wasm_bindgen(js_name = "createGroup", unchecked_return_type = "Group")]
    pub async fn create_group(
        &self,
        #[wasm_bindgen(js_name = "newGroup", unchecked_param_type = "NewGroup")] new_group: JsValue,
    ) -> Result<JsValue, JsValue> {
        let new_group: NewGroup = object_from_js(new_group, "group")?;
        let group = passbolt_sdk::group::create::create_group(
            &self.client,
            &new_group.name,
            &new_group.member_ids.unwrap_or_default(),
            &new_group.manager_ids.unwrap_or_default(),
        )
        .await
        .map_err(to_js_error)?;
        to_js_value(&group)
    }

    /// Rename a group and change its members, from `{ name?, addMemberIds?, addManagerIds?,
    /// removeMemberIds? }`: the removed ones first, then the added ones, who get the secrets
    /// of the group's resources. Giving a user the role they have, or removing a non-member,
    /// is an error.
    #[wasm_bindgen(js_name = "updateGroup", unchecked_return_type = "Group")]
    pub async fn update_group(
        &self,
        id: String,
        #[wasm_bindgen(unchecked_param_type = "GroupChanges")] changes: JsValue,
    ) -> Result<JsValue, JsValue> {
        use passbolt_sdk::group::update::update_group;

        let changes: GroupChanges = object_from_js(changes, "changes")?;
        let name = changes.name;
        let add_member_ids = changes.add_member_ids.unwrap_or_default();
        let add_manager_ids = changes.add_manager_ids.unwrap_or_default();
        let remove_member_ids = changes.remove_member_ids.unwrap_or_default();

        let adds = !add_member_ids.is_empty() || !add_manager_ids.is_empty();
        let mut name = name.as_deref();
        let mut group = None;
        if !remove_member_ids.is_empty() {
            group = Some(
                update_group(&self.client, &id, name, &remove_member_ids, &[], true)
                    .await
                    .map_err(to_js_error)?,
            );
            name = None;
        }
        if adds || group.is_none() {
            group = Some(
                update_group(
                    &self.client,
                    &id,
                    name,
                    &add_member_ids,
                    &add_manager_ids,
                    false,
                )
                .await
                .map_err(to_js_error)?,
            );
        }
        to_js_value(&group)
    }

    /// Delete a group.
    #[wasm_bindgen(js_name = "deleteGroup")]
    pub async fn delete_group(&self, id: String) -> Result<(), JsValue> {
        self.client.delete_group(&id).await.map_err(to_js_error)
    }

    /// Preview the impact of deleting a group.
    #[wasm_bindgen(
        js_name = "deleteGroupDryRun",
        unchecked_return_type = "GroupDeleteDryRun"
    )]
    pub async fn delete_group_dry_run(&self, id: String) -> Result<JsValue, JsValue> {
        let dry_run = self
            .client
            .delete_group_dry_run(&id)
            .await
            .map_err(to_js_error)?;
        to_js_value(&dry_run)
    }

    /// What blocks deleting the group: what it alone owns, as `{ resources, folders, groups,
    /// groups_to_delete }`.
    #[wasm_bindgen(
        js_name = "groupDeleteBlockers",
        unchecked_return_type = "DeleteBlockers"
    )]
    pub async fn group_delete_blockers(&self, id: String) -> Result<JsValue, JsValue> {
        let blockers = self
            .client
            .group_delete_blockers(&id)
            .await
            .map_err(to_js_error)?;
        to_js_value(&blockers)
    }

    /// Delete a group, giving what it alone owns to `successorId`, a user or a group that
    /// already has access to it.
    #[wasm_bindgen(js_name = "deleteGroupWithTransfer")]
    pub async fn delete_group_with_transfer(
        &self,
        id: String,
        #[wasm_bindgen(js_name = "successorId")] successor_id: String,
    ) -> Result<(), JsValue> {
        let blockers = self
            .client
            .group_delete_blockers(&id)
            .await
            .map_err(to_js_error)?;
        if blockers.is_empty() {
            return self.client.delete_group(&id).await.map_err(to_js_error);
        }
        let transfer = blockers.transfer_to(&successor_id).map_err(to_js_error)?;
        self.client
            .delete_group_with_transfer(&id, &transfer)
            .await
            .map_err(to_js_error)
    }

    // ── Tags ─────────────────────────────────────────────────────────────

    /// List all tags.
    #[wasm_bindgen(js_name = "getTags", unchecked_return_type = "Tag[]")]
    pub async fn get_tags(&self) -> Result<JsValue, JsValue> {
        let tags = self.client.get_tags().await.map_err(to_js_error)?;
        to_js_value(&tags)
    }

    /// Add a tag to a resource, keeping its other tags; returns the resource's tags.
    #[wasm_bindgen(js_name = "addTagToResource", unchecked_return_type = "Tag[]")]
    pub async fn add_tag_to_resource(
        &self,
        #[wasm_bindgen(js_name = "resourceId")] resource_id: String,
        slug: String,
    ) -> Result<JsValue, JsValue> {
        let tags = self
            .client
            .add_tag_to_resource(&resource_id, &slug)
            .await
            .map_err(to_js_error)?;
        to_js_value(&tags)
    }

    /// Replace all the tags of a resource; returns its tags.
    #[wasm_bindgen(js_name = "setResourceTags", unchecked_return_type = "Tag[]")]
    pub async fn set_resource_tags(
        &self,
        #[wasm_bindgen(js_name = "resourceId")] resource_id: String,
        slugs: Vec<String>,
    ) -> Result<JsValue, JsValue> {
        let tags = self
            .client
            .update_resource_tags(&resource_id, &slugs)
            .await
            .map_err(to_js_error)?;
        to_js_value(&tags)
    }

    /// Rename a tag.
    #[wasm_bindgen(js_name = "renameTag", unchecked_return_type = "Tag")]
    pub async fn rename_tag(&self, id: String, slug: String) -> Result<JsValue, JsValue> {
        let tag = self
            .client
            .update_tag(&id, &slug)
            .await
            .map_err(to_js_error)?;
        to_js_value(&tag)
    }

    /// Delete a tag.
    #[wasm_bindgen(js_name = "deleteTag")]
    pub async fn delete_tag(&self, id: String) -> Result<(), JsValue> {
        self.client.delete_tag(&id).await.map_err(to_js_error)
    }

    // ── Comments ─────────────────────────────────────────────────────────

    /// Get comments for a resource.
    #[wasm_bindgen(js_name = "getComments", unchecked_return_type = "Comment[]")]
    pub async fn get_comments(
        &self,
        #[wasm_bindgen(js_name = "resourceId")] resource_id: String,
    ) -> Result<JsValue, JsValue> {
        let comments = self
            .client
            .get_comments(&resource_id)
            .await
            .map_err(to_js_error)?;
        to_js_value(&comments)
    }

    /// Create a comment on a resource.
    #[wasm_bindgen(js_name = "createComment", unchecked_return_type = "Comment")]
    pub async fn create_comment(
        &self,
        #[wasm_bindgen(js_name = "resourceId")] resource_id: String,
        content: String,
        #[wasm_bindgen(js_name = "parentId")] parent_id: Option<String>,
    ) -> Result<JsValue, JsValue> {
        let comment = self
            .client
            .create_comment(&resource_id, &content, parent_id.as_deref())
            .await
            .map_err(to_js_error)?;
        to_js_value(&comment)
    }

    /// Delete a comment.
    #[wasm_bindgen(js_name = "deleteComment")]
    pub async fn delete_comment(&self, id: String) -> Result<(), JsValue> {
        self.client.delete_comment(&id).await.map_err(to_js_error)
    }

    // ── Sharing ──────────────────────────────────────────────────────────

    /// Search for users and groups (AROs) for sharing.
    #[wasm_bindgen(js_name = "searchAros", unchecked_return_type = "Aro[]")]
    pub async fn search_aros(&self, search: String) -> Result<JsValue, JsValue> {
        let aros = self
            .client
            .search_aros(&search)
            .await
            .map_err(to_js_error)?;
        to_js_value(&aros)
    }

    // ── Password expiry ──────────────────────────────────────────────────

    /// The password expiry settings: `{ id, default_expiry_period, policy_override,
    /// automatic_expiry, automatic_update }`, the period in days.
    #[wasm_bindgen(
        js_name = "getPasswordExpirySettings",
        unchecked_return_type = "PasswordExpirySettings"
    )]
    pub async fn get_password_expiry_settings(&self) -> Result<JsValue, JsValue> {
        let settings = self
            .client
            .get_password_expiry_settings()
            .await
            .map_err(to_js_error)?;
        to_js_value(&settings)
    }

    /// Create or update the password expiry settings (admin).
    #[wasm_bindgen(
        js_name = "savePasswordExpirySettings",
        unchecked_return_type = "PasswordExpirySettings"
    )]
    pub async fn save_password_expiry_settings(
        &self,
        #[wasm_bindgen(unchecked_param_type = "PasswordExpirySettings")] settings: JsValue,
    ) -> Result<JsValue, JsValue> {
        let settings: passbolt_sdk::types::PasswordExpirySettings = from_js(settings, "settings")?;
        let saved = self
            .client
            .save_password_expiry_settings(&settings)
            .await
            .map_err(to_js_error)?;
        to_js_value(&saved)
    }

    /// Delete the password expiry settings (admin): the defaults apply again.
    #[wasm_bindgen(js_name = "deletePasswordExpirySettings")]
    pub async fn delete_password_expiry_settings(&self, id: String) -> Result<(), JsValue> {
        self.client
            .delete_password_expiry_settings(&id)
            .await
            .map_err(to_js_error)
    }

    // ── Password policies ────────────────────────────────────────────────

    /// The password policies of the organization, the `PasswordPoliciesDto` of the extension:
    /// to give to `generateSecret`.
    #[wasm_bindgen(
        js_name = "getPasswordPolicies",
        unchecked_return_type = "PasswordPolicies"
    )]
    pub async fn get_password_policies(&self) -> Result<JsValue, JsValue> {
        let policies = self
            .client
            .get_password_policies()
            .await
            .map_err(to_js_error)?;
        to_js_value(&policies)
    }

    /// Save the password policies of the organization (administrator, Passbolt Pro).
    #[wasm_bindgen(
        js_name = "savePasswordPolicies",
        unchecked_return_type = "PasswordPolicies"
    )]
    pub async fn save_password_policies(
        &self,
        #[wasm_bindgen(unchecked_param_type = "PasswordPolicies")] policies: JsValue,
    ) -> Result<JsValue, JsValue> {
        let policies: PasswordPolicies = object_from_js(policies, "password policies")?;
        let saved = self
            .client
            .save_password_policies(&policies)
            .await
            .map_err(to_js_error)?;
        to_js_value(&saved)
    }

    // ── Resource types and metadata settings ─────────────────────────────

    /// The resource types of the server, with the JSON Schemas of their `definition`.
    #[wasm_bindgen(
        js_name = "listResourceTypes",
        unchecked_return_type = "ResourceType[]"
    )]
    pub async fn list_resource_types(&self) -> Result<JsValue, JsValue> {
        let resource_types = self.client.resource_types().await.map_err(to_js_error)?;
        to_js_value(&*resource_types)
    }

    /// Which metadata versions the organization creates and allows.
    #[wasm_bindgen(
        js_name = "getMetadataTypesSettings",
        unchecked_return_type = "MetadataTypesSettings"
    )]
    pub async fn get_metadata_types_settings(&self) -> Result<JsValue, JsValue> {
        let settings = self
            .client
            .get_metadata_types_settings()
            .await
            .map_err(to_js_error)?;
        to_js_value(&settings)
    }

    /// Save the metadata types settings (admin).
    #[wasm_bindgen(
        js_name = "saveMetadataTypesSettings",
        unchecked_return_type = "MetadataTypesSettings"
    )]
    pub async fn save_metadata_types_settings(
        &self,
        #[wasm_bindgen(unchecked_param_type = "MetadataTypesSettings")] settings: JsValue,
    ) -> Result<JsValue, JsValue> {
        let settings: passbolt_sdk::types::MetadataTypesSettings = from_js(settings, "settings")?;
        let saved = self
            .client
            .save_metadata_types_settings(&settings)
            .await
            .map_err(to_js_error)?;
        to_js_value(&saved)
    }

    /// How metadata keys are used: `{ allow_usage_of_personal_keys, zero_knowledge_key_share }`.
    #[wasm_bindgen(
        js_name = "getMetadataKeysSettings",
        unchecked_return_type = "MetadataKeysSettings"
    )]
    pub async fn get_metadata_keys_settings(&self) -> Result<JsValue, JsValue> {
        let settings = self
            .client
            .get_metadata_keys_settings()
            .await
            .map_err(to_js_error)?;
        to_js_value(&settings)
    }

    /// Save the metadata keys settings (admin).
    #[wasm_bindgen(
        js_name = "saveMetadataKeysSettings",
        unchecked_return_type = "MetadataKeysSettings"
    )]
    pub async fn save_metadata_keys_settings(
        &self,
        #[wasm_bindgen(unchecked_param_type = "MetadataKeysSettings")] settings: JsValue,
    ) -> Result<JsValue, JsValue> {
        let settings: passbolt_sdk::types::MetadataKeysSettings = from_js(settings, "settings")?;
        let saved = self
            .client
            .save_metadata_keys_settings(&settings)
            .await
            .map_err(to_js_error)?;
        to_js_value(&saved)
    }

    // ── HIBP ─────────────────────────────────────────────────────────────

    /// Check if a password has been exposed in data breaches.
    /// Returns the number of times found (0 = not breached), a `number` rather than a `bigint`:
    /// a count reaches no 2^53.
    #[wasm_bindgen(js_name = "checkPasswordPwned")]
    pub async fn check_password_pwned(&self, password: String) -> Result<f64, JsValue> {
        let count = self
            .client
            .check_password_pwned(&password)
            .await
            .map_err(to_js_error)?;
        #[allow(clippy::cast_precision_loss)]
        Ok(count as f64)
    }
}

// ── Stateless crypto functions ───────────────────────────────────────────────

/// Decrypt a PGP-armored message with a private key.
/// For progressive openpgp.js replacement.
#[wasm_bindgen(js_name = "decryptMessage")]
pub async fn decrypt_message(
    #[wasm_bindgen(js_name = "armoredMessage")] armored_message: &str,
    #[wasm_bindgen(js_name = "privateKeyArmored")] private_key_armored: &str,
    passphrase: &str,
) -> Result<Vec<u8>, JsValue> {
    let key = passbolt_sdk::crypto::parse_private_key(private_key_armored).map_err(to_js_error)?;
    passbolt_sdk::crypto::decrypt_message(armored_message, &key, passphrase)
        .await
        .map_err(to_js_error)
}

/// Encrypt a plaintext message for one or more PGP public keys.
/// Returns the PGP-armored ciphertext.
#[wasm_bindgen(js_name = "encryptMessage")]
pub async fn encrypt_message(
    plaintext: &[u8],
    #[wasm_bindgen(js_name = "publicKeysArmored")] public_keys_armored: Vec<String>,
) -> Result<String, JsValue> {
    let parsed: Result<Vec<_>, _> = public_keys_armored
        .iter()
        .map(|armored_key| passbolt_sdk::crypto::parse_public_key(armored_key))
        .collect();
    let keys = parsed.map_err(to_js_error)?;
    let key_refs: Vec<_> = keys.iter().collect();
    passbolt_sdk::crypto::encrypt_message(plaintext, &key_refs)
        .await
        .map_err(to_js_error)
}

/// Parse a PGP private key and return its fingerprint (hex uppercase).
#[wasm_bindgen(js_name = "getKeyFingerprint")]
pub fn get_key_fingerprint(
    #[wasm_bindgen(js_name = "privateKeyArmored")] private_key_armored: &str,
) -> Result<String, JsValue> {
    let key = passbolt_sdk::crypto::parse_private_key(private_key_armored).map_err(to_js_error)?;
    Ok(key.fingerprint.clone())
}

// ── Secret generator ─────────────────────────────────────────────────────────

/// Settings in the shape of the API, the fields left out keeping their default; none at all:
/// the defaults.
fn settings_from_js<T: serde::de::DeserializeOwned + Default>(
    value: JsValue,
    what: &str,
) -> Result<T, JsValue> {
    if value.is_undefined() || value.is_null() {
        return Ok(T::default());
    }
    object_from_js(value, what)
}

/// A password drawn as the extension draws it: 18 characters of every set but emoji by
/// default.
#[wasm_bindgen(js_name = "generatePassword")]
pub fn generate_password(
    #[wasm_bindgen(unchecked_optional_param_type = "Partial<PasswordGeneratorSettings>")] settings: Option<
        JsValue,
    >,
) -> Result<String, JsValue> {
    let settings = settings_from_js(
        settings.unwrap_or(JsValue::UNDEFINED),
        "password generator settings",
    )?;
    passbolt_sdk::generator::generate_password(&settings).map_err(to_js_error)
}

/// A passphrase of words of the EFF list: 9 lowercase words joined by spaces by default.
#[wasm_bindgen(js_name = "generatePassphrase")]
pub fn generate_passphrase(
    #[wasm_bindgen(unchecked_optional_param_type = "Partial<PassphraseGeneratorSettings>")]
    settings: Option<JsValue>,
) -> Result<String, JsValue> {
    let settings = settings_from_js(
        settings.unwrap_or(JsValue::UNDEFINED),
        "passphrase generator settings",
    )?;
    passbolt_sdk::generator::generate_passphrase(&settings).map_err(to_js_error)
}

/// A secret from the default generator of `policies`, those of `getPasswordPolicies`.
#[wasm_bindgen(js_name = "generateSecret")]
pub fn generate_secret(
    #[wasm_bindgen(unchecked_param_type = "PasswordPolicies")] policies: JsValue,
) -> Result<String, JsValue> {
    let policies: PasswordPolicies = settings_from_js(policies, "password policies")?;
    passbolt_sdk::generator::generate_secret(&policies).map_err(to_js_error)
}

/// A PIN code of `length` digits (4 by default), brought within 4 to 12.
#[wasm_bindgen(js_name = "generatePinCode")]
#[must_use]
pub fn generate_pin_code(length: Option<u32>) -> String {
    passbolt_sdk::generator::generate_pin_code(length.unwrap_or(PIN_CODE_MIN_LENGTH))
}

/// The entropy of `secret` in bits, measured as the extension does.
#[wasm_bindgen(js_name = "secretEntropy")]
#[must_use]
pub fn secret_entropy(secret: &str) -> f64 {
    passbolt_sdk::generator::secret_entropy(secret)
}

/// The strength the extension shows for `secret`: its ids, `very-weak`… `very-strong`.
#[wasm_bindgen(js_name = "secretStrength", unchecked_return_type = "Strength")]
pub fn secret_strength(secret: &str) -> Result<JsValue, JsValue> {
    to_js_value(&Strength::of(passbolt_sdk::generator::secret_entropy(
        secret,
    )))
}

#[cfg(test)]
mod tests {
    use futures_executor::block_on;
    use passbolt_sdk::error::{ApiError, AuthError, CryptoError, TransportError};
    use rstest::rstest;
    use secrecy::ExposeSecret;
    use serde_json::json;

    use super::*;

    const SERVER_PRIVATE: &str =
        include_str!("../../passbolt-sdk/tests/fixtures/keys/server_private.asc");
    const SERVER_PUBLIC: &str =
        include_str!("../../passbolt-sdk/tests/fixtures/keys/server_public.asc");

    fn secret(password: Option<&str>, raw: Option<&str>) -> SecretData {
        SecretData {
            password: password.map(String::from),
            raw: raw.map(String::from),
            ..SecretData::default()
        }
    }

    #[rstest]
    #[case::password_string(None, Some("raw password"), Some("raw password"))]
    #[case::json_secret(Some("json password"), None, Some("json password"))]
    #[case::password_wins_over_raw(Some("json password"), Some("raw"), Some("json password"))]
    #[case::empty(None, None, None)]
    fn test_js_secret_data_password_falls_back_to_raw(
        #[case] password: Option<&str>,
        #[case] raw: Option<&str>,
        #[case] expected: Option<&str>,
    ) {
        let js_secret = JsSecretData::from(secret(password, raw));

        assert_eq!(js_secret.password.as_deref(), expected);
    }

    #[test]
    fn test_js_secret_data_serializes_password_of_password_string_resource() {
        let js_secret = JsSecretData::from(secret(None, Some("raw password")));

        let serialized = serde_json::to_value(&js_secret).unwrap();

        assert_eq!(
            serialized,
            json!({ "password": "raw password", "description": null, "totp": null })
        );
    }

    #[test]
    fn test_js_secret_data_keeps_description_and_totp() {
        let secret_data: SecretData = serde_json::from_value(json!({
            "password": "pw",
            "description": "note",
            "totp": { "secret_key": "JBSWY3DPEHPK3PXP", "algorithm": "SHA1", "digits": 6, "period": 30, "issuer": null }
        }))
        .unwrap();

        let serialized = serde_json::to_value(JsSecretData::from(secret_data)).unwrap();

        assert_eq!(serialized["description"], "note");
        assert_eq!(serialized["totp"]["secret_key"], "JBSWY3DPEHPK3PXP");
        assert_eq!(serialized["totp"]["digits"], 6);
    }

    #[rstest]
    #[case::timeout(TransportError::Timeout("30s".into()).into(), "TIMEOUT")]
    #[case::network(TransportError::Network("refused".into()).into(), "NETWORK")]
    #[case::login(AuthError::LoginFailed("bad key".into()).into(), "LOGIN_FAILED")]
    #[case::wrong_passphrase_at_login(AuthError::WrongPassphrase.into(), "WRONG_PASSPHRASE")]
    #[case::wrong_passphrase_of_a_key(
        CryptoError::WrongPassphrase("unlock".into()).into(),
        "WRONG_PASSPHRASE"
    )]
    #[case::mfa_required(AuthError::MfaRequired.into(), "MFA_REQUIRED")]
    #[case::session_expired(AuthError::SessionExpired.into(), "SESSION_EXPIRED")]
    #[case::key_cross_check(AuthError::KeyCrossCheckFailed.into(), "SERVER_IDENTITY_MISMATCH")]
    #[case::decrypt(CryptoError::Decrypt("no key".into()).into(), "DECRYPTION_FAILED")]
    #[case::verify(CryptoError::Verify("unsigned".into()).into(), "SIGNATURE_INVALID")]
    #[case::api_404(api_error(404), "NOT_FOUND")]
    #[case::api_400(api_error(400), "API")]
    #[case::not_found(PassboltError::NotFound("r1".into()), "NOT_FOUND")]
    #[case::invalid_argument(PassboltError::InvalidArgument("id".into()), "INVALID_ARGUMENT")]
    #[case::other(PassboltError::Other("as is".into()), "UNKNOWN")]
    fn test_error_code(#[case] error: PassboltError, #[case] expected: &str) {
        assert_eq!(error_code(&error), expected);
    }

    fn api_error(status: u16) -> PassboltError {
        ApiError {
            status,
            message: "refused".into(),
            validation_errors: None,
        }
        .into()
    }

    #[test]
    fn test_build_sdk_config_copies_credentials_without_mfa_or_tls_bypass() {
        let config = build_sdk_config(
            "https://passbolt.test".into(),
            "armored key".into(),
            "secret passphrase".into(),
            String::new(),
            String::new(),
        );

        assert_eq!(config.server_url, "https://passbolt.test");
        assert_eq!(config.private_key_armored, "armored key");
        assert_eq!(config.passphrase.expose_secret(), "secret passphrase");
        assert_eq!(config.mfa_mode, "");
        assert!(!config.tls_skip_verify);
        assert_eq!(config.proxy, "");
    }

    #[test]
    fn test_build_sdk_config_carries_the_pinned_keys() {
        let config = build_sdk_config(
            "https://passbolt.test".into(),
            "armored key".into(),
            "secret passphrase".into(),
            SERVER_PUBLIC.into(),
            "ABCD".into(),
        );

        assert_eq!(config.server_public_key, SERVER_PUBLIC);
        assert_eq!(config.metadata_key_fingerprint, "ABCD");
    }

    #[test]
    fn test_encrypt_then_decrypt_message_round_trips() {
        let armored = block_on(encrypt_message(b"top secret", vec![SERVER_PUBLIC.into()])).unwrap();

        let plaintext = block_on(decrypt_message(&armored, SERVER_PRIVATE, "")).unwrap();

        assert_eq!(plaintext, b"top secret");
    }

    #[test]
    fn test_get_key_fingerprint_is_uppercase_hex() {
        let fingerprint = get_key_fingerprint(SERVER_PRIVATE).unwrap();

        assert_eq!(fingerprint.len(), 40);
        assert!(fingerprint
            .chars()
            .all(|character| matches!(character, '0'..='9' | 'A'..='F')));
    }
}

#[cfg(all(test, target_arch = "wasm32"))]
mod wasm_tests {
    use wasm_bindgen_test::wasm_bindgen_test;

    use super::*;

    const SERVER_PRIVATE: &str =
        include_str!("../../passbolt-sdk/tests/fixtures/keys/server_private.asc");
    const SERVER_PUBLIC: &str =
        include_str!("../../passbolt-sdk/tests/fixtures/keys/server_public.asc");
    const BETTY_PUBLIC: &str =
        include_str!("../../passbolt-sdk/tests/fixtures/keys/betty_public.asc");

    const ADA_PRIVATE: &str =
        include_str!("../../passbolt-sdk/tests/fixtures/keys/ada_private.asc");
    const ADA_PUBLIC: &str = include_str!("../../passbolt-sdk/tests/fixtures/keys/ada_public.asc");
    const ADA_ID: &str = "8b6c3a10-0000-4000-8000-00000000a0da";

    /// A `fetch` answering the `GPGAuth` login with `challenge`, and `/users/me.json`.
    fn passbolt_fetch(challenge: &str) -> JsValue {
        let factory = js_sys::Function::new_with_args(
            "challenge, userId, armoredKey, fingerprint, serverKey, serverFingerprint",
            r#"
            const json = (body, headers = {}) =>
                new Response(JSON.stringify({ header: { status: "success" }, body }), {
                    headers: { "X-GPGAuth-Version": "1.3.0", ...headers },
                });
            const step = (authenticated, progress, headers) => ({
                "X-GPGAuth-Authenticated": authenticated,
                "X-GPGAuth-Progress": progress,
                ...headers,
            });
            return async (url, init) => {
                const request = new Request(url, init);
                const body = request.method === "POST" ? await request.text() : "";
                if (request.url.endsWith("/auth/login.json")) {
                    return body.includes("user_token_result")
                        ? json({ user: { id: userId } }, step("true", "complete", { "X-GPGAuth-Refer": "/" }))
                        : json(
                              null,
                              step("false", "stage1", {
                                  "X-GPGAuth-User-Auth-Token": encodeURIComponent(challenge),
                              }),
                          );
                }
                if (request.url.endsWith("/auth/verify.json")) {
                    // Holds no private key: it cannot answer the pinned key's challenge.
                    return request.method === "GET"
                        ? json({ fingerprint: serverFingerprint, keydata: serverKey })
                        : new Response("{}", { status: 400 });
                }
                if (request.url.includes("/users/me.json")) {
                    return json({
                        id: userId,
                        username: "ada@passbolt.test",
                        gpgkey: { armored_key: armoredKey, fingerprint },
                    });
                }
                return new Response("{}", { status: 404 });
            };
            "#,
        );
        let server_fingerprint =
            passbolt_sdk::crypto::public_key_fingerprint(SERVER_PUBLIC).unwrap();
        let arguments: js_sys::Array = [
            challenge,
            ADA_ID,
            ADA_PUBLIC,
            &get_key_fingerprint(ADA_PRIVATE).unwrap(),
            SERVER_PUBLIC,
            &server_fingerprint,
        ]
        .into_iter()
        .map(JsValue::from_str)
        .collect();
        factory.apply(&JsValue::NULL, &arguments).unwrap()
    }

    #[wasm_bindgen_test]
    async fn test_login_answers_gpgauth_with_the_provided_csrf_token() {
        let token = format!("gpgauthv1.3.0|36|{}|gpgauthv1.3.0", uuid::Uuid::new_v4());
        let challenge = encrypt_message(token.as_bytes(), vec![ADA_PUBLIC.into()])
            .await
            .unwrap();
        let global = js_sys::global();
        let real_fetch = js_sys::Reflect::get(&global, &"fetch".into()).unwrap();
        js_sys::Reflect::set(&global, &"fetch".into(), &passbolt_fetch(&challenge)).unwrap();
        let options = js_sys::Object::new();
        let provider = js_sys::Function::new_no_args("return 'csrf-from-provider';");
        js_sys::Reflect::set(&options, &"csrfTokenProvider".into(), &provider).unwrap();

        let session = PassboltSession::login(
            "http://127.0.0.1:1".into(),
            ADA_PRIVATE.into(),
            "ada-passphrase".into(),
            Some(options.unchecked_into()),
        )
        .await;

        js_sys::Reflect::set(&global, &"fetch".into(), &real_fetch).unwrap();
        if let Err(error) = session {
            panic!("{:?}", js_sys::Reflect::get(&error, &"message".into()));
        }
    }

    /// Run `test` with `fetch` answering as [`passbolt_fetch`] does.
    async fn with_passbolt_fetch<T>(test: impl std::future::Future<Output = T>) -> T {
        let token = format!("gpgauthv1.3.0|36|{}|gpgauthv1.3.0", uuid::Uuid::new_v4());
        let challenge = encrypt_message(token.as_bytes(), vec![ADA_PUBLIC.into()])
            .await
            .unwrap();
        let global = js_sys::global();
        let real_fetch = js_sys::Reflect::get(&global, &"fetch".into()).unwrap();
        js_sys::Reflect::set(&global, &"fetch".into(), &passbolt_fetch(&challenge)).unwrap();
        let result = test.await;
        js_sys::Reflect::set(&global, &"fetch".into(), &real_fetch).unwrap();
        result
    }

    #[wasm_bindgen_test]
    async fn test_fetch_server_key_gives_the_key_and_its_fingerprint() {
        let server_key = with_passbolt_fetch(PassboltSession::fetch_server_key(
            "http://127.0.0.1:1".into(),
            None,
        ))
        .await
        .ok()
        .unwrap();

        let armored_key = js_sys::Reflect::get(&server_key, &"armoredKey".into()).unwrap();
        let fingerprint = js_sys::Reflect::get(&server_key, &"fingerprint".into()).unwrap();
        assert_eq!(armored_key.as_string().as_deref(), Some(SERVER_PUBLIC));
        assert_eq!(
            fingerprint.as_string(),
            passbolt_sdk::crypto::public_key_fingerprint(SERVER_PUBLIC).ok()
        );
    }

    #[wasm_bindgen_test]
    async fn test_login_refuses_a_server_without_the_pinned_key() {
        let options = js_sys::Object::new();
        js_sys::Reflect::set(&options, &"serverPublicKey".into(), &SERVER_PUBLIC.into()).unwrap();

        let session = with_passbolt_fetch(PassboltSession::login(
            "http://127.0.0.1:1".into(),
            ADA_PRIVATE.into(),
            "ada-passphrase".into(),
            Some(options.unchecked_into()),
        ))
        .await;

        let Err(error) = session else {
            panic!("logged in to a server without the pinned key")
        };
        let message = js_sys::Reflect::get(&error, &"message".into()).unwrap();
        assert!(
            message.as_string().unwrap_or_default().contains("identity"),
            "{message:?}"
        );
    }

    #[wasm_bindgen_test]
    fn test_maps_reach_js_as_plain_objects() {
        let value = to_js_value(&serde_json::json!({"metadata": {"name": "GitHub"}})).unwrap();

        let metadata = js_sys::Reflect::get(&value, &"metadata".into()).unwrap();
        let name = js_sys::Reflect::get(&metadata, &"name".into()).unwrap();
        assert_eq!(name.as_string().as_deref(), Some("GitHub"));
    }

    #[wasm_bindgen_test]
    fn test_login_options_are_read_from_an_object() {
        let options = js_sys::Object::new();
        js_sys::Reflect::set(&options, &"totpCode".into(), &"123456".into()).unwrap();
        js_sys::Reflect::set(&options, &"absent".into(), &JsValue::NULL).unwrap();

        assert_eq!(
            option(&options, "totpCode")
                .and_then(|code| code.as_string())
                .as_deref(),
            Some("123456")
        );
        assert!(option(&options, "absent").is_none());
        assert!(option(&JsValue::UNDEFINED, "totpCode").is_none());
    }

    #[wasm_bindgen_test]
    fn test_the_given_totp_code_answers_the_mfa_challenge() {
        use passbolt_sdk::MfaProvider;

        assert_eq!(
            GivenTotpCode("123456".into()).get_totp_code().unwrap(),
            "123456"
        );
    }

    #[wasm_bindgen_test]
    async fn test_decrypt_message_with_wrong_key_is_error() {
        let armored = encrypt_message(b"for betty", vec![BETTY_PUBLIC.into()])
            .await
            .unwrap();

        let result = decrypt_message(&armored, SERVER_PRIVATE, "").await;

        assert!(result.is_err());
    }

    #[wasm_bindgen_test]
    fn test_js_secret_data_exposes_raw_password_to_js() {
        let secret = SecretData {
            raw: Some("raw password".into()),
            ..SecretData::default()
        };

        let value = to_js_value(&JsSecretData::from(secret)).unwrap();

        let password = js_sys::Reflect::get(&value, &"password".into()).unwrap();
        assert_eq!(password.as_string().as_deref(), Some("raw password"));
    }
}
