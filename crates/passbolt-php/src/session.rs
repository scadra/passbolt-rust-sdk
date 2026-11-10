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
// @since         0.1.1

//! Sessions: a login gives a session number, which the calls of a `Session` in PHP carry.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use passbolt_sdk::config::SdkConfig;
use passbolt_sdk::mfa::TotpProvider;
use passbolt_sdk::platform::native::{NativeHttpClient, NativeHttpConfig};
use passbolt_sdk::{MfaProvider, PassboltSdk};
use serde::Deserialize;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::runtime::block_on;
use crate::Failure;

pub type Client = PassboltSdk<NativeHttpClient>;

/// The sessions logged in, by number, until PHP closes them.
static SESSIONS: LazyLock<Mutex<HashMap<u64, Arc<Client>>>> = LazyLock::new(Mutex::default);
static NEXT_SESSION: AtomicU64 = AtomicU64::new(1);

/// A request waits this long by default before failing, as in the other packages.
const DEFAULT_TIMEOUT_SECONDS: u64 = 60;
/// TOTP codes computed from the secret, at most, before the server locks the account out.
const MFA_RETRY_COUNT: u32 = 3;

/// The client of the session `session`.
pub fn client(session: Option<u64>) -> Result<Arc<Client>, Failure> {
    let session =
        session.ok_or_else(|| Failure::invalid_argument("This operation needs a session"))?;
    SESSIONS
        .lock()
        .map_err(|_| Failure::invalid_argument("The sessions are unusable"))?
        .get(&session)
        .cloned()
        .ok_or_else(|| Failure::invalid_argument(format!("No session {session}: it was closed")))
}

/// How to reach the server.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Connection {
    #[serde(default)]
    tls_skip_verify: bool,
    proxy: Option<String>,
    /// Seconds a request may take; none is 60, `0` waits forever.
    timeout_seconds: Option<u64>,
    /// PEM certificate and private key, for a server asking for a client certificate (mTLS).
    client_certificate_pem: Option<String>,
    client_key_pem: Option<Zeroizing<String>>,
}

impl Connection {
    fn http_client(&self) -> Result<NativeHttpClient, Failure> {
        let non_empty =
            |value: &Option<String>| value.clone().filter(|text| !text.trim().is_empty());
        let config = NativeHttpConfig {
            tls_skip_verify: self.tls_skip_verify,
            client_cert_pem: non_empty(&self.client_certificate_pem).map(String::into_bytes),
            client_key_pem: self
                .client_key_pem
                .as_ref()
                .filter(|key| !key.trim().is_empty())
                .map(|key| key.as_bytes().to_vec()),
            proxy_url: non_empty(&self.proxy),
            resolve: Vec::new(),
            timeout: match self.timeout_seconds.unwrap_or(DEFAULT_TIMEOUT_SECONDS) {
                0 => None,
                seconds => Some(std::time::Duration::from_secs(seconds)),
            },
        };
        NativeHttpClient::new(&config).map_err(Failure::config)
    }
}

/// How to log in, beyond the credentials.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LoginOptions {
    #[serde(flatten)]
    connection: Connection,
    /// The base32 TOTP secret answering the MFA challenge.
    mfa_totp_token: Option<Zeroizing<String>>,
    /// A TOTP code answering the MFA challenge, once.
    totp_code: Option<Zeroizing<String>>,
    /// The armored server key pinned with `fetchServerKey`.
    server_public_key: Option<String>,
    /// The fingerprint of the shared metadata key pinned with `metadataKeyFingerprint`.
    metadata_key_fingerprint: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Login {
    server_url: String,
    private_key_armored: Zeroizing<String>,
    passphrase: Zeroizing<String>,
    #[serde(default)]
    options: LoginOptions,
}

/// The TOTP code given at login: sent once, when the server asks.
struct GivenTotpCode(Zeroizing<String>);

impl MfaProvider for GivenTotpCode {
    fn get_totp_code(&self) -> Result<String, passbolt_sdk::PassboltError> {
        Ok(self.0.to_string())
    }
}

/// `login(serverUrl, privateKeyArmored, passphrase, options?)`: `{session, userId, baseUrl}`.
pub fn login(args: Login) -> Result<Value, Failure> {
    let Login {
        server_url,
        private_key_armored,
        passphrase,
        options,
    } = args;
    let http = options.connection.http_client()?;
    let config = SdkConfig {
        server_url,
        private_key_armored: private_key_armored.to_string(),
        passphrase: secrecy::SecretString::from(passphrase.to_string()),
        mfa_mode: String::new(),
        mfa_totp_token: String::new(),
        mfa_totp_offset: 0,
        mfa_retrys: MFA_RETRY_COUNT,
        tls_skip_verify: options.connection.tls_skip_verify,
        tls_client_cert: String::new(),
        tls_client_private_key: String::new(),
        proxy: options.connection.proxy.clone().unwrap_or_default(),
        server_public_key: options.server_public_key.unwrap_or_default(),
        metadata_key_fingerprint: options.metadata_key_fingerprint.unwrap_or_default(),
        server_verify_enc_token: String::new(),
        server_verify_token: String::new(),
        openpgp: passbolt_sdk::OpenPgp::default(),
    };
    let (mfa, retries): (Option<Box<dyn MfaProvider>>, u32) =
        match (options.mfa_totp_token, options.totp_code) {
            (Some(secret), _) if !secret.trim().is_empty() => (
                Some(Box::new(TotpProvider::new(
                    &secret,
                    0,
                    std::time::Duration::ZERO,
                )?)),
                MFA_RETRY_COUNT,
            ),
            (_, Some(code)) if !code.trim().is_empty() => (Some(Box::new(GivenTotpCode(code))), 1),
            _ => (None, 0),
        };
    let client = block_on(Client::login(http, &config, mfa, retries))?;
    let answer = json!({ "userId": client.user_id, "baseUrl": client.base_url });
    let session = NEXT_SESSION.fetch_add(1, Ordering::Relaxed);
    SESSIONS
        .lock()
        .map_err(|_| Failure::invalid_argument("The sessions are unusable"))?
        .insert(session, Arc::new(client));
    let mut answer = answer;
    answer["session"] = Value::from(session);
    Ok(answer)
}

/// `close()`: forget the session, without logging out.
pub fn close(session: Option<u64>) -> Result<Value, Failure> {
    if let Some(session) = session {
        SESSIONS
            .lock()
            .map_err(|_| Failure::invalid_argument("The sessions are unusable"))?
            .remove(&session);
    }
    Ok(Value::Null)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServerKeyRequest {
    server_url: String,
    #[serde(default)]
    options: Connection,
}

/// `fetchServerKey(serverUrl, options?)`: `{fingerprint, armoredKey}`, the fingerprint computed
/// from the key, to pin as `serverPublicKey`.
pub fn fetch_server_key(args: ServerKeyRequest) -> Result<Value, Failure> {
    let http = args.options.http_client()?;
    let (fingerprint, armored_key) = block_on(passbolt_sdk::auth::fetch_server_key(
        &http,
        args.server_url.trim_end_matches('/'),
        &passbolt_sdk::OpenPgp::default(),
    ))?;
    Ok(json!({ "fingerprint": fingerprint, "armoredKey": armored_key }))
}

/// The operations of a session.
pub fn run(op: &str, client: &Client) -> Option<Result<Value, Failure>> {
    let result = match op {
        "logout" => block_on(client.logout()).map(|()| Value::Null),
        "keepAlive" => block_on(client.keep_alive()).map(|()| Value::Null),
        "checkAuth" => block_on(client.check_auth_status()).map(Value::from),
        "getMe" => block_on(client.get_me()).and_then(to_value),
        "metadataKeyFingerprint" => block_on(async {
            Ok::<_, passbolt_sdk::PassboltError>(client.metadata_keys().await?.active_fingerprint())
        })
        .map(Value::from),
        _ => return None,
    };
    Some(result)
}

/// `value` as JSON, as the JavaScript package gives it.
pub fn to_value(value: impl serde::Serialize) -> Result<Value, Failure> {
    serde_json::to_value(value)
        .map_err(|error| Failure::from(passbolt_sdk::PassboltError::Json(error)))
}
