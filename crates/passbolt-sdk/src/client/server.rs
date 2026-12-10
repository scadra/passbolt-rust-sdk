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
// @since         0.2.0

//! A Passbolt server before login: what a client reads and checks before the user gives a
//! passphrase.

use serde_json::Value;

use super::{check_server_url, PassboltSdk};
use crate::auth;
use crate::config::SdkConfig;
use crate::crypto::{OpenPgp, PrivateKey};
use crate::error::{ApiError, PassboltError};
use crate::http::HttpClient;
use crate::mfa::MfaProvider;

/// A Passbolt server, before login: read its key and public settings, prove its identity, then
/// [`login`](Self::login) through the same transport.
pub struct PassboltServer<H: HttpClient> {
    http: H,
    base_url: String,
}

impl<H: HttpClient> PassboltServer<H> {
    /// The server of `server_url`, reached through `http`; refused for a URL that is not https
    /// (but on the loopback), as [`PassboltSdk::login`] refuses it.
    pub fn new(http: H, server_url: &str) -> Result<Self, PassboltError> {
        if server_url.is_empty() {
            return Err(PassboltError::Config(
                "server_address is not configured".into(),
            ));
        }
        check_server_url(server_url)?;
        Ok(Self {
            http,
            base_url: server_url.trim_end_matches('/').to_string(),
        })
    }

    /// The URL of the server, without its trailing slash.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// The fingerprint and armored public key the server serves, read with `openpgp`.
    ///
    /// Anyone can serve a copy: pin it once, then [`verify`](Self::verify) the server with it.
    pub async fn server_key(&self, openpgp: &OpenPgp) -> Result<(String, String), PassboltError> {
        auth::fetch_server_key(&self.http, &self.base_url, openpgp).await
    }

    /// Prove the server holds the private key of `server_public_key`, the pinned one: it
    /// decrypts a fresh token encrypted for it, as the browser extension checks. The server
    /// identifies the user by `user_key`, whose passphrase is not needed.
    pub async fn verify(
        &self,
        user_key: &PrivateKey,
        server_public_key: &str,
    ) -> Result<(), PassboltError> {
        if server_public_key.is_empty() {
            return Err(PassboltError::InvalidArgument(
                "no server public key to verify the server with".into(),
            ));
        }
        auth::check_server_identity(
            &self.http,
            &self.base_url,
            user_key,
            server_public_key,
            "",
            "",
        )
        .await
    }

    /// The settings the server gives before login (`GET /settings.json`): its version, the
    /// plugins and options the login page needs.
    pub async fn public_settings(&self) -> Result<Value, PassboltError> {
        let response = self
            .http
            .get(&format!("{}/settings.json", self.base_url), &[])
            .await?;
        let body: Value = serde_json::from_slice(&response.body)?;
        if response.status >= 400 {
            return Err(ApiError {
                status: response.status,
                message: body
                    .pointer("/header/message")
                    .and_then(Value::as_str)
                    .unwrap_or("Unknown error")
                    .to_string(),
                validation_errors: None,
            }
            .into());
        }
        Ok(body.get("body").cloned().unwrap_or(Value::Null))
    }

    /// Log in, as [`PassboltSdk::login`], through the transport of this server, its cookies
    /// included. The server URL of `sdk_config` is not used: it is this server's.
    pub async fn login(
        self,
        sdk_config: &SdkConfig,
        mfa_provider: Option<Box<dyn MfaProvider>>,
        max_attempts: u32,
    ) -> Result<PassboltSdk<H>, PassboltError> {
        PassboltSdk::authenticate(
            self.http,
            self.base_url,
            sdk_config,
            mfa_provider,
            max_attempts,
        )
        .await
    }
}
