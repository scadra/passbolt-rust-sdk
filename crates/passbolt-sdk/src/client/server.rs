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

use serde::de::DeserializeOwned;
use serde_json::Value;

use super::{check_server_url, PassboltSdk, RequestBody, RequestMethod};
use crate::auth;
use crate::config::SdkConfig;
use crate::crypto::{OpenPgp, PrivateKey};
use crate::error::{ApiError, AuthError, PassboltError};
use crate::http::{HttpClient, HttpResponse};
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
        if response.status >= 400 {
            let message = serde_json::from_slice::<Value>(&response.body)
                .ok()
                .and_then(|body| {
                    body.pointer("/header/message")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .unwrap_or_else(|| "Unknown error".to_string());
            return Err(ApiError {
                status: response.status,
                message,
                validation_errors: None,
            }
            .into());
        }
        let body: Value = serde_json::from_slice(&response.body)?;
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

    /// Log in, stopping at an MFA challenge the client verifies itself (Yubikey, Duo, or TOTP
    /// without `mfa_provider`): [`LoginStep::MfaRequired`] gives the providers the server offers
    /// and the session to verify one of them with, then to finish the login.
    ///
    /// The client reports the MFA challenges it does not answer with their providers
    /// ([`PassboltSdk::report_mfa_providers`]), during the login and after it.
    pub async fn start_login(
        self,
        sdk_config: &SdkConfig,
        mfa_provider: Option<Box<dyn MfaProvider>>,
        max_attempts: u32,
    ) -> Result<LoginStep<H>, PassboltError> {
        let mut client = PassboltSdk::gpgauth(
            self.http,
            self.base_url,
            sdk_config,
            mfa_provider,
            max_attempts,
        )
        .await?;
        client.report_mfa_providers(true);
        match client.complete_login().await {
            Ok(()) => Ok(LoginStep::LoggedIn(client)),
            Err(PassboltError::Auth(AuthError::MfaChallenge { providers })) => {
                // The MFA verification is a POST: it needs the CSRF token.
                client.fetch_csrf_token_before_mfa().await?;
                Ok(LoginStep::MfaRequired(PendingLogin { client, providers }))
            }
            Err(error) => Err(error),
        }
    }
}

/// Where [`PassboltServer::start_login`] stopped.
#[non_exhaustive]
pub enum LoginStep<H: HttpClient> {
    /// Logged in.
    LoggedIn(PassboltSdk<H>),
    /// Authenticated, but the server asks for MFA first.
    MfaRequired(PendingLogin<H>),
}

/// A login the server stops at its MFA challenge: verify MFA through
/// [`request`](Self::request) (`POST /mfa/verify/yubikey.json`, `/mfa/verify/totp.json`, as the
/// browser extension sends them), then [`finish`](Self::finish) it.
pub struct PendingLogin<H: HttpClient> {
    client: PassboltSdk<H>,
    providers: Vec<String>,
}

impl<H: HttpClient> PendingLogin<H> {
    /// The MFA providers the server offers: `totp`, `yubikey`, `duo`.
    #[must_use]
    pub fn providers(&self) -> &[String] {
        &self.providers
    }

    /// [`PassboltSdk::request`], with the session of this login.
    pub async fn request<T: DeserializeOwned>(
        &self,
        method: RequestMethod,
        path: &str,
        body: Option<&Value>,
    ) -> Result<T, PassboltError> {
        self.client.request(method, path, body).await
    }

    /// [`PassboltSdk::request_raw`], with the session of this login.
    pub async fn request_raw(
        &self,
        method: RequestMethod,
        path: &str,
        body: Option<RequestBody<'_>>,
    ) -> Result<HttpResponse, PassboltError> {
        self.client.request_raw(method, path, body).await
    }

    /// Finish the login once MFA is verified: the client, as [`PassboltServer::login`] gives
    /// it. Still challenged, [`AuthError::MfaChallenge`], and the login is to start again.
    pub async fn finish(mut self) -> Result<PassboltSdk<H>, PassboltError> {
        self.client.complete_login().await?;
        Ok(self.client)
    }
}
