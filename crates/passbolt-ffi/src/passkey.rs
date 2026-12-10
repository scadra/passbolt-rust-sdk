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

//! Passkeys: the WebAuthn options of a website and the answers to give it, in their JSON forms,
//! as `navigator.credentials` and the credential managers of Android and iOS write them.

use passbolt_sdk::passkey::settings;
use passbolt_sdk::passkey::webauthn::{CreationOptions, RequestOptions};
use passbolt_sdk::types;
use serde::de::DeserializeOwned;

use crate::error::PassboltError;

/// What a passkey resource says of its passkey; the key itself never leaves the SDK.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasskeyMetadata {
    /// The relying party id: the domain the passkey signs in to.
    pub rp_id: String,
    /// Unpadded base64url.
    pub credential_id: String,
    /// The WebAuthn `user.id`, unpadded base64url.
    pub user_handle: String,
    pub prf_support: bool,
}

impl From<types::PasskeyMetadata> for PasskeyMetadata {
    fn from(passkey: types::PasskeyMetadata) -> Self {
        Self {
            rp_id: passkey.rp_id,
            credential_id: passkey.credential_id,
            user_handle: passkey.user_handle,
            prf_support: passkey.prf_support,
        }
    }
}

/// A passkey registered with its website.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PasskeyRegistration {
    /// The passkey resource that keeps it.
    pub resource_id: String,
    /// `RegistrationResponseJSON`: what `navigator.credentials.create()` resolves to.
    pub response_json: String,
}

/// A sign in with a passkey.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PasskeyAuthentication {
    /// The passkey resource that signed.
    pub resource_id: String,
    /// `AuthenticationResponseJSON`: what `navigator.credentials.get()` resolves to.
    pub response_json: String,
}

/// The passkey settings of the organization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct PasskeySettings {
    /// The server keeps passkeys.
    pub enabled: bool,
    pub user_verification_policy: UserVerificationPolicy,
    /// The browser extension may answer the passkey requests of web pages.
    pub interception_enabled: bool,
}

/// How the organization wants the users verified when a website requires it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum UserVerificationPolicy {
    /// The passphrase every time: also for a missing or unknown policy.
    Strict,
    /// Each user chooses their `VerificationPreference`.
    UserChoice,
}

/// How a user chose to be verified when a website requires it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum VerificationPreference {
    /// The passphrase every time.
    Strict,
    /// The logged-in session verifies the user.
    NonStrict,
}

impl From<settings::PasskeySettings> for PasskeySettings {
    fn from(passkey_settings: settings::PasskeySettings) -> Self {
        Self {
            enabled: passkey_settings.enabled,
            user_verification_policy: match passkey_settings.user_verification_policy {
                settings::UserVerificationPolicy::UserChoice => UserVerificationPolicy::UserChoice,
                settings::UserVerificationPolicy::Strict => UserVerificationPolicy::Strict,
            },
            interception_enabled: passkey_settings.interception_enabled,
        }
    }
}

impl From<settings::VerificationPreference> for VerificationPreference {
    fn from(preference: settings::VerificationPreference) -> Self {
        match preference {
            settings::VerificationPreference::Strict => Self::Strict,
            settings::VerificationPreference::NonStrict => Self::NonStrict,
        }
    }
}

impl From<VerificationPreference> for settings::VerificationPreference {
    fn from(preference: VerificationPreference) -> Self {
        match preference {
            VerificationPreference::Strict => Self::Strict,
            VerificationPreference::NonStrict => Self::NonStrict,
        }
    }
}

pub fn creation_options(options_json: &str) -> Result<CreationOptions, PassboltError> {
    parse(options_json, "PublicKeyCredentialCreationOptionsJSON")
}

pub fn request_options(options_json: &str) -> Result<RequestOptions, PassboltError> {
    parse(options_json, "PublicKeyCredentialRequestOptionsJSON")
}

fn parse<T: DeserializeOwned>(json: &str, what: &str) -> Result<T, PassboltError> {
    serde_json::from_str(json).map_err(|error| PassboltError::InvalidArgument {
        reason: format!("options_json is not a {what}: {error}"),
    })
}

pub fn to_json(response: &impl serde::Serialize) -> Result<String, PassboltError> {
    serde_json::to_string(response).map_err(|error| PassboltError::Other {
        reason: error.to_string(),
    })
}
