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

//! The errors of the PHP package: the codes of the JavaScript package.

use passbolt_sdk::error::{AuthError, CryptoError, PassboltError, PasskeyError, TransportError};
use serde::Serialize;

/// Why an operation failed, as the PHP package throws it.
#[derive(Debug, Serialize)]
pub struct Failure {
    /// One of the codes of `PassboltException`, as `PassboltErrorCode` in JavaScript.
    pub code: &'static str,
    pub message: String,
    /// The HTTP status of an API error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// The validation errors of the server, for an API error.
    #[serde(rename = "validationErrors", skip_serializing_if = "Option::is_none")]
    pub validation_errors: Option<serde_json::Value>,
}

impl Failure {
    /// A setting refused before any request, such as a proxy URL.
    pub fn config(error: impl std::fmt::Display) -> Self {
        Self {
            code: "CONFIG",
            message: error.to_string(),
            status: None,
            validation_errors: None,
        }
    }

    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self {
            code: "INVALID_ARGUMENT",
            message: message.into(),
            status: None,
            validation_errors: None,
        }
    }
}

/// The code of `error`. An API 404 is `NOT_FOUND`, as a resource the SDK did not find.
const fn code(error: &PassboltError) -> &'static str {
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
            AuthError::ServerIdentityMismatch(_) | AuthError::KeyCrossCheckFailed => {
                "SERVER_IDENTITY_MISMATCH"
            }
            _ => "LOGIN_FAILED",
        },
        PassboltError::Crypto(crypto) => match crypto {
            CryptoError::KeyParse(_) => "INVALID_KEY",
            CryptoError::WrongPassphrase(_) => "WRONG_PASSPHRASE",
            CryptoError::Decrypt(_) | CryptoError::LoginChallenge => "DECRYPTION_FAILED",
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
        PassboltError::Passkey(passkey) => match passkey {
            PasskeyError::UserVerificationRequired => "PASSKEY_USER_VERIFICATION_REQUIRED",
            PasskeyError::Excluded(_) => "PASSKEY_EXCLUDED",
            PasskeyError::NoCredential(_) => "PASSKEY_NO_CREDENTIAL",
            PasskeyError::Ambiguous { .. } => "PASSKEY_AMBIGUOUS",
            PasskeyError::Unavailable(_) => "PASSKEY_UNAVAILABLE",
            PasskeyError::NotRegistered(_) => "PASSKEY_NOT_REGISTERED",
            _ => "PASSKEY_UNSUPPORTED",
        },
        _ => "UNKNOWN",
    }
}

impl<E: Into<PassboltError>> From<E> for Failure {
    fn from(error: E) -> Self {
        let error = error.into();
        let (status, validation_errors) = match &error {
            PassboltError::Api(api) => (Some(api.status), api.validation_errors.clone()),
            _ => (None, None),
        };
        Self {
            code: code(&error),
            message: error.to_string(),
            status,
            validation_errors,
        }
    }
}

#[cfg(test)]
mod tests {
    use passbolt_sdk::error::ApiError;
    use rstest::rstest;

    use super::*;

    fn api_error(status: u16) -> PassboltError {
        PassboltError::Api(ApiError {
            status,
            message: "refused".into(),
            validation_errors: None,
        })
    }

    #[rstest]
    #[case::timeout(TransportError::Timeout("30s".into()).into(), "TIMEOUT")]
    #[case::login(AuthError::LoginFailed("bad key".into()).into(), "LOGIN_FAILED")]
    #[case::decrypt(CryptoError::Decrypt("no key".into()).into(), "DECRYPTION_FAILED")]
    #[case::api_404(api_error(404), "NOT_FOUND")]
    #[case::api_400(api_error(400), "API")]
    #[case::invalid_argument(PassboltError::InvalidArgument("id".into()), "INVALID_ARGUMENT")]
    fn test_the_code_is_that_of_javascript(#[case] error: PassboltError, #[case] expected: &str) {
        assert_eq!(Failure::from(error).code, expected);
    }

    #[test]
    fn test_an_api_error_keeps_its_status() {
        assert_eq!(Failure::from(api_error(403)).status, Some(403));
    }
}
