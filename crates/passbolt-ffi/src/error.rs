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

use std::fmt;

use passbolt_sdk::error::{AuthError, CryptoError, PassboltError as SdkError, PasskeyError};

/// FFI-safe error type exposed to all target languages.
#[derive(Debug, uniffi::Error)]
pub enum PassboltError {
    Transport {
        reason: String,
    },
    Auth {
        reason: String,
    },
    Crypto {
        reason: String,
    },
    Api {
        status: u16,
        reason: String,
    },
    NotFound {
        reason: String,
    },
    Config {
        reason: String,
    },
    InvalidArgument {
        reason: String,
    },
    /// The passphrase does not unlock the private key: at login, or when a key is used.
    WrongPassphrase {
        reason: String,
    },
    /// A passkey ceremony did not take place: `kind` says why.
    Passkey {
        kind: PasskeyErrorKind,
        reason: String,
    },
    Other {
        reason: String,
    },
}

/// Why a passkey ceremony did not take place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PasskeyErrorKind {
    /// The request asks for what Passbolt passkeys cannot do: let another authenticator answer.
    Unsupported,
    /// The website requires a verified user: verify the user, then try again.
    UserVerificationRequired,
    /// The account already has a passkey the website excludes (`InvalidStateError`).
    Excluded,
    /// No passkey of the user answers the request.
    NoCredential,
    /// Several passkeys answer: choose one by its resource id.
    Ambiguous,
    /// The passkey does not match its resource (`NotAllowedError`).
    Unavailable,
    /// The passkey may be saved, its website did not get it (`NotAllowedError`).
    NotRegistered,
}

impl From<&PasskeyError> for PasskeyErrorKind {
    fn from(error: &PasskeyError) -> Self {
        match error {
            PasskeyError::UserVerificationRequired => Self::UserVerificationRequired,
            PasskeyError::Excluded(_) => Self::Excluded,
            PasskeyError::NoCredential(_) => Self::NoCredential,
            PasskeyError::Ambiguous { .. } => Self::Ambiguous,
            PasskeyError::Unavailable(_) => Self::Unavailable,
            PasskeyError::NotRegistered(_) => Self::NotRegistered,
            _ => Self::Unsupported,
        }
    }
}

impl fmt::Display for PassboltError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport { reason } => write!(f, "Transport error: {reason}"),
            Self::Auth { reason } => write!(f, "Auth error: {reason}"),
            Self::Crypto { reason } => write!(f, "Crypto error: {reason}"),
            Self::Api { status, reason } => write!(f, "API error ({status}): {reason}"),
            Self::NotFound { reason } => write!(f, "Not found: {reason}"),
            Self::Config { reason } => write!(f, "Config error: {reason}"),
            Self::InvalidArgument { reason } => write!(f, "Invalid argument: {reason}"),
            Self::WrongPassphrase { reason } => write!(f, "Wrong passphrase: {reason}"),
            Self::Passkey { reason, .. } | Self::Other { reason } => write!(f, "{reason}"),
        }
    }
}

impl From<SdkError> for PassboltError {
    fn from(e: SdkError) -> Self {
        match e {
            SdkError::Transport(transport_error) => Self::Transport {
                reason: transport_error.to_string(),
            },
            SdkError::Auth(AuthError::WrongPassphrase) => Self::WrongPassphrase {
                reason: AuthError::WrongPassphrase.to_string(),
            },
            SdkError::Crypto(error @ CryptoError::WrongPassphrase(_)) => Self::WrongPassphrase {
                reason: error.to_string(),
            },
            SdkError::Auth(auth_error) => Self::Auth {
                reason: auth_error.to_string(),
            },
            SdkError::Crypto(crypto_error) => Self::Crypto {
                reason: crypto_error.to_string(),
            },
            SdkError::Api(api_error) => Self::Api {
                status: api_error.status,
                reason: api_error.detailed_message(),
            },
            SdkError::NotFound(message) => Self::NotFound { reason: message },
            SdkError::Config(message) => Self::Config { reason: message },
            SdkError::InvalidArgument(message) => Self::InvalidArgument { reason: message },
            SdkError::Passkey(passkey_error) => Self::Passkey {
                kind: PasskeyErrorKind::from(&passkey_error),
                reason: passkey_error.to_string(),
            },
            _ => Self::Other {
                reason: e.to_string(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use passbolt_sdk::error::{ApiError, TransportError};
    use rstest::rstest;

    use super::*;

    fn variant_and_reason(error: &PassboltError) -> (&'static str, &str) {
        match error {
            PassboltError::Transport { reason } => ("Transport", reason),
            PassboltError::Auth { reason } => ("Auth", reason),
            PassboltError::Crypto { reason } => ("Crypto", reason),
            PassboltError::Api { reason, .. } => ("Api", reason),
            PassboltError::NotFound { reason } => ("NotFound", reason),
            PassboltError::Config { reason } => ("Config", reason),
            PassboltError::InvalidArgument { reason } => ("InvalidArgument", reason),
            PassboltError::WrongPassphrase { reason } => ("WrongPassphrase", reason),
            PassboltError::Passkey { reason, .. } => ("Passkey", reason),
            PassboltError::Other { reason } => ("Other", reason),
        }
    }

    fn json_error() -> serde_json::Error {
        serde_json::from_str::<serde_json::Value>("{").unwrap_err()
    }

    #[rstest]
    #[case::transport(
        TransportError::Network("connection refused".into()).into(),
        "Transport",
        "Network error: connection refused"
    )]
    #[case::auth(AuthError::SessionExpired.into(), "Auth", "Session expired")]
    #[case::crypto(
        CryptoError::Decrypt("bad packet".into()).into(),
        "Crypto",
        "PGP decryption failed: bad packet"
    )]
    #[case::wrong_passphrase_at_login(
        AuthError::WrongPassphrase.into(),
        "WrongPassphrase",
        "Login failed: the passphrase does not unlock the private key"
    )]
    #[case::wrong_passphrase_of_a_key(
        CryptoError::WrongPassphrase("unlock key: bad".into()).into(),
        "WrongPassphrase",
        "The passphrase does not unlock the private key: unlock key: bad"
    )]
    #[case::not_found(SdkError::NotFound("resource 42".into()), "NotFound", "resource 42")]
    #[case::config(SdkError::Config("no server".into()), "Config", "no server")]
    #[case::invalid_argument(
        SdkError::InvalidArgument("empty id".into()),
        "InvalidArgument",
        "empty id"
    )]
    #[case::passkey(
        PasskeyError::NoCredential("example.com".into()).into(),
        "Passkey",
        "No passkey for example.com"
    )]
    #[case::other(SdkError::Other("unexpected".into()), "Other", "unexpected")]
    fn test_from_passbolt_error_maps_variant_and_reason(
        #[case] error: SdkError,
        #[case] expected_variant: &str,
        #[case] expected_reason: &str,
    ) {
        let ffi_error = PassboltError::from(error);

        assert_eq!(
            variant_and_reason(&ffi_error),
            (expected_variant, expected_reason)
        );
    }

    #[test]
    fn test_an_api_error_reason_names_the_invalid_fields() {
        let error = SdkError::Api(ApiError {
            status: 400,
            message: "Could not validate resource data.".into(),
            validation_errors: Some(serde_json::json!({
                "name": {"_empty": "The name should not be empty."},
            })),
        });

        let ffi_error = PassboltError::from(error);

        assert!(
            matches!(
                &ffi_error,
                PassboltError::Api { status: 400, reason }
                    if reason == "Could not validate resource data. name: The name should not be empty."
            ),
            "{ffi_error}"
        );
    }

    #[test]
    fn test_from_api_error_keeps_status_and_reason() {
        let error = SdkError::Api(ApiError {
            status: 403,
            message: "Forbidden".into(),
            validation_errors: None,
        });

        let ffi_error = PassboltError::from(error);

        assert!(
            matches!(&ffi_error, PassboltError::Api { status: 403, reason } if reason == "Forbidden"),
            "{ffi_error}"
        );
    }

    #[test]
    fn test_from_json_error_is_other_with_json_prefix() {
        let ffi_error = PassboltError::from(SdkError::Json(json_error()));

        let (variant, reason) = variant_and_reason(&ffi_error);
        assert_eq!(variant, "Other");
        assert!(reason.starts_with("JSON error: "), "{reason}");
    }

    #[rstest]
    #[case::transport(PassboltError::Transport { reason: "down".into() }, "Transport error: down")]
    #[case::api(
        PassboltError::Api { status: 500, reason: "boom".into() },
        "API error (500): boom"
    )]
    #[case::other(PassboltError::Other { reason: "plain".into() }, "plain")]
    fn test_display_formats_variant(#[case] error: PassboltError, #[case] expected: &str) {
        assert_eq!(error.to_string(), expected);
    }
}
