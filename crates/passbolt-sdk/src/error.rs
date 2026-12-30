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

use thiserror::Error;

// ── Module-level error types ─────────────────────────────────────────────────

/// Transport-level errors from the HTTP layer.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TransportError {
    #[error("HTTP error: {0}")]
    Http(String),

    #[error("Network error: {0}")]
    Network(String),

    #[error("Request timed out: {0}")]
    Timeout(String),
}

/// Authentication errors.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AuthError {
    #[error("Login failed: {0}")]
    LoginFailed(String),

    /// The passphrase does not unlock the private key the login was given.
    #[error("Login failed: the passphrase does not unlock the private key")]
    WrongPassphrase,

    #[error("MFA required")]
    MfaRequired,

    /// The server asks for MFA with one of `providers` (`totp`, `yubikey`, `duo`), and the
    /// client does not answer it: [`PassboltSdk::report_mfa_providers`](crate::PassboltSdk::report_mfa_providers).
    #[error("MFA required, with one of: {}", providers.join(", "))]
    MfaChallenge { providers: Vec<String> },

    #[error("MFA verification failed after {attempts} attempt(s): {message}")]
    MfaFailed { attempts: u32, message: String },

    #[error(
        "MFA with a TOTP code is not enabled for this account; it offers: {}",
        providers.join(", ")
    )]
    MfaUnsupported { providers: Vec<String> },

    #[error("The server ended the session after too many MFA attempts: {0}")]
    MfaLockedOut(String),

    #[error("Session expired")]
    SessionExpired,

    /// The client is locked: unlock it with the passphrase to decrypt or sign.
    #[error("The client is locked: unlock it with the passphrase")]
    Locked,

    #[error("Server identity mismatch: {0}")]
    ServerIdentityMismatch(String),

    #[error("Post-login key cross-check failed")]
    KeyCrossCheckFailed,
}

/// Cryptographic operation errors.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CryptoError {
    #[error("Failed to parse PGP key: {0}")]
    KeyParse(String),

    #[error("PGP decryption failed: {0}")]
    Decrypt(String),

    /// The passphrase does not unlock the private key.
    #[error("The passphrase does not unlock the private key: {0}")]
    WrongPassphrase(String),

    #[error("PGP encryption failed: {0}")]
    Encrypt(String),

    /// A message without a valid signature of the keys it must be signed by.
    #[error("PGP signature verification failed: {0}")]
    Verify(String),

    /// A login challenge of the server where a secret was expected: whoever put it there could log
    /// in as the user, once it is decrypted and sent back.
    #[error("The decrypted message is a login challenge of the server: refused")]
    LoginChallenge,

    /// An operation the `OpenPGP` engine in use does not have.
    #[error("Not supported by this OpenPGP engine: {0}")]
    Unsupported(String),

    #[error(
        "The shared metadata key changed: {pinned} was trusted, the server now uses {active}. \
         Check the new key with your administrator, then run `passbolt verify` to trust it."
    )]
    UntrustedMetadataKey { pinned: String, active: String },
}

/// Structured API error with optional validation details.
#[derive(Debug, Error)]
#[error("API error ({status}): {}", self.detailed_message())]
pub struct ApiError {
    pub status: u16,
    pub message: String,
    pub validation_errors: Option<serde_json::Value>,
}

impl ApiError {
    /// The server's message followed by each invalid field and why, so that the error says what
    /// to fix: `Could not validate resource data. name: The name should not be empty.`
    #[must_use]
    pub fn detailed_message(&self) -> String {
        let fields: Vec<String> = self
            .field_errors()
            .into_iter()
            .map(|(path, message)| format!("{path}: {message}"))
            .collect();
        if fields.is_empty() {
            self.message.clone()
        } else {
            format!("{} {}", self.message, fields.join(" "))
        }
    }

    /// The invalid fields of a validation error, as `(path, message)` pairs.
    ///
    /// Passbolt nests its validation body as field, then rule, then message, with
    /// sub-documents in between (`secrets.0.data`): the path joins the fields with dots and
    /// leaves the rule names out.
    #[must_use]
    pub fn field_errors(&self) -> Vec<(String, String)> {
        let mut errors = Vec::new();
        if let Some(serde_json::Value::Object(fields)) = &self.validation_errors {
            for (field, rules) in fields {
                collect_field_errors(field, rules, &mut errors);
            }
        }
        errors
    }
}

fn collect_field_errors(path: &str, value: &serde_json::Value, errors: &mut Vec<(String, String)>) {
    let serde_json::Value::Object(entries) = value else {
        return;
    };
    for (key, entry) in entries {
        match entry {
            serde_json::Value::String(message) => errors.push((path.to_owned(), message.clone())),
            serde_json::Value::Object(_) => {
                collect_field_errors(&format!("{path}.{key}"), entry, errors);
            }
            _ => {}
        }
    }
}

/// Why a passkey ceremony did not take place.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PasskeyError {
    /// The request asks for what Passbolt passkeys cannot do (another algorithm, an insecure
    /// origin…): another authenticator should answer it, as the browser extension lets the
    /// browser do.
    #[error("Passkey request not supported: {0}")]
    Unsupported(String),

    /// The website requires user verification and the user was not verified.
    #[error("The website requires the user to be verified")]
    UserVerificationRequired,

    /// A passkey of the user is among the credentials the website excludes: the account already
    /// has one (`InvalidStateError` in a browser).
    #[error("A passkey of this account is already registered for {0}")]
    Excluded(String),

    /// The user has no passkey the request accepts.
    #[error("No passkey for {0}")]
    NoCredential(String),

    /// The passkey does not match its resource, or cannot sign (`NotAllowedError` in a browser).
    #[error("Passkey unavailable: {0}")]
    Unavailable(String),

    /// Saving the new passkey failed after its request may have reached the server: it may be
    /// saved, the website did not get it. Registering again could keep two passkeys of the
    /// account (`NotAllowedError` in a browser).
    #[error("The passkey may be saved, but its website did not get it: {0}")]
    NotRegistered(String),

    /// Several passkeys answer the request: the user chooses one, by its resource id.
    #[error("{count} passkeys of {rp_id} answer: choose one by its resource id")]
    Ambiguous { rp_id: String, count: usize },
}

// ── Aggregator ───────────────────────────────────────────────────────────────

/// SDK-level error type for all Passbolt operations.
///
/// `#[non_exhaustive]` ensures downstream callers use wildcard patterns,
/// allowing us to add variants without breaking API.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PassboltError {
    #[error(transparent)]
    Transport(#[from] TransportError),

    #[error(transparent)]
    Auth(#[from] AuthError),

    #[error(transparent)]
    Crypto(#[from] CryptoError),

    #[error(transparent)]
    Api(#[from] ApiError),

    #[error(transparent)]
    Passkey(#[from] PasskeyError),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// What was asked for does not exist, or the user cannot see it.
    #[error("Not found: {0}")]
    NotFound(String),

    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Invalid argument: {0}")]
    InvalidArgument(String),

    #[error("{0}")]
    Other(String),
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::transport(TransportError::Timeout("30s".into()).into(), "Request timed out: 30s")]
    #[case::login(AuthError::LoginFailed("bad key".into()).into(), "Login failed: bad key")]
    #[case::mfa_failed(
        AuthError::MfaFailed { attempts: 3, message: "The OTP is not valid.".into() }.into(),
        "MFA verification failed after 3 attempt(s): The OTP is not valid."
    )]
    #[case::crypto(CryptoError::Decrypt("no key".into()).into(), "PGP decryption failed: no key")]
    #[case::api(
        ApiError { status: 404, message: "Not found".into(), validation_errors: None }.into(),
        "API error (404): Not found"
    )]
    #[case::not_found(PassboltError::NotFound("resource r1".into()), "Not found: resource r1")]
    #[case::config(PassboltError::Config("no url".into()), "Configuration error: no url")]
    #[case::invalid_argument(PassboltError::InvalidArgument("--name".into()), "Invalid argument: --name")]
    #[case::other(PassboltError::Other("as is".into()), "as is")]
    #[case::locked(AuthError::Locked.into(), "The client is locked: unlock it with the passphrase")]
    #[case::mfa_challenge(
        AuthError::MfaChallenge { providers: vec!["totp".into(), "yubikey".into()] }.into(),
        "MFA required, with one of: totp, yubikey"
    )]
    fn test_error_message(#[case] error: PassboltError, #[case] expected: &str) {
        assert_eq!(error.to_string(), expected);
    }

    #[test]
    fn test_field_errors_name_each_invalid_field() {
        let error = ApiError {
            status: 400,
            message: "Could not validate resource data.".into(),
            validation_errors: Some(serde_json::json!({
                "name": {"_empty": "The name should not be empty."},
                "secrets": {"0": {"data": {"isValidOpenPGP": "The message should be a valid OpenPGP message."}}},
            })),
        };

        assert_eq!(
            error.field_errors(),
            vec![
                (
                    "name".to_owned(),
                    "The name should not be empty.".to_owned()
                ),
                (
                    "secrets.0.data".to_owned(),
                    "The message should be a valid OpenPGP message.".to_owned()
                ),
            ]
        );
    }

    #[test]
    fn test_a_validation_error_names_its_fields() {
        let error: PassboltError = ApiError {
            status: 400,
            message: "Could not validate folder data.".into(),
            validation_errors: Some(serde_json::json!({
                "name": {"_empty": "The name should not be empty."},
            })),
        }
        .into();

        assert_eq!(
            error.to_string(),
            "API error (400): Could not validate folder data. name: The name should not be empty."
        );
    }

    #[test]
    fn test_field_errors_without_validation_body() {
        let error = ApiError {
            status: 400,
            message: "Bad request".into(),
            validation_errors: Some(serde_json::json!([])),
        };

        assert_eq!(error.field_errors(), Vec::<(String, String)>::new());
    }

    #[test]
    fn test_from_json_error() {
        let json_error = serde_json::from_str::<serde_json::Value>("{").unwrap_err();

        let error = PassboltError::from(json_error);

        assert!(error.to_string().starts_with("JSON error: "), "{error}");
    }
}
