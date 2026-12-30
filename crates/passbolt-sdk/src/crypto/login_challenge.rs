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

//! The login challenges the server encrypts for the user, with the key their secrets are encrypted
//! with. Anyone can ask the server for the challenge of another user, and store it as a secret
//! shared with them: decrypted, then shared again, it would log the attacker in.

use serde::de::IgnoredAny;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::error::CryptoError;

/// What a decryption does of a login challenge of the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginChallenge {
    /// Refused with [`CryptoError::LoginChallenge`].
    Refuse,
    /// Returned: only to answer the server while logging in.
    Allow,
}

/// `plaintext`, unless it is a login challenge.
pub(super) fn refuse_login_challenge(plaintext: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
    if is_login_challenge(&plaintext) {
        drop(Zeroizing::new(plaintext));
        return Err(CryptoError::LoginChallenge);
    }
    Ok(plaintext)
}

/// Whether the whole of `plaintext` is a login challenge: a note quoting one is not.
fn is_login_challenge(plaintext: &[u8]) -> bool {
    std::str::from_utf8(plaintext)
        .is_ok_and(|text| is_gpgauth_token(text.trim()) || is_jwt_challenge(text.trim()))
}

/// `gpgauthv1.3.0|36|<uuid>|gpgauthv1.3.0`, of any version.
fn is_gpgauth_token(text: &str) -> bool {
    matches!(
        text.split('|').collect::<Vec<_>>().as_slice(),
        [version, _, _, version_again]
            if version.starts_with("gpgauthv") && version_again.starts_with("gpgauthv")
    )
}

/// The JSON of `/auth/jwt/login.json`: the challenge of the client and the answer of the server,
/// which holds the access and refresh tokens, have these fields in common.
fn is_jwt_challenge(text: &str) -> bool {
    // Values are skipped, not copied: this reads every secret.
    #[derive(Deserialize)]
    struct JwtChallenge {
        #[serde(rename = "version")]
        _version: IgnoredAny,
        #[serde(rename = "domain")]
        _domain: IgnoredAny,
        #[serde(rename = "verify_token")]
        _verify_token: IgnoredAny,
    }
    // serde reads a struct from a JSON array too.
    text.starts_with('{') && serde_json::from_str::<JwtChallenge>(text).is_ok()
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::gpgauth("gpgauthv1.3.0|36|8f1c2d3e-0000-4000-8000-0000000000c1|gpgauthv1.3.0")]
    #[case::gpgauth_with_a_line_ending(
        "gpgauthv1.3.0|36|8f1c2d3e-0000-4000-8000-0000000000c1|gpgauthv1.3.0\n"
    )]
    #[case::gpgauth_of_another_version(
        "gpgauthv1.4.0|36|8f1c2d3e-0000-4000-8000-0000000000c1|gpgauthv1.4.0"
    )]
    #[case::jwt_of_the_client(
        r#"{"version":"1.0.0","domain":"https://passbolt.test","verify_token":"t","verify_token_expiry":1}"#
    )]
    #[case::jwt_of_the_server(
        r#"{"version":"1.0.0","domain":"https://passbolt.test","access_token":"a","refresh_token":"r","verify_token":"t"}"#
    )]
    #[case::jwt_of_the_server_asking_for_mfa(
        r#"{"version":"1.0.0","domain":"https://passbolt.test","access_token":"a","refresh_token":"r","verify_token":"t","providers":["totp"]}"#
    )]
    fn test_a_login_challenge_is_refused(#[case] plaintext: &str) {
        let result = refuse_login_challenge(plaintext.into());

        assert!(matches!(result, Err(CryptoError::LoginChallenge)));
    }

    #[rstest]
    #[case::empty(b"".as_slice())]
    #[case::password(b"s3cr3t|with|three|pipes".as_slice())]
    #[case::binary(b"\xff\xfe".as_slice())]
    #[case::note_quoting_a_token(
        b"it was gpgauthv1.3.0|36|8f1c2d3e-0000-4000-8000-0000000000c1|gpgauthv1.3.0".as_slice()
    )]
    #[case::secret_quoting_a_token(
        br#"{"password":"gpgauthv1.3.0|36|8f1c2d3e-0000-4000-8000-0000000000c1|gpgauthv1.3.0"}"#
            .as_slice()
    )]
    #[case::secret_quoting_a_challenge(
        br#"{"password":"p","description":"{\"version\":1,\"domain\":1,\"verify_token\":1}"}"#
            .as_slice()
    )]
    #[case::json_without_verify_token(br#"{"version":"1.0.0","domain":"passbolt.test"}"#.as_slice())]
    #[case::json_array(br#"["1.0.0","passbolt.test","t"]"#.as_slice())]
    fn test_what_is_not_a_login_challenge_is_returned(#[case] plaintext: &[u8]) {
        let result = refuse_login_challenge(plaintext.to_vec());

        assert_eq!(result.unwrap(), plaintext);
    }
}
