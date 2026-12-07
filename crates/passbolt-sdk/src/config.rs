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

use secrecy::SecretString;

use crate::crypto::OpenPgp;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// SDK-level configuration: everything needed to connect and authenticate.
///
/// No file I/O — this is a pure data struct suitable for library consumers.
/// `ZeroizeOnDrop` ensures the private key and passphrase are wiped on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SdkConfig {
    pub server_url: String,
    pub private_key_armored: String,
    pub passphrase: SecretString,
    /// How a TOTP challenge is answered: read it with [`SdkConfig::mfa`], which rejects a mode
    /// it does not know. See [`MfaMode`] for the accepted spellings.
    pub mfa_mode: String,
    pub mfa_totp_token: String,
    pub mfa_totp_offset: i64,
    pub mfa_retrys: u32,
    pub tls_skip_verify: bool,
    pub tls_client_cert: String,
    pub tls_client_private_key: String,
    pub proxy: String,
    /// Server public key pinned by `passbolt verify`: proven at each login with a fresh token.
    pub server_public_key: String,
    /// Fingerprint of the shared metadata key pinned by `passbolt verify`: new shared metadata
    /// is not encrypted for another key. Empty: any active key.
    pub metadata_key_fingerprint: String,
    /// go-passbolt-cli verification: a token encrypted for the server, sent again at each login…
    pub server_verify_enc_token: String,
    /// …and the token the server must return.
    pub server_verify_token: String,
    /// The `OpenPGP` engine keys are read and messages written with.
    #[zeroize(skip)]
    pub openpgp: OpenPgp,
}

impl SdkConfig {
    /// The MFA mode of `mfa_mode`.
    ///
    /// # Errors
    ///
    /// `Config` for a mode that is not one of [`MfaMode`]'s spellings, rather than answering no
    /// MFA challenge and failing later at login with `MfaRequired`.
    pub fn mfa(&self) -> Result<MfaMode, crate::PassboltError> {
        self.mfa_mode.parse()
    }
}

/// How a TOTP challenge at login is answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MfaMode {
    /// No answer: an account with MFA fails with `MfaRequired`. Written `none`, or left empty.
    None,
    /// The user types the codes. Written `interactive-totp`.
    InteractiveTotp,
    /// Codes generated from `mfa_totp_token`. Written `noninteractive-totp`, as go-passbolt-cli
    /// does, or `non-interactive-totp`.
    NonInteractiveTotp,
}

impl MfaMode {
    /// The spelling go-passbolt-cli writes in its configuration.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::InteractiveTotp => "interactive-totp",
            Self::NonInteractiveTotp => "noninteractive-totp",
        }
    }
}

impl std::str::FromStr for MfaMode {
    type Err = crate::PassboltError;

    fn from_str(mode: &str) -> Result<Self, Self::Err> {
        match mode {
            "" | "none" => Ok(Self::None),
            "interactive-totp" => Ok(Self::InteractiveTotp),
            "noninteractive-totp" | "non-interactive-totp" => Ok(Self::NonInteractiveTotp),
            other => Err(crate::PassboltError::Config(format!(
                "unknown MFA mode {other:?}: none, interactive-totp or noninteractive-totp"
            ))),
        }
    }
}

#[cfg(test)]
mod mfa_mode_tests {
    use rstest::rstest;

    use super::MfaMode;

    #[rstest]
    #[case::empty("", MfaMode::None)]
    #[case::none("none", MfaMode::None)]
    #[case::interactive("interactive-totp", MfaMode::InteractiveTotp)]
    #[case::go_spelling("noninteractive-totp", MfaMode::NonInteractiveTotp)]
    #[case::former_spelling("non-interactive-totp", MfaMode::NonInteractiveTotp)]
    fn test_reads_each_spelling(#[case] spelling: &str, #[case] expected: MfaMode) {
        assert_eq!(spelling.parse::<MfaMode>().unwrap(), expected);
    }

    #[test]
    fn test_an_unknown_mode_is_an_error() {
        let error = "totp".parse::<MfaMode>().unwrap_err();

        assert_eq!(
            error.to_string(),
            "Configuration error: unknown MFA mode \"totp\": none, interactive-totp or noninteractive-totp"
        );
    }

    #[test]
    fn test_the_config_reads_its_mode() {
        let config = super::SdkConfig {
            server_url: String::new(),
            private_key_armored: String::new(),
            passphrase: String::new().into(),
            mfa_mode: "noninteractive-totp".into(),
            mfa_totp_token: String::new(),
            mfa_totp_offset: 0,
            mfa_retrys: 3,
            tls_skip_verify: false,
            tls_client_cert: String::new(),
            tls_client_private_key: String::new(),
            proxy: String::new(),
            server_public_key: String::new(),
            metadata_key_fingerprint: String::new(),
            server_verify_enc_token: String::new(),
            server_verify_token: String::new(),
            openpgp: crate::OpenPgp::default(),
        };

        assert_eq!(config.mfa().unwrap(), MfaMode::NonInteractiveTotp);
    }

    #[rstest]
    #[case(MfaMode::None)]
    #[case(MfaMode::InteractiveTotp)]
    #[case(MfaMode::NonInteractiveTotp)]
    fn test_as_str_reads_back(#[case] mode: MfaMode) {
        assert_eq!(mode.as_str().parse::<MfaMode>().unwrap(), mode);
    }
}
