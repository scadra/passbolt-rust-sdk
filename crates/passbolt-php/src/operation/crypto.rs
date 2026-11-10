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

//! `OpenPGP` without a session.

use serde::Deserialize;
use serde_json::Value;

use crate::Failure;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PrivateKey {
    private_key_armored: String,
}

/// `getKeyFingerprint(privateKeyArmored)`: the fingerprint of a private key, upper-case hex.
pub fn get_key_fingerprint(args: PrivateKey) -> Result<Value, Failure> {
    let key = passbolt_sdk::crypto::parse_private_key(&args.private_key_armored)?;
    Ok(Value::from(key.fingerprint.clone()))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::operation::run;

    const ADA_PRIVATE: &str =
        include_str!("../../../passbolt-sdk/tests/fixtures/keys/ada_private.asc");

    #[test]
    fn test_the_fingerprint_of_a_private_key_is_upper_case_hex() {
        let fingerprint = run(
            "getKeyFingerprint",
            json!({ "privateKeyArmored": ADA_PRIVATE }),
        )
        .unwrap();

        let fingerprint = fingerprint.as_str().unwrap();
        assert_eq!(fingerprint.len(), 40);
        assert_eq!(fingerprint, fingerprint.to_uppercase());
    }

    #[test]
    fn test_a_key_that_is_not_one_is_an_invalid_key() {
        let failure = run(
            "getKeyFingerprint",
            json!({ "privateKeyArmored": "no key" }),
        )
        .unwrap_err();

        assert_eq!(failure.code, "INVALID_KEY");
    }

    #[test]
    fn test_a_missing_argument_is_an_invalid_argument() {
        let failure = run("getKeyFingerprint", json!({})).unwrap_err();

        assert_eq!(failure.code, "INVALID_ARGUMENT");
    }
}
