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

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde::Deserialize;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::runtime::block_on;
use crate::Failure;

/// Binary data, base64 in JSON.
fn bytes(base64: &str, what: &str) -> Result<Vec<u8>, Failure> {
    BASE64
        .decode(base64)
        .map_err(|error| Failure::invalid_argument(format!("{what} is not base64: {error}")))
}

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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Encryption {
    /// Base64.
    plaintext: String,
    public_keys_armored: Vec<String>,
}

/// `encryptMessage(plaintext, publicKeysArmored)`: the armored message for every key.
pub fn encrypt_message(args: Encryption) -> Result<Value, Failure> {
    let plaintext = Zeroizing::new(bytes(&args.plaintext, "plaintext")?);
    let keys = args
        .public_keys_armored
        .iter()
        .map(|armored| passbolt_sdk::crypto::parse_public_key(armored))
        .collect::<Result<Vec<_>, _>>()?;
    let keys: Vec<_> = keys.iter().collect();
    let message = block_on(passbolt_sdk::crypto::encrypt_message(&plaintext, &keys))?;
    Ok(Value::from(message))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Decryption {
    armored_message: String,
    private_key_armored: String,
    passphrase: Zeroizing<String>,
}

/// `decryptMessage(armoredMessage, privateKeyArmored, passphrase)`: the plaintext, base64.
pub fn decrypt_message(args: Decryption) -> Result<Value, Failure> {
    let key = passbolt_sdk::crypto::parse_private_key(&args.private_key_armored)?;
    let plaintext = Zeroizing::new(block_on(passbolt_sdk::crypto::decrypt_message(
        &args.armored_message,
        &key,
        &args.passphrase,
    ))?);
    Ok(Value::from(BASE64.encode(&*plaintext)))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::operation::run;

    const ADA_PRIVATE: &str =
        include_str!("../../../passbolt-sdk/tests/fixtures/keys/ada_private.asc");
    const ADA_PUBLIC: &str =
        include_str!("../../../passbolt-sdk/tests/fixtures/keys/ada_public.asc");

    #[test]
    fn test_what_is_encrypted_is_decrypted() {
        let message = run(
            "encryptMessage",
            None,
            json!({ "plaintext": "c2VjcmV0", "publicKeysArmored": [ADA_PUBLIC] }),
        )
        .unwrap();

        let plaintext = run(
            "decryptMessage",
            None,
            json!({
                "armoredMessage": message,
                "privateKeyArmored": ADA_PRIVATE,
                "passphrase": "ada-passphrase",
            }),
        )
        .unwrap();

        assert_eq!(plaintext, "c2VjcmV0");
    }

    #[test]
    fn test_a_wrong_passphrase_is_a_decryption_failure() {
        let message = run(
            "encryptMessage",
            None,
            json!({ "plaintext": "c2VjcmV0", "publicKeysArmored": [ADA_PUBLIC] }),
        )
        .unwrap();

        let failure = run(
            "decryptMessage",
            None,
            json!({
                "armoredMessage": message,
                "privateKeyArmored": ADA_PRIVATE,
                "passphrase": "wrong",
            }),
        )
        .unwrap_err();

        assert_eq!(failure.code, "DECRYPTION_FAILED");
    }

    #[test]
    fn test_a_plaintext_that_is_not_base64_is_an_invalid_argument() {
        let failure = run(
            "encryptMessage",
            None,
            json!({ "plaintext": "not base64!", "publicKeysArmored": [ADA_PUBLIC] }),
        )
        .unwrap_err();

        assert_eq!(failure.code, "INVALID_ARGUMENT");
    }

    #[test]
    fn test_the_fingerprint_of_a_private_key_is_upper_case_hex() {
        let fingerprint = run(
            "getKeyFingerprint",
            None,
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
            None,
            json!({ "privateKeyArmored": "no key" }),
        )
        .unwrap_err();

        assert_eq!(failure.code, "INVALID_KEY");
    }

    #[test]
    fn test_a_missing_argument_is_an_invalid_argument() {
        let failure = run("getKeyFingerprint", None, json!({})).unwrap_err();

        assert_eq!(failure.code, "INVALID_ARGUMENT");
    }
}
