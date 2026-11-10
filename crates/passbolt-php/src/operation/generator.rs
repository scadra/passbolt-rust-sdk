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

//! The secret generator of the browser extension.

use passbolt_sdk::generator::{
    PassphraseGeneratorSettings, PasswordGeneratorSettings, PasswordPolicies, Strength,
    PIN_CODE_MIN_LENGTH,
};
use serde::Deserialize;
use serde_json::Value;

use crate::Failure;

/// The settings of a generator: those left out keep their default.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings<T> {
    #[serde(default)]
    settings: Option<T>,
}

/// `generatePassword(settings?)`: 18 characters of every set but emoji by default.
pub fn generate_password(args: Settings<PasswordGeneratorSettings>) -> Result<Value, Failure> {
    let settings = args.settings.unwrap_or_default();
    Ok(Value::from(passbolt_sdk::generator::generate_password(
        &settings,
    )?))
}

/// `generatePassphrase(settings?)`: 9 lowercase words of the EFF list by default.
pub fn generate_passphrase(args: Settings<PassphraseGeneratorSettings>) -> Result<Value, Failure> {
    let settings = args.settings.unwrap_or_default();
    Ok(Value::from(passbolt_sdk::generator::generate_passphrase(
        &settings,
    )?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policies {
    policies: PasswordPolicies,
}

/// `generateSecret(policies)`: a secret from the default generator of `getPasswordPolicies`.
pub fn generate_secret(args: Policies) -> Result<Value, Failure> {
    Ok(Value::from(passbolt_sdk::generator::generate_secret(
        &args.policies,
    )?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinCode {
    #[serde(default)]
    length: Option<u32>,
}

/// `generatePinCode(length?)`: 4 digits by default, brought within 4 to 12.
pub fn generate_pin_code(args: PinCode) -> Value {
    Value::from(passbolt_sdk::generator::generate_pin_code(
        args.length.unwrap_or(PIN_CODE_MIN_LENGTH),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Secret {
    secret: zeroize::Zeroizing<String>,
}

/// `secretEntropy(secret)`: its entropy in bits, as the extension measures it.
pub fn secret_entropy(args: Secret) -> Value {
    Value::from(passbolt_sdk::generator::secret_entropy(&args.secret))
}

/// `secretStrength(secret)`: the id of the strength the extension shows, `very-weak`…
/// `very-strong`.
pub fn secret_strength(args: Secret) -> Result<Value, Failure> {
    let strength = Strength::of(passbolt_sdk::generator::secret_entropy(&args.secret));
    serde_json::to_value(strength).map_err(|error| Failure::invalid_argument(error.to_string()))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::operation::run;

    #[test]
    fn test_a_password_has_18_characters_by_default() {
        let password = run("generatePassword", None, json!({})).unwrap();

        assert_eq!(password.as_str().unwrap().chars().count(), 18);
    }

    #[test]
    fn test_a_password_follows_its_settings() {
        let password = run(
            "generatePassword",
            None,
            json!({ "settings": { "length": 32 } }),
        )
        .unwrap();

        assert_eq!(password.as_str().unwrap().chars().count(), 32);
    }

    #[test]
    fn test_a_passphrase_has_9_words_by_default() {
        let passphrase = run("generatePassphrase", None, json!({})).unwrap();

        assert_eq!(passphrase.as_str().unwrap().split(' ').count(), 9);
    }

    #[test]
    fn test_a_pin_code_has_the_length_asked() {
        let pin = run("generatePinCode", None, json!({ "length": 6 })).unwrap();

        assert_eq!(pin.as_str().unwrap().len(), 6);
    }

    #[test]
    fn test_a_long_random_password_is_very_strong() {
        let strength = run(
            "secretStrength",
            None,
            json!({ "secret": "q7#Lw9!xR2$vN5@kT8&mZ3^pB6*hJ4" }),
        )
        .unwrap();

        assert_eq!(strength, "very-strong");
    }
}
