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

//! The operations of the PHP package, by name: those of the JavaScript package.

mod crypto;
mod generator;

use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::{session, Failure};

/// Run the operation `op` with `args`, on the session `session` for those of a session.
pub fn run(op: &str, session: Option<u64>, args: Value) -> Result<Value, Failure> {
    match op {
        "openpgpEngine" => Ok(Value::from(passbolt_sdk::OpenPgp::default().name())),
        "getKeyFingerprint" => crypto::get_key_fingerprint(arguments(args)?),
        "encryptMessage" => crypto::encrypt_message(arguments(args)?),
        "decryptMessage" => crypto::decrypt_message(arguments(args)?),
        "generatePassword" => generator::generate_password(arguments(args)?),
        "generatePassphrase" => generator::generate_passphrase(arguments(args)?),
        "generateSecret" => generator::generate_secret(arguments(args)?),
        "generatePinCode" => Ok(generator::generate_pin_code(arguments(args)?)),
        "secretEntropy" => Ok(generator::secret_entropy(arguments(args)?)),
        "secretStrength" => generator::secret_strength(arguments(args)?),
        "login" => session::login(arguments(args)?),
        "fetchServerKey" => session::fetch_server_key(arguments(args)?),
        "close" => session::close(session),
        _ => {
            let unknown = || Failure::invalid_argument(format!("Unknown operation {op:?}"));
            if session.is_none() {
                return Err(unknown());
            }
            let client = session::client(session)?;
            session::run(op, &client).unwrap_or_else(|| Err(unknown()))
        }
    }
}

/// The arguments of an operation, read from its `args` object: a missing or misspelled one is
/// refused.
pub fn arguments<T: DeserializeOwned>(args: Value) -> Result<T, Failure> {
    let args = if args.is_null() {
        Value::Object(serde_json::Map::new())
    } else {
        args
    };
    serde_json::from_value(args).map_err(|error| Failure::invalid_argument(error.to_string()))
}
