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

//! The settings of the organization: password policies, password expiry, metadata.

use passbolt_sdk::generator::PasswordPolicies;
use passbolt_sdk::types::{MetadataKeysSettings, MetadataTypesSettings, PasswordExpirySettings};
use serde::Deserialize;
use serde_json::Value;

use super::{with, Id};
use crate::runtime::block_on;
use crate::session::{to_value, Client};
use crate::Failure;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings<T> {
    settings: T,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policies {
    policies: PasswordPolicies,
}

/// The password policies of the organization, or the defaults of the extension.
pub fn get_password_policies(client: &Client) -> Result<Value, Failure> {
    to_value(block_on(client.get_password_policies())?)
}

pub fn save_password_policies(client: &Client, args: Policies) -> Result<Value, Failure> {
    to_value(block_on(client.save_password_policies(&args.policies))?)
}

pub fn get_password_expiry_settings(client: &Client) -> Result<Value, Failure> {
    to_value(block_on(client.get_password_expiry_settings())?)
}

pub fn save_password_expiry_settings(
    client: &Client,
    args: Settings<PasswordExpirySettings>,
) -> Result<Value, Failure> {
    to_value(block_on(
        client.save_password_expiry_settings(&args.settings),
    )?)
}

pub fn delete_password_expiry_settings(client: &Client, args: Id) -> Result<Value, Failure> {
    block_on(client.delete_password_expiry_settings(&args.id))?;
    Ok(Value::Null)
}

/// Which metadata versions the organization creates and allows.
pub fn get_metadata_types_settings(client: &Client) -> Result<Value, Failure> {
    to_value(block_on(client.get_metadata_types_settings())?)
}

pub fn save_metadata_types_settings(
    client: &Client,
    args: Settings<MetadataTypesSettings>,
) -> Result<Value, Failure> {
    to_value(block_on(
        client.save_metadata_types_settings(&args.settings),
    )?)
}

/// Whether users may encrypt metadata with their personal key, and with zero-knowledge.
pub fn get_metadata_keys_settings(client: &Client) -> Result<Value, Failure> {
    to_value(block_on(client.get_metadata_keys_settings())?)
}

pub fn save_metadata_keys_settings(
    client: &Client,
    args: Settings<MetadataKeysSettings>,
) -> Result<Value, Failure> {
    to_value(block_on(
        client.save_metadata_keys_settings(&args.settings),
    )?)
}

/// The operations of this module, by name; `None` for another one.
pub fn run(op: &str, client: &Client, args: &Value) -> Option<Result<Value, Failure>> {
    match op {
        "getPasswordPolicies" => Some(get_password_policies(client)),
        "savePasswordPolicies" => Some(with(args, |args| save_password_policies(client, args))),
        "getPasswordExpirySettings" => Some(get_password_expiry_settings(client)),
        "savePasswordExpirySettings" => Some(with(args, |args| {
            save_password_expiry_settings(client, args)
        })),
        "deletePasswordExpirySettings" => Some(with(args, |args| {
            delete_password_expiry_settings(client, args)
        })),
        "getMetadataTypesSettings" => Some(get_metadata_types_settings(client)),
        "saveMetadataTypesSettings" => Some(with(args, |args| {
            save_metadata_types_settings(client, args)
        })),
        "getMetadataKeysSettings" => Some(get_metadata_keys_settings(client)),
        "saveMetadataKeysSettings" => {
            Some(with(args, |args| save_metadata_keys_settings(client, args)))
        }
        _ => None,
    }
}
