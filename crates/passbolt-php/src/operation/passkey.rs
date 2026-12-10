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
// @since         0.2.0

//! Passkeys: the WebAuthn options of a website and the answers to give it, in their JSON forms.

use passbolt_sdk::passkey::settings::VerificationPreference;
use passbolt_sdk::passkey::webauthn::{CreationOptions, RequestOptions};
use serde::Deserialize;
use serde_json::{json, Value};

use super::with;
use crate::runtime::block_on;
use crate::session::{to_value, Client};
use crate::Failure;

/// `findPasskeysForRequest(origin, options)`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Find {
    origin: String,
    options: RequestOptions,
}

/// The passkeys of the user answering the request options of the website at `origin`, without
/// their secrets.
pub fn find_passkeys_for_request(client: &Client, args: Find) -> Result<Value, Failure> {
    to_value(block_on(passbolt_sdk::passkey::find_passkeys_for_request(
        client,
        &args.origin,
        &args.options,
    ))?)
}

/// `registerPasskey(origin, options, userVerified, name?)`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Register {
    origin: String,
    options: CreationOptions,
    user_verified: bool,
    #[serde(default)]
    name: Option<String>,
}

/// A new passkey for the website at `origin`, kept as a personal passkey resource: its
/// `resourceId`, and the `response` `navigator.credentials.create()` resolves to.
pub fn register_passkey(client: &Client, args: Register) -> Result<Value, Failure> {
    let registration = block_on(passbolt_sdk::passkey::register_passkey(
        client,
        &args.origin,
        &args.options,
        args.name.as_deref(),
        args.user_verified,
    ))?;
    to_value(json!({
        "resourceId": registration.resource.id,
        "response": registration.response,
    }))
}

/// `authenticateWithPasskey(origin, options, userVerified, resourceId?)`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Authenticate {
    origin: String,
    options: RequestOptions,
    user_verified: bool,
    #[serde(default)]
    resource_id: Option<String>,
}

/// A sign in to the website at `origin`: the `resourceId` of the passkey, and the `response`
/// `navigator.credentials.get()` resolves to.
pub fn authenticate_with_passkey(client: &Client, args: Authenticate) -> Result<Value, Failure> {
    let authentication = block_on(passbolt_sdk::passkey::authenticate_with_passkey(
        client,
        &args.origin,
        &args.options,
        args.resource_id.as_deref(),
        args.user_verified,
    ))?;
    to_value(json!({
        "resourceId": authentication.resource_id,
        "response": authentication.response,
    }))
}

/// `{enabled, userVerificationPolicy, interceptionEnabled}`.
pub fn passkey_settings(client: &Client) -> Result<Value, Failure> {
    use passbolt_sdk::passkey::settings::UserVerificationPolicy;

    let settings = block_on(passbolt_sdk::passkey::settings::passkey_settings(client))?;
    Ok(json!({
        "enabled": settings.enabled,
        "userVerificationPolicy": match settings.user_verification_policy {
            UserVerificationPolicy::UserChoice => "user_choice",
            UserVerificationPolicy::Strict => "strict",
        },
        "interceptionEnabled": settings.interception_enabled,
    }))
}

/// `setPasskeyVerificationPreference(preference)`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preference {
    preference: VerificationPreference,
}

pub fn set_passkey_verification_preference(
    client: &Client,
    args: Preference,
) -> Result<Value, Failure> {
    block_on(
        passbolt_sdk::passkey::settings::set_passkey_verification_preference(
            client,
            args.preference,
        ),
    )?;
    Ok(Value::Null)
}

/// The operations of this module, by name; `None` for another one.
pub fn run(op: &str, client: &Client, args: &Value) -> Option<Result<Value, Failure>> {
    match op {
        "passkeysAvailable" => {
            Some(block_on(passbolt_sdk::passkey::passkeys_available(client)).map(Value::from))
        }
        "passkeySettings" => Some(passkey_settings(client)),
        "passkeyVerificationPreference" => Some(
            block_on(passbolt_sdk::passkey::settings::passkey_verification_preference(client))
                .and_then(to_value),
        ),
        "setPasskeyVerificationPreference" => Some(with(args, |args| {
            set_passkey_verification_preference(client, args)
        })),
        "findPasskeysForRequest" => {
            Some(with(args, |args| find_passkeys_for_request(client, args)))
        }
        "registerPasskey" => Some(with(args, |args| register_passkey(client, args))),
        "authenticateWithPasskey" => {
            Some(with(args, |args| authenticate_with_passkey(client, args)))
        }
        _ => None,
    }
}
