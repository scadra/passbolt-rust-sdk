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

//! The settings of the organization through the PHP library.

mod common;

use serde_json::{json, Value};

use common::{call, ok, Passbolt};

const PASSWORD_EXPIRY_SETTINGS: &str =
    include_str!("../../passbolt-sdk/tests/fixtures/data/password_expiry_settings.json");
const PASSWORD_POLICIES: &str =
    include_str!("../../passbolt-sdk/tests/fixtures/data/password_policies.json");

fn fixture(json: &str) -> Value {
    serde_json::from_str(json).unwrap()
}

#[test]
fn test_the_password_expiry_settings_are_saved() {
    let passbolt = Passbolt::new();
    passbolt.on(
        "POST",
        "/password-expiry/settings.json",
        &fixture(PASSWORD_EXPIRY_SETTINGS),
    );
    let session = passbolt.session();

    let saved = ok(call(
        "savePasswordExpirySettings",
        Some(session),
        json!({ "settings": {
            "default_expiry_period": 90,
            "policy_override": false,
            "automatic_expiry": true,
            "automatic_update": true,
        }}),
    ));

    assert_eq!(saved["default_expiry_period"], 90);
    let sent = &passbolt.requests("POST", "/password-expiry/settings.json")[0];
    assert_eq!(sent["default_expiry_period"], 90);
    assert_eq!(sent["automatic_expiry"], true);
}

#[test]
fn test_the_password_policies_are_read() {
    let passbolt = Passbolt::new();
    passbolt.on(
        "GET",
        "/password-policies/settings.json",
        &fixture(PASSWORD_POLICIES),
    );
    let session = passbolt.session();

    let policies = ok(call("getPasswordPolicies", Some(session), Value::Null));

    assert!(policies["default_generator"].is_string(), "{policies}");
}
