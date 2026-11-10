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

//! The PHP library against a wiremock server answering the `GPGAuth` login as Passbolt does.

mod common;

use serde_json::json;

use common::{Passbolt, ADA_ID, SERVER_PUBLIC};

#[test]
fn test_a_login_gives_a_session() {
    let passbolt = Passbolt::new();

    let login = passbolt.login();

    assert!(login["session"].as_u64().is_some(), "{login}");
    assert_eq!(login["userId"], ADA_ID);
}

#[test]
fn test_a_session_checks_its_authentication() {
    let passbolt = Passbolt::new();
    passbolt.on("GET", "/auth/is-authenticated.json", &json!(null));
    let session = passbolt.session();

    let authenticated = common::ok(common::call("checkAuth", Some(session), json!(null)));

    assert_eq!(authenticated, true);
}

#[test]
fn test_get_me_gives_the_user() {
    let passbolt = Passbolt::new();
    let session = passbolt.session();

    let me = common::ok(common::call("getMe", Some(session), json!(null)));

    assert_eq!(me["id"], ADA_ID);
}

#[test]
fn test_a_closed_session_is_refused() {
    let passbolt = Passbolt::new();
    let session = passbolt.session();

    common::ok(common::call("close", Some(session), json!(null)));
    let failure = common::error(common::call("getMe", Some(session), json!(null)));

    assert_eq!(failure["code"], "INVALID_ARGUMENT");
    assert!(failure["message"].as_str().unwrap().contains("closed"));
}

#[test]
fn test_an_operation_of_a_session_needs_one() {
    let failure = common::error(common::call("getMe", None, json!(null)));

    assert_eq!(failure["code"], "INVALID_ARGUMENT");
}

#[test]
fn test_a_wrong_passphrase_gives_no_session() {
    let passbolt = Passbolt::new();

    let failure = common::error(common::call(
        "login",
        None,
        json!({
            "serverUrl": passbolt.uri(),
            "privateKeyArmored": common::ADA_PRIVATE,
            "passphrase": "wrong",
        }),
    ));

    assert!(failure["code"].is_string(), "{failure}");
}

#[test]
fn test_an_unknown_login_option_is_refused() {
    let passbolt = Passbolt::new();

    let failure = common::error(common::call(
        "login",
        None,
        json!({
            "serverUrl": passbolt.uri(),
            "privateKeyArmored": common::ADA_PRIVATE,
            "passphrase": common::ADA_PASSPHRASE,
            "options": { "tlsSkipVerfy": true },
        }),
    ));

    assert_eq!(failure["code"], "INVALID_ARGUMENT");
}

#[test]
fn test_the_server_key_comes_with_its_computed_fingerprint() {
    let passbolt = Passbolt::new();
    passbolt.answer_server_verification();

    let key = common::ok(common::call(
        "fetchServerKey",
        None,
        json!({ "serverUrl": passbolt.uri() }),
    ));

    assert_eq!(
        key["fingerprint"],
        passbolt_sdk::crypto::public_key_fingerprint(SERVER_PUBLIC).unwrap()
    );
    assert_eq!(key["armoredKey"], SERVER_PUBLIC);
}

#[test]
fn test_a_pinned_server_key_is_checked_at_login() {
    let passbolt = Passbolt::new();
    passbolt.answer_server_verification();

    let login = common::ok(common::call(
        "login",
        None,
        json!({
            "serverUrl": passbolt.uri(),
            "privateKeyArmored": common::ADA_PRIVATE,
            "passphrase": common::ADA_PASSPHRASE,
            "options": { "serverPublicKey": SERVER_PUBLIC },
        }),
    ));

    assert_eq!(login["userId"], ADA_ID);
    assert_eq!(passbolt.received("POST", "/auth/verify.json"), 1);
}
