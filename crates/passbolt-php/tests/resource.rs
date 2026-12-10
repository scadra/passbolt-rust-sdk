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

//! Resources through the PHP library.

mod common;

use futures_executor::block_on;
use passbolt_sdk::crypto;
use serde_json::{json, Value};

use common::{call, error, ok, Passbolt, ADA_ID, ADA_PUBLIC};

const RESOURCE_ID: &str = "7a5b2c30-0000-4000-8000-0000000000e1";
const FOLDER_ID: &str = "5f6e7d8c-0000-4000-8000-0000000000f1";
const PASSWORD_AND_DESCRIPTION_ID: &str = "a28a04cd-6f53-518a-967c-9963bf9cec51";

fn resource_types() -> Value {
    json!([{"id": PASSWORD_AND_DESCRIPTION_ID, "slug": "password-and-description", "name": "Password and description"}])
}

/// A v4 resource whose secret is encrypted for ada.
fn resource(secret: &str) -> Value {
    let ada_key = crypto::parse_public_key(ADA_PUBLIC).unwrap();
    json!({
        "id": RESOURCE_ID,
        "name": "GitHub",
        "username": "ada",
        "resource_type_id": PASSWORD_AND_DESCRIPTION_ID,
        "created": "2025-09-16T10:00:00+00:00",
        "modified": "2025-09-16T10:00:00+00:00",
        "secrets": [{"user_id": ADA_ID, "data": block_on(crypto::encrypt_message(secret.as_bytes(), &[&ada_key])).unwrap()}]
    })
}

#[test]
fn test_a_resource_view_is_decrypted() {
    let passbolt = Passbolt::new();
    passbolt.on(
        "GET",
        &format!("/resources/{RESOURCE_ID}.json"),
        &resource(r#"{"password":"s3cr3t","description":"prod"}"#),
    );
    passbolt.on("GET", "/resource-types.json", &resource_types());
    let session = passbolt.session();

    let view = ok(call(
        "getResourceView",
        Some(session),
        json!({ "id": RESOURCE_ID }),
    ));

    assert_eq!(view["name"], "GitHub");
    assert_eq!(view["password"], "s3cr3t");
    assert_eq!(view["description"], "prod");
}

#[test]
fn test_the_secret_of_a_listed_resource_is_decrypted() {
    let passbolt = Passbolt::new();
    passbolt.on("GET", "/resource-types.json", &resource_types());
    let session = passbolt.session();

    let secret = ok(call(
        "decryptResourceSecret",
        Some(session),
        json!({ "resource": resource(r#"{"password":"s3cr3t","description":"prod"}"#) }),
    ));

    assert_eq!(secret["password"], "s3cr3t");
}

#[test]
fn test_a_resource_is_created() {
    let passbolt = Passbolt::new();
    passbolt.on_status("GET", "/metadata/types/settings.json", 404, &Value::Null);
    passbolt.on("GET", "/resource-types.json", &resource_types());
    passbolt.on("POST", "/resources.json", &resource("{}"));
    let session = passbolt.session();

    ok(call(
        "createResource",
        Some(session),
        json!({ "newResource": { "name": "GitHub", "username": "ada", "password": "s3cr3t" } }),
    ));

    let created = &passbolt.requests("POST", "/resources.json")[0];
    assert_eq!(created["name"], "GitHub");
    assert_eq!(created["resource_type_id"], PASSWORD_AND_DESCRIPTION_ID);
    assert_eq!(created["secrets"][0]["user_id"], ADA_ID);
}

#[test]
fn test_an_unknown_resource_field_is_an_invalid_argument() {
    let passbolt = Passbolt::new();
    let session = passbolt.session();

    let failure = error(call(
        "createResource",
        Some(session),
        json!({ "newResource": { "name": "GitHub", "pasword": "s3cr3t" } }),
    ));

    assert_eq!(failure["code"], "INVALID_ARGUMENT");
    assert_eq!(passbolt.received("POST", "/resources.json"), 0);
}

#[test]
fn test_a_resource_moves_into_a_folder() {
    let passbolt = Passbolt::new();
    let url = format!("/move/resource/{RESOURCE_ID}.json");
    passbolt.on("PUT", &url, &Value::Null);
    let session = passbolt.session();

    ok(call(
        "moveResource",
        Some(session),
        json!({ "id": RESOURCE_ID, "folderId": FOLDER_ID }),
    ));

    assert_eq!(
        passbolt.requests("PUT", &url),
        [json!({"folder_parent_id": FOLDER_ID})]
    );
}

#[test]
fn test_a_missing_resource_is_not_found_with_its_status() {
    let passbolt = Passbolt::new();
    passbolt.on_status(
        "DELETE",
        &format!("/resources/{RESOURCE_ID}.json"),
        404,
        &Value::Null,
    );
    let session = passbolt.session();

    let failure = error(call(
        "deleteResource",
        Some(session),
        json!({ "id": RESOURCE_ID }),
    ));

    assert_eq!(failure["code"], "NOT_FOUND");
    assert_eq!(failure["status"], 404);
}

#[test]
fn test_the_resource_types_are_listed() {
    let passbolt = Passbolt::new();
    passbolt.on("GET", "/resource-types.json", &resource_types());
    let session = passbolt.session();

    let types = ok(call("listResourceTypes", Some(session), Value::Null));

    assert_eq!(types[0]["slug"], "password-and-description");
}

#[test]
fn test_the_pwned_check_needs_a_password() {
    let passbolt = Passbolt::new();
    let session = passbolt.session();

    let failure = error(call("checkPasswordPwned", Some(session), json!({})));

    assert_eq!(failure["code"], "INVALID_ARGUMENT");
}

#[test]
fn test_passkeys_are_available_on_a_server_listing_their_type() {
    let passbolt = Passbolt::new();
    passbolt.on(
        "GET",
        "/resource-types.json",
        &json!([{"id": "b3c4d5e6-1a2b-5c3d-8e4f-5a6b7c8d9e07", "slug": "v5-passkey", "name": "Passkey"}]),
    );
    passbolt.on(
        "GET",
        "/settings.json",
        &json!({"passbolt": {"plugins": {"passkeyResourceTypes": {"version": "1.0.0"}}}}),
    );
    let session = passbolt.session();

    assert_eq!(
        ok(call("passkeysAvailable", Some(session), json!({}))),
        true
    );
}

#[test]
fn test_a_passkey_request_passbolt_cannot_answer_has_its_code() {
    let passbolt = Passbolt::new();
    let session = passbolt.session();

    let failure = error(call(
        "authenticateWithPasskey",
        Some(session),
        json!({
            "origin": "https://example.com",
            "options": {"challenge": "AQID", "rpId": "example.org"},
            "userVerified": true
        }),
    ));

    assert_eq!(failure["code"], "PASSKEY_UNSUPPORTED");
}
