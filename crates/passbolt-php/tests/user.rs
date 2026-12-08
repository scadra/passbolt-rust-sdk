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

//! Users through the PHP library.

mod common;

use serde_json::{json, Value};

use common::{call, ok, Passbolt};

const BETTY_ID: &str = "8b6c3a10-0000-4000-8000-000000000be7";
const CAROL_ID: &str = "8b6c3a10-0000-4000-8000-0000000ca201";
const RESOURCE_ID: &str = "7a5b2c30-0000-4000-8000-0000000000e1";
const GROUP_ID: &str = "9c7d4b20-0000-4000-8000-000000000960";
const ROLES: &str = include_str!("../../passbolt-sdk/tests/fixtures/data/roles.json");
const USERS: &str = include_str!("../../passbolt-sdk/tests/fixtures/data/users.json");
const USER_DELETE_DRY_RUN_ERRORS: &str =
    include_str!("../../passbolt-sdk/tests/fixtures/data/user_delete_dry_run_errors.json");

fn fixture(json: &str) -> Value {
    serde_json::from_str(json).unwrap()
}

#[test]
fn test_a_user_is_created_with_the_id_of_their_role() {
    let passbolt = Passbolt::new();
    passbolt.on("GET", "/roles.json", &fixture(ROLES));
    passbolt.on("POST", "/users.json", &fixture(USERS)["betty"]);
    let session = passbolt.session();

    ok(call(
        "createUser",
        Some(session),
        json!({ "newUser": {
            "username": "betty@passbolt.test",
            "firstName": "Betty",
            "lastName": "Test",
        }}),
    ));

    let created = &passbolt.requests("POST", "/users.json")[0];
    assert_eq!(created["username"], "betty@passbolt.test");
    assert_eq!(created["role_id"], "a58de6d3-f52c-5080-b79b-a601a647ac85");
    assert_eq!(
        created["profile"],
        json!({"first_name": "Betty", "last_name": "Test"})
    );
}

#[test]
fn test_the_delete_blockers_of_a_user_are_listed() {
    let passbolt = Passbolt::new();
    passbolt.on_error(
        "DELETE",
        &format!("/users/{BETTY_ID}/dry-run.json"),
        400,
        &fixture(USER_DELETE_DRY_RUN_ERRORS),
    );
    let session = passbolt.session();

    let blockers = ok(call(
        "userDeleteBlockers",
        Some(session),
        json!({ "id": BETTY_ID }),
    ));

    assert_eq!(blockers["resources"].as_array().unwrap().len(), 2);
    assert_eq!(blockers["groups"][0]["name"], "Ops");
}

#[test]
fn test_a_blocked_user_gives_what_they_own_to_their_successor() {
    let passbolt = Passbolt::new();
    let url = format!("/users/{BETTY_ID}.json");
    passbolt.on_error(
        "DELETE",
        &format!("/users/{BETTY_ID}/dry-run.json"),
        400,
        &fixture(USER_DELETE_DRY_RUN_ERRORS),
    );
    passbolt.on("DELETE", &url, &Value::Null);
    let session = passbolt.session();

    ok(call(
        "deleteUserWithTransfer",
        Some(session),
        json!({ "id": BETTY_ID, "successorId": CAROL_ID }),
    ));

    assert_eq!(
        passbolt.requests("DELETE", &url),
        [json!({"transfer": {
            "owners": [
                {"id": "3e4f5a60-0000-4000-8000-0000000000a2", "aco_foreign_key": RESOURCE_ID},
                {"id": "3e4f5a60-0000-4000-8000-0000000000b2", "aco_foreign_key": "7a5b2c30-0000-4000-8000-0000000000e2"}
            ],
            "managers": [{"id": "6d8e9f10-0000-4000-8000-0000000000c2", "group_id": GROUP_ID}]
        }})]
    );
}

#[test]
fn test_users_are_listed_by_group() {
    let passbolt = Passbolt::new();
    passbolt.on("GET", "/users.json", &json!([fixture(USERS)["betty"]]));
    let session = passbolt.session();

    ok(call(
        "listUsers",
        Some(session),
        json!({ "filter": { "groupId": GROUP_ID } }),
    ));

    let query = &passbolt.queries("GET", "/users.json")[0];
    assert!(url::form_urlencoded::parse(query.as_bytes())
        .any(|(name, value)| name == "filter[has-groups]" && value == GROUP_ID));
}

#[test]
fn test_the_aros_are_searched_by_name() {
    let passbolt = Passbolt::new();
    passbolt.on(
        "GET",
        "/share/search-aros.json",
        &json!([fixture(USERS)["betty"]]),
    );
    let session = passbolt.session();

    let aros = ok(call(
        "searchAros",
        Some(session),
        json!({ "search": "bet" }),
    ));

    assert_eq!(aros[0]["username"], "betty@passbolt.test");
    let query = &passbolt.queries("GET", "/share/search-aros.json")[0];
    assert!(url::form_urlencoded::parse(query.as_bytes())
        .any(|(name, value)| name == "filter[search]" && value == "bet"));
}
