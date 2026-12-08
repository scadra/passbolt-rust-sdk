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

//! Groups through the PHP library.

mod common;

use serde_json::{json, Value};

use common::{call, ok, Passbolt, ADA_ID};

const BETTY_ID: &str = "8b6c3a10-0000-4000-8000-000000000be7";
const GROUP_ID: &str = "9c7d4b20-0000-4000-8000-000000000960";
const GROUP: &str = include_str!("../../passbolt-sdk/tests/fixtures/data/group.json");

fn group() -> Value {
    serde_json::from_str(GROUP).unwrap()
}

#[test]
fn test_a_group_is_created_with_its_managers_and_members() {
    let passbolt = Passbolt::new();
    passbolt.on("POST", "/groups.json", &group());
    let session = passbolt.session();

    ok(call(
        "createGroup",
        Some(session),
        json!({ "newGroup": { "name": "Ops", "memberIds": [BETTY_ID], "managerIds": [ADA_ID] } }),
    ));

    let memberships: Vec<(Value, Value)> = passbolt.requests("POST", "/groups.json")[0]
        ["groups_users"]
        .as_array()
        .unwrap()
        .iter()
        .map(|membership| {
            (
                membership["user_id"].clone(),
                membership["is_admin"].clone(),
            )
        })
        .collect();
    assert_eq!(
        memberships,
        [
            (json!(ADA_ID), json!(true)),
            (json!(BETTY_ID), json!(false))
        ]
    );
}

#[test]
fn test_a_group_is_renamed() {
    let passbolt = Passbolt::new();
    let url = format!("/groups/{GROUP_ID}.json");
    passbolt.on("GET", &url, &group());
    passbolt.on("PUT", &url, &group());
    let session = passbolt.session();

    ok(call(
        "updateGroup",
        Some(session),
        json!({ "id": GROUP_ID, "changes": { "name": "Infra" } }),
    ));

    assert_eq!(passbolt.requests("PUT", &url), [json!({"name": "Infra"})]);
}

#[test]
fn test_the_groups_are_listed() {
    let passbolt = Passbolt::new();
    passbolt.on("GET", "/groups.json", &json!([group()]));
    let session = passbolt.session();

    let groups = ok(call("listGroups", Some(session), Value::Null));

    assert_eq!(groups[0]["id"], GROUP_ID);
}
