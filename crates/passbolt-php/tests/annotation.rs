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

//! Favorites, comments and tags through the PHP library.

mod common;

use serde_json::{json, Value};

use common::{call, ok, Passbolt};

const RESOURCE_ID: &str = "7a5b2c30-0000-4000-8000-0000000000e1";
const TAG: &str = include_str!("../../passbolt-sdk/tests/fixtures/data/tag.json");

#[test]
fn test_the_tags_of_a_resource_are_replaced() {
    let passbolt = Passbolt::new();
    let url = format!("/tags/{RESOURCE_ID}.json");
    let tag: Value = serde_json::from_str(TAG).unwrap();
    passbolt.on("POST", &url, &json!([tag]));
    let session = passbolt.session();

    let tags = ok(call(
        "setResourceTags",
        Some(session),
        json!({ "resourceId": RESOURCE_ID, "slugs": ["prod"] }),
    ));

    assert_eq!(tags[0]["slug"], "prod");
    assert_eq!(passbolt.requests("POST", &url), [json!({"tags": ["prod"]})]);
}

#[test]
fn test_a_comment_answers_another() {
    let passbolt = Passbolt::new();
    let url = format!("/comments/resource/{RESOURCE_ID}.json");
    let parent_id = "4c5d6e7f-0000-4000-8000-0000000000d1";
    passbolt.on(
        "POST",
        &url,
        &json!({
            "id": "4c5d6e7f-0000-4000-8000-0000000000d2",
            "foreign_key": RESOURCE_ID,
            "foreign_model": "Resource",
            "content": "Rotated",
            "parent_id": parent_id,
            "created": "2025-09-16T10:00:00+00:00",
            "modified": "2025-09-16T10:00:00+00:00",
            "created_by": common::ADA_ID,
            "modified_by": common::ADA_ID,
            "user_id": common::ADA_ID,
        }),
    );
    let session = passbolt.session();

    ok(call(
        "createComment",
        Some(session),
        json!({ "resourceId": RESOURCE_ID, "content": "Rotated", "parentId": parent_id }),
    ));

    let request = &passbolt.requests("POST", &url)[0];
    assert_eq!(request["content"], "Rotated");
    assert_eq!(request["parent_id"], parent_id);
}

#[test]
fn test_a_favorite_is_removed_by_its_id() {
    let passbolt = Passbolt::new();
    let favorite_id = "2b3c4d5e-0000-4000-8000-0000000000f2";
    let url = format!("/favorites/{favorite_id}.json");
    passbolt.on("DELETE", &url, &Value::Null);
    let session = passbolt.session();

    ok(call(
        "removeFavorite",
        Some(session),
        json!({ "favoriteId": favorite_id }),
    ));

    assert_eq!(passbolt.received("DELETE", &url), 1);
}
