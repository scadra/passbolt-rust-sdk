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

//! Folders through the PHP library.

mod common;

use serde_json::{json, Value};

use common::{call, ok, Passbolt};

const FOLDER_ID: &str = "5f6e7d8c-0000-4000-8000-0000000000f1";
const FOLDER: &str = include_str!("../../passbolt-sdk/tests/fixtures/data/folder.json");

fn folder() -> Value {
    serde_json::from_str(FOLDER).unwrap()
}

#[test]
fn test_a_folder_is_created_at_the_root() {
    let passbolt = Passbolt::new();
    passbolt.on("POST", "/folders.json", &folder());
    let session = passbolt.session();

    let created = ok(call(
        "createFolder",
        Some(session),
        json!({ "name": "Ops" }),
    ));

    assert_eq!(created["id"], FOLDER_ID);
    let request = &passbolt.requests("POST", "/folders.json")[0];
    assert_eq!(request["name"], "Ops");
    assert_eq!(request["folder_parent_id"], Value::Null);
}

#[test]
fn test_a_folder_is_renamed() {
    let passbolt = Passbolt::new();
    let url = format!("/folders/{FOLDER_ID}.json");
    passbolt.on("PUT", &url, &folder());
    let session = passbolt.session();

    ok(call(
        "renameFolder",
        Some(session),
        json!({ "id": FOLDER_ID, "name": "Infra" }),
    ));

    assert_eq!(passbolt.requests("PUT", &url), [json!({"name": "Infra"})]);
}

#[test]
fn test_a_folder_is_deleted_with_its_content() {
    let passbolt = Passbolt::new();
    let url = format!("/folders/{FOLDER_ID}.json");
    passbolt.on("DELETE", &url, &Value::Null);
    let session = passbolt.session();

    ok(call(
        "deleteFolderWithContent",
        Some(session),
        json!({ "id": FOLDER_ID }),
    ));

    assert_eq!(passbolt.queries("DELETE", &url), ["cascade=1"]);
}

#[test]
fn test_the_folder_tree_starts_at_the_root() {
    let passbolt = Passbolt::new();
    passbolt.on("GET", "/folders.json", &json!([folder()]));
    let session = passbolt.session();

    let tree = ok(call("getFolderTree", Some(session), Value::Null));

    assert_eq!(tree[0]["folder"]["name"], "Ops");
}
