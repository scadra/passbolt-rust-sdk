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

//! Roles and RBAC, read.

use passbolt_sdk::rbac::{self, ControlFunction};
use serde_json::{json, Value};

use crate::common::*;

fn rbacs() -> Value {
    json!([
        {
            "id": "1c0b8c2a-0000-4000-8000-000000000001",
            "role_id": "a58de6d3-f52c-5080-b79b-a601a647ac85",
            "foreign_model": "UiAction",
            "foreign_id": "2d1c9d3b-0000-4000-8000-000000000001",
            "control_function": "Deny",
            "ui_action": {"id": "2d1c9d3b-0000-4000-8000-000000000001", "name": "Users.viewWorkspace"}
        },
        {
            "id": "1c0b8c2a-0000-4000-8000-000000000002",
            "role_id": "a58de6d3-f52c-5080-b79b-a601a647ac85",
            "foreign_model": "Action",
            "foreign_id": "3e2d0e4c-0000-4000-8000-000000000001",
            "control_function": "AllowIfGroupManagerInOneGroup",
            "action": {"id": "3e2d0e4c-0000-4000-8000-000000000001", "name": "GroupsUsers.update"}
        }
    ])
}

#[tokio::test]
async fn the_roles_are_read() {
    let fake = FakePassbolt::new();
    fake.with_directory();
    let client = login_ada(&fake).await;

    let roles = client.get_roles().await.unwrap();

    assert!(roles
        .iter()
        .any(|role| role.name.as_deref() == Some("admin")));
    assert!(roles
        .iter()
        .any(|role| role.name.as_deref() == Some("user")));
}

#[tokio::test]
async fn the_rules_of_the_current_role_are_read_with_their_actions() {
    let fake = FakePassbolt::new();
    fake.on("GET", "/rbacs/me.json", rbacs());
    let client = login_ada(&fake).await;

    let rules = client.get_my_rbacs().await.unwrap();

    assert_eq!(
        rbac::ui_action_control(&rules, "Users.viewWorkspace"),
        Some(&ControlFunction::Deny)
    );
    assert_eq!(rules[1].action_name(), Some("GroupsUsers.update"));
    assert_eq!(
        rules[1].control_function,
        ControlFunction::AllowIfGroupManagerInOneGroup
    );
    let request = &fake.requests_to("GET", "/rbacs/me.json")[0];
    assert_eq!(
        request.query_value("contain[ui_action]").as_deref(),
        Some("1")
    );
    assert_eq!(request.query_value("contain[action]").as_deref(), Some("1"));
}

#[tokio::test]
async fn the_rules_of_every_role_are_read() {
    let fake = FakePassbolt::new();
    fake.on("GET", "/rbacs.json", rbacs());
    let client = login_ada(&fake).await;

    let rules = client.get_rbacs().await.unwrap();

    assert_eq!(rules.len(), 2);
    assert_eq!(fake.requests_to("GET", "/rbacs.json").len(), 1);
}
