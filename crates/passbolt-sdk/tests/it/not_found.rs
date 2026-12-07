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
// @since         0.1.0

//! Reads by id: the server answers 404 for what does not exist or cannot be seen, which the
//! SDK gives as `NotFound`, naming what is missing.

use passbolt_sdk::PassboltError;

use crate::common::*;

fn assert_not_found(error: &PassboltError, expected: &str) {
    assert!(
        matches!(error, PassboltError::NotFound(what) if what == expected),
        "{error:?}"
    );
}

#[tokio::test]
async fn an_unknown_folder_is_not_found() {
    let fake = FakePassbolt::new();
    fake.on_error("GET", &format!("/folders/{FOLDER_ID}.json"), 404);
    let client = login_ada(&fake).await;

    let error = client.get_folder(FOLDER_ID).await.unwrap_err();

    assert_not_found(&error, &format!("folder {FOLDER_ID}"));
}

#[tokio::test]
async fn an_unknown_user_is_not_found() {
    let fake = FakePassbolt::new();
    fake.on_error("GET", &format!("/users/{ERIN_ID}.json"), 404);
    let client = login_ada(&fake).await;

    let error = client.get_user(ERIN_ID).await.unwrap_err();

    assert_not_found(&error, &format!("user {ERIN_ID}"));
}

#[tokio::test]
async fn an_unknown_group_is_not_found() {
    let fake = FakePassbolt::new();
    fake.on_error("GET", &format!("/groups/{GROUP_ID}.json"), 404);
    let client = login_ada(&fake).await;

    let error = client.get_group(GROUP_ID).await.unwrap_err();

    assert_not_found(&error, &format!("group {GROUP_ID}"));
}
