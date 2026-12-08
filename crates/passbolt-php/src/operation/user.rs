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

//! Users: list, read, create, update and delete, with what blocks a deletion.

use serde::Deserialize;
use serde_json::Value;

use super::with;
use super::{Filter, Id};
use crate::runtime::block_on;
use crate::session::{to_value, Client};
use crate::Failure;

/// `listUsers(filter?)`.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserFilter {
    search: Option<String>,
    group_id: Option<String>,
    #[serde(default)]
    admin_only: bool,
}

/// All users, or those matching `search`, members of `groupId`, administrators only.
pub fn list_users(client: &Client, args: Filter<UserFilter>) -> Result<Value, Failure> {
    let filter = args.filter.unwrap_or_default();
    let query = passbolt_sdk::UserQuery {
        search: filter.search,
        group_ids: filter.group_id.into_iter().collect(),
        admin_only: filter.admin_only,
        ..Default::default()
    };
    to_value(block_on(client.get_users(query))?)
}

pub fn get_user(client: &Client, args: Id) -> Result<Value, Failure> {
    to_value(block_on(client.get_user(&args.id))?)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewUser {
    username: String,
    first_name: String,
    last_name: String,
    /// `user` by default, or `admin`.
    role: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Creation {
    new_user: NewUser,
}

/// `createUser(newUser)`: an invitation is sent to the new user.
pub fn create_user(client: &Client, args: Creation) -> Result<Value, Failure> {
    let user = args.new_user;
    to_value(block_on(passbolt_sdk::user::create::create_user(
        client,
        &user.username,
        &user.first_name,
        &user.last_name,
        user.role.as_deref().unwrap_or("user"),
    ))?)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserChanges {
    first_name: Option<String>,
    last_name: Option<String>,
    role: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Update {
    id: String,
    changes: UserChanges,
}

pub fn update_user(client: &Client, args: Update) -> Result<Value, Failure> {
    let changes = args.changes;
    to_value(block_on(passbolt_sdk::user::update::update_user(
        client,
        &args.id,
        changes.first_name.as_deref(),
        changes.last_name.as_deref(),
        changes.role.as_deref(),
    ))?)
}

pub fn delete_user(client: &Client, args: Id) -> Result<Value, Failure> {
    block_on(client.delete_user(&args.id))?;
    Ok(Value::Null)
}

/// `deleteUserDryRun(id)`: what the server says a deletion would need.
pub fn delete_user_dry_run(client: &Client, args: Id) -> Result<Value, Failure> {
    to_value(block_on(client.delete_user_dry_run(&args.id))?)
}

/// `userDeleteBlockers(id)`: what the user alone owns or manages.
pub fn user_delete_blockers(client: &Client, args: Id) -> Result<Value, Failure> {
    to_value(block_on(client.user_delete_blockers(&args.id))?)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Transfer {
    id: String,
    successor_id: String,
}

/// `deleteUserWithTransfer(id, successorId)`: what the user alone owns or manages goes to the
/// successor first.
pub fn delete_user_with_transfer(client: &Client, args: Transfer) -> Result<Value, Failure> {
    block_on(async {
        let blockers = client.user_delete_blockers(&args.id).await?;
        if blockers.is_empty() {
            return client.delete_user(&args.id).await;
        }
        let transfer = blockers.transfer_to(&args.successor_id)?;
        client.delete_user_with_transfer(&args.id, &transfer).await
    })?;
    Ok(Value::Null)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Search {
    search: String,
}

/// `searchAros(search)`: the users and groups a resource or folder can be shared with.
pub fn search_aros(client: &Client, args: Search) -> Result<Value, Failure> {
    to_value(block_on(client.search_aros(&args.search))?)
}

/// The operations of this module, by name; `None` for another one.
pub fn run(op: &str, client: &Client, args: &Value) -> Option<Result<Value, Failure>> {
    match op {
        "listUsers" => Some(with(args, |args| list_users(client, args))),
        "getUser" => Some(with(args, |args| get_user(client, args))),
        "createUser" => Some(with(args, |args| create_user(client, args))),
        "updateUser" => Some(with(args, |args| update_user(client, args))),
        "deleteUser" => Some(with(args, |args| delete_user(client, args))),
        "deleteUserDryRun" => Some(with(args, |args| delete_user_dry_run(client, args))),
        "userDeleteBlockers" => Some(with(args, |args| user_delete_blockers(client, args))),
        "deleteUserWithTransfer" => {
            Some(with(args, |args| delete_user_with_transfer(client, args)))
        }
        "searchAros" => Some(with(args, |args| search_aros(client, args))),
        _ => None,
    }
}
