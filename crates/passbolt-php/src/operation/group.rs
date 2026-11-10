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

//! Groups: list, read, create, update and delete, with what blocks a deletion.

use passbolt_sdk::group::update::update_group as update;
use serde::Deserialize;
use serde_json::Value;

use super::with;
use super::Id;
use crate::runtime::block_on;
use crate::session::{to_value, Client};
use crate::Failure;

pub fn list_groups(client: &Client) -> Result<Value, Failure> {
    to_value(block_on(
        client.get_groups(passbolt_sdk::GroupQuery::default()),
    )?)
}

pub fn get_group(client: &Client, args: Id) -> Result<Value, Failure> {
    to_value(block_on(client.get_group(&args.id))?)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewGroup {
    name: String,
    #[serde(default)]
    member_ids: Vec<String>,
    #[serde(default)]
    manager_ids: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Creation {
    new_group: NewGroup,
}

/// `createGroup(newGroup)`: a group needs a manager.
pub fn create_group(client: &Client, args: Creation) -> Result<Value, Failure> {
    let group = args.new_group;
    to_value(block_on(passbolt_sdk::group::create::create_group(
        client,
        &group.name,
        &group.member_ids,
        &group.manager_ids,
    ))?)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GroupChanges {
    name: Option<String>,
    #[serde(default)]
    add_member_ids: Vec<String>,
    #[serde(default)]
    add_manager_ids: Vec<String>,
    #[serde(default)]
    remove_member_ids: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Update {
    id: String,
    changes: GroupChanges,
}

/// `updateGroup(id, changes)`: rename, add members and managers, remove members. Members added
/// get the secrets the group can read, encrypted for them.
pub fn update_group(client: &Client, args: Update) -> Result<Value, Failure> {
    let GroupChanges {
        name,
        add_member_ids,
        add_manager_ids,
        remove_member_ids,
    } = args.changes;
    let id = args.id;
    let group = block_on(async {
        let mut name = name.as_deref();
        let mut group = None;
        if !remove_member_ids.is_empty() {
            group = Some(update(client, &id, name, &remove_member_ids, &[], true).await?);
            name = None;
        }
        if !add_member_ids.is_empty() || !add_manager_ids.is_empty() || group.is_none() {
            group =
                Some(update(client, &id, name, &add_member_ids, &add_manager_ids, false).await?);
        }
        Ok::<_, passbolt_sdk::PassboltError>(group)
    })?;
    to_value(group)
}

pub fn delete_group(client: &Client, args: Id) -> Result<Value, Failure> {
    block_on(client.delete_group(&args.id))?;
    Ok(Value::Null)
}

pub fn delete_group_dry_run(client: &Client, args: Id) -> Result<Value, Failure> {
    to_value(block_on(client.delete_group_dry_run(&args.id))?)
}

/// `groupDeleteBlockers(id)`: what the group alone owns.
pub fn group_delete_blockers(client: &Client, args: Id) -> Result<Value, Failure> {
    to_value(block_on(client.group_delete_blockers(&args.id))?)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Transfer {
    id: String,
    successor_id: String,
}

/// `deleteGroupWithTransfer(id, successorId)`: what the group alone owns goes to the successor
/// first.
pub fn delete_group_with_transfer(client: &Client, args: Transfer) -> Result<Value, Failure> {
    block_on(async {
        let blockers = client.group_delete_blockers(&args.id).await?;
        if blockers.is_empty() {
            return client.delete_group(&args.id).await;
        }
        let transfer = blockers.transfer_to(&args.successor_id)?;
        client.delete_group_with_transfer(&args.id, &transfer).await
    })?;
    Ok(Value::Null)
}

/// The operations of this module, by name; `None` for another one.
pub fn run(op: &str, client: &Client, args: &Value) -> Option<Result<Value, Failure>> {
    match op {
        "getGroup" => Some(with(args, |args| get_group(client, args))),
        "createGroup" => Some(with(args, |args| create_group(client, args))),
        "updateGroup" => Some(with(args, |args| update_group(client, args))),
        "deleteGroup" => Some(with(args, |args| delete_group(client, args))),
        "deleteGroupDryRun" => Some(with(args, |args| delete_group_dry_run(client, args))),
        "groupDeleteBlockers" => Some(with(args, |args| group_delete_blockers(client, args))),
        "deleteGroupWithTransfer" => {
            Some(with(args, |args| delete_group_with_transfer(client, args)))
        }
        "listGroups" => Some(list_groups(client)),
        _ => None,
    }
}
