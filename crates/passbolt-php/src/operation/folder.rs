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

//! Folders: list, read, create, rename, move, share and delete.

use serde::Deserialize;
use serde_json::Value;

use super::with;
use super::{Filter, Id};
use crate::runtime::block_on;
use crate::session::{to_value, Client};
use crate::Failure;

/// `listFolders(filter?)`.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FolderFilter {
    search: Option<String>,
}

/// All folders, or those whose name holds `search`.
pub fn list_folders(client: &Client, args: Filter<FolderFilter>) -> Result<Value, Failure> {
    let query = passbolt_sdk::FolderQuery {
        search: args.filter.unwrap_or_default().search,
        ..Default::default()
    };
    to_value(block_on(client.get_folders(query))?)
}

pub fn get_folder(client: &Client, args: Id) -> Result<Value, Failure> {
    to_value(block_on(client.get_folder(&args.id))?)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Creation {
    name: String,
    parent_id: Option<String>,
}

/// `createFolder(name, parentId?)`: in a folder, whose permissions it gets, or at the root.
pub fn create_folder(client: &Client, args: Creation) -> Result<Value, Failure> {
    to_value(block_on(passbolt_sdk::folder::create::create_folder(
        client,
        &args.name,
        args.parent_id.as_deref(),
    ))?)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Rename {
    id: String,
    name: String,
}

pub fn rename_folder(client: &Client, args: Rename) -> Result<Value, Failure> {
    let payload = passbolt_sdk::types::UpdateFolderPayload { name: args.name };
    to_value(block_on(client.update_folder(&args.id, &payload))?)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Move {
    id: String,
    folder_id: Option<String>,
}

/// `moveFolder(id, folderId?)`: into another folder, or to the root without one.
pub fn move_folder(client: &Client, args: Move) -> Result<Value, Failure> {
    block_on(client.move_folder(&args.id, args.folder_id.as_deref()))?;
    Ok(Value::Null)
}

/// `deleteFolder(id)`: its content moves to the parent folder.
pub fn delete_folder(client: &Client, args: Id) -> Result<Value, Failure> {
    block_on(client.delete_folder(&args.id))?;
    Ok(Value::Null)
}

/// `deleteFolderWithContent(id)`: its sub-folders and resources too.
pub fn delete_folder_with_content(client: &Client, args: Id) -> Result<Value, Failure> {
    block_on(client.delete_folder_with_content(&args.id))?;
    Ok(Value::Null)
}

pub fn get_folder_permissions(client: &Client, args: Id) -> Result<Value, Failure> {
    to_value(block_on(client.get_folder_permissions(&args.id))?)
}

/// `getFolderTree()`: the folders as a tree, from the root.
pub fn get_folder_tree(client: &Client) -> Result<Value, Failure> {
    let folders = block_on(client.get_folders(passbolt_sdk::FolderQuery::default()))?;
    to_value(passbolt_sdk::build_folder_tree(&folders))
}

/// `shareFolder(id, share)`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Share {
    id: String,
    #[serde(default)]
    user_ids: Vec<String>,
    #[serde(default)]
    group_ids: Vec<String>,
    /// 1 read, 7 update, 15 owner; -1 revokes.
    permission_type: i32,
    /// The sub-folders and resources the user owns too.
    #[serde(default)]
    with_content: bool,
}

pub fn share_folder(client: &Client, args: Share) -> Result<Value, Failure> {
    block_on(passbolt_sdk::folder::share::share_folder(
        client,
        &args.id,
        &args.user_ids,
        &args.group_ids,
        args.permission_type,
        args.with_content,
    ))?;
    Ok(Value::Null)
}

/// The operations of this module, by name; `None` for another one.
pub fn run(op: &str, client: &Client, args: &Value) -> Option<Result<Value, Failure>> {
    match op {
        "listFolders" => Some(with(args, |args| list_folders(client, args))),
        "getFolder" => Some(with(args, |args| get_folder(client, args))),
        "createFolder" => Some(with(args, |args| create_folder(client, args))),
        "renameFolder" => Some(with(args, |args| rename_folder(client, args))),
        "moveFolder" => Some(with(args, |args| move_folder(client, args))),
        "deleteFolder" => Some(with(args, |args| delete_folder(client, args))),
        "deleteFolderWithContent" => {
            Some(with(args, |args| delete_folder_with_content(client, args)))
        }
        "getFolderPermissions" => Some(with(args, |args| get_folder_permissions(client, args))),
        "shareFolder" => Some(with(args, |args| share_folder(client, args))),
        "getFolderTree" => Some(get_folder_tree(client)),
        _ => None,
    }
}
