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

//! Resources: list, read, decrypt, create, update, move, share and delete.

use passbolt_sdk::resource::create::NewResource;
use passbolt_sdk::resource::update::ResourceChanges;
use passbolt_sdk::types::{SecretData, TotpData};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::runtime::block_on;
use crate::session::{to_value, Client};
use crate::Failure;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Id {
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Ids {
    ids: Vec<String>,
}

/// `listResources(filter?)`.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResourceFilter {
    search: Option<String>,
    #[serde(default)]
    favorites_only: bool,
    #[serde(default)]
    owned_by_me: bool,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Filter<T> {
    #[serde(default)]
    filter: Option<T>,
}

/// All resources, or those whose name holds `search`, among the favorites with
/// `favoritesOnly`, among those the user owns with `ownedByMe`.
pub fn list_resources(client: &Client, args: Filter<ResourceFilter>) -> Result<Value, Failure> {
    let filter = args.filter.unwrap_or_default();
    let query = passbolt_sdk::ResourceQuery {
        search: filter.search,
        favorites_only: filter.favorites_only,
        owned_by_me: filter.owned_by_me,
        ..Default::default()
    };
    to_value(block_on(client.get_resources(query))?)
}

pub fn get_resource(client: &Client, args: Id) -> Result<Value, Failure> {
    to_value(block_on(client.get_resource(&args.id))?)
}

pub fn get_resources_by_ids(client: &Client, args: Ids) -> Result<Value, Failure> {
    to_value(block_on(client.get_resources_by_ids(&args.ids))?)
}

pub fn get_resource_permissions(client: &Client, args: Id) -> Result<Value, Failure> {
    to_value(block_on(client.get_resource_permissions(&args.id))?)
}

/// A decrypted secret, as the JavaScript package gives it: the password of a
/// `password-string` resource in `password`.
#[derive(Serialize)]
struct Secret {
    password: Option<String>,
    description: Option<String>,
    totp: Option<TotpData>,
}

impl From<SecretData> for Secret {
    fn from(secret: SecretData) -> Self {
        Self {
            password: secret.password.or(secret.raw),
            description: secret.description,
            totp: secret.totp,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedResource {
    resource: passbolt_sdk::types::Resource,
}

/// `decryptResourceSecret(resource)`: the secret of a resource `listResources` gave.
pub fn decrypt_resource_secret(client: &Client, args: EncryptedResource) -> Result<Value, Failure> {
    let secret = block_on(client.decrypt_resource_secret(&args.resource))?;
    to_value(Secret::from(secret))
}

/// A resource with its v5 metadata and its secret decrypted, for every resource type.
pub fn get_resource_view(client: &Client, args: Id) -> Result<Value, Failure> {
    to_value(block_on(passbolt_sdk::resource::get::get_resource_view(
        client, &args.id,
    ))?)
}

/// `listResourceViews(filter?)`.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResourceViewFilter {
    search: Option<String>,
    #[serde(default)]
    with_secrets: bool,
}

/// Resources with their v5 metadata decrypted, searched by their decrypted name; their secrets
/// too with `withSecrets`. A resource that cannot be decrypted has an `error`.
pub fn list_resource_views(
    client: &Client,
    args: Filter<ResourceViewFilter>,
) -> Result<Value, Failure> {
    let filter = args.filter.unwrap_or_default();
    let query = passbolt_sdk::ResourceQuery {
        search: filter.search,
        ..Default::default()
    };
    to_value(block_on(passbolt_sdk::resource::list::list_resources(
        client,
        query,
        &[],
        filter.with_secrets.then_some(1),
    ))?)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Creation {
    new_resource: NewResource,
}

/// `createResource(newResource)`: a resource of any type, from its fields.
pub fn create_resource(client: &Client, args: Creation) -> Result<Value, Failure> {
    to_value(block_on(passbolt_sdk::resource::create::create_resource(
        client,
        &args.new_resource,
    ))?)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Update {
    id: String,
    changes: ResourceChanges,
}

/// `updateResource(id, changes)`: the fields to change; `expired: null` clears the expiry.
pub fn update_resource(client: &Client, args: Update) -> Result<Value, Failure> {
    to_value(block_on(passbolt_sdk::resource::update::update_resource(
        client,
        &args.id,
        &args.changes,
    ))?)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Move {
    id: String,
    folder_id: Option<String>,
}

/// `moveResource(id, folderId?)`: into a folder, or to the root without one.
pub fn move_resource(client: &Client, args: Move) -> Result<Value, Failure> {
    block_on(client.move_resource(&args.id, args.folder_id.as_deref()))?;
    Ok(Value::Null)
}

pub fn delete_resource(client: &Client, args: Id) -> Result<Value, Failure> {
    block_on(client.delete_resource(&args.id))?;
    Ok(Value::Null)
}

pub fn delete_resources(client: &Client, args: Ids) -> Result<Value, Failure> {
    block_on(client.delete_resources(&args.ids))?;
    Ok(Value::Null)
}

/// `shareResource(id, share)`.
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
}

/// Share a resource with users and groups, or revoke their access with `permissionType` -1.
pub fn share_resource(client: &Client, args: Share) -> Result<Value, Failure> {
    block_on(passbolt_sdk::resource::share::share_resource(
        client,
        &args.id,
        &args.user_ids,
        &args.group_ids,
        args.permission_type,
    ))?;
    Ok(Value::Null)
}

/// The resource types of the server, with the JSON Schemas of their `definition`.
pub fn list_resource_types(client: &Client) -> Result<Value, Failure> {
    to_value(&*block_on(client.resource_types())?)
}
