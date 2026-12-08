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

//! Favorites, comments and tags of resources.

use serde::Deserialize;
use serde_json::Value;

use super::with;
use super::Id;
use crate::runtime::block_on;
use crate::session::{to_value, Client};
use crate::Failure;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Resource {
    resource_id: String,
}

/// `addFavorite(resourceId)`: the favorite, whose `id` removes it.
pub fn add_favorite(client: &Client, args: Resource) -> Result<Value, Failure> {
    to_value(block_on(client.add_favorite(&args.resource_id))?)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Favorite {
    favorite_id: String,
}

pub fn remove_favorite(client: &Client, args: Favorite) -> Result<Value, Failure> {
    block_on(client.remove_favorite(&args.favorite_id))?;
    Ok(Value::Null)
}

pub fn get_comments(client: &Client, args: Resource) -> Result<Value, Failure> {
    to_value(block_on(client.get_comments(&args.resource_id))?)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Comment {
    resource_id: String,
    content: String,
    /// The comment this one answers.
    parent_id: Option<String>,
}

pub fn create_comment(client: &Client, args: Comment) -> Result<Value, Failure> {
    to_value(block_on(client.create_comment(
        &args.resource_id,
        &args.content,
        args.parent_id.as_deref(),
    ))?)
}

pub fn delete_comment(client: &Client, args: Id) -> Result<Value, Failure> {
    block_on(client.delete_comment(&args.id))?;
    Ok(Value::Null)
}

pub fn get_tags(client: &Client) -> Result<Value, Failure> {
    to_value(block_on(client.get_tags())?)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Tag {
    resource_id: String,
    slug: String,
}

/// `addTagToResource(resourceId, slug)`: the tags of the resource.
pub fn add_tag_to_resource(client: &Client, args: Tag) -> Result<Value, Failure> {
    to_value(block_on(
        client.add_tag_to_resource(&args.resource_id, &args.slug),
    )?)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Tags {
    resource_id: String,
    slugs: Vec<String>,
}

/// `setResourceTags(resourceId, slugs)`: the tags of the resource, replaced.
pub fn set_resource_tags(client: &Client, args: Tags) -> Result<Value, Failure> {
    to_value(block_on(
        client.update_resource_tags(&args.resource_id, &args.slugs),
    )?)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Rename {
    id: String,
    slug: String,
}

pub fn rename_tag(client: &Client, args: Rename) -> Result<Value, Failure> {
    to_value(block_on(client.update_tag(&args.id, &args.slug))?)
}

pub fn delete_tag(client: &Client, args: Id) -> Result<Value, Failure> {
    block_on(client.delete_tag(&args.id))?;
    Ok(Value::Null)
}

/// The operations of this module, by name; `None` for another one.
pub fn run(op: &str, client: &Client, args: &Value) -> Option<Result<Value, Failure>> {
    match op {
        "addFavorite" => Some(with(args, |args| add_favorite(client, args))),
        "removeFavorite" => Some(with(args, |args| remove_favorite(client, args))),
        "getComments" => Some(with(args, |args| get_comments(client, args))),
        "createComment" => Some(with(args, |args| create_comment(client, args))),
        "deleteComment" => Some(with(args, |args| delete_comment(client, args))),
        "addTagToResource" => Some(with(args, |args| add_tag_to_resource(client, args))),
        "setResourceTags" => Some(with(args, |args| set_resource_tags(client, args))),
        "renameTag" => Some(with(args, |args| rename_tag(client, args))),
        "deleteTag" => Some(with(args, |args| delete_tag(client, args))),
        "getTags" => Some(get_tags(client)),
        _ => None,
    }
}
