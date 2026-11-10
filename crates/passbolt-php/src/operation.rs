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

//! The operations of the PHP package, by name: those of the JavaScript package.

mod crypto;
mod folder;
mod generator;
mod group;
mod resource;
mod user;

use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::Value;

use crate::session::{self, Client};
use crate::Failure;

/// Run the operation `op` with `args`, on the session `session` for those of a session.
pub fn run(op: &str, session: Option<u64>, args: Value) -> Result<Value, Failure> {
    match op {
        "openpgpEngine" => Ok(Value::from(passbolt_sdk::OpenPgp::default().name())),
        "getKeyFingerprint" => crypto::get_key_fingerprint(arguments(args)?),
        "encryptMessage" => crypto::encrypt_message(arguments(args)?),
        "decryptMessage" => crypto::decrypt_message(arguments(args)?),
        "generatePassword" => generator::generate_password(arguments(args)?),
        "generatePassphrase" => generator::generate_passphrase(arguments(args)?),
        "generateSecret" => generator::generate_secret(arguments(args)?),
        "generatePinCode" => Ok(generator::generate_pin_code(arguments(args)?)),
        "secretEntropy" => Ok(generator::secret_entropy(arguments(args)?)),
        "secretStrength" => generator::secret_strength(arguments(args)?),
        "login" => session::login(arguments(args)?),
        "fetchServerKey" => session::fetch_server_key(arguments(args)?),
        "close" => session::close(session),
        _ => {
            let unknown = || Failure::invalid_argument(format!("Unknown operation {op:?}"));
            if session.is_none() {
                return Err(unknown());
            }
            let client = session::client(session)?;
            on_session(op, &client, args).unwrap_or_else(|| Err(unknown()))
        }
    }
}

/// Run `op`, an operation of the session of `client`; `None` for an unknown one.
fn on_session(op: &str, client: &Client, args: Value) -> Option<Result<Value, Failure>> {
    let with = |run: fn(&Client, Value) -> Result<Value, Failure>| Some(run(client, args.clone()));
    match op {
        "logout" | "keepAlive" | "checkAuth" | "getMe" | "metadataKeyFingerprint" => {
            session::run(op, client)
        }
        "listResources" => with(|client, args| resource::list_resources(client, arguments(args)?)),
        "getResource" => with(|client, args| resource::get_resource(client, arguments(args)?)),
        "getResourcesByIds" => {
            with(|client, args| resource::get_resources_by_ids(client, arguments(args)?))
        }
        "getResourcePermissions" => {
            with(|client, args| resource::get_resource_permissions(client, arguments(args)?))
        }
        "decryptResourceSecret" => {
            with(|client, args| resource::decrypt_resource_secret(client, arguments(args)?))
        }
        "getResourceView" => {
            with(|client, args| resource::get_resource_view(client, arguments(args)?))
        }
        "listResourceViews" => {
            with(|client, args| resource::list_resource_views(client, arguments(args)?))
        }
        "createResource" => {
            with(|client, args| resource::create_resource(client, arguments(args)?))
        }
        "updateResource" => {
            with(|client, args| resource::update_resource(client, arguments(args)?))
        }
        "moveResource" => with(|client, args| resource::move_resource(client, arguments(args)?)),
        "deleteResource" => {
            with(|client, args| resource::delete_resource(client, arguments(args)?))
        }
        "deleteResources" => {
            with(|client, args| resource::delete_resources(client, arguments(args)?))
        }
        "shareResource" => with(|client, args| resource::share_resource(client, arguments(args)?)),
        "listResourceTypes" => Some(resource::list_resource_types(client)),
        "listFolders" => with(|client, args| folder::list_folders(client, arguments(args)?)),
        "getFolder" => with(|client, args| folder::get_folder(client, arguments(args)?)),
        "createFolder" => with(|client, args| folder::create_folder(client, arguments(args)?)),
        "renameFolder" => with(|client, args| folder::rename_folder(client, arguments(args)?)),
        "moveFolder" => with(|client, args| folder::move_folder(client, arguments(args)?)),
        "deleteFolder" => with(|client, args| folder::delete_folder(client, arguments(args)?)),
        "deleteFolderWithContent" => {
            with(|client, args| folder::delete_folder_with_content(client, arguments(args)?))
        }
        "getFolderPermissions" => {
            with(|client, args| folder::get_folder_permissions(client, arguments(args)?))
        }
        "getFolderTree" => Some(folder::get_folder_tree(client)),
        "shareFolder" => with(|client, args| folder::share_folder(client, arguments(args)?)),
        "listUsers" => with(|client, args| user::list_users(client, arguments(args)?)),
        "getUser" => with(|client, args| user::get_user(client, arguments(args)?)),
        "createUser" => with(|client, args| user::create_user(client, arguments(args)?)),
        "updateUser" => with(|client, args| user::update_user(client, arguments(args)?)),
        "deleteUser" => with(|client, args| user::delete_user(client, arguments(args)?)),
        "deleteUserDryRun" => {
            with(|client, args| user::delete_user_dry_run(client, arguments(args)?))
        }
        "userDeleteBlockers" => {
            with(|client, args| user::user_delete_blockers(client, arguments(args)?))
        }
        "listGroups" => Some(group::list_groups(client)),
        "getGroup" => with(|client, args| group::get_group(client, arguments(args)?)),
        "createGroup" => with(|client, args| group::create_group(client, arguments(args)?)),
        "updateGroup" => with(|client, args| group::update_group(client, arguments(args)?)),
        "deleteGroup" => with(|client, args| group::delete_group(client, arguments(args)?)),
        "deleteGroupDryRun" => {
            with(|client, args| group::delete_group_dry_run(client, arguments(args)?))
        }
        "groupDeleteBlockers" => {
            with(|client, args| group::group_delete_blockers(client, arguments(args)?))
        }
        "deleteGroupWithTransfer" => {
            with(|client, args| group::delete_group_with_transfer(client, arguments(args)?))
        }
        "deleteUserWithTransfer" => {
            with(|client, args| user::delete_user_with_transfer(client, arguments(args)?))
        }
        _ => None,
    }
}

/// The `id` of what an operation reads or changes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Id {
    id: String,
}

/// The `ids` of what an operation reads or deletes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ids {
    ids: Vec<String>,
}

/// The optional `filter` of a list.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Filter<T> {
    #[serde(default)]
    filter: Option<T>,
}

/// The arguments of an operation, read from its `args` object: a missing or misspelled one is
/// refused.
pub fn arguments<T: DeserializeOwned>(args: Value) -> Result<T, Failure> {
    let args = if args.is_null() {
        Value::Object(serde_json::Map::new())
    } else {
        args
    };
    serde_json::from_value(args).map_err(|error| Failure::invalid_argument(error.to_string()))
}
