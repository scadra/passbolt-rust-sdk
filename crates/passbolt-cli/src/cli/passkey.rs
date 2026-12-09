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

//! `passbolt passkey`: the passkeys of the user, registered with a website and used to sign in
//! to it from the WebAuthn JSON options the website gives, as the browser extension answers
//! `navigator.credentials`.

use std::io::Read;

use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand};
use passbolt_sdk::passkey::{
    authenticate_with_passkey, find_passkeys, register_passkey, RESOURCE_TYPE_SLUG,
};
use passbolt_sdk::resource::list::list_resources;
use passbolt_sdk::ResourceQuery;
use secrecy::ExposeSecret;
use serde_json::json;

use crate::util::{output, password};
use crate::Client;

#[derive(Args, Debug)]
pub struct PasskeyArgs {
    #[command(subcommand)]
    pub action: PasskeyAction,
}

#[derive(Subcommand, Debug)]
pub enum PasskeyAction {
    /// List the passkeys, without their secrets: the secret of a passkey is never disclosed
    #[command(visible_alias = "ls")]
    List {
        /// Only those of this relying party, the domain a passkey signs in to (example.com)
        #[arg(long)]
        rp_id: Option<String>,
    },
    /// Register a new passkey with a website, from the JSON creation options it gave; prints
    /// the JSON registration response to give it
    Register {
        #[command(flatten)]
        ceremony: CeremonyArgs,
        /// Name of the new passkey resource; default: the site name
        #[arg(long)]
        name: Option<String>,
    },
    /// Sign in to a website with a passkey, from the JSON request options it gave; prints the
    /// JSON authentication response to give it
    #[command(visible_alias = "authenticate")]
    SignIn {
        #[command(flatten)]
        ceremony: CeremonyArgs,
        /// The passkey resource to sign with, when several answer
        #[arg(long = "resource")]
        resource_id: Option<String>,
    },
}

#[derive(Args, Debug)]
pub struct CeremonyArgs {
    /// Origin of the website: its scheme, host and port, without path
    #[arg(long)]
    pub origin: String,
    /// File of the WebAuthn JSON options of the website; - for stdin
    #[arg(long)]
    pub options: String,
    /// Ask the passphrase again to verify the user, as websites requiring user verification need
    #[arg(long)]
    pub verify_user: bool,
}

pub async fn run(args: &PasskeyArgs, client: &Client, json_output: bool) -> Result<()> {
    match &args.action {
        PasskeyAction::List { rp_id } => list(client, rp_id.as_deref(), json_output).await,
        PasskeyAction::Register { ceremony, name } => {
            let options = serde_json::from_str(&read_options(&ceremony.options)?)
                .context("the options are not a PublicKeyCredentialCreationOptionsJSON")?;
            let user_verified = verify_user(client, ceremony.verify_user)?;
            let registration = register_passkey(
                client,
                &ceremony.origin,
                &options,
                name.as_deref(),
                user_verified,
            )
            .await?;
            output::print_json(&json!({
                "resource_id": registration.resource.id,
                "response": registration.response,
            }))
        }
        PasskeyAction::SignIn {
            ceremony,
            resource_id,
        } => {
            let options = serde_json::from_str(&read_options(&ceremony.options)?)
                .context("the options are not a PublicKeyCredentialRequestOptionsJSON")?;
            let user_verified = verify_user(client, ceremony.verify_user)?;
            let authentication = authenticate_with_passkey(
                client,
                &ceremony.origin,
                &options,
                resource_id.as_deref(),
                user_verified,
            )
            .await?;
            output::print_json(&json!({
                "resource_id": authentication.resource_id,
                "response": authentication.response,
            }))
        }
    }
}

async fn list(client: &Client, rp_id: Option<&str>, json_output: bool) -> Result<()> {
    let views = match rp_id {
        Some(rp_id) => find_passkeys(client, rp_id, &[]).await?,
        None => list_resources(client, ResourceQuery::default(), &[], None)
            .await?
            .into_iter()
            .filter(|view| view.resource_type.as_deref() == Some(RESOURCE_TYPE_SLUG))
            .collect(),
    };
    if json_output {
        return output::print_json(&views);
    }
    let rows = views
        .iter()
        .map(|view| {
            let passkey = view.passkey();
            vec![
                view.id.clone(),
                view.name.clone(),
                view.username.clone(),
                passkey
                    .as_ref()
                    .map(|passkey| passkey.rp_id.clone())
                    .unwrap_or_default(),
                passkey
                    .map(|passkey| passkey.credential_id)
                    .unwrap_or_default(),
            ]
        })
        .collect();
    output::print_table(
        &["ID", "Name", "Username", "Relying party", "Credential ID"],
        rows,
    );
    Ok(())
}

fn read_options(path: &str) -> Result<String> {
    if path == "-" {
        let mut options = String::new();
        std::io::stdin()
            .read_to_string(&mut options)
            .context("reading the options from stdin")?;
        return Ok(options);
    }
    std::fs::read_to_string(path).with_context(|| format!("reading the options from {path}"))
}

/// Whether the user was verified: with `--verify-user`, the passphrase typed again.
fn verify_user(client: &Client, asked: bool) -> Result<bool> {
    if !asked {
        return Ok(false);
    }
    let typed = password::prompt_secret("Passphrase, to verify it is you: ")?;
    if typed != client.passphrase_arc().expose_secret() {
        bail!("Wrong passphrase: the user is not verified");
    }
    Ok(true)
}
