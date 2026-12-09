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

//! Passkeys: `WebAuthn` credentials kept as `v5-passkey` resources, as the browser extension
//! keeps them.
//!
//! The metadata names the relying party and the credential; the secret holds the private key
//! and is never disclosed: it only signs.

pub mod authenticator;
mod cbor;
pub mod rp_id;
pub mod webauthn;

use serde_json::Value;

use crate::client::{PassboltSdk, ResourceQuery};
use crate::error::PassboltError;
use crate::http::HttpClient;
use crate::resource::list::list_resources;
use crate::resource::view::ResourceView;

/// The slug of the resource type of passkeys.
pub const RESOURCE_TYPE_SLUG: &str = "v5-passkey";

/// Whether the server has passkeys: it lists their resource type only while its
/// `passkeyResourceTypes` plugin is enabled and an administrator allows the type.
pub async fn passkeys_available<H: HttpClient>(
    client: &PassboltSdk<H>,
) -> Result<bool, PassboltError> {
    Ok(client
        .resource_types()
        .await?
        .iter()
        .any(crate::types::ResourceType::is_passkey))
}

/// The passkeys of the user for the relying party `rp_id`, without their secrets.
///
/// With `allowed_credential_ids` (unpadded base64url), only those; empty, every passkey of the
/// relying party. Passkeys whose metadata does not decrypt are left out.
pub async fn find_passkeys<H: HttpClient>(
    client: &PassboltSdk<H>,
    rp_id: &str,
    allowed_credential_ids: &[String],
) -> Result<Vec<ResourceView>, PassboltError> {
    let mut views = list_resources(client, ResourceQuery::default(), &[], None).await?;
    views.retain(|view| {
        view.passkey().is_some_and(|passkey| {
            passkey.rp_id == rp_id
                && (allowed_credential_ids.is_empty()
                    || allowed_credential_ids.contains(&passkey.credential_id))
        })
    });
    Ok(views)
}

/// Whether a decrypted secret is one of a passkey, whatever type the server labels its
/// resource with: it names the type it was written for.
pub(crate) fn is_passkey_secret(plaintext: &str) -> bool {
    let Ok(Value::Object(secret)) = serde_json::from_str(plaintext) else {
        return false;
    };
    secret.get("resource_type_slug").and_then(Value::as_str) == Some(RESOURCE_TYPE_SLUG)
        || secret
            .get("passkey")
            .is_some_and(|passkey| passkey.get("private_key").is_some())
}

/// The error of every way to read the secret of a passkey.
pub(crate) fn undisclosed() -> PassboltError {
    PassboltError::InvalidArgument(
        "The secret of a passkey is never disclosed: it only signs in to its website".into(),
    )
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::named_type(r#"{"resource_type_slug":"v5-passkey"}"#, true)]
    #[case::escaped_name(r#"{"resource_type_slug":"v5-passkey"}"#, true)]
    #[case::private_key_without_type(r#"{"passkey":{"private_key":"MIGH"}}"#, true)]
    #[case::password(r#"{"object_type":"PASSBOLT_SECRET_DATA","password":"p"}"#, false)]
    #[case::other_type(r#"{"resource_type_slug":"v5-default","password":"p"}"#, false)]
    #[case::password_string("v5-passkey", false)]
    fn test_is_passkey_secret(#[case] plaintext: &str, #[case] expected: bool) {
        assert_eq!(is_passkey_secret(plaintext), expected);
    }
}
