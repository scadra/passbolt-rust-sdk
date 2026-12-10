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
//! and is never disclosed: it only signs. [`register_passkey`] and [`authenticate_with_passkey`]
//! answer the `navigator.credentials` calls of a website, in their WebAuthn JSON forms.

pub mod authenticator;
mod cbor;
pub mod rp_id;
pub mod settings;
pub mod webauthn;

use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use self::authenticator::{from_base64url, get_assertion, make_credential, BASE64URL, ES256};
use self::webauthn::{
    prepare_authentication, prepare_registration, AuthenticationResponse, CreationOptions,
    RegistrationResponse, RequestOptions,
};
use crate::client::{PassboltSdk, ResourceQuery};
use crate::error::{PassboltError, PasskeyError};
use crate::http::HttpClient;
use crate::resource::create::{create_resource_of_any_type, NewResource};
use crate::resource::list::list_resources;
use crate::resource::schema;
use crate::resource::view::ResourceView;
use crate::types::{PasskeyMetadata, Resource};

/// The slug of the resource type of passkeys.
pub const RESOURCE_TYPE_SLUG: &str = "v5-passkey";

/// Whether the server has passkeys, as the browser extension decides it: its
/// `passkeyResourceTypes` plugin is enabled, and it lists their resource type (an administrator
/// allows it).
pub async fn passkeys_available<H: HttpClient>(
    client: &PassboltSdk<H>,
) -> Result<bool, PassboltError> {
    let listed = client
        .resource_types()
        .await?
        .iter()
        .any(crate::types::ResourceType::is_passkey);
    Ok(listed && settings::passkey_settings(client).await?.enabled)
}

/// The UV flag of a ceremony: `user_verified`, else, for a website requiring a verified user,
/// the session when the user chose to let it verify them.
async fn user_verification_flag<H: HttpClient>(
    client: &PassboltSdk<H>,
    requirement: webauthn::UserVerification,
    user_verified: bool,
) -> Result<bool, PassboltError> {
    let session_verifies = requirement == webauthn::UserVerification::Required
        && !user_verified
        && settings::session_verifies_user(client).await?;
    Ok(requirement.flag(user_verified || session_verifies)?)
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

/// A passkey registered with its website: the resource that keeps it, and the answer to give the
/// website, what `navigator.credentials.create()` resolves to.
#[derive(Debug, Clone)]
pub struct Registration {
    pub resource: Resource,
    pub response: RegistrationResponse,
}

/// A sign in with a passkey: the resource of the passkey, and the answer to give the website,
/// what `navigator.credentials.get()` resolves to.
#[derive(Debug, Clone)]
pub struct Authentication {
    pub resource_id: String,
    pub response: AuthenticationResponse,
}

/// Register a new passkey with the website at `origin`, from the options it gave
/// `navigator.credentials.create()`, and keep it as a personal passkey resource at the root.
///
/// `name` is the name of the resource, by default the site name, else the relying party id.
/// `user_verified`: whether the user was verified for this registration (the passphrase asked
/// again, biometrics). A website requiring it is refused otherwise, unless the organization lets
/// users choose and the user chose `non_strict`: the logged-in session then verifies them. The passkey is saved before
/// the website gets the answer, as the browser extension does.
///
/// # Errors
///
/// - [`PasskeyError::Unsupported`]: the server has no passkeys, or the options ask for what
///   Passbolt passkeys cannot do: another authenticator should answer.
/// - [`PasskeyError::UserVerificationRequired`]: the website requires a verified user.
/// - [`PasskeyError::Excluded`]: the user already has a passkey the website excludes.
/// - [`PassboltError::Api`]: the server refused the passkey, nothing was saved.
/// - [`PasskeyError::NotRegistered`]: the passkey may be saved, the website must not get it.
pub async fn register_passkey<H: HttpClient>(
    client: &PassboltSdk<H>,
    origin: &str,
    options: &CreationOptions,
    name: Option<&str>,
    user_verified: bool,
) -> Result<Registration, PassboltError> {
    let prepared = prepare_registration(origin, options)?;
    let user_verified =
        user_verification_flag(client, prepared.user_verification, user_verified).await?;
    if !passkeys_available(client).await? {
        return Err(PasskeyError::Unsupported("the server has no passkeys".into()).into());
    }
    if !prepared.exclude_credential_ids.is_empty()
        && !find_passkeys(client, &prepared.rp_id, &prepared.exclude_credential_ids)
            .await?
            .is_empty()
    {
        return Err(PasskeyError::Excluded(prepared.rp_id).into());
    }

    let credential = make_credential(&prepared.rp_id, user_verified)?;
    let response = prepared.response(&credential)?;
    let credential_id = BASE64URL.encode(&credential.credential_id);
    let passkey = |fields: Value| -> Map<String, Value> {
        match fields {
            Value::Object(fields) => fields,
            _ => Map::new(),
        }
    };
    let new_resource = NewResource {
        resource_type: Some(RESOURCE_TYPE_SLUG.into()),
        name: name.map_or_else(|| prepared.name.clone(), String::from),
        username: Some(prepared.username.clone()),
        uris: vec![origin.to_string()],
        // The secret binds the passkey to its metadata through these copies of its relying party
        // id and credential id.
        metadata_fields: passkey(json!({"passkey": {
            "rp_id": prepared.rp_id,
            "credential_id": credential_id,
            "user_handle": BASE64URL.encode(&prepared.user_handle),
            "prf_support": true,
        }})),
        secret_fields: passkey(json!({
            "resource_type_slug": RESOURCE_TYPE_SLUG,
            "username": prepared.username,
            "passkey": {
                "rp_id": prepared.rp_id,
                "credential_id": credential_id,
                "algorithm": ES256,
                "private_key": BASE64URL.encode(&credential.private_key),
                "user_display_name": prepared.display_name,
                "hmac_credentials": {
                    "algorithm": "hmac-sha256",
                    "cred_with_uv": BASE64URL.encode(&credential.cred_with_uv),
                    "cred_without_uv": BASE64URL.encode(&credential.cred_without_uv),
                },
            },
        })),
        ..NewResource::default()
    };
    let resource = match create_resource_of_any_type(client, &new_resource).await {
        Ok(resource) => resource,
        // Only an answer of the server proves nothing was saved.
        Err(error @ PassboltError::Api(_)) => return Err(error),
        Err(error) => return Err(PasskeyError::NotRegistered(error.to_string()).into()),
    };
    Ok(Registration { resource, response })
}

/// The passkeys of the user that answer the `navigator.credentials.get()` options of the website
/// at `origin`, to let the user choose one.
///
/// # Errors
///
/// [`PasskeyError::Unsupported`] for options Passbolt passkeys cannot answer.
pub async fn find_passkeys_for_request<H: HttpClient>(
    client: &PassboltSdk<H>,
    origin: &str,
    options: &RequestOptions,
) -> Result<Vec<ResourceView>, PassboltError> {
    let prepared = prepare_authentication(origin, options)?;
    find_passkeys(client, &prepared.rp_id, &prepared.allow_credential_ids).await
}

/// Sign in to the website at `origin` with a passkey of the user, from the options it gave
/// `navigator.credentials.get()`.
///
/// `resource_id` is the passkey the user chose, among [`find_passkeys_for_request`]; `None` for
/// the only one. `user_verified`: whether the user was verified for this sign in, as for
/// [`register_passkey`].
///
/// # Errors
///
/// - [`PasskeyError::Unsupported`]: options Passbolt passkeys cannot answer.
/// - [`PasskeyError::UserVerificationRequired`]: the website requires a verified user.
/// - [`PasskeyError::NoCredential`]: no passkey of the user answers, or not `resource_id`.
/// - [`PasskeyError::Ambiguous`]: several passkeys answer and none was chosen.
/// - [`PasskeyError::Unavailable`]: the secret of the passkey does not match its resource.
pub async fn authenticate_with_passkey<H: HttpClient>(
    client: &PassboltSdk<H>,
    origin: &str,
    options: &RequestOptions,
    resource_id: Option<&str>,
    user_verified: bool,
) -> Result<Authentication, PassboltError> {
    let prepared = prepare_authentication(origin, options)?;
    let user_verified =
        user_verification_flag(client, prepared.user_verification, user_verified).await?;
    let mut candidates =
        find_passkeys(client, &prepared.rp_id, &prepared.allow_credential_ids).await?;
    let view = match resource_id {
        Some(resource_id) => candidates
            .into_iter()
            .find(|view| view.id == resource_id)
            .ok_or_else(|| {
                PasskeyError::NoCredential(format!("{} ({resource_id})", prepared.rp_id))
            })?,
        None if candidates.len() == 1 => candidates.remove(0),
        None if candidates.is_empty() => {
            return Err(PasskeyError::NoCredential(prepared.rp_id).into())
        }
        None => {
            return Err(PasskeyError::Ambiguous {
                count: candidates.len(),
                rp_id: prepared.rp_id,
            }
            .into())
        }
    };
    let metadata = view
        .passkey()
        .ok_or_else(|| PasskeyError::NoCredential(prepared.rp_id.clone()))?;
    let secret = passkey_secret(client, &view).await?;
    secret.check_bound_to(&metadata, &view.username, &prepared.rp_id)?;

    let private_key = Zeroizing::new(from_base64url(&secret.passkey.private_key, "private key")?);
    let prf_secret = secret
        .passkey
        .hmac_credentials
        .as_ref()
        .map(|hmac| from_base64url(&hmac.cred_with_uv, "PRF secret").map(Zeroizing::new))
        .transpose()?;
    let assertion = get_assertion(
        &prepared.rp_id,
        &prepared.client_data_json,
        user_verified,
        &private_key,
    )?;
    let response = prepared.response(
        &metadata.credential_id,
        &metadata.user_handle,
        &assertion,
        prf_secret.as_deref().map(Vec::as_slice),
    )?;
    Ok(Authentication {
        resource_id: view.id,
        response,
    })
}

/// The decrypted secret of a passkey, as its resource type defines it.
#[derive(Deserialize)]
struct PasskeySecretData {
    username: String,
    passkey: PasskeySecret,
}

#[derive(Deserialize)]
struct PasskeySecret {
    rp_id: String,
    credential_id: String,
    private_key: String,
    #[serde(default)]
    hmac_credentials: Option<HmacCredentials>,
}

#[derive(Deserialize)]
struct HmacCredentials {
    cred_with_uv: String,
}

impl PasskeySecretData {
    /// The secret of a passkey answers only for the relying party and the credential its
    /// metadata names, for the same user name.
    fn check_bound_to(
        &self,
        metadata: &PasskeyMetadata,
        username: &str,
        rp_id: &str,
    ) -> Result<(), PasskeyError> {
        let bound = self.passkey.rp_id == metadata.rp_id
            && self.passkey.rp_id == rp_id
            && self.passkey.credential_id == metadata.credential_id
            && self.username == username;
        if bound {
            Ok(())
        } else {
            Err(PasskeyError::Unavailable(
                "the secret of the passkey does not match its resource".into(),
            ))
        }
    }
}

/// The secret of the passkey `view`, checked against the `v5-passkey` schema.
async fn passkey_secret<H: HttpClient>(
    client: &PassboltSdk<H>,
    view: &ResourceView,
) -> Result<PasskeySecretData, PassboltError> {
    let unavailable = |reason: &str| PasskeyError::Unavailable(reason.into());
    let plaintext = Zeroizing::new(
        client
            .decrypt_any_resource_secret_text(&view.resource)
            .await?
            .ok_or_else(|| unavailable("the passkey has no secret for the user"))?,
    );
    let secret: Value = serde_json::from_str(&plaintext)
        .map_err(|_| unavailable("the secret of the passkey is not JSON"))?;
    let secret_schema = schema::definition(RESOURCE_TYPE_SLUG)
        .and_then(|definition| definition.get("secret"))
        .ok_or_else(|| unavailable("no schema for passkey secrets"))?;
    schema::validate(secret_schema, &secret).map_err(|reason| {
        PasskeyError::Unavailable(format!("the secret of the passkey: {reason}"))
    })?;
    Ok(serde_json::from_value(secret).map_err(|error| {
        PasskeyError::Unavailable(format!("the secret of the passkey: {error}"))
    })?)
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
