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

//! The WebAuthn client steps the browser extension performs instead of the browser.
//!
//! WebAuthn 5.1.3 and 5.1.4: reading the options of the website in their JSON form, checking them
//! against the origin, the client data, the extension outputs and the JSON of the answer.

use std::collections::BTreeMap;

use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use super::authenticator::{
    evaluate_prf, from_base64url, Assertion, NewCredential, BASE64URL, ES256,
};
use super::rp_id;
use crate::error::PasskeyError;

const PUBLIC_KEY: &str = "public-key";
/// Passbolt passkeys are used on the device itself or, synced, on another one.
const TRANSPORTS: [&str; 2] = ["internal", "hybrid"];
const ATTACHMENT: &str = "platform";
/// The longest site name, user name and display name a passkey keeps, in code points.
const NAME_MAX_LENGTH: usize = 255;
const USER_ID_MAX_LENGTH: usize = 64;

/// `PublicKeyCredentialCreationOptionsJSON`: the options of `navigator.credentials.create()`,
/// bytes in base64url. Unknown members are ignored, as WebAuthn ignores them.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreationOptions {
    pub rp: RelyingParty,
    pub user: UserEntity,
    pub challenge: String,
    pub pub_key_cred_params: Vec<CredentialParameters>,
    #[serde(default)]
    pub exclude_credentials: Vec<CredentialDescriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticator_selection: Option<AuthenticatorSelection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<ExtensionInputs>,
}

/// `PublicKeyCredentialRequestOptionsJSON`: the options of `navigator.credentials.get()`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestOptions {
    pub challenge: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rp_id: Option<String>,
    #[serde(default)]
    pub allow_credentials: Vec<CredentialDescriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_verification: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<ExtensionInputs>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelyingParty {
    /// The origin host when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserEntity {
    /// The user handle, 1 to 64 bytes.
    pub id: String,
    pub name: String,
    pub display_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialParameters {
    #[serde(rename = "type")]
    pub credential_type: String,
    pub alg: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialDescriptor {
    #[serde(rename = "type")]
    pub credential_type: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transports: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticatorSelection {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticator_attachment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_verification: Option<String>,
}

/// The extensions Passbolt passkeys answer; the others are ignored.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionInputs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cred_props: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prf: Option<PrfInputs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub large_blob: Option<LargeBlobInputs>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrfInputs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eval: Option<PrfValues>,
    /// By credential id in base64url.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eval_by_credential: Option<BTreeMap<String, PrfValues>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrfValues {
    pub first: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LargeBlobInputs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write: Option<String>,
}

/// How much the website wants the user verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserVerification {
    Required,
    /// Also for a missing or unknown value, as WebAuthn reads it.
    Preferred,
    Discouraged,
}

impl UserVerification {
    fn read(value: Option<&str>) -> Self {
        match value {
            Some("required") => Self::Required,
            Some("discouraged") => Self::Discouraged,
            _ => Self::Preferred,
        }
    }

    /// The UV flag of a ceremony where the user was verified or not.
    ///
    /// # Errors
    ///
    /// [`PasskeyError::UserVerificationRequired`] when the website requires a verified user.
    pub const fn flag(self, user_verified: bool) -> Result<bool, PasskeyError> {
        match self {
            Self::Required if !user_verified => Err(PasskeyError::UserVerificationRequired),
            Self::Discouraged => Ok(false),
            _ => Ok(user_verified),
        }
    }
}

/// A `create()` request Passbolt can answer.
#[derive(Debug, Clone)]
pub struct PreparedRegistration {
    pub rp_id: String,
    pub client_data_json: Vec<u8>,
    pub user_handle: Vec<u8>,
    /// The site name, else the relying party id, as the browser extension names a new passkey.
    pub name: String,
    pub username: String,
    pub display_name: String,
    /// The credentials the website does not want registered again, in unpadded base64url.
    pub exclude_credential_ids: Vec<String>,
    pub user_verification: UserVerification,
    extensions: ExtensionInputs,
}

/// A `get()` request Passbolt can answer.
#[derive(Debug, Clone)]
pub struct PreparedAuthentication {
    pub rp_id: String,
    pub client_data_json: Vec<u8>,
    /// The credentials the website accepts, in unpadded base64url; empty, any of the relying party.
    pub allow_credential_ids: Vec<String>,
    pub user_verification: UserVerification,
    extensions: ExtensionInputs,
}

/// Check the `create()` options of the page at `origin`.
///
/// # Errors
///
/// [`PasskeyError::Unsupported`] for what Passbolt passkeys cannot do: another relying party,
/// no ES256, a roaming authenticator, a large blob, PRF by credential.
pub fn prepare_registration(
    origin: &str,
    options: &CreationOptions,
) -> Result<PreparedRegistration, PasskeyError> {
    let rp_id = rp_id::determine(origin, options.rp.id.as_deref())?;
    let accepts_es256 = options.pub_key_cred_params.is_empty()
        || options
            .pub_key_cred_params
            .iter()
            .any(|parameters| parameters.credential_type == PUBLIC_KEY && parameters.alg == ES256);
    if !accepts_es256 {
        return Err(unsupported("the website does not accept ES256"));
    }
    let selection = options.authenticator_selection.clone().unwrap_or_default();
    if selection.authenticator_attachment.as_deref() == Some("cross-platform") {
        return Err(unsupported("the website asks for a roaming authenticator"));
    }
    let extensions = options.extensions.clone().unwrap_or_default();
    if extensions
        .prf
        .as_ref()
        .is_some_and(|prf| prf.eval_by_credential.is_some())
    {
        return Err(unsupported("PRF evalByCredential is not valid on create"));
    }
    if let Some(large_blob) = &extensions.large_blob {
        if large_blob.support.as_deref() == Some("required")
            || large_blob.read.is_some()
            || large_blob.write.is_some()
        {
            return Err(unsupported("Passbolt passkeys have no large blob"));
        }
    }
    let user_handle = from_base64url(&options.user.id, "user.id")?;
    if user_handle.is_empty() || user_handle.len() > USER_ID_MAX_LENGTH {
        return Err(unsupported("user.id must be 1 to 64 bytes"));
    }
    let name = truncated(&options.rp.name);
    Ok(PreparedRegistration {
        client_data_json: client_data_json("webauthn.create", &options.challenge, origin)?,
        user_handle,
        name: if name.is_empty() { rp_id.clone() } else { name },
        username: truncated(&options.user.name),
        display_name: truncated(&options.user.display_name),
        exclude_credential_ids: credential_ids(&options.exclude_credentials)?,
        user_verification: UserVerification::read(selection.user_verification.as_deref()),
        extensions,
        rp_id,
    })
}

/// Check the `get()` options of the page at `origin`.
///
/// # Errors
///
/// [`PasskeyError::Unsupported`] for another relying party, credentials of another type only,
/// a large blob to write, PRF by credential the request does not allow.
pub fn prepare_authentication(
    origin: &str,
    options: &RequestOptions,
) -> Result<PreparedAuthentication, PasskeyError> {
    let rp_id = rp_id::determine(origin, options.rp_id.as_deref())?;
    let allow_credential_ids = credential_ids(&options.allow_credentials)?;
    if !options.allow_credentials.is_empty() && allow_credential_ids.is_empty() {
        return Err(unsupported("the website allows no public key credential"));
    }
    let extensions = options.extensions.clone().unwrap_or_default();
    let by_credential = extensions
        .prf
        .as_ref()
        .and_then(|prf| prf.eval_by_credential.as_ref())
        .filter(|by_credential| !by_credential.is_empty());
    if let Some(by_credential) = by_credential {
        if allow_credential_ids.is_empty() {
            return Err(unsupported("PRF evalByCredential needs allowCredentials"));
        }
        let allowed = by_credential.keys().all(|id| {
            canonical_credential_id(id).is_some_and(|id| allow_credential_ids.contains(&id))
        });
        if !allowed {
            return Err(unsupported(
                "PRF evalByCredential names a credential the request does not allow",
            ));
        }
    }
    if let Some(large_blob) = &extensions.large_blob {
        if large_blob.support.is_some() || large_blob.write.is_some() {
            return Err(unsupported("Passbolt passkeys have no large blob to write"));
        }
    }
    Ok(PreparedAuthentication {
        client_data_json: client_data_json("webauthn.get", &options.challenge, origin)?,
        allow_credential_ids,
        user_verification: UserVerification::read(options.user_verification.as_deref()),
        extensions,
        rp_id,
    })
}

fn unsupported(reason: &str) -> PasskeyError {
    PasskeyError::Unsupported(reason.into())
}

fn truncated(text: &str) -> String {
    text.chars().take(NAME_MAX_LENGTH).collect()
}

/// The client data (WebAuthn 5.8.1.1), keys in the order WebAuthn requires: top documents only,
/// `crossOrigin` false and no `topOrigin`.
fn client_data_json(
    ceremony: &str,
    challenge: &str,
    origin: &str,
) -> Result<Vec<u8>, PasskeyError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct ClientData<'a> {
        #[serde(rename = "type")]
        ceremony: &'a str,
        challenge: String,
        origin: &'a str,
        cross_origin: bool,
    }
    let challenge = BASE64URL.encode(from_base64url(challenge, "challenge")?);
    serde_json::to_vec(&ClientData {
        ceremony,
        challenge,
        origin,
        cross_origin: false,
    })
    .map_err(|error| PasskeyError::Unavailable(error.to_string()))
}

/// The ids of the public key credentials among `descriptors`, re-encoded to compare them with
/// the ones passkey resources hold.
fn credential_ids(descriptors: &[CredentialDescriptor]) -> Result<Vec<String>, PasskeyError> {
    descriptors
        .iter()
        .filter(|descriptor| descriptor.credential_type == PUBLIC_KEY)
        .map(|descriptor| {
            from_base64url(&descriptor.id, "credential id").map(|id| BASE64URL.encode(id))
        })
        .collect()
}

fn canonical_credential_id(id: &str) -> Option<String> {
    BASE64URL
        .decode(id)
        .ok()
        .filter(|bytes| !bytes.is_empty())
        .map(|bytes| BASE64URL.encode(bytes))
}

/// `RegistrationResponseJSON`, what `create()` resolves to, as `toJSON()` writes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationResponse {
    pub id: String,
    pub raw_id: String,
    #[serde(rename = "type")]
    pub credential_type: String,
    pub authenticator_attachment: String,
    pub response: AttestationResponse,
    pub client_extension_results: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttestationResponse {
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    pub authenticator_data: String,
    pub transports: Vec<String>,
    /// `SubjectPublicKeyInfo` DER.
    pub public_key: String,
    pub public_key_algorithm: i64,
    pub attestation_object: String,
}

/// `AuthenticationResponseJSON`, what `get()` resolves to, as `toJSON()` writes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticationResponse {
    pub id: String,
    pub raw_id: String,
    #[serde(rename = "type")]
    pub credential_type: String,
    pub authenticator_attachment: String,
    pub response: AssertionResponse,
    pub client_extension_results: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssertionResponse {
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
    pub user_handle: String,
}

impl PreparedRegistration {
    /// The answer to the website for `credential`, with the outputs of the extensions it asked
    /// for: `credProps` (always discoverable), `prf`, `largeBlob` (never supported).
    ///
    /// # Errors
    ///
    /// [`PasskeyError::Unsupported`] for a PRF input that is not base64url.
    pub fn response(
        &self,
        credential: &NewCredential,
    ) -> Result<RegistrationResponse, PasskeyError> {
        let mut results = Map::new();
        if self.extensions.cred_props == Some(true) {
            results.insert("credProps".into(), json!({"rk": true}));
        }
        if let Some(prf) = &self.extensions.prf {
            let mut output = Map::from_iter([("enabled".to_string(), Value::Bool(true))]);
            if let Some(values) = &prf.eval {
                output.insert(
                    "results".into(),
                    prf_results(values, &credential.cred_with_uv)?,
                );
            }
            results.insert("prf".into(), Value::Object(output));
        }
        if self.extensions.large_blob.is_some() {
            results.insert("largeBlob".into(), json!({"supported": false}));
        }
        let id = BASE64URL.encode(&credential.credential_id);
        Ok(RegistrationResponse {
            raw_id: id.clone(),
            id,
            credential_type: PUBLIC_KEY.into(),
            authenticator_attachment: ATTACHMENT.into(),
            response: AttestationResponse {
                client_data_json: BASE64URL.encode(&self.client_data_json),
                authenticator_data: BASE64URL.encode(&credential.authenticator_data),
                transports: TRANSPORTS.map(String::from).to_vec(),
                public_key: BASE64URL.encode(&credential.public_key),
                public_key_algorithm: ES256,
                attestation_object: BASE64URL.encode(&credential.attestation_object),
            },
            client_extension_results: results,
        })
    }
}

impl PreparedAuthentication {
    /// The answer to the website for the assertion of the credential `credential_id` (unpadded
    /// base64url) of user `user_handle`, with the outputs of the extensions it asked for; the PRF
    /// from `prf_secret`, an empty output without it.
    ///
    /// # Errors
    ///
    /// [`PasskeyError::Unsupported`] for a PRF input that is not base64url.
    pub fn response(
        &self,
        credential_id: &str,
        user_handle: &str,
        assertion: &Assertion,
        prf_secret: Option<&[u8]>,
    ) -> Result<AuthenticationResponse, PasskeyError> {
        let mut results = Map::new();
        if let Some(prf) = &self.extensions.prf {
            let values = prf
                .eval_by_credential
                .iter()
                .flatten()
                .find(|(id, _)| canonical_credential_id(id).as_deref() == Some(credential_id))
                .map(|(_, values)| values)
                .or(prf.eval.as_ref());
            let output = match (values, prf_secret) {
                (Some(values), Some(secret)) => json!({"results": prf_results(values, secret)?}),
                _ => json!({}),
            };
            results.insert("prf".into(), output);
        }
        if self
            .extensions
            .large_blob
            .as_ref()
            .is_some_and(|large_blob| large_blob.read == Some(true))
        {
            results.insert("largeBlob".into(), json!({}));
        }
        Ok(AuthenticationResponse {
            id: credential_id.into(),
            raw_id: credential_id.into(),
            credential_type: PUBLIC_KEY.into(),
            authenticator_attachment: ATTACHMENT.into(),
            response: AssertionResponse {
                client_data_json: BASE64URL.encode(&self.client_data_json),
                authenticator_data: BASE64URL.encode(&assertion.authenticator_data),
                signature: BASE64URL.encode(&assertion.signature),
                user_handle: user_handle.into(),
            },
            client_extension_results: results,
        })
    }
}

fn prf_results(values: &PrfValues, secret: &[u8]) -> Result<Value, PasskeyError> {
    let evaluate = |input: &str| -> Result<Value, PasskeyError> {
        let input = from_base64url(input, "PRF input")?;
        Ok(BASE64URL.encode(evaluate_prf(secret, &input)?).into())
    };
    let mut results = Map::from_iter([("first".to_string(), evaluate(&values.first)?)]);
    if let Some(second) = &values.second {
        results.insert("second".into(), evaluate(second)?);
    }
    Ok(Value::Object(results))
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;
    use crate::passkey::authenticator::{get_assertion, make_credential};

    const ORIGIN: &str = "https://login.example.com";

    fn creation_options(changes: &Value) -> CreationOptions {
        let mut options = json!({
            "rp": {"id": "example.com", "name": "Example"},
            "user": {"id": "AQID", "name": "ada@example.com", "displayName": "Ada Lovelace"},
            "challenge": "AQID",
            "pubKeyCredParams": [{"type": "public-key", "alg": -8}, {"type": "public-key", "alg": -7}],
            "excludeCredentials": [{"type": "public-key", "id": "yuDS1TCepE-VXzAgRc2VJw=="}],
            "authenticatorSelection": {"userVerification": "required", "residentKey": "required"},
            "attestation": "direct"
        });
        merge(&mut options, changes);
        serde_json::from_value(options).unwrap()
    }

    fn request_options(changes: &Value) -> RequestOptions {
        let mut options = json!({
            "challenge": "AQID",
            "rpId": "example.com",
            "allowCredentials": [{"type": "public-key", "id": "yuDS1TCepE-VXzAgRc2VJw"}]
        });
        merge(&mut options, changes);
        serde_json::from_value(options).unwrap()
    }

    fn merge(options: &mut Value, changes: &Value) {
        for (key, value) in changes.as_object().unwrap() {
            options[key] = value.clone();
        }
    }

    #[test]
    fn test_the_client_data_is_the_json_of_the_browser_extension() {
        let client_data =
            client_data_json("webauthn.get", "AQID", "https://www.example.com").unwrap();

        assert_eq!(
            String::from_utf8(client_data).unwrap(),
            r#"{"type":"webauthn.get","challenge":"AQID","origin":"https://www.example.com","crossOrigin":false}"#
        );
    }

    #[test]
    fn test_a_registration_takes_what_the_website_registers() {
        let prepared = prepare_registration(ORIGIN, &creation_options(&json!({}))).unwrap();

        assert_eq!(prepared.rp_id, "example.com");
        assert_eq!(prepared.user_handle, [1, 2, 3]);
        assert_eq!(prepared.name, "Example");
        assert_eq!(prepared.username, "ada@example.com");
        assert_eq!(prepared.display_name, "Ada Lovelace");
        assert_eq!(prepared.exclude_credential_ids, ["yuDS1TCepE-VXzAgRc2VJw"]);
        assert_eq!(prepared.user_verification, UserVerification::Required);
        assert!(String::from_utf8(prepared.client_data_json)
            .unwrap()
            .starts_with(r#"{"type":"webauthn.create","#));
    }

    #[test]
    fn test_a_passkey_without_site_name_is_named_after_its_relying_party() {
        let options = creation_options(&json!({"rp": {"name": ""}}));

        let prepared = prepare_registration(ORIGIN, &options).unwrap();

        assert_eq!(prepared.rp_id, "login.example.com");
        assert_eq!(prepared.name, "login.example.com");
    }

    #[test]
    fn test_names_are_truncated_to_255_code_points() {
        let options = creation_options(&json!({
            "user": {"id": "AQ", "name": "é".repeat(300), "displayName": "d"}
        }));

        let prepared = prepare_registration(ORIGIN, &options).unwrap();

        assert_eq!(prepared.username.chars().count(), 255);
    }

    #[rstest]
    #[case::other_algorithm(json!({"pubKeyCredParams": [{"type": "public-key", "alg": -257}]}))]
    #[case::roaming(json!({"authenticatorSelection": {"authenticatorAttachment": "cross-platform"}}))]
    #[case::prf_by_credential(json!({"extensions": {"prf": {"evalByCredential": {}}}}))]
    #[case::large_blob_required(json!({"extensions": {"largeBlob": {"support": "required"}}}))]
    #[case::empty_user_id(json!({"user": {"id": "", "name": "a", "displayName": "a"}}))]
    #[case::long_user_id(json!({"user": {"id": BASE64URL.encode([0; 65]), "name": "a", "displayName": "a"}}))]
    #[case::other_relying_party(json!({"rp": {"id": "example.org", "name": "Example"}}))]
    fn test_prepare_registration_refuses(#[case] changes: Value) {
        assert!(matches!(
            prepare_registration(ORIGIN, &creation_options(&changes)),
            Err(PasskeyError::Unsupported(_))
        ));
    }

    #[test]
    fn test_no_algorithm_means_es256_is_accepted() {
        let options = creation_options(&json!({"pubKeyCredParams": []}));

        assert!(prepare_registration(ORIGIN, &options).is_ok());
    }

    #[rstest]
    #[case::required_verified(UserVerification::Required, true, Ok(true))]
    #[case::required_not_verified(UserVerification::Required, false, Err(()))]
    #[case::preferred_verified(UserVerification::Preferred, true, Ok(true))]
    #[case::preferred_not_verified(UserVerification::Preferred, false, Ok(false))]
    #[case::discouraged_verified(UserVerification::Discouraged, true, Ok(false))]
    fn test_the_uv_flag(
        #[case] requirement: UserVerification,
        #[case] user_verified: bool,
        #[case] expected: Result<bool, ()>,
    ) {
        assert_eq!(requirement.flag(user_verified).map_err(|_| ()), expected);
    }

    #[test]
    fn test_an_unknown_user_verification_is_preferred() {
        assert_eq!(
            UserVerification::read(Some("sometimes")),
            UserVerification::Preferred
        );
    }

    #[test]
    fn test_a_registration_answers_with_the_json_of_the_browser_extension() {
        let options = creation_options(&json!({"extensions": {
            "credProps": true,
            "prf": {"eval": {"first": "Zmlyc3Q"}},
            "largeBlob": {"support": "preferred"},
            "unknown": 1
        }}));
        let prepared = prepare_registration(ORIGIN, &options).unwrap();
        let credential = make_credential(&prepared.rp_id, true).unwrap();

        let response = serde_json::to_value(prepared.response(&credential).unwrap()).unwrap();

        let prf = BASE64URL.encode(evaluate_prf(&credential.cred_with_uv, b"first").unwrap());
        assert_eq!(response["id"], BASE64URL.encode(&credential.credential_id));
        assert_eq!(response["rawId"], response["id"]);
        assert_eq!(response["type"], "public-key");
        assert_eq!(response["authenticatorAttachment"], "platform");
        assert_eq!(
            response["response"]["transports"],
            json!(["internal", "hybrid"])
        );
        assert_eq!(response["response"]["publicKeyAlgorithm"], -7);
        assert_eq!(
            response["response"]["clientDataJSON"],
            BASE64URL.encode(&prepared.client_data_json)
        );
        assert_eq!(
            response["clientExtensionResults"],
            json!({
                "credProps": {"rk": true},
                "prf": {"enabled": true, "results": {"first": prf}},
                "largeBlob": {"supported": false}
            })
        );
    }

    #[test]
    fn test_an_authentication_takes_the_allowed_public_key_credentials() {
        let options = request_options(&json!({"allowCredentials": [
            {"type": "public-key", "id": "yuDS1TCepE-VXzAgRc2VJw=="},
            {"type": "other", "id": "AQID"}
        ]}));

        let prepared = prepare_authentication(ORIGIN, &options).unwrap();

        assert_eq!(prepared.allow_credential_ids, ["yuDS1TCepE-VXzAgRc2VJw"]);
        assert_eq!(prepared.user_verification, UserVerification::Preferred);
    }

    #[rstest]
    #[case::other_types_only(json!({"allowCredentials": [{"type": "other", "id": "AQID"}]}))]
    #[case::prf_by_credential_without_allowed(json!({
        "allowCredentials": [],
        "extensions": {"prf": {"evalByCredential": {"yuDS1TCepE-VXzAgRc2VJw": {"first": "AQ"}}}}
    }))]
    #[case::prf_by_credential_not_allowed(json!({
        "extensions": {"prf": {"evalByCredential": {"AAAAAAAAAAAAAAAAAAAAAA": {"first": "AQ"}}}}
    }))]
    #[case::large_blob_write(json!({"extensions": {"largeBlob": {"write": "AQ"}}}))]
    #[case::large_blob_support(json!({"extensions": {"largeBlob": {"support": "preferred"}}}))]
    #[case::challenge_not_base64url(json!({"challenge": "not base64url!"}))]
    fn test_prepare_authentication_refuses(#[case] changes: Value) {
        assert!(matches!(
            prepare_authentication(ORIGIN, &request_options(&changes)),
            Err(PasskeyError::Unsupported(_))
        ));
    }

    fn assertion_response(options: &RequestOptions, prf_secret: Option<&[u8]>) -> Value {
        let prepared = prepare_authentication(ORIGIN, options).unwrap();
        let credential = make_credential("example.com", false).unwrap();
        let assertion = get_assertion(
            "example.com",
            &prepared.client_data_json,
            false,
            &credential.private_key,
        )
        .unwrap();
        let response = prepared
            .response("yuDS1TCepE-VXzAgRc2VJw", "AQID", &assertion, prf_secret)
            .unwrap();
        serde_json::to_value(response).unwrap()
    }

    #[test]
    fn test_an_authentication_answers_with_the_user_handle() {
        let response = assertion_response(&request_options(&json!({})), None);

        assert_eq!(response["id"], "yuDS1TCepE-VXzAgRc2VJw");
        assert_eq!(response["response"]["userHandle"], "AQID");
        assert_eq!(response["clientExtensionResults"], json!({}));
    }

    #[test]
    fn test_the_prf_of_an_authentication_prefers_the_values_of_the_credential() {
        let secret = [7; 32];
        let options = request_options(&json!({"extensions": {
            "prf": {
                "eval": {"first": "AQ"},
                "evalByCredential": {"yuDS1TCepE-VXzAgRc2VJw": {"first": "Ag", "second": "Aw"}}
            },
            "largeBlob": {"read": true}
        }}));

        let response = assertion_response(&options, Some(&secret));

        let output = |input: &[u8]| BASE64URL.encode(evaluate_prf(&secret, input).unwrap());
        assert_eq!(
            response["clientExtensionResults"],
            json!({
                "prf": {"results": {"first": output(&[2]), "second": output(&[3])}},
                "largeBlob": {}
            })
        );
    }

    #[test]
    fn test_a_passkey_without_prf_secret_answers_an_empty_prf() {
        let options = request_options(&json!({"extensions": {"prf": {"eval": {"first": "AQ"}}}}));

        let response = assertion_response(&options, None);

        assert_eq!(response["clientExtensionResults"], json!({"prf": {}}));
    }
}
