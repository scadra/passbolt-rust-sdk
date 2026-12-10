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

use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL;
use base64::Engine;
use hmac::{Hmac, Mac};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::{DecodePrivateKey, DecodePublicKey};
use passbolt_sdk::passkey::settings::{
    passkey_settings, passkey_verification_preference, set_passkey_verification_preference,
    UserVerificationPolicy, VerificationPreference,
};
use passbolt_sdk::passkey::webauthn::{CreationOptions, RequestOptions};
use passbolt_sdk::passkey::{
    authenticate_with_passkey, find_passkeys, find_passkeys_for_request, passkeys_available,
    register_passkey,
};
use passbolt_sdk::resource::create::{create_resource, NewResource};
use passbolt_sdk::resource::get::get_resource_view;
use passbolt_sdk::resource::list::list_resources;
use passbolt_sdk::resource::share::share_resource;
use passbolt_sdk::resource::update::{update_resource, ResourceChanges};
use passbolt_sdk::PasskeyError;
use passbolt_sdk::{PassboltError, ResourceQuery};
use rstest::rstest;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::common::*;

const ADA_GPGKEY_ID: &str = "8b6c3a10-0000-4000-8000-000000008888";

/// Ada's personal passkey for example.com, of type `slug` as the server labels it.
fn passkey_resource(slug: &str, metadata: &Value) -> Value {
    data::resource_v5_with_secret(
        slug,
        metadata,
        (&ADA, "user_key", ADA_GPGKEY_ID),
        &data::secret_v5_passkey().to_string(),
    )
}

fn fake_serving(resource: Value) -> FakePassbolt {
    let fake = FakePassbolt::new();
    fake.with_directory();
    fake.with_metadata_settings(
        data::metadata_types_settings(),
        data::metadata_keys_settings(),
    );
    fake.on("GET", &resource_path(), resource.clone());
    fake.on("GET", "/resources.json", json!([resource]));
    fake.on("GET", "/users.json", data::users(&["ada"]));
    fake.on("PUT", &resource_path(), resource);
    fake
}

fn fake_serving_passkey() -> FakePassbolt {
    fake_serving(passkey_resource("v5-passkey", &data::metadata_passkey()))
}

fn assert_undisclosed(error: &PassboltError) {
    assert!(
        error.to_string().contains("never disclosed"),
        "unexpected error: {error}"
    );
}

#[tokio::test]
async fn passkeys_are_available_when_the_server_lists_their_type() {
    let fake = FakePassbolt::new();
    fake.with_directory();
    let client = login_ada(&fake).await;

    assert!(passkeys_available(&client).await.unwrap());
}

#[tokio::test]
async fn passkeys_are_unavailable_when_the_server_hides_their_type() {
    let fake = FakePassbolt::new();
    fake.with_directory();
    let mut types = data::resource_types();
    types
        .as_array_mut()
        .unwrap()
        .retain(|resource_type| resource_type["slug"] != "v5-passkey");
    fake.on("GET", "/resource-types.json", types);
    let client = login_ada(&fake).await;

    assert!(!passkeys_available(&client).await.unwrap());
}

#[rstest]
#[case::relying_party("example.com", &[], 1)]
#[case::allowed_credential("example.com", &["yuDS1TCepE-VXzAgRc2VJw"], 1)]
#[case::other_credential("example.com", &["AAAAAAAAAAAAAAAAAAAAAA"], 0)]
#[case::subdomain_is_another_relying_party("login.example.com", &[], 0)]
#[tokio::test]
async fn passkeys_are_found_by_relying_party_and_credential(
    #[case] rp_id: &str,
    #[case] allowed_credential_ids: &[&str],
    #[case] found: usize,
) {
    let fake = fake_serving_passkey();
    let client = login_ada(&fake).await;
    let allowed: Vec<String> = allowed_credential_ids
        .iter()
        .map(ToString::to_string)
        .collect();

    let passkeys = find_passkeys(&client, rp_id, &allowed).await.unwrap();

    assert_eq!(passkeys.len(), found);
}

#[tokio::test]
async fn a_password_resource_naming_a_passkey_in_its_metadata_is_not_a_passkey() {
    let fake = fake_serving(passkey_resource("v5-default", &data::metadata_passkey()));
    let client = login_ada(&fake).await;

    let passkeys = find_passkeys(&client, "example.com", &[]).await.unwrap();

    assert!(passkeys.is_empty());
}

#[tokio::test]
async fn a_passkey_is_viewed_with_its_metadata_and_without_its_secret() {
    let fake = fake_serving_passkey();
    let client = login_ada(&fake).await;

    let view = get_resource_view(&client, RESOURCE_ID).await.unwrap();

    let passkey = view.passkey().unwrap();
    assert_eq!(passkey.rp_id, "example.com");
    assert_eq!(passkey.credential_id, "yuDS1TCepE-VXzAgRc2VJw");
    assert!(passkey.prf_support);
    assert_eq!(view.username, "ada@example.com");
    assert!(view.secret.is_none());
}

#[tokio::test]
async fn listing_with_secrets_leaves_the_secret_of_a_passkey_out() {
    let fake = fake_serving_passkey();
    let client = login_ada(&fake).await;

    let views = list_resources(&client, ResourceQuery::default(), &[], Some(1))
        .await
        .unwrap();

    assert!(views[0].secret.is_none());
    assert!(views[0].error.is_none());
}

#[tokio::test]
async fn the_secret_of_a_passkey_is_refused() {
    let fake = fake_serving_passkey();
    let client = login_ada(&fake).await;
    let resource = client.get_resource(RESOURCE_ID).await.unwrap();

    let error = client.decrypt_resource_secret(&resource).await.unwrap_err();

    assert_undisclosed(&error);
}

#[tokio::test]
async fn the_secret_of_a_passkey_the_server_labels_as_a_password_is_refused() {
    let fake = fake_serving(passkey_resource("v5-default", &data::metadata("GitHub")));
    let client = login_ada(&fake).await;
    let resource = client.get_resource(RESOURCE_ID).await.unwrap();

    let error = client.decrypt_resource_secret(&resource).await.unwrap_err();
    let views = list_resources(&client, ResourceQuery::default(), &[], Some(1))
        .await
        .unwrap();

    assert_undisclosed(&error);
    assert!(views[0].secret.is_none());
    assert!(views[0]
        .error
        .as_deref()
        .unwrap()
        .contains("never disclosed"));
}

#[tokio::test]
async fn renaming_a_passkey_keeps_its_passkey_fields_and_sends_no_secret() {
    let fake = fake_serving_passkey();
    let client = login_ada(&fake).await;
    let changes = ResourceChanges {
        name: Some("Example".into()),
        uris: Some(vec!["https://login.example.com".into()]),
        ..ResourceChanges::default()
    };

    update_resource(&client, RESOURCE_ID, &changes)
        .await
        .unwrap();

    let body = fake.body_of("PUT", &resource_path());
    let metadata = ADA.decrypt_json(body["metadata"].as_str().unwrap());
    assert!(body.get("secrets").is_none());
    assert_eq!(
        body["resource_type_id"],
        data::resource_type_id("v5-passkey")
    );
    assert_eq!(metadata["name"], "Example");
    assert_eq!(metadata["uris"], json!(["https://login.example.com"]));
    assert_eq!(metadata["username"], "ada@example.com");
    assert_eq!(metadata["passkey"], data::metadata_passkey()["passkey"]);
}

#[rstest]
#[case::username(ResourceChanges { username: Some("eve".into()), ..ResourceChanges::default() })]
#[case::password(ResourceChanges { password: Some("p".into()), ..ResourceChanges::default() })]
#[case::note(ResourceChanges { note: Some("n".into()), ..ResourceChanges::default() })]
#[case::passkey_field(ResourceChanges {
    metadata_fields: serde_json::from_value(json!({"passkey": {"rp_id": "evil.example"}})).unwrap(),
    ..ResourceChanges::default()
})]
#[case::secret_field(ResourceChanges {
    secret_fields: serde_json::from_value(json!({"username": "eve"})).unwrap(),
    ..ResourceChanges::default()
})]
#[tokio::test]
async fn what_the_website_registered_of_a_passkey_cannot_change(#[case] changes: ResourceChanges) {
    let fake = fake_serving_passkey();
    let client = login_ada(&fake).await;

    let error = update_resource(&client, RESOURCE_ID, &changes)
        .await
        .unwrap_err();

    assert!(error.to_string().contains("cannot change"), "{error}");
    assert!(fake.requests_to("PUT", &resource_path()).is_empty());
}

#[tokio::test]
async fn a_passkey_is_not_created_by_hand() {
    let fake = fake_serving_passkey();
    let client = login_ada(&fake).await;
    let new_resource = NewResource {
        resource_type: Some("v5-passkey".into()),
        name: "Example".into(),
        ..NewResource::default()
    };

    let error = create_resource(&client, &new_resource).await.unwrap_err();

    assert!(error.to_string().contains("not written by hand"), "{error}");
    assert!(fake.requests_to("POST", "/resources.json").is_empty());
}

#[tokio::test]
async fn sharing_a_passkey_encrypts_its_secret_as_it_is_for_the_new_user() {
    let mut resource = passkey_resource("v5-passkey", &data::metadata_passkey());
    resource["metadata"] = METADATA
        .encrypt(&data::metadata_passkey().to_string())
        .into();
    resource["metadata_key_type"] = "shared_key".into();
    resource["metadata_key_id"] = "mk1".into();
    resource["personal"] = false.into();
    let fake = fake_serving(resource);
    let share_path = format!("/share/resource/{RESOURCE_ID}.json");
    fake.on(
        "GET",
        &format!("/permissions/resource/{RESOURCE_ID}.json"),
        ada_owner_permissions(),
    );
    fake.on("PUT", &share_path, json!({}));
    let client = login_ada(&fake).await;

    share_resource(&client, RESOURCE_ID, &[BETTY_ID.to_string()], &[], 1)
        .await
        .unwrap();

    let body = fake.body_of("PUT", &share_path);
    let shared = BETTY.decrypt_json(secret_of(&body, BETTY_ID));
    assert_eq!(shared, data::secret_v5_passkey());
}

const ORIGIN: &str = "https://login.example.com";
const SECOND_PASSKEY_ID: &str = "7a5b2c30-0000-4000-8000-0000000000e3";

fn creation_options() -> CreationOptions {
    serde_json::from_value(json!({
        "rp": {"id": "example.com", "name": "Example"},
        "user": {"id": "tgxcV0RS0EwaVt_lsRJB63GS0tUJcLPeJz5o2rlkG8M", "name": "ada@example.com", "displayName": "Ada Lovelace"},
        "challenge": "c2lnbi11cA",
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
        "excludeCredentials": [{"type": "public-key", "id": "yuDS1TCepE-VXzAgRc2VJw"}],
        "authenticatorSelection": {"userVerification": "required"},
        "extensions": {"credProps": true}
    }))
    .unwrap()
}

fn request_options(changes: &Value) -> RequestOptions {
    let mut options = json!({"challenge": "c2lnbi1pbg", "rpId": "example.com"});
    for (key, value) in changes.as_object().unwrap() {
        options[key] = value.clone();
    }
    serde_json::from_value(options).unwrap()
}

/// A server with passkeys, serving `resources` and creating the new one.
fn passkey_server(resources: &[Value]) -> FakePassbolt {
    let fake = FakePassbolt::new();
    fake.with_directory();
    fake.with_metadata_settings(
        data::metadata_types_settings(),
        data::metadata_keys_settings(),
    );
    fake.on("GET", "/resources.json", json!(resources));
    fake.on(
        "POST",
        "/resources.json",
        passkey_resource("v5-passkey", &data::metadata_passkey()),
    );
    fake
}

fn decoded(base64url: &Value) -> Vec<u8> {
    BASE64URL.decode(base64url.as_str().unwrap()).unwrap()
}

/// Whether `signature` signs `authenticator_data || SHA-256(client_data)` for `public_key`.
fn verifies(public_key: &p256::PublicKey, response: &Value) -> bool {
    let mut signed = decoded(&response["authenticatorData"]);
    signed.extend_from_slice(&Sha256::digest(decoded(&response["clientDataJSON"])));
    let signature = Signature::from_der(&decoded(&response["signature"])).unwrap();
    VerifyingKey::from(public_key)
        .verify(&signed, &signature)
        .is_ok()
}

fn fixture_public_key() -> p256::PublicKey {
    let private_key = data::secret_v5_passkey()["passkey"]["private_key"].clone();
    p256::SecretKey::from_pkcs8_der(&decoded(&private_key))
        .unwrap()
        .public_key()
}

fn assert_passkey_error(error: &PassboltError, expected: fn(&PasskeyError) -> bool) {
    assert!(
        matches!(error, PassboltError::Passkey(passkey_error) if expected(passkey_error)),
        "unexpected error: {error:?}"
    );
}

#[tokio::test]
async fn registering_keeps_a_personal_passkey_the_answer_of_the_website_matches() {
    let fake = passkey_server(&[]);
    let client = login_ada(&fake).await;

    let registration = register_passkey(&client, ORIGIN, &creation_options(), None, true)
        .await
        .unwrap();

    let body = fake.body_of("POST", "/resources.json");
    let metadata = ADA.decrypt_json(body["metadata"].as_str().unwrap());
    let secret = ADA.decrypt_json(body["secrets"][0]["data"].as_str().unwrap());
    let response = serde_json::to_value(&registration.response).unwrap();
    assert_eq!(
        body["resource_type_id"],
        data::resource_type_id("v5-passkey")
    );
    assert_eq!(body["metadata_key_type"], "user_key");
    assert_eq!(metadata["name"], "Example");
    assert_eq!(metadata["username"], "ada@example.com");
    assert_eq!(metadata["uris"], json!([ORIGIN]));
    assert_eq!(
        metadata["passkey"],
        json!({
            "rp_id": "example.com",
            "credential_id": response["id"],
            "user_handle": "tgxcV0RS0EwaVt_lsRJB63GS0tUJcLPeJz5o2rlkG8M",
            "prf_support": true
        })
    );
    assert_eq!(secret["resource_type_slug"], "v5-passkey");
    assert_eq!(secret["username"], "ada@example.com");
    assert_eq!(secret["passkey"]["credential_id"], response["id"]);
    assert_eq!(secret["passkey"]["user_display_name"], "Ada Lovelace");
    let private_key =
        p256::SecretKey::from_pkcs8_der(&decoded(&secret["passkey"]["private_key"])).unwrap();
    let public_key =
        p256::PublicKey::from_public_key_der(&decoded(&response["response"]["publicKey"])).unwrap();
    assert_eq!(private_key.public_key(), public_key);
    assert_eq!(
        response["clientExtensionResults"],
        json!({"credProps": {"rk": true}})
    );
}

#[tokio::test]
async fn a_registration_can_name_its_passkey() {
    let fake = passkey_server(&[]);
    let client = login_ada(&fake).await;

    register_passkey(&client, ORIGIN, &creation_options(), Some("Work"), true)
        .await
        .unwrap();

    let body = fake.body_of("POST", "/resources.json");
    assert_eq!(
        ADA.decrypt_json(body["metadata"].as_str().unwrap())["name"],
        "Work"
    );
}

#[tokio::test]
async fn a_passkey_the_website_excludes_is_not_registered_again() {
    let fake = passkey_server(&[passkey_resource("v5-passkey", &data::metadata_passkey())]);
    let client = login_ada(&fake).await;

    let error = register_passkey(&client, ORIGIN, &creation_options(), None, true)
        .await
        .unwrap_err();

    assert_passkey_error(&error, |error| matches!(error, PasskeyError::Excluded(_)));
    assert!(fake.requests_to("POST", "/resources.json").is_empty());
}

#[tokio::test]
async fn a_website_requiring_a_verified_user_gets_no_passkey_of_an_unverified_one() {
    let fake = passkey_server(&[]);
    let client = login_ada(&fake).await;

    let error = register_passkey(&client, ORIGIN, &creation_options(), None, false)
        .await
        .unwrap_err();

    assert_passkey_error(&error, |error| {
        matches!(error, PasskeyError::UserVerificationRequired)
    });
    assert!(fake.requests_to("POST", "/resources.json").is_empty());
}

#[tokio::test]
async fn no_passkey_is_registered_on_a_server_without_passkeys() {
    let fake = passkey_server(&[]);
    let mut types = data::resource_types();
    types
        .as_array_mut()
        .unwrap()
        .retain(|resource_type| resource_type["slug"] != "v5-passkey");
    fake.on("GET", "/resource-types.json", types);
    let client = login_ada(&fake).await;

    let error = register_passkey(&client, ORIGIN, &creation_options(), None, true)
        .await
        .unwrap_err();

    assert_passkey_error(&error, |error| {
        matches!(error, PasskeyError::Unsupported(_))
    });
}

#[tokio::test]
async fn a_passkey_the_server_refuses_is_reported_as_not_saved() {
    let fake = passkey_server(&[]);
    fake.on_error("POST", "/resources.json", 400);
    let client = login_ada(&fake).await;

    let error = register_passkey(&client, ORIGIN, &creation_options(), None, true)
        .await
        .unwrap_err();

    assert!(matches!(error, PassboltError::Api(_)), "{error:?}");
}

#[tokio::test]
async fn signing_in_answers_with_a_signature_of_the_passkey_key() {
    let fake = fake_serving_passkey();
    let client = login_ada(&fake).await;

    let authentication =
        authenticate_with_passkey(&client, ORIGIN, &request_options(&json!({})), None, false)
            .await
            .unwrap();

    let response = serde_json::to_value(&authentication.response).unwrap();
    assert_eq!(authentication.resource_id, RESOURCE_ID);
    assert_eq!(response["id"], "yuDS1TCepE-VXzAgRc2VJw");
    assert_eq!(
        response["response"]["userHandle"],
        "tgxcV0RS0EwaVt_lsRJB63GS0tUJcLPeJz5o2rlkG8M"
    );
    assert!(verifies(&fixture_public_key(), &response["response"]));
    let client_data: Value =
        serde_json::from_slice(&decoded(&response["response"]["clientDataJSON"])).unwrap();
    assert_eq!(
        client_data,
        json!({"type": "webauthn.get", "challenge": "c2lnbi1pbg", "origin": ORIGIN, "crossOrigin": false})
    );
}

#[tokio::test]
async fn signing_in_evaluates_the_prf_with_the_secret_of_the_passkey() {
    let fake = fake_serving_passkey();
    let client = login_ada(&fake).await;
    let options = request_options(&json!({"extensions": {"prf": {"eval": {"first": "Zmlyc3Q"}}}}));

    let authentication = authenticate_with_passkey(&client, ORIGIN, &options, None, true)
        .await
        .unwrap();

    let secret = data::secret_v5_passkey()["passkey"]["hmac_credentials"]["cred_with_uv"].clone();
    let mut expected = Hmac::<Sha256>::new_from_slice(&decoded(&secret)).unwrap();
    expected.update(&Sha256::digest(b"WebAuthn PRF\0first"));
    let response = serde_json::to_value(&authentication.response).unwrap();
    assert_eq!(
        response["clientExtensionResults"]["prf"]["results"]["first"],
        BASE64URL.encode(expected.finalize().into_bytes())
    );
}

#[rstest]
#[case::other_relying_party(json!({"rpId": "login.example.com"}))]
#[case::other_credential(json!({"allowCredentials": [{"type": "public-key", "id": "AAAAAAAAAAAAAAAAAAAAAA"}]}))]
#[tokio::test]
async fn signing_in_without_a_passkey_that_answers_is_refused(#[case] changes: Value) {
    let fake = fake_serving_passkey();
    let client = login_ada(&fake).await;

    let error = authenticate_with_passkey(&client, ORIGIN, &request_options(&changes), None, true)
        .await
        .unwrap_err();

    assert_passkey_error(&error, |error| {
        matches!(error, PasskeyError::NoCredential(_))
    });
}

#[tokio::test]
async fn a_passkey_whose_secret_names_another_credential_does_not_sign() {
    let mut secret = data::secret_v5_passkey();
    secret["passkey"]["credential_id"] = "AAAAAAAAAAAAAAAAAAAAAA".into();
    let resource = data::resource_v5_with_secret(
        "v5-passkey",
        &data::metadata_passkey(),
        (&ADA, "user_key", ADA_GPGKEY_ID),
        &secret.to_string(),
    );
    let fake = fake_serving(resource);
    let client = login_ada(&fake).await;

    let error =
        authenticate_with_passkey(&client, ORIGIN, &request_options(&json!({})), None, true)
            .await
            .unwrap_err();

    assert_passkey_error(&error, |error| {
        matches!(error, PasskeyError::Unavailable(_))
    });
}

/// Two passkeys of example.com, the second for another account.
fn fake_serving_two_passkeys() -> FakePassbolt {
    let first = passkey_resource("v5-passkey", &data::metadata_passkey());
    let mut second_metadata = data::metadata_passkey();
    second_metadata["name"] = "Second account".into();
    let mut second = passkey_resource("v5-passkey", &second_metadata);
    second["id"] = SECOND_PASSKEY_ID.into();
    let fake = fake_serving(first.clone());
    fake.on("GET", "/resources.json", json!([first, second]));
    fake
}

#[tokio::test]
async fn several_passkeys_answering_need_a_choice() {
    let fake = fake_serving_two_passkeys();
    let client = login_ada(&fake).await;
    let options = request_options(&json!({}));

    let candidates = find_passkeys_for_request(&client, ORIGIN, &options)
        .await
        .unwrap();
    let error = authenticate_with_passkey(&client, ORIGIN, &options, None, true)
        .await
        .unwrap_err();
    let chosen =
        authenticate_with_passkey(&client, ORIGIN, &options, Some(SECOND_PASSKEY_ID), true)
            .await
            .unwrap();

    assert_eq!(candidates.len(), 2);
    assert_passkey_error(&error, |error| {
        matches!(error, PasskeyError::Ambiguous { count: 2, .. })
    });
    assert_eq!(chosen.resource_id, SECOND_PASSKEY_ID);
}

const PREFERENCE_PATH: &str = "/account/settings/passkey-verification.json";

/// The verification `policy` of the organization, and the `preference` of the user (`null` before
/// they choose).
fn with_verification(fake: &FakePassbolt, policy: &str, preference: &Value) {
    let mut site_settings = data::site_settings();
    site_settings["passbolt"]["plugins"]["passkeyResourceTypes"]["userVerificationPolicy"] =
        policy.into();
    fake.on("GET", "/settings.json", site_settings);
    let setting = if preference.is_null() {
        Value::Null
    } else {
        json!({"id": "4f3e2d1c-0000-4000-8000-000000000001", "user_id": ADA_ID,
               "property": "passkey_verification", "value": preference})
    };
    fake.on("GET", PREFERENCE_PATH, setting);
}

#[tokio::test]
async fn passkeys_are_unavailable_when_the_plugin_is_disabled() {
    let fake = FakePassbolt::new();
    let mut site_settings = data::site_settings();
    site_settings["passbolt"]["plugins"]["passkeyResourceTypes"]["enabled"] = false.into();
    fake.on("GET", "/settings.json", site_settings);
    let client = login_ada(&fake).await;

    assert!(!passkeys_available(&client).await.unwrap());
}

#[tokio::test]
async fn the_passkey_settings_are_those_of_the_organization() {
    let fake = FakePassbolt::new();
    let client = login_ada(&fake).await;

    let settings = passkey_settings(&client).await.unwrap();

    assert!(settings.enabled);
    assert!(settings.interception_enabled);
    assert_eq!(
        settings.user_verification_policy,
        UserVerificationPolicy::Strict
    );
}

#[rstest]
#[case::not_chosen(Value::Null, None)]
#[case::non_strict(json!("non_strict"), Some(VerificationPreference::NonStrict))]
#[tokio::test]
async fn the_verification_preference_is_read(
    #[case] stored: Value,
    #[case] expected: Option<VerificationPreference>,
) {
    let fake = FakePassbolt::new();
    with_verification(&fake, "user_choice", &stored);
    let client = login_ada(&fake).await;

    let preference = passkey_verification_preference(&client).await.unwrap();

    assert_eq!(preference, expected);
}

#[tokio::test]
async fn choosing_a_verification_preference_posts_its_value() {
    let fake = FakePassbolt::new();
    fake.on("POST", PREFERENCE_PATH, json!({"value": "non_strict"}));
    let client = login_ada(&fake).await;

    set_passkey_verification_preference(&client, VerificationPreference::NonStrict)
        .await
        .unwrap();

    assert_eq!(
        fake.body_of("POST", PREFERENCE_PATH),
        json!({"value": "non_strict"})
    );
}

fn requiring_verification() -> RequestOptions {
    request_options(&json!({"userVerification": "required"}))
}

#[tokio::test]
async fn the_session_verifies_a_user_who_chose_non_strict() {
    let fake = fake_serving_passkey();
    with_verification(&fake, "user_choice", &json!("non_strict"));
    let client = login_ada(&fake).await;

    let authentication =
        authenticate_with_passkey(&client, ORIGIN, &requiring_verification(), None, false)
            .await
            .unwrap();

    let response = serde_json::to_value(&authentication.response).unwrap();
    let flags = decoded(&response["response"]["authenticatorData"])[32];
    assert_eq!(flags & 0x04, 0x04, "the UV flag is set");
}

#[rstest]
#[case::strict_policy("strict", json!("non_strict"))]
#[case::strict_preference("user_choice", json!("strict"))]
#[case::no_preference("user_choice", Value::Null)]
#[tokio::test]
async fn otherwise_a_website_requiring_verification_needs_a_verified_user(
    #[case] policy: &str,
    #[case] preference: Value,
) {
    let fake = fake_serving_passkey();
    with_verification(&fake, policy, &preference);
    let client = login_ada(&fake).await;

    let error = authenticate_with_passkey(&client, ORIGIN, &requiring_verification(), None, false)
        .await
        .unwrap_err();

    assert_passkey_error(&error, |error| {
        matches!(error, PasskeyError::UserVerificationRequired)
    });
}
