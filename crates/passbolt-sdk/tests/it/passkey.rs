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

use passbolt_sdk::passkey::{find_passkeys, passkeys_available};
use passbolt_sdk::resource::create::{create_resource, NewResource};
use passbolt_sdk::resource::get::get_resource_view;
use passbolt_sdk::resource::list::list_resources;
use passbolt_sdk::resource::share::share_resource;
use passbolt_sdk::resource::update::{update_resource, ResourceChanges};
use passbolt_sdk::{PassboltError, ResourceQuery};
use rstest::rstest;
use serde_json::{json, Value};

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
