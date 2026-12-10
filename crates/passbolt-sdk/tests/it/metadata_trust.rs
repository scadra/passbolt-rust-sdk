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

//! The shared metadata keys: trusting a new one without a new login, sharing them with users.

use passbolt_sdk::resource::create;
use passbolt_sdk::{CryptoError, PassboltError, PassboltSdk};
use serde_json::{json, Value};

use crate::common::*;
use crate::create_v5::{github, v5_server};

const NEW_SHARE_ID: &str = "3c1d2e4f-0000-4000-8000-0000000000b2";

/// `mk1` (METADATA), and `mk2` (the SERVER key as a metadata key, without passphrase as
/// metadata keys are), newer, both shared with ada;
/// ada's share of `mk2` holding `share_data`.
fn rotated_keys(share_data: Option<String>) -> Value {
    let mut keys = data::metadata_keys(&[("mk1", &METADATA)]);
    let data = share_data.unwrap_or_else(|| ADA.encrypt(&data::metadata_private_key(&SERVER)));
    let mut new_key = data::metadata_key("mk2", &SERVER, &data);
    keys[0]["created"] = "2025-01-01T00:00:00+00:00".into();
    new_key["created"] = "2025-06-01T00:00:00+00:00".into();
    new_key["metadata_private_keys"][0]["id"] = NEW_SHARE_ID.into();
    keys.as_array_mut().unwrap().push(new_key);
    keys
}

fn server_with(keys: Value) -> FakePassbolt {
    let fake = v5_server(
        json!({"allow_usage_of_personal_keys": false, "zero_knowledge_key_share": false}),
    );
    fake.on("GET", "/metadata/keys.json", keys);
    fake.on(
        "PUT",
        &format!("/metadata/keys/private/{NEW_SHARE_ID}.json"),
        json!({}),
    );
    fake
}

/// Ada, trusting `METADATA`.
async fn trusting_the_first_key(fake: &FakePassbolt) -> Client {
    let mut config = ada_config();
    config.metadata_key_fingerprint = METADATA.fingerprint();
    PassboltSdk::login(fake.clone(), &config, None, 3)
        .await
        .unwrap()
}

fn share_update_path() -> String {
    format!("/metadata/keys/private/{NEW_SHARE_ID}.json")
}

/// The scenario of the work package: the key changes on the server, the client refuses it,
/// the user confirms it, the client writes for it, without a new login.
#[tokio::test]
async fn a_new_key_is_refused_until_the_user_trusts_it_without_a_new_login() {
    let fake = server_with(rotated_keys(None));
    let client = trusting_the_first_key(&fake).await;
    let logins = fake.requests_to("POST", "/auth/login.json").len();

    let error = create::create_resource(&client, &github())
        .await
        .unwrap_err();
    assert!(
        matches!(&error, PassboltError::Crypto(CryptoError::UntrustedMetadataKey { active, .. }) if *active == SERVER.fingerprint()),
        "{error:?}"
    );
    let trust = client.metadata_key_trust().await.unwrap().unwrap();
    assert_eq!(trust.fingerprint, SERVER.fingerprint());
    assert_eq!(trust.trusted_fingerprint, Some(METADATA.fingerprint()));
    assert!(!trust.trusted && !trust.signed_by_you);

    client.trust_metadata_key(&trust.fingerprint).await.unwrap();
    create::create_resource(&client, &github()).await.unwrap();

    assert_eq!(
        fake.body_of("POST", "/resources.json")["metadata_key_id"],
        "mk2"
    );
    assert_eq!(client.trusted_metadata_key(), Some(SERVER.fingerprint()));
    assert_eq!(fake.requests_to("POST", "/auth/login.json").len(), logins);
}

#[tokio::test]
async fn trusting_a_key_signs_the_share_of_the_user_with_their_key() {
    let fake = server_with(rotated_keys(None));
    let client = trusting_the_first_key(&fake).await;

    client
        .trust_metadata_key(&SERVER.fingerprint())
        .await
        .unwrap();

    let data = fake.body_of("PUT", &share_update_path())["data"]
        .as_str()
        .unwrap()
        .to_string();
    let share: Value = serde_json::from_str(&ADA.decrypt_signed(&data, &[&ADA])).unwrap();
    assert_eq!(share["fingerprint"], SERVER.fingerprint());
}

#[tokio::test]
async fn a_share_the_user_already_signed_is_trusted_without_being_sent_again() {
    let signed = ADA.encrypt_signed_by(&data::metadata_private_key(&SERVER), &ADA);
    let fake = server_with(rotated_keys(Some(signed)));
    let client = trusting_the_first_key(&fake).await;

    assert!(
        client
            .metadata_key_trust()
            .await
            .unwrap()
            .unwrap()
            .signed_by_you
    );
    client
        .trust_metadata_key(&SERVER.fingerprint())
        .await
        .unwrap();

    assert!(fake.requests_to("PUT", &share_update_path()).is_empty());
}

#[tokio::test]
async fn a_share_signed_by_someone_else_is_not_signed_by_the_user() {
    let signed = ADA.encrypt_signed_by(&data::metadata_private_key(&SERVER), &CAROL);
    let client = trusting_the_first_key(&server_with(rotated_keys(Some(signed)))).await;

    let trust = client.metadata_key_trust().await.unwrap().unwrap();

    assert!(!trust.signed_by_you);
}

#[tokio::test]
async fn an_altered_share_is_refused() {
    let client = trusting_the_first_key(&server_with(rotated_keys(Some(
        BETTY.encrypt("for someone else"),
    ))))
    .await;

    let error = client.metadata_key_trust().await.unwrap_err();

    assert!(
        matches!(error, PassboltError::Crypto(CryptoError::Decrypt(_))),
        "{error:?}"
    );
}

#[tokio::test]
async fn another_key_than_the_active_one_is_not_trusted() {
    let fake = server_with(rotated_keys(None));
    let client = trusting_the_first_key(&fake).await;

    let error = client
        .trust_metadata_key(&METADATA.fingerprint())
        .await
        .unwrap_err();

    assert!(
        matches!(error, PassboltError::InvalidArgument(_)),
        "{error:?}"
    );
    assert!(fake.requests_to("PUT", &share_update_path()).is_empty());
    assert_eq!(client.trusted_metadata_key(), Some(METADATA.fingerprint()));
}

// ── Sharing with the users who miss a key ───────────────────────────────────

#[tokio::test]
async fn the_users_missing_a_key_are_listed() {
    let fake = FakePassbolt::new();
    fake.on(
        "GET",
        "/users.json",
        json!([
            {"id": BETTY_ID, "missing_metadata_key_ids": ["mk1"]},
            {"id": CAROL_ID, "missing_metadata_key_ids": []},
        ]),
    );
    let client = login_ada(&fake).await;

    let missing = client.users_missing_metadata_keys().await.unwrap();

    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].user_id, BETTY_ID);
    assert_eq!(missing[0].metadata_key_ids, ["mk1"]);
    let request = &fake.requests_to("GET", "/users.json")[0];
    assert_eq!(
        request
            .query_value("contain[missing_metadata_key_ids]")
            .as_deref(),
        Some("1")
    );
}

/// Betty, missing `mk1`, served with her key.
fn sharing_server(ada_share: &str) -> FakePassbolt {
    let fake = server_with(json!([data::metadata_key("mk1", &METADATA, ada_share)]));
    let mut betty = data::user("betty");
    betty["missing_metadata_key_ids"] = json!(["mk1"]);
    fake.on("GET", &format!("/users/{BETTY_ID}.json"), betty);
    fake.on("POST", "/metadata/keys/private.json", json!([]));
    fake
}

#[tokio::test]
async fn a_missing_key_is_shared_signed_when_the_user_trusts_it() {
    let ada_share = ADA.encrypt_signed_by(&data::metadata_private_key(&METADATA), &ADA);
    let fake = sharing_server(&ada_share);
    let client = login_ada(&fake).await;

    let shared = client.share_missing_metadata_keys(BETTY_ID).await.unwrap();

    assert_eq!(shared, 1);
    let entries = fake.body_of("POST", "/metadata/keys/private.json");
    assert_eq!(entries[0]["metadata_key_id"], "mk1");
    assert_eq!(entries[0]["user_id"], BETTY_ID);
    let share: Value =
        serde_json::from_str(&BETTY.decrypt_signed(entries[0]["data"].as_str().unwrap(), &[&ADA]))
            .unwrap();
    assert_eq!(share["fingerprint"], METADATA.fingerprint());
}

#[tokio::test]
async fn a_missing_key_the_user_does_not_trust_is_shared_unsigned() {
    let fake = sharing_server(&ADA.encrypt(&data::metadata_private_key(&METADATA)));
    let client = login_ada(&fake).await;

    client.share_missing_metadata_keys(BETTY_ID).await.unwrap();

    let entries = fake.body_of("POST", "/metadata/keys/private.json");
    let share: Value =
        serde_json::from_str(&BETTY.decrypt(entries[0]["data"].as_str().unwrap())).unwrap();
    assert_eq!(share["fingerprint"], METADATA.fingerprint());
}

#[tokio::test]
async fn a_share_holding_another_key_is_not_passed_on() {
    let fake = sharing_server(&ADA.encrypt(&data::metadata_private_key(&CAROL)));
    let client = login_ada(&fake).await;

    let error = client
        .share_missing_metadata_keys(BETTY_ID)
        .await
        .unwrap_err();

    assert!(
        matches!(error, PassboltError::Crypto(CryptoError::KeyParse(_))),
        "{error:?}"
    );
    assert!(fake
        .requests_to("POST", "/metadata/keys/private.json")
        .is_empty());
}
