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

//! The history of secrets: its settings, and the revisions of a secret decrypted.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use passbolt_sdk::{CryptoError, PassboltError, SecretRevisionsSettings};
use secrecy::ExposeSecret;
use serde_json::{json, Value};

use crate::common::*;

const SETTINGS: &str = "/secret-revisions/settings.json";

fn revisions_path() -> String {
    format!("/secret-revisions/resource/{RESOURCE_ID}.json")
}

/// A server with the users, serving `revisions` for the resource.
async fn ada_reading(revisions: Value) -> (FakePassbolt, Client) {
    let fake = FakePassbolt::new();
    fake.with_directory();
    fake.on("GET", &revisions_path(), revisions);
    let client = login_ada(&fake).await;
    (fake, client)
}

/// `armored` with one bit of its encrypted data flipped, its armor rewritten around it.
fn altered(armored: &str) -> String {
    let body: String = armored
        .lines()
        .skip_while(|line| !line.is_empty())
        .skip(1)
        .take_while(|line| !line.starts_with('=') && !line.starts_with("-----"))
        .collect();
    let mut bytes = STANDARD.decode(body).unwrap();
    let index = bytes.len() - 30;
    bytes[index] ^= 0x01;
    format!(
        "-----BEGIN PGP MESSAGE-----\n\n{}\n-----END PGP MESSAGE-----\n",
        STANDARD.encode(&bytes)
    )
}

#[tokio::test]
async fn the_settings_are_read() {
    let fake = FakePassbolt::new();
    fake.on("GET", SETTINGS, data::secret_revisions_settings());
    let client = login_ada(&fake).await;

    let settings = client.get_secret_revisions_settings().await.unwrap();

    assert_eq!(settings, SecretRevisionsSettings::new(5, false));
}

#[tokio::test]
async fn the_settings_are_saved_as_the_server_reads_them() {
    let fake = FakePassbolt::new();
    fake.on(
        "POST",
        SETTINGS,
        json!({"max_revisions": 10, "allow_sharing_revisions": false}),
    );
    let client = login_ada(&fake).await;

    client
        .save_secret_revisions_settings(&SecretRevisionsSettings::new(10, false))
        .await
        .unwrap();

    let request = &fake.requests_to("POST", SETTINGS)[0];
    assert_eq!(
        request.json_body(),
        &json!({"max_revisions": 10, "allow_sharing_revisions": false})
    );
}

#[tokio::test]
async fn the_settings_are_deleted() {
    let fake = FakePassbolt::new();
    fake.on("DELETE", SETTINGS, Value::Null);
    let client = login_ada(&fake).await;

    client.delete_secret_revisions_settings().await.unwrap();

    assert_eq!(fake.requests_to("DELETE", SETTINGS).len(), 1);
}

#[tokio::test]
async fn the_revisions_are_read_with_their_secrets_when_asked() {
    let (fake, client) = ada_reading(data::secret_revisions("", "")).await;

    let revisions = client
        .get_secret_revisions(RESOURCE_ID, true)
        .await
        .unwrap();

    assert_eq!(revisions.len(), 2);
    assert!(revisions[0].deleted.is_none() && revisions[1].deleted.is_some());
    let request = &fake.requests_to("GET", &revisions_path())[0];
    assert_eq!(request.query_value("contain[secret]").as_deref(), Some("1"));
    assert_eq!(
        request.query_value("contain[creator]").as_deref(),
        Some("1")
    );
}

#[tokio::test]
async fn the_revisions_are_read_without_their_secrets_otherwise() {
    let (fake, client) = ada_reading(data::secret_revisions("", "")).await;

    client
        .get_secret_revisions(RESOURCE_ID, false)
        .await
        .unwrap();

    let request = &fake.requests_to("GET", &revisions_path())[0];
    assert_eq!(request.query_value("contain[secret]"), None);
}

#[tokio::test]
async fn a_history_reads_each_of_its_writers_once() {
    let (fake, client) = ada_reading(data::secret_revisions(
        &ADA.encrypt_signed_by(r#"{"password":"by-betty"}"#, &BETTY),
        &ADA.encrypt_signed_by(r#"{"password":"by-ada"}"#, &ADA),
    ))
    .await;
    let revisions = client
        .get_secret_revisions(RESOURCE_ID, true)
        .await
        .unwrap();
    let history = [revisions.clone(), revisions].concat();
    let writers: Vec<String> = history
        .iter()
        .take(2)
        .map(|revision| format!("/users/{}.json", revision.created_by.clone().unwrap()))
        .collect();
    let read_before: Vec<usize> = writers
        .iter()
        .map(|path| fake.requests_to("GET", path).len())
        .collect();

    let decrypted = client.decrypt_secret_revisions(&history).await;

    let signed = decrypted
        .iter()
        .filter(|revision| matches!(revision, Ok(Some(decrypted)) if decrypted.signed_by.is_some()))
        .count();
    let read: Vec<usize> = writers
        .iter()
        .zip(read_before)
        .map(|(path, before)| fake.requests_to("GET", path).len() - before)
        .collect();
    assert_eq!((signed, read), (4, vec![1, 1]));
}

/// The scenario of the work package: several revisions encrypted for the user, each signed by
/// the user who wrote it.
#[tokio::test]
async fn each_revision_is_decrypted_with_the_user_who_signed_it() {
    let (_, client) = ada_reading(data::secret_revisions(
        &ADA.encrypt_signed_by(r#"{"password":"by-betty","description":"now"}"#, &BETTY),
        &ADA.encrypt_signed_by(r#"{"password":"by-ada","description":"before"}"#, &ADA),
    ))
    .await;
    let revisions = client
        .get_secret_revisions(RESOURCE_ID, true)
        .await
        .unwrap();

    let newest = client
        .decrypt_secret_revision(&revisions[0])
        .await
        .unwrap()
        .unwrap();
    let oldest = client
        .decrypt_secret_revision(&revisions[1])
        .await
        .unwrap()
        .unwrap();

    assert_eq!(
        newest
            .secret
            .password
            .as_ref()
            .map(ExposeSecret::expose_secret),
        Some("by-betty")
    );
    assert_eq!(newest.signed_by.as_deref(), Some(BETTY_ID));
    assert_eq!(
        oldest
            .secret
            .password
            .as_ref()
            .map(ExposeSecret::expose_secret),
        Some("by-ada")
    );
    assert_eq!(oldest.signed_by.as_deref(), Some(ADA_ID));
}

#[tokio::test]
async fn an_altered_revision_is_refused() {
    let signed = ADA.encrypt_signed_by(r#"{"password":"by-betty"}"#, &BETTY);
    let (_, client) = ada_reading(data::secret_revisions(&altered(&signed), "")).await;
    let revisions = client
        .get_secret_revisions(RESOURCE_ID, true)
        .await
        .unwrap();

    let error = client
        .decrypt_secret_revision(&revisions[0])
        .await
        .unwrap_err();

    assert!(
        matches!(error, PassboltError::Crypto(CryptoError::Decrypt(_))),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_revision_signed_by_none_of_its_writers_is_decrypted_without_a_signer() {
    let (_, client) = ada_reading(data::secret_revisions(
        &ADA.encrypt_signed_by(r#"{"password":"by-carol"}"#, &CAROL),
        "",
    ))
    .await;
    let revisions = client
        .get_secret_revisions(RESOURCE_ID, true)
        .await
        .unwrap();

    let newest = client
        .decrypt_secret_revision(&revisions[0])
        .await
        .unwrap()
        .unwrap();

    assert_eq!(newest.signed_by, None);
}

#[tokio::test]
async fn a_revision_without_a_copy_for_the_user_gives_nothing() {
    let (_, client) = ada_reading(data::secret_revisions("", "")).await;
    let revisions = client
        .get_secret_revisions(RESOURCE_ID, false)
        .await
        .unwrap();

    assert!(client
        .decrypt_secret_revision(&revisions[0])
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn the_revision_of_a_passkey_is_never_disclosed() {
    let mut revisions = data::secret_revisions(&ADA.encrypt(r#"{"password":"x"}"#), "");
    revisions[0]["resource_type_id"] = data::resource_type_id("v5-passkey").into();
    let (_, client) = ada_reading(revisions).await;
    let revisions = client
        .get_secret_revisions(RESOURCE_ID, true)
        .await
        .unwrap();

    let error = client
        .decrypt_secret_revision(&revisions[0])
        .await
        .unwrap_err();

    assert!(
        matches!(error, PassboltError::InvalidArgument(_)),
        "{error:?}"
    );
}
