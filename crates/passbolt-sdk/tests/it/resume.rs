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

//! A client on the session another component opened (the browser extension), and the cache of
//! what it decrypted, carried over to the next client.

use passbolt_sdk::types::Resource;
use passbolt_sdk::{AuthError, CryptoError, PassboltError, PassboltSdk};
use secrecy::SecretString;
use serde_json::json;

use crate::common::*;

const METADATA_KEYS: &str = "/metadata/keys.json";

async fn resumed(fake: &FakePassbolt) -> Result<Client, PassboltError> {
    PassboltSdk::resume(fake.clone(), &ada_config()).await
}

fn shared_resource() -> Resource {
    data::resource_v5(&data::metadata("GitHub"), &METADATA, "shared_key", "mk1")
}

/// A server with the shared metadata key, and no session keys saved yet.
fn server_with_metadata() -> FakePassbolt {
    let fake = FakePassbolt::new();
    fake.on(
        "GET",
        METADATA_KEYS,
        data::metadata_keys(&[("mk1", &METADATA)]),
    );
    fake.on("GET", "/metadata/session-keys.json", json!([]));
    fake
}

#[tokio::test]
async fn the_session_is_resumed_without_a_login() {
    let fake = FakePassbolt::new();

    let client = resumed(&fake).await.unwrap();

    assert_eq!(client.user_id, ADA_ID);
    assert!(fake.requests_to("POST", "/auth/login.json").is_empty());
    assert!(!client.is_locked());
}

#[tokio::test]
async fn a_resumed_client_decrypts_and_writes_with_the_session() {
    let fake = fake_serving_resource(
        "password-and-description",
        r#"{"password":"s3cr3t","description":""}"#,
        ada_owner_permissions(),
    );
    let client = resumed(&fake).await.unwrap();

    let secret = client
        .decrypt_resource_secret(&client.get_resource(RESOURCE_ID).await.unwrap())
        .await
        .unwrap();

    assert_eq!(secret.password.as_deref(), Some("s3cr3t"));
}

#[tokio::test]
async fn the_session_of_another_user_is_refused() {
    let fake = FakePassbolt::new();
    fake.on("GET", "/users/me.json", data::user("betty"));

    let error = resumed(&fake).await.err().unwrap();

    assert!(
        matches!(error, PassboltError::Auth(AuthError::KeyCrossCheckFailed)),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_session_the_server_no_longer_knows_has_expired() {
    let fake = FakePassbolt::new();
    fake.on_error_saying(
        "GET",
        "/users/me.json",
        403,
        "Authentication is required to continue",
    );

    let error = resumed(&fake).await.err().unwrap();

    assert!(
        matches!(error, PassboltError::Auth(AuthError::SessionExpired)),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_session_is_not_resumed_with_a_passphrase_that_does_not_unlock_the_key() {
    let fake = fake_serving_resource(
        "password-and-description",
        r#"{"password":"s3cr3t","description":""}"#,
        ada_owner_permissions(),
    );
    let mut config = ada_config();
    config.passphrase = SecretString::from("not the passphrase");

    let error = PassboltSdk::resume(fake.clone(), &config)
        .await
        .err()
        .unwrap();

    assert!(
        matches!(
            error,
            PassboltError::Crypto(CryptoError::WrongPassphrase(_))
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_session_resumed_without_passphrase_is_locked_until_unlocked() {
    let fake = fake_serving_resource(
        "password-and-description",
        r#"{"password":"s3cr3t","description":""}"#,
        ada_owner_permissions(),
    );
    let mut config = ada_config();
    config.passphrase = SecretString::from("");
    let client = PassboltSdk::resume(fake.clone(), &config).await.unwrap();
    let resource = client.get_resource(RESOURCE_ID).await.unwrap();

    let locked = client.decrypt_resource_secret(&resource).await.unwrap_err();
    client
        .unlock(SecretString::from(ADA.passphrase))
        .await
        .unwrap();

    assert!(
        matches!(locked, PassboltError::Auth(AuthError::Locked)),
        "{locked:?}"
    );
    assert!(client.decrypt_resource_secret(&resource).await.is_ok());
}

/// The scenario of the service worker: the next client holds what the first decrypted,
/// without asking the server for the metadata keys again.
#[tokio::test]
async fn the_cache_of_a_client_spares_the_next_one_the_metadata_keys() {
    let fake = server_with_metadata();
    let resource = shared_resource();
    let first = login_ada(&fake).await;
    first.decrypt_resource_metadata(&resource).await.unwrap();
    let cache = first.export_session_cache().unwrap();
    let reads = fake.requests_to("GET", METADATA_KEYS).len();

    let next = resumed(&fake).await.unwrap();
    next.import_session_cache(&cache).unwrap();
    let metadata = next
        .decrypt_resource_metadata(&resource)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(metadata.name.as_deref(), Some("GitHub"));
    assert_eq!(fake.requests_to("GET", METADATA_KEYS).len(), reads);
}

#[tokio::test]
async fn a_cache_imported_twice_holds_its_pending_session_keys_once() {
    let fake = server_with_metadata();
    let first = login_ada(&fake).await;
    first
        .decrypt_resource_metadata(&shared_resource())
        .await
        .unwrap();
    let cache = first.export_session_cache().unwrap();
    let next = resumed(&fake).await.unwrap();

    next.import_session_cache(&cache).unwrap();
    next.import_session_cache(&cache).unwrap();

    let held: serde_json::Value =
        serde_json::from_str(&next.export_session_cache().unwrap()).unwrap();
    assert_eq!(held["pending_session_keys"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn the_cache_keeps_the_session_keys_not_saved_yet() {
    let fake = server_with_metadata();
    let first = login_ada(&fake).await;
    first
        .decrypt_resource_metadata(&shared_resource())
        .await
        .unwrap();
    let cache = first.export_session_cache().unwrap();
    let next = resumed(&fake).await.unwrap();
    next.import_session_cache(&cache).unwrap();

    next.save_pending_session_keys().await.unwrap();

    assert_eq!(
        fake.requests_to("POST", "/metadata/session-keys.json")
            .len(),
        1
    );
}

#[tokio::test]
async fn the_cache_of_another_user_is_refused() {
    let fake = server_with_metadata();
    let first = login_ada(&fake).await;
    let cache = first.export_session_cache().unwrap();
    let other = cache.replace(ADA_ID, BETTY_ID);
    let next = resumed(&fake).await.unwrap();

    let error = next.import_session_cache(&other).unwrap_err();

    assert!(
        matches!(error, PassboltError::InvalidArgument(_)),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_locked_client_imports_no_cache() {
    let fake = server_with_metadata();
    let first = login_ada(&fake).await;
    first
        .decrypt_resource_metadata(&shared_resource())
        .await
        .unwrap();
    let cache = first.export_session_cache().unwrap();
    let next = resumed(&fake).await.unwrap();
    next.lock();

    let error = next.import_session_cache(&cache).unwrap_err();

    assert!(
        matches!(error, PassboltError::Auth(AuthError::Locked)),
        "{error:?}"
    );
}
