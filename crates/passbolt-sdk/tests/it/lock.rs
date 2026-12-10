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

//! The life of a session: before login (`PassboltServer`), locked and unlocked.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use passbolt_sdk::types::Resource;
use passbolt_sdk::{
    AuthError, CryptoError, OpenPgp, PassboltError, PassboltServer, PassphraseFuture,
    PassphraseProvider, ResourceQuery,
};
use secrecy::{ExposeSecret, SecretString};
use serde_json::json;

use crate::common::*;

const SLUG: &str = "password-and-description";

fn secret_resource() -> Resource {
    data::resource(SLUG, r#"{"password":"s3cr3t","description":"prod"}"#)
}

fn ada_passphrase() -> SecretString {
    SecretString::from(ADA.passphrase.to_string())
}

async fn read_password(client: &Client) -> Result<Option<String>, PassboltError> {
    Ok(client
        .decrypt_resource_secret(&secret_resource())
        .await?
        .password)
}

const fn is_locked_error(error: &PassboltError) -> bool {
    matches!(error, PassboltError::Auth(AuthError::Locked))
}

/// The scenario of the work package: one login for the whole of it.
#[tokio::test]
async fn a_locked_client_reads_no_secret_until_it_is_unlocked_without_a_new_login() {
    let fake = FakePassbolt::new();
    fake.on(
        "GET",
        "/resources.json",
        json!([data::resource_v4(SLUG, "{}")]),
    );
    let client = login_ada(&fake).await;
    let logins = fake.requests_to("POST", "/auth/login.json").len();
    assert_eq!(
        read_password(&client).await.unwrap().as_deref(),
        Some("s3cr3t")
    );

    client.lock();

    assert!(client.is_locked());
    let error = read_password(&client).await.unwrap_err();
    assert!(is_locked_error(&error), "{error:?}");
    let resources = client
        .get_resources(ResourceQuery::default())
        .await
        .unwrap();
    assert_eq!(
        resources.len(),
        1,
        "what needs no decryption goes on working"
    );

    client.unlock(ada_passphrase()).await.unwrap();

    assert!(!client.is_locked());
    assert_eq!(
        read_password(&client).await.unwrap().as_deref(),
        Some("s3cr3t")
    );
    assert_eq!(fake.requests_to("POST", "/auth/login.json").len(), logins);
}

#[tokio::test]
async fn unlocking_asks_nothing_of_the_server() {
    let fake = FakePassbolt::new();
    let client = login_ada(&fake).await;
    client.lock();
    let requests = fake.request_count();

    client.unlock(ada_passphrase()).await.unwrap();

    assert_eq!(fake.request_count(), requests);
}

#[tokio::test]
async fn a_wrong_passphrase_leaves_the_client_locked() {
    let client = login_ada(&FakePassbolt::new()).await;
    client.lock();

    let error = client
        .unlock(SecretString::from("not the passphrase".to_string()))
        .await
        .unwrap_err();

    assert!(
        matches!(
            error,
            PassboltError::Crypto(CryptoError::WrongPassphrase(_))
        ),
        "{error:?}"
    );
    assert!(client.is_locked());
    assert!(is_locked_error(&read_password(&client).await.unwrap_err()));
}

#[tokio::test]
async fn locking_forgets_the_shared_metadata_keys() {
    let client = login_ada(&FakePassbolt::new()).await;
    client.lock();

    let error = client.metadata_keys().await.err().unwrap();

    assert!(is_locked_error(&error), "{error:?}");
}

#[tokio::test]
async fn a_locked_client_signs_nothing() {
    let fake = FakePassbolt::new();
    fake.with_directory();
    let client = login_ada(&fake).await;
    client.lock();

    let error = client
        .encrypt_secret_for_users("{}", &[ADA_ID.to_string()])
        .await
        .unwrap_err();

    assert!(is_locked_error(&error), "{error:?}");
}

#[tokio::test]
#[allow(deprecated)]
async fn once_locked_no_copy_of_the_passphrase_is_given_out() {
    let client = login_ada(&FakePassbolt::new()).await;
    assert_eq!(client.passphrase_arc().expose_secret(), ADA.passphrase);

    client.lock();

    assert_eq!(client.passphrase_arc().expose_secret(), "");
}

/// Gives `passphrase`, and counts how many times it was asked.
struct Asking {
    passphrase: &'static str,
    asked: Arc<AtomicU32>,
}

impl PassphraseProvider for Asking {
    fn passphrase(&self) -> PassphraseFuture<'_> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let passphrase = SecretString::from(self.passphrase.to_string());
        Box::pin(async move { Ok(passphrase) })
    }
}

fn asking(passphrase: &'static str) -> (Arc<Asking>, Arc<AtomicU32>) {
    let asked = Arc::new(AtomicU32::new(0));
    let provider = Arc::new(Asking {
        passphrase,
        asked: Arc::clone(&asked),
    });
    (provider, asked)
}

#[tokio::test]
async fn a_locked_client_asks_the_passphrase_provider_once_and_is_unlocked() {
    let client = login_ada(&FakePassbolt::new()).await;
    let (provider, asked) = asking(ADA.passphrase);
    client.set_passphrase_provider(Some(provider));
    client.lock();

    assert_eq!(
        read_password(&client).await.unwrap().as_deref(),
        Some("s3cr3t")
    );
    assert_eq!(
        read_password(&client).await.unwrap().as_deref(),
        Some("s3cr3t")
    );

    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert!(!client.is_locked());
}

#[tokio::test]
async fn an_unlocked_client_does_not_ask_the_passphrase_provider() {
    let client = login_ada(&FakePassbolt::new()).await;
    let (provider, asked) = asking(ADA.passphrase);
    client.set_passphrase_provider(Some(provider));

    read_password(&client).await.unwrap();

    assert_eq!(asked.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_wrong_passphrase_from_the_provider_leaves_the_client_locked() {
    let client = login_ada(&FakePassbolt::new()).await;
    let (provider, _) = asking("not the passphrase");
    client.set_passphrase_provider(Some(provider));
    client.lock();

    let error = read_password(&client).await.unwrap_err();

    assert!(
        matches!(
            error,
            PassboltError::Crypto(CryptoError::WrongPassphrase(_))
        ),
        "{error:?}"
    );
    assert!(client.is_locked());
}

// ── Before login ────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_server_gives_its_public_settings_before_login() {
    let fake = FakePassbolt::new();
    fake.on(
        "GET",
        "/settings.json",
        json!({"app": {"version": {"number": "5.8.0"}}}),
    );
    let server = PassboltServer::new(fake.clone(), BASE_URL).unwrap();

    let settings = server.public_settings().await.unwrap();

    assert_eq!(settings["app"]["version"]["number"], "5.8.0");
}

#[tokio::test]
async fn a_server_gives_its_key_and_proves_it_holds_it_before_login() {
    let fake = FakePassbolt::new();
    let server = PassboltServer::new(fake.clone(), BASE_URL).unwrap();
    let openpgp = OpenPgp::default();
    let ada_key = openpgp.parse_private_key(ADA.private).unwrap();

    let (fingerprint, armored) = server.server_key(&openpgp).await.unwrap();
    server.verify(&ada_key, &armored).await.unwrap();

    assert_eq!(
        fingerprint,
        openpgp.public_key_fingerprint(SERVER.public).unwrap()
    );
    assert_eq!(fake.requests_to("POST", "/auth/verify.json").len(), 1);
    assert!(fake.requests_to("POST", "/auth/login.json").is_empty());
}

#[tokio::test]
async fn a_server_that_does_not_hold_the_pinned_key_is_refused() {
    let server = PassboltServer::new(FakePassbolt::new(), BASE_URL).unwrap();
    let ada_key = OpenPgp::default().parse_private_key(ADA.private).unwrap();

    let error = server.verify(&ada_key, BETTY.public).await.unwrap_err();

    assert!(
        matches!(
            error,
            PassboltError::Auth(AuthError::ServerIdentityMismatch(_))
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_server_logs_in_through_its_transport() {
    let fake = FakePassbolt::new();
    let server = PassboltServer::new(fake.clone(), BASE_URL).unwrap();
    server.public_settings().await.ok();

    let client = server.login(&ada_config(), None, 3).await.unwrap();

    assert_eq!(client.user_id, ADA_ID);
    assert_eq!(
        read_password(&client).await.unwrap().as_deref(),
        Some("s3cr3t")
    );
}

#[test]
fn a_server_without_https_is_refused() {
    assert!(PassboltServer::new(FakePassbolt::new(), "http://passbolt.example.com").is_err());
}

#[tokio::test]
async fn a_passphrase_is_verified_against_the_key_without_unlocking() {
    let fake = FakePassbolt::new();
    let client = login_ada(&fake).await;
    client.lock();
    let requests = fake.request_count();

    client.verify_passphrase(&ada_passphrase()).await.unwrap();
    let wrong = client
        .verify_passphrase(&SecretString::from("wrong".to_string()))
        .await;

    assert!(
        matches!(
            wrong,
            Err(PassboltError::Crypto(CryptoError::WrongPassphrase(_)))
        ),
        "{wrong:?}"
    );
    assert!(client.is_locked());
    assert_eq!(fake.request_count(), requests);
}
