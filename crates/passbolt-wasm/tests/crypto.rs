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

//! `OpenPGP` outside a session, as the browser extension uses `OpenPGP.js`.

#![cfg(target_arch = "wasm32")]
// One thread in WASM: no future is sent anywhere.
#![allow(clippy::future_not_send)]

use passbolt_wasm::{
    certify_key, decrypt, decrypt_keeping_session_key, decrypt_with_password,
    decrypt_with_session_key, decrypt_with_signatures, encrypt_with_password, generate_key,
    key_certifications, sign_and_encrypt, sign_cleartext, sign_detached, verify_cleartext,
    verify_detached, PrivateKey, PublicKey,
};
use serde_json::{json, Value};
use wasm_bindgen::prelude::*;
use wasm_bindgen_test::wasm_bindgen_test;

const ADA_PRIVATE: &str = include_str!("../../passbolt-sdk/tests/fixtures/keys/ada_private.asc");
const ADA_PUBLIC: &str = include_str!("../../passbolt-sdk/tests/fixtures/keys/ada_public.asc");
const ADA_PASSPHRASE: &str = "ada-passphrase";
const BETTY_PUBLIC: &str = include_str!("../../passbolt-sdk/tests/fixtures/keys/betty_public.asc");
const METADATA_PUBLIC: &str =
    include_str!("../../passbolt-sdk/tests/fixtures/keys/metadata_public.asc");

fn ok<T>(result: Result<T, JsValue>) -> T {
    result.unwrap_or_else(|error| {
        panic!(
            "{}",
            js_sys::Reflect::get(&error, &"message".into())
                .unwrap()
                .as_string()
                .unwrap_or_default()
        )
    })
}

fn code(error: &JsValue) -> String {
    js_sys::Reflect::get(error, &"code".into())
        .unwrap()
        .as_string()
        .unwrap_or_default()
}

fn to_json(value: &JsValue) -> Value {
    let text = js_sys::JSON::stringify(value).unwrap();
    serde_json::from_str(&String::from(text)).unwrap()
}

fn field(value: &JsValue, name: &str) -> JsValue {
    js_sys::Reflect::get(value, &name.into()).unwrap()
}

/// Ada's private key, unlocked.
async fn ada() -> PrivateKey {
    let key = ok(PrivateKey::read(ADA_PRIVATE));
    ok(key.unlock(ADA_PASSPHRASE.into()).await);
    key
}

/// Keys as JavaScript holds them in an array.
fn array(keys: Vec<JsValue>) -> JsValue {
    keys.into_iter().collect::<js_sys::Array>().into()
}

fn public(armored: &str) -> JsValue {
    ok(PublicKey::read(armored)).into()
}

#[wasm_bindgen_test]
async fn a_locked_key_neither_decrypts_nor_unlocks_with_a_wrong_passphrase() {
    let key = ok(PrivateKey::read(ADA_PRIVATE));
    let message =
        ok(sign_and_encrypt("hi", array(vec![public(ADA_PUBLIC)]), JsValue::UNDEFINED).await);

    let locked = decrypt(&message, &key, JsValue::UNDEFINED)
        .await
        .unwrap_err();
    let wrong = key.unlock("not it".into()).await.unwrap_err();

    assert_eq!(code(&locked), "LOCKED");
    assert_eq!(code(&wrong), "WRONG_PASSPHRASE");
    assert!(!key.is_unlocked());
}

#[wasm_bindgen_test]
async fn a_signed_message_is_decrypted_and_its_signer_checked() {
    let ada = ada().await;
    let recipients = array(vec![public(ADA_PUBLIC)]);
    let signers = array(vec![ada_unlocked_js().await]);

    let message = ok(sign_and_encrypt("the secret", recipients.clone(), signers.clone()).await);
    // The keys of an array stay usable once given.
    ok(sign_and_encrypt("again", recipients, signers).await);
    let text = ok(decrypt(&message, &ada, array(vec![public(ADA_PUBLIC)])).await);
    let refused = decrypt(&message, &ada, array(vec![public(BETTY_PUBLIC)]))
        .await
        .unwrap_err();

    assert_eq!(text, b"the secret");
    assert_eq!(code(&refused), "SIGNATURE_INVALID");
}

#[wasm_bindgen_test]
async fn an_empty_list_of_verification_keys_verifies_nothing() {
    let ada = ada().await;
    let recipients = array(vec![public(ADA_PUBLIC)]);
    let message = ok(sign_and_encrypt("the secret", recipients, JsValue::UNDEFINED).await);

    let unverified = ok(decrypt(&message, &ada, JsValue::UNDEFINED).await);
    let refused = decrypt(&message, &ada, array(vec![])).await.unwrap_err();

    assert_eq!(unverified, b"the secret");
    assert_eq!(code(&refused), "SIGNATURE_INVALID");
}

async fn ada_unlocked_js() -> JsValue {
    ada().await.into()
}

#[wasm_bindgen_test]
async fn each_signature_of_a_message_is_told() {
    let ada = ada().await;
    let message = ok(sign_and_encrypt(
        "signed",
        array(vec![public(ADA_PUBLIC)]),
        array(vec![ada_unlocked_js().await]),
    )
    .await);

    let decrypted = ok(decrypt_with_signatures(
        &message,
        &ada,
        array(vec![public(ADA_PUBLIC), public(BETTY_PUBLIC)]),
    )
    .await);

    let signatures = to_json(&field(&decrypted, "signatures"));
    assert_eq!(signatures[0]["valid"], json!(true));
    assert_eq!(signatures[0]["issuerFingerprint"], json!(ada.fingerprint()));
}

#[wasm_bindgen_test]
async fn the_session_key_of_a_message_decrypts_it_again() {
    let ada = ada().await;
    let message = ok(sign_and_encrypt(
        "metadata",
        array(vec![public(ADA_PUBLIC)]),
        JsValue::UNDEFINED,
    )
    .await);

    let decrypted = ok(decrypt_keeping_session_key(&message, &ada).await);
    let session_key = field(&decrypted, "sessionKey").as_string().unwrap();
    let again = ok(decrypt_with_session_key(&message, &session_key).await);

    assert!(session_key.starts_with("9:"), "{session_key}");
    assert_eq!(again, b"metadata");
}

#[wasm_bindgen_test]
async fn a_detached_signature_is_verified_for_its_signer_only() {
    let ada = ada().await;

    let signature = ok(sign_detached(b"{\"stored\":true}", &ada).await);

    ok(verify_detached(
        b"{\"stored\":true}",
        &signature,
        array(vec![public(ADA_PUBLIC)]),
    )
    .await);
    let other = verify_detached(
        b"{\"stored\":true}",
        &signature,
        array(vec![public(BETTY_PUBLIC)]),
    )
    .await
    .unwrap_err();
    let altered = verify_detached(
        b"{\"stored\":false}",
        &signature,
        array(vec![public(ADA_PUBLIC)]),
    )
    .await
    .unwrap_err();
    assert_eq!(code(&other), "SIGNATURE_INVALID");
    assert_eq!(code(&altered), "SIGNATURE_INVALID");
}

#[wasm_bindgen_test]
async fn a_cleartext_signature_gives_its_text_back() {
    let ada = ada().await;

    let signed = ok(sign_cleartext("the account kit", &ada).await);
    let text = ok(verify_cleartext(&signed, array(vec![public(ADA_PUBLIC)])).await);

    assert_eq!(text, "the account kit");
}

#[wasm_bindgen_test]
async fn a_generated_key_complies_and_unlocks_with_its_passphrase() {
    let options = js_sys::Object::new();
    for (name, value) in [
        ("name", JsValue::from_str("Ada")),
        ("email", JsValue::from_str("ada@passbolt.test")),
        ("type", JsValue::from_str("ecc")),
        ("passphrase", JsValue::from_str("new-passphrase")),
        (
            "date",
            js_sys::Date::new(&JsValue::from_f64(1_758_016_800_000.0)).into(),
        ),
    ] {
        js_sys::Reflect::set(&options, &name.into(), &value).unwrap();
    }

    let generated = ok(generate_key(options.into()).await);
    let key = ok(PrivateKey::read(
        &field(&generated, "privateKey").as_string().unwrap(),
    ));
    let info = to_json(&ok(key.info()));
    ok(key.unlock("new-passphrase".into()).await);

    assert_eq!(info["issues"], json!([]));
    assert_eq!(info["locked"], json!(true));
    assert_eq!(info["created"], json!("2025-09-16T10:00:00+00:00"));
    assert_eq!(info["userIds"], json!(["Ada <ada@passbolt.test>"]));
    assert_eq!(
        field(&generated, "fingerprint").as_string(),
        Some(key.fingerprint())
    );
}

#[wasm_bindgen_test]
async fn a_message_encrypted_with_a_password_is_decrypted_with_its_signer() {
    let message =
        ok(
            encrypt_with_password("the backup", "s3cr3t", array(vec![ada_unlocked_js().await]))
                .await,
        );

    let text = ok(decrypt_with_password(&message, "s3cr3t", array(vec![public(ADA_PUBLIC)])).await);

    assert_eq!(text, b"the backup");
}

#[wasm_bindgen_test]
async fn a_certified_key_lists_its_certification() {
    let metadata = ok(PublicKey::read(METADATA_PUBLIC));

    let certified = ok(certify_key(&metadata, array(vec![ada_unlocked_js().await])).await);
    let certifications = to_json(&ok(key_certifications(
        &ok(PublicKey::read(&certified)),
        array(vec![public(ADA_PUBLIC)]),
    )));

    assert_eq!(certifications[0]["valid"], json!(true));
}

#[wasm_bindgen_test]
async fn a_revoked_key_reads_revoked() {
    let ada = ada().await;

    let revoked = ok(ada.revoke().await);

    assert_eq!(
        to_json(&ok(ok(PublicKey::read(&revoked)).info()))["revoked"],
        json!(true)
    );
}

/// The RSA private key operations with the big integer helper the service-worker build appends
/// (`packaging/js/service-worker-bigint.js`): the same messages and signatures as without it.
#[wasm_bindgen_test]
async fn rsa_private_operations_use_the_big_integer_helper_of_the_service_worker_build() {
    js_sys::eval(
        include_str!("../../../packaging/js/service-worker-bigint.js")
            .replace("self.", "globalThis.")
            .as_str(),
    )
    .unwrap();
    let ada = ada().await;
    let message = ok(sign_and_encrypt(
        "with the helper",
        array(vec![public(ADA_PUBLIC)]),
        array(vec![ada_unlocked_js().await]),
    )
    .await);
    let signature = ok(sign_detached(b"stored", &ada).await);

    let text = ok(decrypt(&message, &ada, array(vec![public(ADA_PUBLIC)])).await);
    ok(verify_detached(b"stored", &signature, array(vec![public(ADA_PUBLIC)])).await);

    js_sys::Reflect::delete_property(&js_sys::global(), &"passboltModPow".into()).unwrap();
    assert_eq!(text, b"with the helper");
}

/// The engine sessions use, on the OpenPGP.js the SDK bundles.
#[wasm_bindgen_test]
async fn the_openpgp_js_engine_signs_verifies_and_changes_a_passphrase() {
    use passbolt_sdk::crypto::{self, OpenPgp, Signer};

    let openpgp = OpenPgp::default();
    assert_eq!(openpgp.name(), "openpgpjs");
    let key = openpgp.parse_private_key(ADA_PRIVATE).unwrap();
    let public = openpgp.parse_public_key(ADA_PUBLIC).unwrap();
    let signer = || Signer {
        key: &key,
        passphrase: ADA_PASSPHRASE,
    };

    let encrypted = crypto::sign_and_encrypt("secret", &[signer()], &[&public])
        .await
        .unwrap();
    let (plaintext, checks) =
        crypto::decrypt_with_signatures(&encrypted, &key, ADA_PASSPHRASE, &[&public])
            .await
            .unwrap();
    assert_eq!(plaintext, b"secret");
    assert_eq!(checks.len(), 1);
    assert!(checks[0].valid && checks[0].created.is_some());
    assert_eq!(
        checks[0].issuer_fingerprint.as_deref(),
        Some(key.fingerprint.as_str())
    );

    let cleartext = crypto::sign_cleartext("line one\nline two", &signer())
        .await
        .unwrap();
    let text = crypto::verify_cleartext(&cleartext, &[&public]).await;
    assert_eq!(text.unwrap(), "line one\nline two");

    let signature = crypto::sign_detached(b"data", &signer()).await.unwrap();
    let verified = crypto::verify_detached(b"data", &signature, &[&public]).await;
    let altered = crypto::verify_detached(b"other", &signature, &[&public]).await;
    assert!(verified.is_ok());
    assert!(matches!(altered, Err(passbolt_sdk::CryptoError::Verify(_))));

    let armored = openpgp
        .change_passphrase(ADA_PRIVATE, ADA_PASSPHRASE, "a new passphrase")
        .await
        .unwrap();
    let changed = openpgp.parse_private_key(&armored).unwrap();
    let new = crypto::check_passphrase(&changed, "a new passphrase").await;
    let old = crypto::check_passphrase(&changed, ADA_PASSPHRASE).await;
    assert!(new.is_ok());
    assert!(matches!(
        old,
        Err(passbolt_sdk::CryptoError::WrongPassphrase(_))
    ));
    assert_eq!(
        openpgp.key_info(ADA_PUBLIC).unwrap().fingerprint,
        key.fingerprint
    );
}
