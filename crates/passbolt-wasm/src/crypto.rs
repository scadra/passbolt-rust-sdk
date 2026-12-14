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

//! `OpenPGP` outside a session, as the browser extension uses `OpenPGP.js`: keys read once and
//! unlocked once (`PrivateKey`, `PublicKey`), messages, signatures, session keys, passwords,
//! key generation, revocation and certification. On rPGP.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use passbolt_sdk::crypto::{self, KeyAlgorithm, KeyGeneration, OpenPgp, SessionKey, Signer};
use passbolt_sdk::error::AuthError;
use secrecy::{ExposeSecret, SecretString};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::{invalid_argument, option, to_js_error};

fn engine() -> OpenPgp {
    OpenPgp::rpgp()
}

struct PrivateInner {
    key: crypto::PrivateKey,
    armored: Zeroizing<String>,
    passphrase: RefCell<Option<SecretString>>,
}

struct PublicInner {
    key: crypto::PublicKey,
    armored: String,
}

thread_local! {
    /// The keys JavaScript holds, by handle: the functions taking several keys find them here,
    /// as an array of exported objects given to Rust would be taken from JavaScript.
    static PRIVATE_KEYS: RefCell<HashMap<u32, Rc<PrivateInner>>> = RefCell::new(HashMap::new());
    static PUBLIC_KEYS: RefCell<HashMap<u32, Rc<PublicInner>>> = RefCell::new(HashMap::new());
    static NEXT_HANDLE: Cell<u32> = const { Cell::new(1) };
}

fn next_handle() -> u32 {
    NEXT_HANDLE.with(|next| {
        let handle = next.get();
        next.set(handle.wrapping_add(1).max(1));
        handle
    })
}

/// A private key, read once; once unlocked, it decrypts and signs without its passphrase.
#[wasm_bindgen]
pub struct PrivateKey {
    handle: u32,
    inner: Rc<PrivateInner>,
}

/// A public key, read once.
#[wasm_bindgen]
pub struct PublicKey {
    handle: u32,
    inner: Rc<PublicInner>,
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        PRIVATE_KEYS.with(|keys| keys.borrow_mut().remove(&self.handle));
    }
}

impl Drop for PublicKey {
    fn drop(&mut self) {
        PUBLIC_KEYS.with(|keys| keys.borrow_mut().remove(&self.handle));
    }
}

/// A private key and its passphrase, taken for an operation.
struct Unlocked {
    inner: Rc<PrivateInner>,
    passphrase: SecretString,
}

impl Unlocked {
    fn of(inner: Rc<PrivateInner>) -> Result<Self, JsValue> {
        let passphrase = inner
            .passphrase
            .borrow()
            .clone()
            .ok_or_else(|| to_js_error(AuthError::Locked))?;
        Ok(Self { inner, passphrase })
    }

    fn signer(&self) -> Signer<'_> {
        Signer {
            key: &self.inner.key,
            passphrase: self.passphrase.expose_secret(),
        }
    }

    fn armored(&self) -> (&str, &str) {
        (self.inner.armored.as_str(), self.passphrase.expose_secret())
    }
}

fn handle_of(value: &JsValue) -> Option<u32> {
    js_sys::Reflect::get(value, &JsValue::from_str("handle"))
        .ok()?
        .as_f64()
        .filter(|handle| handle.fract() == 0.0 && (1.0..=f64::from(u32::MAX)).contains(handle))
        // An integer of the range of `u32`, as `handle` gives it: no truncation.
        .map(|handle| {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let handle = handle as u32;
            handle
        })
}

fn array_of(keys: JsValue, what: &str) -> Result<Vec<JsValue>, JsValue> {
    if keys.is_undefined() || keys.is_null() {
        return Ok(Vec::new());
    }
    let keys: js_sys::Array = keys
        .dyn_into()
        .map_err(|_| invalid_argument(format!("{what} are not an array")))?;
    Ok(keys.iter().collect())
}

/// The private keys of `keys`, an array of `PrivateKey`, each unlocked.
fn unlocked_keys(keys: JsValue) -> Result<Vec<Unlocked>, JsValue> {
    array_of(keys, "the signing keys")?
        .iter()
        .map(|key| {
            let inner = handle_of(key)
                .and_then(|handle| PRIVATE_KEYS.with(|keys| keys.borrow().get(&handle).cloned()))
                .ok_or_else(|| invalid_argument("a signing key is not a PrivateKey".into()))?;
            Unlocked::of(inner)
        })
        .collect()
}

/// The public keys of `keys`, an array of `PublicKey`.
fn public_keys_of(keys: JsValue) -> Result<Vec<Rc<PublicInner>>, JsValue> {
    array_of(keys, "the keys")?
        .iter()
        .map(|key| {
            handle_of(key)
                .and_then(|handle| PUBLIC_KEYS.with(|keys| keys.borrow().get(&handle).cloned()))
                .ok_or_else(|| invalid_argument("a key is not a PublicKey".into()))
        })
        .collect()
}

/// The refusal of a message to verify against no key at all: a caller that passes a list of
/// keys asks for a verification, and an empty one must not read as "do not verify".
fn no_verification_key() -> JsValue {
    to_js_error(passbolt_sdk::CryptoError::Verify(
        "no valid signature of the expected keys".into(),
    ))
}

fn keys_of(keys: &[Rc<PublicInner>]) -> Vec<&crypto::PublicKey> {
    keys.iter().map(|key| &key.key).collect()
}

fn armors_of(keys: &[Rc<PublicInner>]) -> Vec<&str> {
    keys.iter().map(|key| key.armored.as_str()).collect()
}

#[wasm_bindgen]
impl PrivateKey {
    /// Read an armored private key; locked until `unlock`, unless it has no passphrase.
    #[wasm_bindgen]
    pub fn read(armored: &str) -> Result<Self, JsValue> {
        let key = engine().parse_private_key(armored).map_err(to_js_error)?;
        let unprotected = engine().key_info(armored).is_ok_and(|info| !info.locked);
        let inner = Rc::new(PrivateInner {
            key,
            armored: Zeroizing::new(armored.to_owned()),
            passphrase: RefCell::new(unprotected.then(|| SecretString::from(String::new()))),
        });
        let handle = next_handle();
        PRIVATE_KEYS.with(|keys| keys.borrow_mut().insert(handle, Rc::clone(&inner)));
        Ok(Self { handle, inner })
    }

    /// What identifies the key to the functions taking several keys.
    #[wasm_bindgen(getter)]
    #[must_use]
    #[allow(clippy::missing_const_for_fn)] // wasm_bindgen exports no const fn
    pub fn handle(&self) -> u32 {
        self.handle
    }

    /// Unlock the key with `passphrase`; rejects with `WRONG_PASSPHRASE`.
    #[wasm_bindgen]
    pub async fn unlock(&self, passphrase: String) -> Result<(), JsValue> {
        crypto::check_passphrase(&self.inner.key, &passphrase)
            .await
            .map_err(to_js_error)?;
        *self.inner.passphrase.borrow_mut() = Some(SecretString::from(passphrase));
        Ok(())
    }

    /// Forget the passphrase.
    #[wasm_bindgen]
    pub fn lock(&self) {
        *self.inner.passphrase.borrow_mut() = None;
    }

    #[wasm_bindgen(getter, js_name = "isUnlocked")]
    #[must_use]
    pub fn is_unlocked(&self) -> bool {
        self.inner.passphrase.borrow().is_some()
    }

    /// In upper-case hexadecimal.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn fingerprint(&self) -> String {
        self.inner.key.fingerprint.clone()
    }

    /// The armored key, as it was read (locked with its passphrase).
    #[wasm_bindgen]
    #[must_use]
    pub fn armor(&self) -> String {
        self.inner.armored.to_string()
    }

    /// Its armored public key.
    #[wasm_bindgen(js_name = "publicKey")]
    pub fn public_key(&self) -> Result<String, JsValue> {
        crypto::public_key_of(&self.inner.armored).map_err(to_js_error)
    }

    #[wasm_bindgen(unchecked_return_type = "KeyInfo")]
    pub fn info(&self) -> Result<JsValue, JsValue> {
        key_info(&self.inner.armored)
    }

    /// The armored key locked with `newPassphrase`: the same key, of the same fingerprint.
    #[wasm_bindgen(js_name = "changePassphrase")]
    pub async fn change_passphrase(&self, new_passphrase: String) -> Result<String, JsValue> {
        let unlocked = Unlocked::of(Rc::clone(&self.inner))?;
        engine()
            .change_passphrase(
                &self.inner.armored,
                unlocked.passphrase.expose_secret(),
                &new_passphrase,
            )
            .await
            .map_err(to_js_error)
    }

    /// Its armored public key, revoked by it.
    #[wasm_bindgen]
    pub async fn revoke(&self) -> Result<String, JsValue> {
        let unlocked = Unlocked::of(Rc::clone(&self.inner))?;
        crypto::revoke_key(&self.inner.armored, unlocked.passphrase.expose_secret())
            .await
            .map_err(to_js_error)
    }
}

#[wasm_bindgen]
impl PublicKey {
    /// Read an armored public key.
    #[wasm_bindgen]
    pub fn read(armored: &str) -> Result<Self, JsValue> {
        let inner = Rc::new(PublicInner {
            key: engine().parse_public_key(armored).map_err(to_js_error)?,
            armored: armored.to_owned(),
        });
        let handle = next_handle();
        PUBLIC_KEYS.with(|keys| keys.borrow_mut().insert(handle, Rc::clone(&inner)));
        Ok(Self { handle, inner })
    }

    /// What identifies the key to the functions taking several keys.
    #[wasm_bindgen(getter)]
    #[must_use]
    #[allow(clippy::missing_const_for_fn)] // wasm_bindgen exports no const fn
    pub fn handle(&self) -> u32 {
        self.handle
    }

    /// In upper-case hexadecimal.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn fingerprint(&self) -> String {
        self.inner.key.fingerprint.clone()
    }

    #[wasm_bindgen]
    #[must_use]
    pub fn armor(&self) -> String {
        self.inner.armored.clone()
    }

    #[wasm_bindgen(unchecked_return_type = "KeyInfo")]
    pub fn info(&self) -> Result<JsValue, JsValue> {
        key_info(&self.inner.armored)
    }
}

fn key_info(armored: &str) -> Result<JsValue, JsValue> {
    let info = engine().key_info(armored).map_err(to_js_error)?;
    let issues: Vec<String> = info
        .passbolt_issues(false)
        .iter()
        .map(|issue| format!("{issue:?}"))
        .collect();
    crate::to_js_value(&serde_json::json!({
        "fingerprint": info.fingerprint,
        "keyId": info.key_id,
        "algorithm": info.algorithm,
        "bits": info.bits,
        "curve": info.curve,
        "created": info.created.to_rfc3339(),
        "expires": info.expires.map(|date| date.to_rfc3339()),
        "userIds": info.user_ids,
        "revoked": info.revoked,
        "canEncrypt": info.can_encrypt,
        "private": info.private,
        "locked": info.locked,
        "issues": issues,
    }))
}

/// `text` signed by every unlocked `signingKeys`, then encrypted for `recipients`, as a UTF-8
/// text message, as the browser extension writes secrets and metadata.
#[wasm_bindgen(js_name = "signAndEncrypt")]
pub async fn sign_and_encrypt(
    text: &str,
    #[wasm_bindgen(unchecked_param_type = "PublicKey[]")] recipients: JsValue,
    #[wasm_bindgen(
        js_name = "signingKeys",
        unchecked_param_type = "PrivateKey[] | undefined"
    )]
    signing_keys: JsValue,
) -> Result<String, JsValue> {
    let recipients = public_keys_of(recipients)?;
    let signing_keys = unlocked_keys(signing_keys)?;
    let signers: Vec<Signer<'_>> = signing_keys.iter().map(Unlocked::signer).collect();
    crypto::sign_and_encrypt(text, &signers, &keys_of(&recipients))
        .await
        .map_err(to_js_error)
}

/// Decrypt with the unlocked `key`; with `verificationKeys`, rejects with `SIGNATURE_INVALID`
/// unless a valid signature of one of them covers the message.
#[wasm_bindgen]
pub async fn decrypt(
    #[wasm_bindgen(js_name = "armoredMessage")] armored_message: &str,
    key: &PrivateKey,
    #[wasm_bindgen(
        js_name = "verificationKeys",
        unchecked_param_type = "PublicKey[] | undefined"
    )]
    verification_keys: JsValue,
) -> Result<Vec<u8>, JsValue> {
    let unverified = verification_keys.is_null() || verification_keys.is_undefined();
    let verification_keys = public_keys_of(verification_keys)?;
    let unlocked = Unlocked::of(Rc::clone(&key.inner))?;
    let passphrase = unlocked.passphrase.expose_secret();
    if unverified {
        return crypto::decrypt_message(armored_message, &unlocked.inner.key, passphrase)
            .await
            .map_err(to_js_error);
    }
    crypto::decrypt_and_verify(
        armored_message,
        &unlocked.inner.key,
        passphrase,
        &keys_of(&verification_keys),
    )
    .await
    .map_err(to_js_error)
}

/// Decrypt with the unlocked `key`, and check each signature against `verificationKeys`,
/// without refusing a message none of them signed: `{ data, signatures }`.
#[wasm_bindgen(
    js_name = "decryptWithSignatures",
    unchecked_return_type = "DecryptedWithSignatures"
)]
pub async fn decrypt_with_signatures(
    #[wasm_bindgen(js_name = "armoredMessage")] armored_message: &str,
    key: &PrivateKey,
    #[wasm_bindgen(js_name = "verificationKeys", unchecked_param_type = "PublicKey[]")]
    verification_keys: JsValue,
) -> Result<JsValue, JsValue> {
    let verification_keys = public_keys_of(verification_keys)?;
    let unlocked = Unlocked::of(Rc::clone(&key.inner))?;
    let (data, checks) = crypto::decrypt_with_signatures(
        armored_message,
        &unlocked.inner.key,
        unlocked.passphrase.expose_secret(),
        &keys_of(&verification_keys),
    )
    .await
    .map_err(to_js_error)?;
    let signatures: Vec<serde_json::Value> = checks
        .iter()
        .map(|check| {
            serde_json::json!({
                "issuerFingerprint": check.issuer_fingerprint,
                "created": check.created.map(|date| date.to_rfc3339()),
                "valid": check.valid,
            })
        })
        .collect();
    with_data(&data, "signatures", &crate::to_js_value(&signatures)?)
}

fn with_data(data: &[u8], name: &str, value: &JsValue) -> Result<JsValue, JsValue> {
    let answer = js_sys::Object::new();
    let set = |key: &str, value: &JsValue| {
        js_sys::Reflect::set(&answer, &JsValue::from_str(key), value).map(|_| ())
    };
    set("data", &js_sys::Uint8Array::from(data))?;
    set(name, value)?;
    Ok(answer.into())
}

/// Decrypt with the unlocked `key`, keeping the session key of the message:
/// `{ data, sessionKey }`, the session key as Passbolt stores it (`9:HEX`).
#[wasm_bindgen(
    js_name = "decryptKeepingSessionKey",
    unchecked_return_type = "DecryptedWithSessionKey"
)]
pub async fn decrypt_keeping_session_key(
    #[wasm_bindgen(js_name = "armoredMessage")] armored_message: &str,
    key: &PrivateKey,
) -> Result<JsValue, JsValue> {
    let unlocked = Unlocked::of(Rc::clone(&key.inner))?;
    let (data, session_key) = crypto::decrypt_message_keeping_session_key(
        armored_message,
        &unlocked.inner.key,
        unlocked.passphrase.expose_secret(),
    )
    .await
    .map_err(to_js_error)?;
    with_data(
        &data,
        "sessionKey",
        &JsValue::from_str(&session_key.to_passbolt_string()),
    )
}

/// Decrypt with the session key of the message, as Passbolt stores it (`9:HEX`).
#[wasm_bindgen(js_name = "decryptWithSessionKey")]
pub async fn decrypt_with_session_key(
    #[wasm_bindgen(js_name = "armoredMessage")] armored_message: &str,
    #[wasm_bindgen(js_name = "sessionKey")] session_key: &str,
) -> Result<Vec<u8>, JsValue> {
    let session_key = SessionKey::parse(session_key).map_err(to_js_error)?;
    engine()
        .decrypt_with_session_key(armored_message, &session_key)
        .await
        .map_err(to_js_error)
}

/// An armored signature of `data` by the unlocked `key`, apart from it.
#[wasm_bindgen(js_name = "signDetached")]
pub async fn sign_detached(data: &[u8], key: &PrivateKey) -> Result<String, JsValue> {
    let unlocked = Unlocked::of(Rc::clone(&key.inner))?;
    crypto::sign_detached(data, &unlocked.signer())
        .await
        .map_err(to_js_error)
}

/// Whether the armored `signature` is a valid signature of `data` by one of `keys`: rejects with
/// `SIGNATURE_INVALID` otherwise.
#[wasm_bindgen(js_name = "verifyDetached")]
pub async fn verify_detached(
    data: &[u8],
    signature: &str,
    #[wasm_bindgen(unchecked_param_type = "PublicKey[]")] keys: JsValue,
) -> Result<(), JsValue> {
    let keys = public_keys_of(keys)?;
    crypto::verify_detached(data, signature, &keys_of(&keys))
        .await
        .map_err(to_js_error)
}

/// `text`, signed in the clear by the unlocked `key`.
#[wasm_bindgen(js_name = "signCleartext")]
pub async fn sign_cleartext(text: &str, key: &PrivateKey) -> Result<String, JsValue> {
    let unlocked = Unlocked::of(Rc::clone(&key.inner))?;
    crypto::sign_cleartext(text, &unlocked.signer())
        .await
        .map_err(to_js_error)
}

/// The text of a message signed in the clear, once a valid signature of one of `keys` covers
/// it: rejects with `SIGNATURE_INVALID` otherwise.
#[wasm_bindgen(js_name = "verifyCleartext")]
pub async fn verify_cleartext(
    #[wasm_bindgen(js_name = "armoredMessage")] armored_message: &str,
    #[wasm_bindgen(unchecked_param_type = "PublicKey[]")] keys: JsValue,
) -> Result<String, JsValue> {
    let keys = public_keys_of(keys)?;
    crypto::verify_cleartext(armored_message, &keys_of(&keys))
        .await
        .map_err(to_js_error)
}

/// Generate a key as the browser extension does: `{ name, email, type: "rsa" | "ecc",
/// rsaBits?, passphrase?, date? }`; `{ privateKey, publicKey, fingerprint }`.
#[wasm_bindgen(js_name = "generateKey", unchecked_return_type = "GeneratedKey")]
pub async fn generate_key(
    #[wasm_bindgen(unchecked_param_type = "KeyGenerationOptions")] options: JsValue,
) -> Result<JsValue, JsValue> {
    let text = |name: &str| option(&options, name).and_then(|value| value.as_string());
    let algorithm = match text("type").as_deref() {
        Some("rsa") => {
            let bits = option(&options, "rsaBits").and_then(|value| value.as_f64());
            let bits = match bits {
                None | Some(3072.0) => 3072,
                Some(4096.0) => 4096,
                Some(bits) => {
                    return Err(invalid_argument(format!(
                        "RSA keys of {bits} bits are not generated: 3072 or 4096"
                    )))
                }
            };
            KeyAlgorithm::Rsa { bits }
        }
        Some("ecc") | None => KeyAlgorithm::Curve25519,
        Some(other) => {
            return Err(invalid_argument(format!(
                "unknown key type {other}: rsa or ecc"
            )))
        }
    };
    let mut generation = KeyGeneration::new(
        text("name").unwrap_or_default(),
        text("email").unwrap_or_default(),
        algorithm,
    );
    if let Some(passphrase) = text("passphrase") {
        generation = generation.with_passphrase(&passphrase);
    }
    if let Some(date) = option(&options, "date") {
        let millis = js_sys::Date::from(date).get_time();
        if !millis.is_finite() {
            return Err(invalid_argument("invalid date".into()));
        }
        #[allow(clippy::cast_possible_truncation)]
        let created = chrono::DateTime::from_timestamp_millis(millis as i64)
            .ok_or_else(|| invalid_argument("invalid date".into()))?;
        generation = generation.created_at(created);
    }
    let key = crypto::generate_key(generation)
        .await
        .map_err(to_js_error)?;
    crate::to_js_value(&serde_json::json!({
        "privateKey": key.private_key.as_str(),
        "publicKey": key.public_key,
        "fingerprint": key.fingerprint,
    }))
}

/// The armored `publicKey` with every user id certified by each unlocked `signingKeys`, as
/// `OpenPGP.js` `signAllUsers` certifies them.
#[wasm_bindgen(js_name = "certifyKey")]
pub async fn certify_key(
    #[wasm_bindgen(js_name = "publicKey")] public_key: &PublicKey,
    #[wasm_bindgen(js_name = "signingKeys", unchecked_param_type = "PrivateKey[]")]
    signing_keys: JsValue,
) -> Result<String, JsValue> {
    let signing_keys = unlocked_keys(signing_keys)?;
    let signers: Vec<(&str, &str)> = signing_keys.iter().map(Unlocked::armored).collect();
    crypto::certify_key(&public_key.inner.armored, &signers)
        .await
        .map_err(to_js_error)
}

/// The certifications of the user ids of `publicKey` by other keys, each checked against
/// `keys`: `[{ userId, issuerFingerprint, created, valid }]`.
#[wasm_bindgen(
    js_name = "keyCertifications",
    unchecked_return_type = "KeyCertification[]"
)]
pub fn key_certifications(
    #[wasm_bindgen(js_name = "publicKey")] public_key: &PublicKey,
    #[wasm_bindgen(unchecked_param_type = "PublicKey[]")] keys: JsValue,
) -> Result<JsValue, JsValue> {
    let keys = public_keys_of(keys)?;
    let certifications = crypto::key_certifications(&public_key.inner.armored, &armors_of(&keys))
        .map_err(to_js_error)?;
    let certifications: Vec<serde_json::Value> = certifications
        .iter()
        .map(|certification| {
            serde_json::json!({
                "userId": certification.user_id,
                "issuerFingerprint": certification.issuer_fingerprint,
                "created": certification.created.map(|date| date.to_rfc3339()),
                "valid": certification.valid,
            })
        })
        .collect();
    crate::to_js_value(&certifications)
}

/// `text` encrypted with `password`, signed by each unlocked `signingKeys`, as `OpenPGP.js`
/// encrypts with `passwords`.
#[wasm_bindgen(js_name = "encryptWithPassword")]
pub async fn encrypt_with_password(
    text: &str,
    password: &str,
    #[wasm_bindgen(
        js_name = "signingKeys",
        unchecked_param_type = "PrivateKey[] | undefined"
    )]
    signing_keys: JsValue,
) -> Result<String, JsValue> {
    let signing_keys = unlocked_keys(signing_keys)?;
    let signers: Vec<(&str, &str)> = signing_keys.iter().map(Unlocked::armored).collect();
    crypto::encrypt_with_password(text, password, &signers)
        .await
        .map_err(to_js_error)
}

/// Decrypt with `password`; with `verificationKeys`, rejects with `SIGNATURE_INVALID` unless
/// a valid signature of one of them covers the message: an empty list verifies nothing.
#[wasm_bindgen(js_name = "decryptWithPassword")]
pub async fn decrypt_with_password(
    #[wasm_bindgen(js_name = "armoredMessage")] armored_message: &str,
    password: &str,
    #[wasm_bindgen(
        js_name = "verificationKeys",
        unchecked_param_type = "PublicKey[] | undefined"
    )]
    verification_keys: JsValue,
) -> Result<Vec<u8>, JsValue> {
    let unverified = verification_keys.is_null() || verification_keys.is_undefined();
    let verification_keys = public_keys_of(verification_keys)?;
    if !unverified && verification_keys.is_empty() {
        return Err(no_verification_key());
    }
    crypto::decrypt_with_password(armored_message, password, &armors_of(&verification_keys))
        .await
        .map_err(to_js_error)
}
