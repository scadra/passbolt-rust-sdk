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
// @since         0.1.0

//! `OpenPGP` operations, run by the engine a key was read with: by default gopenpgp when it is
//! built, else OpenPGP.js, else rpgp.

#[cfg(all(feature = "gopenpgp", not(target_arch = "wasm32")))]
mod gopenpgp;
mod login_challenge;
#[cfg(feature = "openpgpjs")]
mod openpgpjs;
#[cfg(not(target_arch = "wasm32"))]
mod pool;
mod rpgp;
pub use rpgp::keys::{
    certify_key, decrypt_with_password, encrypt_with_password, generate_key, key_certifications,
    public_key_of, revoke_key, ArmoredSigner, Certification, GeneratedKey, KeyAlgorithm,
    KeyGeneration, SignatureCheck,
};
#[cfg(all(feature = "sequoia", not(target_arch = "wasm32")))]
mod sequoia;

#[cfg(test)]
mod engine_tests;
#[cfg(all(test, feature = "pqc"))]
mod pqc_tests;
#[cfg(test)]
mod primitives_tests;

use std::any::Any;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use zeroize::{Zeroize, Zeroizing};

#[cfg(all(feature = "gopenpgp", not(target_arch = "wasm32")))]
pub use self::gopenpgp::Gopenpgp;
use self::login_challenge::refuse_login_challenge;
pub use self::login_challenge::LoginChallenge;
#[cfg(feature = "openpgpjs")]
pub use self::openpgpjs::OpenPgpJs;
pub use self::rpgp::Rpgp;
#[cfg(all(feature = "sequoia", not(target_arch = "wasm32")))]
pub use self::sequoia::Sequoia;
use crate::error::CryptoError;

/// What an engine keeps of a key it read.
pub type KeyHandle = Arc<dyn Any + Send + Sync>;

/// The result of a message operation, which engines running in the browser give later.
pub type CryptoFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, CryptoError>> + Send + 'a>>;

/// The result of an operation an engine ran at once.
pub fn ready<'a, T: Send + 'a>(result: Result<T, CryptoError>) -> CryptoFuture<'a, T> {
    Box::pin(std::future::ready(result))
}

/// An `OpenPGP` implementation, writing and reading messages as the browser extension does.
///
/// Decrypted text literals come back with LF line endings, binary literals as they are.
/// Messages are written for the newest valid encryption subkey of each recipient (else its
/// primary key), as SEIPD v2 only when every recipient asks for it; revoked and expired keys
/// are refused.
///
/// Keys are read at once; message operations may complete later, in the browser.
pub trait Engine: Send + Sync {
    /// The name the engine is chosen by.
    fn name(&self) -> &'static str;

    /// Read and check an armored private key; its fingerprint in upper-case hexadecimal.
    fn parse_private_key(&self, armored: &str) -> Result<(KeyHandle, String), CryptoError>;

    /// Read and check an armored public key; its fingerprint in upper-case hexadecimal.
    fn parse_public_key(&self, armored: &str) -> Result<(KeyHandle, String), CryptoError>;

    fn decrypt<'a>(
        &'a self,
        armored_message: &'a str,
        private_key: &'a KeyHandle,
        passphrase: &'a str,
    ) -> CryptoFuture<'a, Vec<u8>>;

    /// Decrypt, giving the session key of the message too.
    fn decrypt_keeping_session_key<'a>(
        &'a self,
        armored_message: &'a str,
        private_key: &'a KeyHandle,
        passphrase: &'a str,
    ) -> CryptoFuture<'a, (Vec<u8>, SessionKey)>;

    fn decrypt_with_session_key<'a>(
        &'a self,
        armored_message: &'a str,
        session_key: &'a SessionKey,
    ) -> CryptoFuture<'a, Vec<u8>>;

    /// Decrypt, and check that a valid signature of one of `verification_keys` covers the
    /// literal data: [`CryptoError::Verify`] otherwise.
    fn decrypt_and_verify<'a>(
        &'a self,
        armored_message: &'a str,
        private_key: &'a KeyHandle,
        passphrase: &'a str,
        verification_keys: &'a [&'a KeyHandle],
    ) -> CryptoFuture<'a, Vec<u8>>;

    /// Encrypt `plaintext` for `recipients`, as a binary literal.
    fn encrypt<'a>(
        &'a self,
        plaintext: &'a [u8],
        recipients: &'a [&'a KeyHandle],
    ) -> CryptoFuture<'a, String>;

    /// Sign `plaintext` with every `(private key, passphrase)`, then encrypt it for `recipients`,
    /// as a UTF-8 text literal; every signature covers the literal data.
    fn sign_and_encrypt<'a>(
        &'a self,
        plaintext: &'a str,
        signers: &'a [(&'a KeyHandle, &'a str)],
        recipients: &'a [&'a KeyHandle],
    ) -> CryptoFuture<'a, String>;

    // The operations below came later: an engine that does not have them answers
    // `CryptoError::Unsupported`.

    /// Decrypt, and check each signature of the message against `verification_keys`, without
    /// refusing a message that none of them signed.
    fn decrypt_with_signatures<'a>(
        &'a self,
        armored_message: &'a str,
        private_key: &'a KeyHandle,
        passphrase: &'a str,
        verification_keys: &'a [&'a KeyHandle],
    ) -> CryptoFuture<'a, (Vec<u8>, Vec<SignatureCheck>)> {
        let _ = (armored_message, private_key, passphrase, verification_keys);
        ready(Err(unsupported(self.name(), "signature details")))
    }

    /// What the armored key (public or private) is.
    fn key_info(&self, armored: &str) -> Result<KeyInfo, CryptoError> {
        let _ = armored;
        Err(unsupported(self.name(), "key information"))
    }

    /// Whether `passphrase` unlocks `private_key`: [`CryptoError::WrongPassphrase`] otherwise.
    fn check_passphrase<'a>(
        &'a self,
        private_key: &'a KeyHandle,
        passphrase: &'a str,
    ) -> CryptoFuture<'a, ()> {
        let _ = (private_key, passphrase);
        ready(Err(unsupported(self.name(), "passphrase check")))
    }

    /// The armored private key, locked with `new_passphrase` instead of `passphrase`.
    fn change_passphrase<'a>(
        &'a self,
        armored_private_key: &'a str,
        passphrase: &'a str,
        new_passphrase: &'a str,
    ) -> CryptoFuture<'a, String> {
        let _ = (armored_private_key, passphrase, new_passphrase);
        ready(Err(unsupported(self.name(), "passphrase change")))
    }

    /// `text`, signed in the clear by `signer` (a private key and its passphrase).
    fn sign_cleartext<'a>(
        &'a self,
        text: &'a str,
        signer: (&'a KeyHandle, &'a str),
    ) -> CryptoFuture<'a, String> {
        let _ = (text, signer);
        ready(Err(unsupported(self.name(), "cleartext signature")))
    }

    /// The text of a message signed in the clear, once a valid signature of one of `keys` covers
    /// it: [`CryptoError::Verify`] otherwise.
    fn verify_cleartext<'a>(
        &'a self,
        armored_message: &'a str,
        keys: &'a [&'a KeyHandle],
    ) -> CryptoFuture<'a, String> {
        let _ = (armored_message, keys);
        ready(Err(unsupported(self.name(), "cleartext verification")))
    }

    /// An armored signature of `data` by `signer`, apart from it.
    fn sign_detached<'a>(
        &'a self,
        data: &'a [u8],
        signer: (&'a KeyHandle, &'a str),
    ) -> CryptoFuture<'a, String> {
        let _ = (data, signer);
        ready(Err(unsupported(self.name(), "detached signature")))
    }

    /// Whether the armored `signature` is a valid signature of `data` by one of `keys`:
    /// [`CryptoError::Verify`] otherwise.
    fn verify_detached<'a>(
        &'a self,
        data: &'a [u8],
        signature: &'a str,
        keys: &'a [&'a KeyHandle],
    ) -> CryptoFuture<'a, ()> {
        let _ = (data, signature, keys);
        ready(Err(unsupported(self.name(), "detached verification")))
    }
}

fn unsupported(engine: &str, operation: &str) -> CryptoError {
    CryptoError::Unsupported(format!("{operation} with the {engine} engine"))
}

/// The key an engine read, `Err` for a key another engine read.
pub fn key_of<T: Any>(handle: &KeyHandle) -> Result<&T, CryptoError> {
    handle
        .downcast_ref::<T>()
        .ok_or_else(|| CryptoError::KeyParse("a key read by another OpenPGP engine".into()))
}

/// The engine keys are read with, and through them every message operation.
#[derive(Clone)]
pub struct OpenPgp(Arc<dyn Engine>);

impl OpenPgp {
    #[must_use]
    pub fn new(engine: impl Engine + 'static) -> Self {
        Self(Arc::new(engine))
    }

    #[must_use]
    pub fn rpgp() -> Self {
        Self::new(Rpgp::default())
    }

    /// The rpgp engine in the post-quantum mode: a message is written for the ML-KEM subkey of
    /// each recipient that has one, which the browser extension (OpenPGP.js 6) cannot read.
    #[cfg(feature = "pqc")]
    #[must_use]
    pub fn rpgp_post_quantum() -> Self {
        Self::new(Rpgp::post_quantum())
    }

    /// The OpenPGP.js engine, the library of the browser extension, in a JavaScript runtime
    /// of its own.
    #[cfg(all(feature = "openpgpjs", not(target_arch = "wasm32")))]
    pub fn openpgpjs() -> Result<Self, CryptoError> {
        Ok(Self::new(OpenPgpJs::new()?))
    }

    /// The gopenpgp engine, the library of go-passbolt, built with Go and linked.
    #[cfg(all(feature = "gopenpgp", not(target_arch = "wasm32")))]
    #[must_use]
    pub fn gopenpgp() -> Self {
        Self::new(Gopenpgp)
    }

    /// The Sequoia engine, on Nettle.
    #[cfg(all(feature = "sequoia", not(target_arch = "wasm32")))]
    #[must_use]
    pub fn sequoia() -> Self {
        Self::new(Sequoia)
    }

    /// The OpenPGP.js engine on `openpgp`, the OpenPGP.js module of the page.
    #[cfg(all(feature = "openpgpjs", target_arch = "wasm32"))]
    #[must_use]
    pub fn openpgpjs(openpgp: &wasm_bindgen::JsValue) -> Self {
        Self::new(OpenPgpJs::new(openpgp))
    }

    #[must_use]
    pub fn name(&self) -> &'static str {
        self.0.name()
    }

    pub fn parse_private_key(&self, armored: &str) -> Result<PrivateKey, CryptoError> {
        let (handle, fingerprint) = self.0.parse_private_key(armored)?;
        Ok(PrivateKey {
            openpgp: self.clone(),
            handle,
            fingerprint,
        })
    }

    pub fn parse_public_key(&self, armored: &str) -> Result<PublicKey, CryptoError> {
        let (handle, fingerprint) = self.0.parse_public_key(armored)?;
        Ok(PublicKey {
            openpgp: self.clone(),
            handle,
            fingerprint,
            armored: armored.to_owned(),
        })
    }

    /// The fingerprint of an armored public key, in upper-case hexadecimal as Passbolt shows it.
    pub fn public_key_fingerprint(&self, armored: &str) -> Result<String, CryptoError> {
        Ok(self.parse_public_key(armored)?.fingerprint)
    }

    /// What the armored key, public or private, is: its fingerprint, algorithm, dates, user
    /// ids, revocation, and whether it can be encrypted for; [`KeyInfo::passbolt_issues`]
    /// tells what Passbolt refuses in it.
    pub fn key_info(&self, armored: &str) -> Result<KeyInfo, CryptoError> {
        self.0.key_info(armored)
    }

    /// The armored private key, locked with `new_passphrase` instead of `passphrase`; the same
    /// key, of the same fingerprint, reading the same messages. [`CryptoError::WrongPassphrase`]
    /// when `passphrase` does not unlock it.
    pub async fn change_passphrase(
        &self,
        armored_private_key: &str,
        passphrase: &str,
        new_passphrase: &str,
    ) -> Result<String, CryptoError> {
        self.0
            .change_passphrase(armored_private_key, passphrase, new_passphrase)
            .await
    }

    pub async fn decrypt_with_session_key(
        &self,
        armored_message: &str,
        session_key: &SessionKey,
    ) -> Result<Vec<u8>, CryptoError> {
        self.0
            .decrypt_with_session_key(armored_message, session_key)
            .await
            .and_then(refuse_login_challenge)
    }
}

impl Default for OpenPgp {
    /// gopenpgp, the library of go-passbolt, when the `gopenpgp` feature is built (natively);
    /// else OpenPGP.js, the library of the browser extension, when the `openpgpjs` feature is
    /// built (the default); else rpgp.
    fn default() -> Self {
        #[cfg(all(feature = "gopenpgp", not(target_arch = "wasm32")))]
        return Self::gopenpgp();
        #[cfg(all(
            feature = "openpgpjs",
            not(all(feature = "gopenpgp", not(target_arch = "wasm32")))
        ))]
        return openpgpjs::default_engine();
        #[cfg(not(any(
            feature = "openpgpjs",
            all(feature = "gopenpgp", not(target_arch = "wasm32"))
        )))]
        return Self::rpgp();
    }
}

impl std::fmt::Debug for OpenPgp {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.name())
    }
}

/// A private key and the engine that read it.
#[derive(Clone)]
pub struct PrivateKey {
    openpgp: OpenPgp,
    handle: KeyHandle,
    pub fingerprint: String,
}

impl PrivateKey {
    #[must_use]
    pub const fn openpgp(&self) -> &OpenPgp {
        &self.openpgp
    }
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        self.fingerprint.zeroize();
    }
}

/// A public key and the engine that read it.
#[derive(Clone)]
pub struct PublicKey {
    openpgp: OpenPgp,
    handle: KeyHandle,
    pub fingerprint: String,
    armored: String,
}

impl PublicKey {
    /// The armored text it was read from.
    #[must_use]
    pub fn armored(&self) -> &str {
        &self.armored
    }
}

/// Parse and validate a private key with the default engine.
pub fn parse_private_key(armored: &str) -> Result<PrivateKey, CryptoError> {
    OpenPgp::default().parse_private_key(armored)
}

/// Parse and validate a public key with the default engine.
pub fn parse_public_key(armored: &str) -> Result<PublicKey, CryptoError> {
    OpenPgp::default().parse_public_key(armored)
}

/// The fingerprint of an armored public key, read with the default engine.
pub fn public_key_fingerprint(armored: &str) -> Result<String, CryptoError> {
    OpenPgp::default().public_key_fingerprint(armored)
}

/// Decrypt with `private_key`; a login challenge of the server is refused with
/// [`CryptoError::LoginChallenge`], as by every decryption but [`decrypt_message_with`].
pub async fn decrypt_message(
    armored_message: &str,
    private_key: &PrivateKey,
    passphrase: &str,
) -> Result<Vec<u8>, CryptoError> {
    decrypt_message_with(
        armored_message,
        private_key,
        passphrase,
        LoginChallenge::Refuse,
    )
    .await
}

/// Decrypt with `private_key`; `login_challenge` tells whether the message may be a login
/// challenge of the server, which only a login should allow.
pub async fn decrypt_message_with(
    armored_message: &str,
    private_key: &PrivateKey,
    passphrase: &str,
    login_challenge: LoginChallenge,
) -> Result<Vec<u8>, CryptoError> {
    let plaintext = private_key
        .openpgp
        .0
        .decrypt(armored_message, &private_key.handle, passphrase)
        .await?;
    match login_challenge {
        LoginChallenge::Refuse => refuse_login_challenge(plaintext),
        LoginChallenge::Allow => Ok(plaintext),
    }
}

/// Decrypt with `private_key`, and give the session key of the message, to decrypt it again
/// without the costly public key operation.
pub async fn decrypt_message_keeping_session_key(
    armored_message: &str,
    private_key: &PrivateKey,
    passphrase: &str,
) -> Result<(Vec<u8>, SessionKey), CryptoError> {
    let (plaintext, session_key) = private_key
        .openpgp
        .0
        .decrypt_keeping_session_key(armored_message, &private_key.handle, passphrase)
        .await?;
    Ok((refuse_login_challenge(plaintext)?, session_key))
}

/// Decrypt with `private_key`, and check that the message is signed by one of `signers`.
///
/// A valid signature of theirs must cover it, else [`CryptoError::Verify`]. Passbolt clients sign
/// secrets with the key of the user who wrote them, shared metadata with the metadata key too.
pub async fn decrypt_and_verify(
    armored_message: &str,
    private_key: &PrivateKey,
    passphrase: &str,
    signers: &[&PublicKey],
) -> Result<Vec<u8>, CryptoError> {
    if signers.is_empty() {
        return Err(CryptoError::Verify(
            "no key to check the signature with".into(),
        ));
    }
    let handles: Vec<&KeyHandle> = signers.iter().map(|key| &key.handle).collect();
    private_key
        .openpgp
        .0
        .decrypt_and_verify(armored_message, &private_key.handle, passphrase, &handles)
        .await
        .and_then(refuse_login_challenge)
}

/// Decrypt with `private_key`, and check each signature of the message against `signers`.
///
/// As the browser extension reads the messages it does not refuse unsigned (shared metadata
/// private keys, drafts): who signed is told, not required.
pub async fn decrypt_with_signatures(
    armored_message: &str,
    private_key: &PrivateKey,
    passphrase: &str,
    signers: &[&PublicKey],
) -> Result<(Vec<u8>, Vec<SignatureCheck>), CryptoError> {
    let handles: Vec<&KeyHandle> = signers.iter().map(|key| &key.handle).collect();
    let (plaintext, checks) = private_key
        .openpgp
        .0
        .decrypt_with_signatures(armored_message, &private_key.handle, passphrase, &handles)
        .await?;
    Ok((refuse_login_challenge(plaintext)?, checks))
}

/// The engine of `recipients`, which all keys of a message must share.
fn engine_of<'a>(recipients: &[&'a PublicKey]) -> Result<&'a OpenPgp, CryptoError> {
    recipients
        .first()
        .map(|recipient| &recipient.openpgp)
        .ok_or_else(|| CryptoError::Encrypt("no recipient".into()))
}

/// Encrypt `plaintext` for `recipients`, as a binary literal.
pub async fn encrypt_message(
    plaintext: &[u8],
    recipients: &[&PublicKey],
) -> Result<String, CryptoError> {
    let handles: Vec<&KeyHandle> = recipients.iter().map(|key| &key.handle).collect();
    engine_of(recipients)?.0.encrypt(plaintext, &handles).await
}

/// A key able to sign: a private key and its passphrase.
pub struct Signer<'a> {
    pub key: &'a PrivateKey,
    pub passphrase: &'a str,
}

/// Sign `plaintext` with every signer, then encrypt it for `recipients`, as a UTF-8 text literal.
///
/// Passbolt clients sign secrets with the user key, shared metadata with the metadata key too.
/// Every signature covers the literal data, as `OpenPGP.js` and gopenpgp write and check them.
pub async fn sign_and_encrypt(
    plaintext: &str,
    signers: &[Signer<'_>],
    recipients: &[&PublicKey],
) -> Result<String, CryptoError> {
    let signers: Vec<(&KeyHandle, &str)> = signers
        .iter()
        .map(|signer| (&signer.key.handle, signer.passphrase))
        .collect();
    let handles: Vec<&KeyHandle> = recipients.iter().map(|key| &key.handle).collect();
    engine_of(recipients)?
        .0
        .sign_and_encrypt(plaintext, &signers, &handles)
        .await
}

/// Whether `passphrase` unlocks `key`, without a session: [`CryptoError::WrongPassphrase`]
/// otherwise.
pub async fn check_passphrase(key: &PrivateKey, passphrase: &str) -> Result<(), CryptoError> {
    key.openpgp
        .0
        .check_passphrase(&key.handle, passphrase)
        .await
}

/// `text`, signed in the clear by `signer`, as an armored cleartext signed message.
pub async fn sign_cleartext(text: &str, signer: &Signer<'_>) -> Result<String, CryptoError> {
    signer
        .key
        .openpgp
        .0
        .sign_cleartext(text, (&signer.key.handle, signer.passphrase))
        .await
}

/// The text of an armored cleartext signed message, once a valid signature of one of `keys`
/// covers it: [`CryptoError::Verify`] otherwise, and without `keys`.
pub async fn verify_cleartext(
    armored_message: &str,
    keys: &[&PublicKey],
) -> Result<String, CryptoError> {
    let openpgp = verifier_engine(keys)?;
    let handles: Vec<&KeyHandle> = keys.iter().map(|key| &key.handle).collect();
    openpgp.0.verify_cleartext(armored_message, &handles).await
}

/// An armored signature of `data` by `signer`, apart from it.
pub async fn sign_detached(data: &[u8], signer: &Signer<'_>) -> Result<String, CryptoError> {
    signer
        .key
        .openpgp
        .0
        .sign_detached(data, (&signer.key.handle, signer.passphrase))
        .await
}

/// Whether the armored `signature` is a valid signature of `data` by one of `keys`:
/// [`CryptoError::Verify`] otherwise, and without `keys`.
pub async fn verify_detached(
    data: &[u8],
    signature: &str,
    keys: &[&PublicKey],
) -> Result<(), CryptoError> {
    let openpgp = verifier_engine(keys)?;
    let handles: Vec<&KeyHandle> = keys.iter().map(|key| &key.handle).collect();
    openpgp.0.verify_detached(data, signature, &handles).await
}

/// The engine of `keys`, a signature is checked with; refused without keys.
fn verifier_engine<'a>(keys: &[&'a PublicKey]) -> Result<&'a OpenPgp, CryptoError> {
    keys.first()
        .map(|key| &key.openpgp)
        .ok_or_else(|| CryptoError::Verify("no key to check the signature with".into()))
}

/// What a key is, as [`OpenPgp::key_info`] reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
// Independent facts of a key, as a client shows them.
#[allow(clippy::struct_excessive_bools)]
pub struct KeyInfo {
    /// In upper-case hexadecimal, as Passbolt shows it.
    pub fingerprint: String,
    /// The 64-bit key id, in upper-case hexadecimal.
    pub key_id: String,
    /// The algorithm of the primary key: `RSA`, `EdDSALegacy`, `ECDSA`, `Ed25519`...
    pub algorithm: String,
    /// The size of an RSA key, in bits.
    pub bits: Option<u32>,
    /// The curve of an elliptic curve key: `Curve25519`, `P-256`...
    pub curve: Option<String>,
    pub created: chrono::DateTime<chrono::Utc>,
    /// `None` for a key that does not expire.
    pub expires: Option<chrono::DateTime<chrono::Utc>>,
    /// Its user ids, `Name <email>`.
    pub user_ids: Vec<String>,
    pub revoked: bool,
    /// Whether a message can be written for it: a valid encryption key, subkey or primary.
    pub can_encrypt: bool,
    /// Whether the key is private.
    pub private: bool,
    /// Whether the secrets of a private key are locked with a passphrase; `false` for a public
    /// key.
    pub locked: bool,
}

/// Something Passbolt refuses in a key: [`KeyInfo::passbolt_issues`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyIssue {
    /// A private key whose secrets are not locked with a passphrase.
    NotLocked,
    Expired,
    /// The key expires: Passbolt keys do not.
    HasExpiryDate,
    CreatedInTheFuture,
    Revoked,
    /// No valid key to encrypt for.
    CannotEncrypt,
    /// An RSA key of another size than Passbolt accepts.
    KeySize(u32),
    /// DSA or `ElGamal`, which Passbolt no longer accepts.
    LegacyAlgorithm(String),
}

impl KeyInfo {
    /// What Passbolt refuses in this key, as the server validates the keys of its users: an
    /// algorithm it supports, an RSA key of 2048, 3072 or 4096 bits, not created in the future,
    /// neither expired nor revoked nor expiring; with `strict`, its strict rules too: RSA of
    /// 3072 or 4096 bits only, without DSA nor `ElGamal`. A private key must be locked, and every
    /// key must be one a message can be written for. Empty when Passbolt accepts it.
    #[must_use]
    pub fn passbolt_issues(&self, strict: bool) -> Vec<KeyIssue> {
        let now = chrono::Utc::now();
        let mut issues = Vec::new();
        if self.private && !self.locked {
            issues.push(KeyIssue::NotLocked);
        }
        if self.created > now {
            issues.push(KeyIssue::CreatedInTheFuture);
        }
        match self.expires {
            Some(expires) if expires <= now => issues.push(KeyIssue::Expired),
            Some(_) => issues.push(KeyIssue::HasExpiryDate),
            None => {}
        }
        if self.revoked {
            issues.push(KeyIssue::Revoked);
        }
        if !self.can_encrypt {
            issues.push(KeyIssue::CannotEncrypt);
        }
        if let Some(bits) = self.bits {
            let accepted: &[u32] = if strict {
                &[3072, 4096]
            } else {
                &[2048, 3072, 4096]
            };
            if !accepted.contains(&bits) {
                issues.push(KeyIssue::KeySize(bits));
            }
        }
        if strict
            && matches!(
                self.algorithm.as_str(),
                "DSA" | "Elgamal" | "ElgamalEncrypt"
            )
        {
            issues.push(KeyIssue::LegacyAlgorithm(self.algorithm.clone()));
        }
        issues
    }
}

/// The symmetric key of one message, as Passbolt stores it: `<algorithm id>:<hex key>`.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionKey {
    algorithm: u8,
    key: Zeroizing<Vec<u8>>,
}

impl SessionKey {
    /// A key of the symmetric algorithm `algorithm`, by its `OpenPGP` id.
    #[must_use]
    pub fn new(algorithm: u8, key: Vec<u8>) -> Self {
        Self {
            algorithm,
            key: Zeroizing::new(key),
        }
    }

    /// Read `9:HEX`; a key without algorithm is AES-256, as Passbolt clients write it.
    pub fn parse(text: &str) -> Result<Self, CryptoError> {
        let (algorithm, key) = text.split_once(':').unwrap_or(("9", text));
        let invalid = || CryptoError::Decrypt("invalid session key".into());
        let algorithm = algorithm.parse::<u8>().map_err(|_| invalid())?;
        let key = hex::decode(key).map_err(|_| invalid())?;
        Ok(Self::new(algorithm, key))
    }

    /// `<algorithm id>:<HEX>`, the format of Passbolt session key bundles.
    #[must_use]
    pub fn to_passbolt_string(&self) -> String {
        format!(
            "{}:{}",
            self.algorithm,
            hex::encode_upper(self.key.as_slice())
        )
    }

    /// The `OpenPGP` id of its symmetric algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> u8 {
        self.algorithm
    }

    #[must_use]
    pub fn key(&self) -> &[u8] {
        &self.key
    }
}

/// Never print the key itself.
impl std::fmt::Debug for SessionKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SessionKey")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    const SERVER_PRIVATE: &str = include_str!("../../tests/fixtures/keys/server_private.asc");
    const SERVER_PUBLIC: &str = include_str!("../../tests/fixtures/keys/server_public.asc");

    #[test]
    fn test_parse_private_key_invalid() {
        assert!(parse_private_key("not a pgp key at all").is_err());
    }

    #[test]
    fn test_parse_public_key_invalid() {
        assert!(parse_public_key("garbage data").is_err());
    }

    #[test]
    fn test_a_fingerprint_is_upper_case_hexadecimal() {
        let fingerprint = parse_private_key(SERVER_PRIVATE)
            .unwrap()
            .fingerprint
            .clone();

        assert_eq!(fingerprint.len(), 40);
        assert!(fingerprint
            .chars()
            .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_lowercase()));
        assert_eq!(public_key_fingerprint(SERVER_PUBLIC).unwrap(), fingerprint);
    }

    #[tokio::test]
    async fn test_a_message_needs_a_recipient() {
        assert!(encrypt_message(b"secret", &[]).await.is_err());
    }

    #[test]
    fn test_the_default_engine_is_gopenpgp_else_openpgpjs() {
        let expected = if cfg!(feature = "gopenpgp") {
            "gopenpgp"
        } else if cfg!(feature = "openpgpjs") {
            "openpgpjs"
        } else {
            "rpgp"
        };

        assert_eq!(OpenPgp::default().name(), expected);
    }

    #[rstest]
    #[case::not_hex("9:zz")]
    #[case::bad_algorithm("x:00")]
    fn test_an_invalid_session_key_is_refused(#[case] text: &str) {
        assert!(SessionKey::parse(text).is_err());
    }

    #[test]
    fn test_a_session_key_without_algorithm_is_aes_256() {
        let session_key = SessionKey::parse("00FF").unwrap();

        assert_eq!(session_key.to_passbolt_string(), "9:00FF");
    }
}
