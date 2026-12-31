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

//! The rpgp engine, in Rust.
//!
//! A private key is unlocked once per passphrase, until its last handle is dropped: the S2K of
//! a key costs tens of milliseconds.
//!
//! The operations of a private key that take milliseconds, its S2K (until it is unlocked) and
//! RSA, run on the threads of the [`pool`](super::pool), not on the thread that polls their
//! future, which an executor would otherwise lose for milliseconds; in WebAssembly, on the
//! calling thread. They are given copies of their input, the passphrase and plaintext in
//! [`Zeroizing`] buffers. The others, a fraction of a millisecond (an unlocked elliptic curve
//! key, encryption for public keys), run at once: going to the pool and back costs tens of
//! microseconds, as much as the operation.

use std::sync::{Arc, Mutex};

use pgp::composed::{
    ArmorOptions, CleartextSignedMessage, DecryptionOptions, Deserializable, DetachedSignature,
    DummyReader, Edata, Encryption, Message, MessageBuilder, PlainSessionKey, RawSessionKey,
    SignedPublicKey, SignedSecretKey, TheRing,
};
use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::{DataMode, Features, ProtectedDataConfig, SymEncryptedProtectedDataConfig};
use pgp::types::{
    DecryptionKey, EskType, KeyDetails, KeyVersion, Password, PkeskVersion, VerifyingKey,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[cfg(target_arch = "wasm32")]
mod js_rsa;
pub(super) mod keys;

use super::{key_of, ready, CryptoFuture, Engine, KeyHandle, KeyInfo, SessionKey};
use crate::error::CryptoError;

/// The rpgp engine.
///
/// A recipient key with several valid encryption subkeys gets the message for its newest
/// classical one, as Passbolt writes messages today, the browser extension included. In the
/// post-quantum mode, for its newest ML-KEM one ([RFC 9980](https://www.rfc-editor.org/rfc/rfc9980)).
/// Either mode encrypts for the other kind of subkey when a key has no other.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rpgp {
    post_quantum: bool,
}

impl Rpgp {
    /// The engine in the post-quantum mode: messages for ML-KEM subkeys first.
    #[cfg(feature = "pqc")]
    #[must_use]
    pub const fn post_quantum() -> Self {
        Self { post_quantum: true }
    }
}

/// The passphrase given with a key [`PrivateKey::unlock`] gave: rpgp ignores it.
const UNLOCKED: &str = "";

/// A private key, and its secrets once unlocked.
struct PrivateKey {
    key: SignedSecretKey,
    unlocked: Mutex<Option<Unlocked>>,
}

/// A private key without its passphrase, and the digest of the passphrase that unlocked it.
struct Unlocked {
    passphrase: [u8; 32],
    key: Arc<SignedSecretKey>,
}

/// The engine forgets the unlocked key with the last handle of the key: in WebAssembly, the RSA
/// parts converted for the JavaScript engine go with it.
#[cfg(target_arch = "wasm32")]
impl Drop for PrivateKey {
    fn drop(&mut self) {
        js_rsa::forget(self.key.primary_key.public_params());
        for subkey in &self.key.secret_subkeys {
            js_rsa::forget(subkey.key.public_key().public_params());
        }
    }
}

impl PrivateKey {
    /// Whether an operation with this key and `passphrase` takes milliseconds: an S2K to run
    /// first, or RSA.
    fn is_slow(&self, passphrase: &str) -> bool {
        let digest: [u8; 32] = Sha256::digest(passphrase.as_bytes()).into();
        let unlocked = self
            .unlocked
            .lock()
            .is_ok_and(|held| held.as_ref().is_some_and(|held| held.passphrase == digest));
        !unlocked || self.is_rsa()
    }

    fn is_rsa(&self) -> bool {
        let is_rsa = |algorithm| {
            matches!(
                algorithm,
                PublicKeyAlgorithm::RSA
                    | PublicKeyAlgorithm::RSAEncrypt
                    | PublicKeyAlgorithm::RSASign
            )
        };
        is_rsa(self.key.primary_key.algorithm())
            || self
                .key
                .secret_subkeys
                .iter()
                .any(|subkey| is_rsa(subkey.key.algorithm()))
    }

    /// The key, unlocked with `passphrase`; refused when it does not unlock it.
    fn unlock(&self, passphrase: &str) -> Result<Arc<SignedSecretKey>, CryptoError> {
        let digest: [u8; 32] = Sha256::digest(passphrase.as_bytes()).into();
        let held = self
            .unlocked
            .lock()
            .map_err(|_| CryptoError::Decrypt("the unlocked key is unusable".into()))?
            .as_ref()
            .filter(|held| held.passphrase == digest)
            .map(|held| Arc::clone(&held.key));
        if let Some(key) = held {
            return Ok(key);
        }
        let password = Password::from(passphrase);
        let mut key = self.key.clone();
        key.primary_key
            .remove_password(&password)
            .map_err(|error| CryptoError::WrongPassphrase(format!("unlock key: {error}")))?;
        for subkey in &mut key.secret_subkeys {
            subkey
                .key
                .remove_password(&password)
                .map_err(|error| CryptoError::WrongPassphrase(format!("unlock subkey: {error}")))?;
        }
        let key = Arc::new(key);
        *self
            .unlocked
            .lock()
            .map_err(|_| CryptoError::Decrypt("the unlocked key is unusable".into()))? =
            Some(Unlocked {
                passphrase: digest,
                key: Arc::clone(&key),
            });
        Ok(key)
    }
}

/// `job` off the thread that polls its future, where there are threads.
#[cfg(not(target_arch = "wasm32"))]
fn offload<T: Send + 'static>(
    lost: fn(String) -> CryptoError,
    job: impl FnOnce() -> Result<T, CryptoError> + Send + 'static,
) -> CryptoFuture<'static, T> {
    super::pool::run(lost, job)
}

/// `job`, at once: WebAssembly has no threads to give it.
#[cfg(target_arch = "wasm32")]
fn offload<T: Send + 'static>(
    _lost: fn(String) -> CryptoError,
    job: impl FnOnce() -> Result<T, CryptoError> + Send + 'static,
) -> CryptoFuture<'static, T> {
    ready(job())
}

/// `job` on the pool when it is `slow`, else at once.
fn run<T: Send + 'static>(
    slow: bool,
    lost: fn(String) -> CryptoError,
    job: impl FnOnce() -> Result<T, CryptoError> + Send + 'static,
) -> CryptoFuture<'static, T> {
    if slow {
        offload(lost, job)
    } else {
        ready(job())
    }
}

/// Whether an operation with the private key of `handle` and `passphrase` takes milliseconds;
/// a key of another engine fails at once anyway.
fn is_slow(handle: &KeyHandle, passphrase: &str) -> bool {
    key_of::<PrivateKey>(handle).is_ok_and(|key| key.is_slow(passphrase))
}

/// Owned copies of `handles`, for a job of the pool.
fn owned(handles: &[&KeyHandle]) -> Vec<KeyHandle> {
    handles.iter().map(|handle| Arc::clone(handle)).collect()
}

impl Engine for Rpgp {
    fn name(&self) -> &'static str {
        if self.post_quantum {
            "rpgp-pqc"
        } else {
            "rpgp"
        }
    }

    fn parse_private_key(&self, armored: &str) -> Result<(KeyHandle, String), CryptoError> {
        let key = parse_private_key(armored)?;
        let fingerprint = hex::encode_upper(key.fingerprint().as_bytes());
        let key = PrivateKey {
            key,
            unlocked: Mutex::new(None),
        };
        Ok((Arc::new(key), fingerprint))
    }

    fn parse_public_key(&self, armored: &str) -> Result<(KeyHandle, String), CryptoError> {
        let key = parse_public_key(armored)?;
        let fingerprint = hex::encode_upper(key.fingerprint().as_bytes());
        Ok((Arc::new(key), fingerprint))
    }

    fn decrypt<'a>(
        &'a self,
        armored_message: &'a str,
        private_key: &'a KeyHandle,
        passphrase: &'a str,
    ) -> CryptoFuture<'a, Vec<u8>> {
        let slow = is_slow(private_key, passphrase);
        let (message, private_key) = (armored_message.to_owned(), Arc::clone(private_key));
        let passphrase = Zeroizing::new(passphrase.to_owned());
        run(slow, CryptoError::Decrypt, move || {
            let key = unlock_for_decryption(&private_key, &passphrase)?;
            decrypt_message(&message, &key, UNLOCKED)
        })
    }

    fn decrypt_keeping_session_key<'a>(
        &'a self,
        armored_message: &'a str,
        private_key: &'a KeyHandle,
        passphrase: &'a str,
    ) -> CryptoFuture<'a, (Vec<u8>, SessionKey)> {
        let slow = is_slow(private_key, passphrase);
        let (message, private_key) = (armored_message.to_owned(), Arc::clone(private_key));
        let passphrase = Zeroizing::new(passphrase.to_owned());
        run(slow, CryptoError::Decrypt, move || {
            let key = unlock_for_decryption(&private_key, &passphrase)?;
            decrypt_message_keeping_session_key(&message, &key, UNLOCKED)
        })
    }

    fn decrypt_with_session_key<'a>(
        &'a self,
        armored_message: &'a str,
        session_key: &'a SessionKey,
    ) -> CryptoFuture<'a, Vec<u8>> {
        ready(decrypt_with_session_key(armored_message, session_key))
    }

    fn decrypt_and_verify<'a>(
        &'a self,
        armored_message: &'a str,
        private_key: &'a KeyHandle,
        passphrase: &'a str,
        verification_keys: &'a [&'a KeyHandle],
    ) -> CryptoFuture<'a, Vec<u8>> {
        let slow = is_slow(private_key, passphrase);
        let (message, private_key) = (armored_message.to_owned(), Arc::clone(private_key));
        let passphrase = Zeroizing::new(passphrase.to_owned());
        let verification_keys = owned(verification_keys);
        run(slow, CryptoError::Decrypt, move || {
            let key = unlock_for_decryption(&private_key, &passphrase)?;
            let verification_keys: Vec<&KeyHandle> = verification_keys.iter().collect();
            decrypt_and_verify(&message, &key, UNLOCKED, &public_keys(&verification_keys)?)
        })
    }

    fn decrypt_with_signatures<'a>(
        &'a self,
        armored_message: &'a str,
        private_key: &'a KeyHandle,
        passphrase: &'a str,
        verification_keys: &'a [&'a KeyHandle],
    ) -> CryptoFuture<'a, (Vec<u8>, Vec<super::SignatureCheck>)> {
        let slow = is_slow(private_key, passphrase);
        let (message, private_key) = (armored_message.to_owned(), Arc::clone(private_key));
        let passphrase = Zeroizing::new(passphrase.to_owned());
        let verification_keys = owned(verification_keys);
        run(slow, CryptoError::Decrypt, move || {
            let key = unlock_for_decryption(&private_key, &passphrase)?;
            let verification_keys: Vec<&KeyHandle> = verification_keys.iter().collect();
            let (message, data) = read(decrypt_for(parse_message(&message)?, &key, UNLOCKED)?)?;
            let checks = keys::signature_checks(&message, &public_keys(&verification_keys)?);
            Ok((data, checks))
        })
    }

    fn encrypt<'a>(
        &'a self,
        plaintext: &'a [u8],
        recipients: &'a [&'a KeyHandle],
    ) -> CryptoFuture<'a, String> {
        // Public key operations only: a fraction of a millisecond, RSA included.
        ready(
            public_keys(recipients)
                .and_then(|keys| encrypt_message(plaintext, &keys, self.post_quantum)),
        )
    }

    fn sign_and_encrypt<'a>(
        &'a self,
        plaintext: &'a str,
        signers: &'a [(&'a KeyHandle, &'a str)],
        recipients: &'a [&'a KeyHandle],
    ) -> CryptoFuture<'a, String> {
        let slow = signers
            .iter()
            .any(|(key, passphrase)| is_slow(key, passphrase));
        let plaintext = Zeroizing::new(plaintext.to_owned());
        let signers: Vec<(KeyHandle, Zeroizing<String>)> = signers
            .iter()
            .map(|(key, passphrase)| (Arc::clone(key), Zeroizing::new((*passphrase).to_owned())))
            .collect();
        let recipients = owned(recipients);
        let post_quantum = self.post_quantum;
        run(slow, CryptoError::Encrypt, move || {
            let unlocked = signers
                .iter()
                .map(|(key, passphrase)| key_of::<PrivateKey>(key)?.unlock(passphrase))
                .collect::<Result<Vec<_>, CryptoError>>()?;
            let signers: Vec<SigningKey<'_>> = unlocked
                .iter()
                .map(|key| SigningKey {
                    key,
                    passphrase: UNLOCKED,
                })
                .collect();
            let recipients: Vec<&KeyHandle> = recipients.iter().collect();
            sign_and_encrypt(
                &plaintext,
                &signers,
                &public_keys(&recipients)?,
                post_quantum,
            )
        })
    }

    fn key_info(&self, armored: &str) -> Result<KeyInfo, CryptoError> {
        key_info(armored)
    }

    fn check_passphrase<'a>(
        &'a self,
        private_key: &'a KeyHandle,
        passphrase: &'a str,
    ) -> CryptoFuture<'a, ()> {
        let slow = is_slow(private_key, passphrase);
        let private_key = Arc::clone(private_key);
        let passphrase = Zeroizing::new(passphrase.to_owned());
        run(slow, CryptoError::WrongPassphrase, move || {
            key_of::<PrivateKey>(&private_key)?.unlock(&passphrase)?;
            Ok(())
        })
    }

    fn change_passphrase<'a>(
        &'a self,
        armored_private_key: &'a str,
        passphrase: &'a str,
        new_passphrase: &'a str,
    ) -> CryptoFuture<'a, String> {
        let armored = armored_private_key.to_owned();
        let passphrase = Zeroizing::new(passphrase.to_owned());
        let new_passphrase = Zeroizing::new(new_passphrase.to_owned());
        // Two S2K: always slow.
        run(true, CryptoError::Encrypt, move || {
            change_passphrase(&armored, &passphrase, &new_passphrase)
        })
    }

    fn sign_cleartext<'a>(
        &'a self,
        text: &'a str,
        signer: (&'a KeyHandle, &'a str),
    ) -> CryptoFuture<'a, String> {
        let slow = is_slow(signer.0, signer.1);
        let (text, key) = (text.to_owned(), Arc::clone(signer.0));
        let passphrase = Zeroizing::new(signer.1.to_owned());
        run(slow, CryptoError::Encrypt, move || {
            let key = key_of::<PrivateKey>(&key)?.unlock(&passphrase)?;
            CleartextSignedMessage::sign(
                rand::thread_rng(),
                &text,
                &FastSigner(&key.primary_key),
                &Password::from(UNLOCKED),
            )
            .and_then(|message| message.to_armored_string(ArmorOptions::default()))
            .map_err(|error| CryptoError::Encrypt(format!("cleartext signature: {error}")))
        })
    }

    fn verify_cleartext<'a>(
        &'a self,
        armored_message: &'a str,
        keys: &'a [&'a KeyHandle],
    ) -> CryptoFuture<'a, String> {
        let verified = || {
            let (message, _) = CleartextSignedMessage::from_string(armored_message)
                .map_err(|error| CryptoError::Verify(format!("cleartext message: {error}")))?;
            let keys = public_keys(keys)?;
            if signed_by(
                &keys,
                None,
                |key| message.verify(&FastPublic(key)).ok(),
                |key| message.verify(&FastPublic(key)).ok(),
            ) {
                return Ok(message.text().replace("\r\n", "\n"));
            }
            Err(CryptoError::Verify(
                "no valid signature of the expected keys".into(),
            ))
        };
        ready(verified())
    }

    fn sign_detached<'a>(
        &'a self,
        data: &'a [u8],
        signer: (&'a KeyHandle, &'a str),
    ) -> CryptoFuture<'a, String> {
        let slow = is_slow(signer.0, signer.1);
        let (data, key) = (Zeroizing::new(data.to_vec()), Arc::clone(signer.0));
        let passphrase = Zeroizing::new(signer.1.to_owned());
        run(slow, CryptoError::Encrypt, move || {
            let key = key_of::<PrivateKey>(&key)?.unlock(&passphrase)?;
            DetachedSignature::sign_binary_data(
                rand::thread_rng(),
                &FastSigner(&key.primary_key),
                &Password::from(UNLOCKED),
                HashAlgorithm::Sha256,
                data.as_slice(),
            )
            .and_then(|signature| signature.to_armored_string(ArmorOptions::default()))
            .map_err(|error| CryptoError::Encrypt(format!("detached signature: {error}")))
        })
    }

    fn verify_detached<'a>(
        &'a self,
        data: &'a [u8],
        signature: &'a str,
        keys: &'a [&'a KeyHandle],
    ) -> CryptoFuture<'a, ()> {
        let verified = || {
            let (detached, _) = DetachedSignature::from_armor_single(signature.as_bytes())
                .map_err(|error| CryptoError::Verify(format!("signature: {error}")))?;
            let keys = public_keys(keys)?;
            let verified = |verification: pgp::errors::Result<()>| {
                verification.is_ok().then_some(&detached.signature)
            };
            if signed_by(
                &keys,
                Some(&detached.signature),
                |key| verified(detached.verify(&FastPublic(key), data)),
                |key| verified(detached.verify(&FastPublic(key), data)),
            ) {
                return Ok(());
            }
            Err(CryptoError::Verify(
                "no valid signature of the expected keys".into(),
            ))
        };
        ready(verified())
    }
}

/// A key signing as rPGP signs, but for the RSA private operation, made with the big integers of
/// the JavaScript engine in WebAssembly (see `js_rsa`): several times faster there.
#[derive(Debug)]
struct FastSigner<'a>(&'a pgp::packet::SecretKey);

impl KeyDetails for FastSigner<'_> {
    fn version(&self) -> KeyVersion {
        self.0.version()
    }

    fn legacy_key_id(&self) -> pgp::types::KeyId {
        self.0.legacy_key_id()
    }

    fn fingerprint(&self) -> pgp::types::Fingerprint {
        self.0.fingerprint()
    }

    fn algorithm(&self) -> PublicKeyAlgorithm {
        self.0.algorithm()
    }

    fn created_at(&self) -> pgp::types::Timestamp {
        self.0.created_at()
    }

    fn legacy_v3_expiration_days(&self) -> Option<u16> {
        self.0.legacy_v3_expiration_days()
    }

    fn public_params(&self) -> &pgp::types::PublicParams {
        self.0.public_params()
    }
}

impl pgp::types::SigningKey for FastSigner<'_> {
    fn sign(
        &self,
        key_pw: &Password,
        hash: HashAlgorithm,
        data: &[u8],
    ) -> pgp::errors::Result<pgp::types::SignatureBytes> {
        #[cfg(target_arch = "wasm32")]
        if let Some(signature) =
            js_rsa::sign(self.0.secret_params(), self.0.public_params(), hash, data)
        {
            return Ok(signature);
        }
        self.0.sign(key_pw, hash, data)
    }

    fn hash_alg(&self) -> HashAlgorithm {
        self.0.hash_alg()
    }
}

/// A public key checking signatures and encrypting session keys as rPGP does, but for the RSA
/// public operation, made with the big integers of the JavaScript engine in WebAssembly (see
/// `js_rsa`): the signatures of messages, the bindings of a key read, a message for a recipient.
#[derive(Debug)]
struct FastPublic<'a, K>(&'a K);

impl<K: KeyDetails> KeyDetails for FastPublic<'_, K> {
    fn version(&self) -> KeyVersion {
        self.0.version()
    }

    fn legacy_key_id(&self) -> pgp::types::KeyId {
        self.0.legacy_key_id()
    }

    fn fingerprint(&self) -> pgp::types::Fingerprint {
        self.0.fingerprint()
    }

    fn algorithm(&self) -> PublicKeyAlgorithm {
        self.0.algorithm()
    }

    fn created_at(&self) -> pgp::types::Timestamp {
        self.0.created_at()
    }

    fn legacy_v3_expiration_days(&self) -> Option<u16> {
        self.0.legacy_v3_expiration_days()
    }

    fn public_params(&self) -> &pgp::types::PublicParams {
        self.0.public_params()
    }
}

impl<K: pgp::ser::Serialize> pgp::ser::Serialize for FastPublic<'_, K> {
    fn to_writer<W: std::io::Write>(&self, writer: &mut W) -> pgp::errors::Result<()> {
        self.0.to_writer(writer)
    }

    fn write_len(&self) -> usize {
        self.0.write_len()
    }
}

impl<K: VerifyingKey> VerifyingKey for FastPublic<'_, K> {
    fn verify(
        &self,
        hash: HashAlgorithm,
        data: &[u8],
        signature: &pgp::types::SignatureBytes,
    ) -> pgp::errors::Result<()> {
        #[cfg(target_arch = "wasm32")]
        if js_rsa::verify(self.0.public_params(), hash, data, signature) == Some(true) {
            return Ok(());
        }
        self.0.verify(hash, data, signature)
    }
}

impl<K: pgp::types::EncryptionKey> pgp::types::EncryptionKey for FastPublic<'_, K> {
    fn encrypt<R: rand::CryptoRng + rand::Rng>(
        &self,
        rng: R,
        plain: &[u8],
        typ: EskType,
    ) -> pgp::errors::Result<pgp::types::PkeskBytes> {
        #[cfg(target_arch = "wasm32")]
        if let Some(encrypted) = js_rsa::encrypt(self.0.public_params(), plain) {
            return Ok(encrypted);
        }
        self.0.encrypt(rng, plain, typ)
    }
}

/// The session key `pkesk` holds for `key` (of `secret` and `public` parameters).
fn session_key_from(
    key: &dyn DecryptionKey,
    secret: &pgp::types::SecretParams,
    public: &pgp::types::PublicParams,
    pkesk: &pgp::packet::PublicKeyEncryptedSessionKey,
    password: &Password,
) -> Option<PlainSessionKey> {
    let typ = match pkesk.version() {
        PkeskVersion::V3 => EskType::V3_4,
        PkeskVersion::V6 => EskType::V6,
        PkeskVersion::Other(_) => return None,
    };
    let values = pkesk.values().ok()?;
    #[cfg(target_arch = "wasm32")]
    if matches!(typ, EskType::V3_4) {
        if let Some(session_key) = js_rsa::decrypt_session_key(secret, public, values) {
            return Some(session_key);
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (secret, public);
    key.decrypt(password, values, typ).ok()?.ok()
}

/// The session key of `message` for `private_key`: the first packet for one of its keys that
/// gives one.
fn session_key_of(
    message: &Message<'_>,
    private_key: &SignedSecretKey,
    password: &Password,
) -> Option<PlainSessionKey> {
    let Message::Encrypted { esk, .. } = message else {
        return None;
    };
    esk.iter()
        .filter_map(|esk| match esk {
            pgp::composed::Esk::PublicKeyEncryptedSessionKey(pkesk) => Some(pkesk),
            pgp::composed::Esk::SymKeyEncryptedSessionKey(_) => None,
        })
        .find_map(|pkesk| {
            let primary = &private_key.primary_key;
            if pkesk.match_identity(primary.public_key()) {
                return session_key_from(
                    primary,
                    primary.secret_params(),
                    primary.public_params(),
                    pkesk,
                    password,
                );
            }
            let subkey = private_key
                .secret_subkeys
                .iter()
                .find(|subkey| pkesk.match_identity(subkey.key.public_key()))?;
            session_key_from(
                &subkey.key,
                subkey.key.secret_params(),
                subkey.key.public_key().public_params(),
                pkesk,
                password,
            )
        })
}

/// `message` decrypted with `private_key`: its session key first (see [`session_key_of`]), else
/// rPGP tries every packet.
fn decrypt_for<'a>(
    message: Message<'a>,
    private_key: &SignedSecretKey,
    passphrase: &str,
) -> Result<Message<'a>, CryptoError> {
    let password = Password::from(passphrase);
    if let Some(session_key) = session_key_of(&message, private_key, &password) {
        return decrypt(
            message,
            TheRing {
                session_keys: vec![session_key],
                ..TheRing::default()
            },
        );
    }
    decrypt(
        message,
        TheRing {
            secret_keys: vec![private_key],
            key_passwords: vec![&password],
            ..TheRing::default()
        },
    )
}

/// Whether one of `keys` made a signature that counts. `primary` and `subkey` give the signature
/// the key they are handed verifies; only the keys `issuer` names are tried when it is known
/// (`OpenPGP.js` and GnuPG sign with the subkey when there is one). The signature of a revoked
/// key, of a key that had expired when it signed, of a key not allowed to sign, or over a hash
/// that is no longer safe does not count, as for `OpenPGP.js`.
fn signed_by<'signature>(
    keys: &[&SignedPublicKey],
    issuer: Option<&pgp::packet::Signature>,
    primary: impl Fn(&pgp::packet::PublicKey) -> Option<&'signature pgp::packet::Signature>,
    subkey: impl Fn(&pgp::composed::SignedPublicSubKey) -> Option<&'signature pgp::packet::Signature>,
) -> bool {
    keys.iter().any(|key| {
        if !key.details.revocation_signatures.is_empty() {
            return false;
        }
        let named = |fingerprint: &pgp::types::Fingerprint, key_id: pgp::types::KeyId| {
            issuer.is_none_or(|signature| is_own(signature, fingerprint, key_id))
        };
        let counts = |signature: &pgp::packet::Signature| signature_counts(key, signature);
        let primary_key = &key.primary_key;
        (primary_may_sign(key)
            && named(&primary_key.fingerprint(), primary_key.legacy_key_id())
            && primary(primary_key).is_some_and(counts))
            || key
                .public_subkeys
                .iter()
                .filter(|candidate| {
                    subkey_may_sign(candidate)
                        && named(&candidate.key.fingerprint(), candidate.key.legacy_key_id())
                })
                .any(|candidate| subkey(candidate).is_some_and(counts))
    })
}

/// Whether `signature` states key flags: older keys have none, and do what their algorithm allows.
fn states_key_flags(signature: &pgp::packet::Signature) -> bool {
    signature.config().is_some_and(|config| {
        config
            .hashed_subpackets
            .iter()
            .any(|subpacket| matches!(subpacket.data, pgp::packet::SubpacketData::KeyFlags(_)))
    })
}

/// Whether the primary key of `key` may sign data: its algorithm signs, and its flags allow it.
fn primary_may_sign(key: &SignedPublicKey) -> bool {
    key.primary_key.algorithm().can_sign()
        && primary_self_signature(key)
            .is_none_or(|signature| !states_key_flags(signature) || signature.key_flags().sign())
}

/// Whether `subkey` may sign data: not revoked, and bound to its key to sign.
fn subkey_may_sign(subkey: &pgp::composed::SignedPublicSubKey) -> bool {
    use pgp::packet::SignatureType;
    let revoked = subkey
        .signatures
        .iter()
        .any(|signature| signature.typ() == Some(SignatureType::SubkeyRevocation));
    let binding = subkey
        .signatures
        .iter()
        .filter(|signature| signature.typ() == Some(SignatureType::SubkeyBinding))
        .max_by_key(|signature| signature.created().map(pgp::types::Timestamp::as_secs));
    subkey.key.algorithm().can_sign()
        && !revoked
        && binding.is_some_and(|binding| binding.key_flags().sign())
}

/// The longest validity the self-signatures of `key` give, from its creation; `None` when it
/// does not expire.
fn validity(key: &SignedPublicKey) -> Option<u32> {
    self_signatures(key)
        .filter_map(pgp::packet::Signature::key_expiration_time)
        .map(pgp::types::Duration::as_secs)
        .filter(|&validity| validity > 0)
        .max()
}

/// Whether a valid `signature` of `key` counts: made while the key was valid, over a hash that
/// still resists collisions.
fn signature_counts(key: &SignedPublicKey, signature: &pgp::packet::Signature) -> bool {
    let weak = matches!(
        signature.hash_alg(),
        None | Some(HashAlgorithm::Md5 | HashAlgorithm::Sha1 | HashAlgorithm::Ripemd160)
    );
    let key_created = u64::from(key.primary_key.created_at().as_secs());
    let in_time = signature.created().is_some_and(|created| {
        validity(key)
            .is_none_or(|validity| u64::from(created.as_secs()) < key_created + u64::from(validity))
    });
    !weak && in_time
}

/// What the armored key, private or public, is.
fn key_info(armored: &str) -> Result<KeyInfo, CryptoError> {
    let (public, private, locked) = match parse_private_key(armored) {
        Ok(secret) => {
            let locked = matches!(
                secret.primary_key.secret_params(),
                pgp::types::SecretParams::Encrypted(_)
            );
            (secret.to_public_key(), true, locked)
        }
        Err(_) => (parse_public_key(armored)?, false, false),
    };
    let primary = &public.primary_key;
    let created_secs = primary.created_at().as_secs();
    let created = chrono::DateTime::from_timestamp(i64::from(created_secs), 0).unwrap_or_default();
    // The longest validity its self-signatures give, from its creation; 0 never expires.
    let expires =
        validity(&public).map(|validity| created + chrono::Duration::seconds(i64::from(validity)));
    let (bits, curve) = match primary.public_params() {
        pgp::types::PublicParams::RSA(params) => (rsa_bits(params), None),
        pgp::types::PublicParams::ECDSA(params) => (None, Some(params.curve().to_string())),
        pgp::types::PublicParams::ECDH(params) => (None, Some(params.curve().to_string())),
        pgp::types::PublicParams::EdDSALegacy(params) => (None, Some(params.curve().to_string())),
        pgp::types::PublicParams::Ed25519(_) | pgp::types::PublicParams::X25519(_) => {
            (None, Some("Curve25519".into()))
        }
        _ => (None, None),
    };
    Ok(KeyInfo {
        fingerprint: hex::encode_upper(primary.fingerprint().as_bytes()),
        key_id: hex::encode_upper(primary.legacy_key_id().as_ref()),
        algorithm: format!("{:?}", primary.algorithm()),
        bits,
        curve,
        created,
        expires,
        user_ids: public
            .details
            .users
            .iter()
            .map(|user| String::from_utf8_lossy(user.id.id()).into_owned())
            .collect(),
        revoked: !public.details.revocation_signatures.is_empty(),
        can_encrypt: encryption_key(&public, &chrono::Utc::now(), false).is_ok(),
        private,
        locked,
    })
}

/// The size of the modulus of an RSA key: the bit count its MPI starts with.
fn rsa_bits(params: &pgp::types::RsaPublicParams) -> Option<u32> {
    use pgp::ser::Serialize as _;
    let bytes = params.to_bytes().ok()?;
    Some(u32::from(u16::from_be_bytes([
        *bytes.first()?,
        *bytes.get(1)?,
    ])))
}

/// The armored private key, locked with `new_passphrase` instead of `passphrase`.
fn change_passphrase(
    armored: &str,
    passphrase: &str,
    new_passphrase: &str,
) -> Result<String, CryptoError> {
    let mut key = parse_private_key(armored)?;
    let (password, new_password) = (Password::from(passphrase), Password::from(new_passphrase));
    let mut rng = rand::thread_rng();
    key.primary_key
        .remove_password(&password)
        .map_err(|error| CryptoError::WrongPassphrase(format!("unlock key: {error}")))?;
    key.primary_key
        .set_password(&mut rng, &new_password)
        .map_err(|error| CryptoError::Encrypt(format!("lock key: {error}")))?;
    for subkey in &mut key.secret_subkeys {
        subkey
            .key
            .remove_password(&password)
            .map_err(|error| CryptoError::WrongPassphrase(format!("unlock subkey: {error}")))?;
        subkey
            .key
            .set_password(&mut rng, &new_password)
            .map_err(|error| CryptoError::Encrypt(format!("lock subkey: {error}")))?;
    }
    key.to_armored_string(ArmorOptions::default())
        .map_err(|error| CryptoError::Encrypt(format!("armor: {error}")))
}

/// The private key of `handle`, unlocked with `passphrase` to decrypt.
fn unlock_for_decryption(
    handle: &KeyHandle,
    passphrase: &str,
) -> Result<Arc<SignedSecretKey>, CryptoError> {
    key_of::<PrivateKey>(handle)?.unlock(passphrase)
}

fn public_keys<'a>(handles: &[&'a KeyHandle]) -> Result<Vec<&'a SignedPublicKey>, CryptoError> {
    handles.iter().map(|handle| key_of(handle)).collect()
}

/// Parse and validate a PGP private key from ASCII-armored text.
fn parse_private_key(armored: &str) -> Result<SignedSecretKey, CryptoError> {
    let (key, _) = SignedSecretKey::from_armor_single(armored.as_bytes())
        .map_err(|error| CryptoError::KeyParse(format!("private key: {error}")))?;
    let mut own = key.clone();
    keep_own_signatures(&mut own.details, &key.fingerprint(), key.legacy_key_id());
    let primary = FastPublic(own.primary_key.public_key());
    own.details
        .verify_bindings(&primary)
        .and_then(|()| {
            own.public_subkeys
                .iter()
                .try_for_each(|subkey| subkey.verify_bindings(&primary))
        })
        .and_then(|()| {
            own.secret_subkeys
                .iter()
                .try_for_each(|subkey| subkey.verify_bindings(&primary))
        })
        .map_err(|error| CryptoError::KeyParse(format!("private key verification: {error}")))?;
    Ok(key)
}

/// Parse a PGP public key from ASCII-armored text.
fn parse_public_key(armored: &str) -> Result<SignedPublicKey, CryptoError> {
    let (key, _) = SignedPublicKey::from_armor_single(armored.as_bytes())
        .map_err(|error| CryptoError::KeyParse(format!("public key: {error}")))?;
    let mut own = key.clone();
    keep_own_signatures(&mut own.details, &key.fingerprint(), key.legacy_key_id());
    let primary = FastPublic(&own.primary_key);
    own.details
        .verify_bindings(&primary)
        .and_then(|()| {
            own.public_subkeys
                .iter()
                .try_for_each(|subkey| subkey.verify_bindings(&primary))
        })
        .map_err(|error| CryptoError::KeyParse(format!("public key verification: {error}")))?;
    Ok(key)
}

/// Only the signatures the key made itself on its user ids: rpgp checks every signature of a
/// user id as a self-signature, and refuses the certifications other keys made, such as those
/// of the users on a shared metadata key (`OpenPGP.js` `signAllUsers`). They are kept in the
/// key read, and checked by [`keys::key_certifications`].
fn keep_own_signatures(
    details: &mut pgp::composed::SignedKeyDetails,
    fingerprint: &pgp::types::Fingerprint,
    key_id: pgp::types::KeyId,
) {
    for user in &mut details.users {
        user.signatures
            .retain(|signature| is_own(signature, fingerprint, key_id));
    }
    for attribute in &mut details.user_attributes {
        attribute
            .signatures
            .retain(|signature| is_own(signature, fingerprint, key_id));
    }
}

/// Whether `signature` names the key of `fingerprint` as its issuer, or names none.
fn is_own(
    signature: &pgp::packet::Signature,
    fingerprint: &pgp::types::Fingerprint,
    key_id: pgp::types::KeyId,
) -> bool {
    let (fingerprints, key_ids) = (signature.issuer_fingerprint(), signature.issuer_key_id());
    (fingerprints.is_empty() && key_ids.is_empty())
        || fingerprints.contains(&fingerprint)
        || key_ids.contains(&&key_id)
}

/// The signatures `key` made on itself, the only ones that say when it expires, what it may do
/// and what it prefers: those of its user ids it issued, and its direct key signatures. They
/// were verified when the key was read; the certifications of other keys were not, and anyone
/// can add one to a public key.
fn self_signatures(key: &SignedPublicKey) -> impl Iterator<Item = &pgp::packet::Signature> {
    let (fingerprint, key_id) = (key.fingerprint(), key.legacy_key_id());
    key.details
        .users
        .iter()
        .flat_map(|user| &user.signatures)
        .filter(move |signature| is_own(signature, &fingerprint, key_id))
        .chain(&key.details.direct_signatures)
}

fn decrypt_message(
    armored_message: &str,
    private_key: &SignedSecretKey,
    passphrase: &str,
) -> Result<Vec<u8>, CryptoError> {
    content(decrypt_for(
        parse_message(armored_message)?,
        private_key,
        passphrase,
    )?)
}

/// Decrypt with `private_key`; refused unless a valid signature of one of `signers` covers the
/// literal data.
fn decrypt_and_verify(
    armored_message: &str,
    private_key: &SignedSecretKey,
    passphrase: &str,
    signers: &[&SignedPublicKey],
) -> Result<Vec<u8>, CryptoError> {
    let (message, data) = read(decrypt_for(
        parse_message(armored_message)?,
        private_key,
        passphrase,
    )?)?;
    if keys::signature_checks(&message, signers)
        .iter()
        .any(|check| check.valid)
    {
        return Ok(data);
    }
    Err(CryptoError::Verify(
        "no valid signature of the expected keys".into(),
    ))
}

/// Decrypt `message` with what `ring` holds. Besides SEIPD v1 and v2, the GnuPG AEAD (OCB)
/// container is read: the server encrypts with GnuPG, which uses it for keys that ask for it.
fn decrypt<'a>(message: Message<'a>, mut ring: TheRing<'_>) -> Result<Message<'a>, CryptoError> {
    ring.decrypt_options = DecryptionOptions::new().enable_gnupg_aead();
    message
        .decrypt_the_ring(ring, true)
        .map(|(decrypted, _)| decrypted)
        .map_err(|error| CryptoError::Decrypt(error.to_string()))
}

/// The symmetric algorithm of a SEIPD v2 (AEAD) message, whose session key has no algorithm;
/// `None` for the other containers.
fn seipd_v2_algorithm(message: &Message<'_>) -> Option<SymmetricKeyAlgorithm> {
    let Message::Encrypted {
        edata: Edata::SymEncryptedProtectedData { reader },
        ..
    } = message
    else {
        return None;
    };
    match reader.config() {
        ProtectedDataConfig::Seipd(SymEncryptedProtectedDataConfig::V2 { sym_alg, .. }) => {
            Some(*sym_alg)
        }
        _ => None,
    }
}

/// The key to decrypt `message` with: SEIPD v2 session keys carry no algorithm.
fn plain_session_key(session_key: &SessionKey, message: &Message<'_>) -> PlainSessionKey {
    let key = RawSessionKey::from(session_key.key().to_vec());
    if seipd_v2_algorithm(message).is_some() {
        PlainSessionKey::V6 { key }
    } else {
        PlainSessionKey::V3_4 {
            sym_alg: session_key.algorithm().into(),
            key,
        }
    }
}

fn decrypt_message_keeping_session_key(
    armored_message: &str,
    private_key: &SignedSecretKey,
    passphrase: &str,
) -> Result<(Vec<u8>, SessionKey), CryptoError> {
    let failure = |reason: String| CryptoError::Decrypt(reason);
    let message = parse_message(armored_message)?;
    if !matches!(message, Message::Encrypted { .. }) {
        return Err(failure("not an encrypted message".into()));
    }
    let password = Password::from(passphrase);
    let plain_key = session_key_of(&message, private_key, &password)
        .ok_or_else(|| failure("no session key for this key".into()))?;
    let (algorithm, key) = match &plain_key {
        PlainSessionKey::V3_4 { sym_alg, key } => (*sym_alg, key),
        PlainSessionKey::V6 { key } => (
            seipd_v2_algorithm(&message)
                .ok_or_else(|| failure("a v6 session key outside SEIPD v2".into()))?,
            key,
        ),
        PlainSessionKey::V5 { .. } => {
            return Err(failure("unsupported session key version".into()))
        }
    };
    let session_key = SessionKey::new(u8::from(algorithm), key.as_ref().to_vec());
    let ring = TheRing {
        session_keys: vec![plain_key],
        ..TheRing::default()
    };
    Ok((content(decrypt(message, ring)?)?, session_key))
}

fn decrypt_with_session_key(
    armored_message: &str,
    session_key: &SessionKey,
) -> Result<Vec<u8>, CryptoError> {
    let message = parse_message(armored_message)?;
    let ring = TheRing {
        session_keys: vec![plain_session_key(session_key, &message)],
        ..TheRing::default()
    };
    content(decrypt(message, ring)?)
}

fn parse_message(armored_message: &str) -> Result<Message<'_>, CryptoError> {
    Message::from_armor(armored_message.as_bytes())
        .map(|(message, _)| message)
        .map_err(|error| CryptoError::Decrypt(format!("parse message: {error}")))
}

/// The literal content of a decrypted message, decompressed (GnuPG, the Passbolt server,
/// compresses by default). Text keeps the LF line endings it was written with, as OpenPGP.js
/// reads it: the literal carries CR LF.
fn content(message: Message<'_>) -> Result<Vec<u8>, CryptoError> {
    read(message).map(|(_, data)| data)
}

/// The literal content of `message`, as [`content`] gives it, and the message read to the end,
/// whose signatures can then be checked.
fn read(mut message: Message<'_>) -> Result<(Message<'_>, Vec<u8>), CryptoError> {
    if message.is_compressed() {
        message = message
            .decompress()
            .map_err(|error| CryptoError::Decrypt(format!("decompress: {error}")))?;
    }
    let is_text = message
        .literal_data_header()
        .is_some_and(|header| matches!(header.mode(), DataMode::Utf8 | DataMode::Text));
    let data = message
        .as_data_vec()
        .map_err(|error| CryptoError::Decrypt(format!("read: {error}")))?;
    if !is_text {
        return Ok((message, data));
    }
    let data = String::from_utf8(data)
        .map_or_else(std::string::FromUtf8Error::into_bytes, |text| {
            text.replace("\r\n", "\n").into_bytes()
        });
    Ok((message, data))
}

fn encrypt_message(
    plaintext: &[u8],
    recipients: &[&SignedPublicKey],
    post_quantum: bool,
) -> Result<String, CryptoError> {
    encrypt(
        plaintext.to_vec(),
        DataMode::Binary,
        &[],
        recipients,
        post_quantum,
    )
}

/// A private key and its passphrase.
struct SigningKey<'a> {
    key: &'a SignedSecretKey,
    passphrase: &'a str,
}

fn sign_and_encrypt(
    plaintext: &str,
    signers: &[SigningKey<'_>],
    recipients: &[&SignedPublicKey],
    post_quantum: bool,
) -> Result<String, CryptoError> {
    // UTF-8 literals are written with CR LF line endings.
    let text = plaintext.replace("\r\n", "\n").replace('\n', "\r\n");
    encrypt(
        text.into_bytes(),
        DataMode::Utf8,
        signers,
        recipients,
        post_quantum,
    )
}

/// One session key packet per recipient key, primary key or subkey, whichever the SEIPD
/// version of `builder`.
macro_rules! encrypt_to_each {
    ($builder:ident, $keys:expr, $rng:expr) => {
        for key in $keys {
            match key {
                EncryptionKey::Subkey(subkey) => {
                    $builder.encrypt_to_key($rng, &FastPublic(*subkey))
                }
                EncryptionKey::Primary(primary_key) => {
                    $builder.encrypt_to_key($rng, &FastPublic(*primary_key))
                }
            }
            .map_err(|error| CryptoError::Encrypt(error.to_string()))?;
        }
    };
}

fn encrypt(
    data: Vec<u8>,
    mode: DataMode,
    signers: &[SigningKey<'_>],
    recipients: &[&SignedPublicKey],
    post_quantum: bool,
) -> Result<String, CryptoError> {
    let now = chrono::Utc::now();
    let keys = recipients
        .iter()
        .map(|recipient| encryption_key(recipient, &now, post_quantum))
        .collect::<Result<Vec<_>, _>>()?;
    let mut rng = rand::thread_rng();
    let signing_keys = fast_signers(signers);
    let builder = MessageBuilder::from_bytes("", data);
    if let Some((algorithm, aead)) = aead_cipher_suite(recipients) {
        let mut builder = builder.seipd_v2(&mut rng, algorithm, aead, AEAD_CHUNK_SIZE);
        encrypt_to_each!(builder, &keys, &mut rng);
        return sign_and_armor(builder, mode, signers, &signing_keys);
    }
    let mut builder = builder.seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
    encrypt_to_each!(builder, &keys, &mut rng);
    sign_and_armor(builder, mode, signers, &signing_keys)
}

/// The signing keys of `signers`, to give [`sign_and_armor`]: they must outlive the builder.
fn fast_signers<'a>(signers: &'a [SigningKey<'_>]) -> Vec<FastSigner<'a>> {
    signers
        .iter()
        .map(|signer| FastSigner(&signer.key.primary_key))
        .collect()
}

fn sign_and_armor<'a, E: Encryption>(
    mut builder: MessageBuilder<'a, DummyReader, E>,
    mode: DataMode,
    signers: &[SigningKey<'_>],
    keys: &'a [FastSigner<'a>],
) -> Result<String, CryptoError> {
    builder
        .data_mode(mode)
        .map_err(|error| CryptoError::Encrypt(error.to_string()))?;
    if mode == DataMode::Utf8 {
        builder.sign_text();
    }
    for (signer, key) in signers.iter().zip(keys) {
        builder.sign(
            key,
            Password::from(signer.passphrase),
            HashAlgorithm::Sha256,
        );
    }
    builder
        .to_armored_string(rand::thread_rng(), ArmorOptions::default())
        .map_err(|error| CryptoError::Encrypt(format!("armor: {error}")))
}

/// The chunk size OpenPGP.js writes SEIPD v2 with.
const AEAD_CHUNK_SIZE: ChunkSize = ChunkSize::C256KiB;

/// The SEIPD v2 cipher suite of a message for `recipients`, as `OpenPGP.js` and gopenpgp choose
/// it: only when every key asks for SEIPD v2, the first suite they all prefer, else AES-128 OCB,
/// which every SEIPD v2 reader supports. `None` writes SEIPD v1.
fn aead_cipher_suite(
    recipients: &[&SignedPublicKey],
) -> Option<(SymmetricKeyAlgorithm, AeadAlgorithm)> {
    use SymmetricKeyAlgorithm::{AES128, AES256};
    const DESIRED: [(SymmetricKeyAlgorithm, AeadAlgorithm); 3] = [
        (AES256, AeadAlgorithm::Gcm),
        (AES256, AeadAlgorithm::Ocb),
        (AES128, AeadAlgorithm::Gcm),
    ];
    let preferences = recipients
        .iter()
        .map(|recipient| primary_self_signature(recipient))
        .collect::<Option<Vec<_>>>()?;
    let seipd_v2 = !preferences.is_empty()
        && preferences
            .iter()
            .all(|signature| signature.features().is_some_and(Features::seipd_v2));
    if !seipd_v2 {
        return None;
    }
    let preferred_by_all = DESIRED.into_iter().find(|suite| {
        preferences
            .iter()
            .all(|signature| signature.preferred_aead_algs().contains(suite))
    });
    Some(preferred_by_all.unwrap_or((AES128, AeadAlgorithm::Ocb)))
}

/// The self-signature holding the preferences of `key`: the direct key signature of a v6 key,
/// else the newest certification of its primary user ID (of any user ID if none is primary).
fn primary_self_signature(key: &SignedPublicKey) -> Option<&pgp::packet::Signature> {
    let newest = |signature: &&pgp::packet::Signature| {
        signature.created().map(pgp::types::Timestamp::as_secs)
    };
    if key.primary_key.version() == KeyVersion::V6 {
        return key.details.direct_signatures.iter().max_by_key(newest);
    }
    let (fingerprint, key_id) = (key.fingerprint(), key.legacy_key_id());
    key.details
        .users
        .iter()
        .flat_map(|user| &user.signatures)
        .filter(|signature| is_own(signature, &fingerprint, key_id))
        .max_by_key(|signature| (signature.is_primary(), newest(signature)))
}

/// The key a message for `key` is encrypted with.
enum EncryptionKey<'a> {
    Subkey(&'a pgp::packet::PublicSubkey),
    Primary(&'a pgp::packet::PublicKey),
}

/// What a message for `key` is encrypted with at `now`, as `OpenPGP.js` chooses it: the newest
/// valid subkey flagged for encryption, else the primary key when it may encrypt. A revoked or
/// expired key is refused, like the browser extension refuses it. Among valid subkeys, an
/// ML-KEM one comes first when `post_quantum`, a classical one otherwise.
fn encryption_key<'a>(
    key: &'a SignedPublicKey,
    now: &chrono::DateTime<chrono::Utc>,
    post_quantum: bool,
) -> Result<EncryptionKey<'a>, CryptoError> {
    use pgp::packet::{Signature, SignatureType, SubpacketData};

    let now = now.timestamp();
    let fingerprint = hex::encode_upper(key.fingerprint().as_bytes());
    if !key.details.revocation_signatures.is_empty() {
        return Err(CryptoError::Encrypt(format!(
            "key {fingerprint} is revoked"
        )));
    }
    let self_signatures: Vec<&Signature> = self_signatures(key).collect();
    // The longest validity its self-signatures give, from its creation.
    let validity = self_signatures
        .iter()
        .filter_map(|signature| signature.key_expiration_time())
        .map(|validity| i64::from(validity.as_secs()))
        .max();
    let created = i64::from(key.primary_key.created_at().as_secs());
    if let Some(expires_at) = validity
        .map(|validity| created + validity)
        .filter(|expires_at| *expires_at <= now)
    {
        let date = chrono::DateTime::from_timestamp(expires_at, 0).unwrap_or_default();
        return Err(CryptoError::Encrypt(format!(
            "key {fingerprint} expired on {date}"
        )));
    }
    let flags_encryption = |signature: &Signature| {
        let flags = signature.key_flags();
        flags.encrypt_comms() || flags.encrypt_storage()
    };
    let valid_subkey = key
        .public_subkeys
        .iter()
        .filter(|subkey| {
            let revoked = subkey
                .signatures
                .iter()
                .any(|signature| signature.typ() == Some(SignatureType::SubkeyRevocation));
            let binding = subkey
                .signatures
                .iter()
                .filter(|signature| signature.typ() == Some(SignatureType::SubkeyBinding))
                .max_by_key(|signature| signature.created().map(pgp::types::Timestamp::as_secs));
            let subkey_created = i64::from(subkey.key.created_at().as_secs());
            let valid_binding = binding.is_some_and(|binding| {
                flags_encryption(binding)
                    && binding
                        .key_expiration_time()
                        .is_none_or(|validity| subkey_created + i64::from(validity.as_secs()) > now)
            });
            subkey.key.algorithm().can_encrypt() && !revoked && valid_binding
        })
        .max_by_key(|subkey| {
            (
                subkey.key.algorithm().is_pqc() == post_quantum,
                subkey.key.created_at().as_secs(),
            )
        });
    if let Some(subkey) = valid_subkey {
        return Ok(EncryptionKey::Subkey(&subkey.key));
    }
    // A key without key flags (older keys) may encrypt with whatever its algorithm allows.
    let without_flags = self_signatures.iter().all(|signature| {
        signature.config().is_none_or(|config| {
            !config
                .hashed_subpackets
                .iter()
                .any(|subpacket| matches!(subpacket.data, SubpacketData::KeyFlags(_)))
        })
    });
    if key.primary_key.algorithm().can_encrypt()
        && (without_flags
            || self_signatures
                .iter()
                .any(|signature| flags_encryption(signature)))
    {
        return Ok(EncryptionKey::Primary(&key.primary_key));
    }
    Err(CryptoError::Encrypt(format!(
        "key {fingerprint} has no valid encryption key"
    )))
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    const SERVER_PRIVATE: &str = include_str!("../../tests/fixtures/keys/server_private.asc");
    const SERVER_PUBLIC: &str = include_str!("../../tests/fixtures/keys/server_public.asc");
    const METADATA_PRIVATE: &str = include_str!("../../tests/fixtures/keys/metadata_private.asc");
    const METADATA_PUBLIC: &str = include_str!("../../tests/fixtures/keys/metadata_public.asc");

    /// Fixture keypair without passphrase.
    const ERIN_PUBLIC: &str = include_str!("../../tests/fixtures/keys/erin_public.asc");
    const ERIN_PRIVATE: &str = include_str!("../../tests/fixtures/keys/erin_private.asc");
    /// Erin's key asking for SEIPD v2: see `tests/fixtures/keys/README.md`.
    const ERIN_SEIPD_V2_PUBLIC: &str =
        include_str!("../../tests/fixtures/keys/erin_seipd_v2_public.asc");
    /// Written by OpenPGP.js: see `tests/fixtures/messages/README.md`.
    const SEIPD_V2_MESSAGE: &str = include_str!("../../tests/fixtures/messages/erin_seipd_v2.asc");
    const GNUPG_AEAD_MESSAGE: &str =
        include_str!("../../tests/fixtures/messages/erin_gnupg_aead.asc");
    /// Passbolt server test keys: see `tests/fixtures/keys/README.md`.
    const EXPIRED_PUBLIC: &str = include_str!("../../tests/fixtures/keys/expired_public.asc");
    const EXPIRED_PRIMARY_PUBLIC: &str =
        include_str!("../../tests/fixtures/keys/expired_primary_public.asc");
    const REVOKED_PUBLIC: &str = include_str!("../../tests/fixtures/keys/revoked_public.asc");
    /// An RSA key with an RSA subkey to encrypt.
    const ADA_PUBLIC: &str = include_str!("../../tests/fixtures/account_recovery/ada_public.asc");
    /// Erin's key with a certification of the server key that gives it one second to live.
    const FOREIGN_CERTIFICATION_PUBLIC: &str =
        include_str!("../../tests/fixtures/keys/erin_foreign_certification_public.asc");
    const REVOKED_SUBKEY_PUBLIC: &str =
        include_str!("../../tests/fixtures/keys/revoked_subkey_public.asc");

    fn at(date: &str) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339(date).unwrap().to_utc()
    }

    fn refusal(public: &str, now: &chrono::DateTime<chrono::Utc>) -> String {
        let key = parse_public_key(public).unwrap();
        match encryption_key(&key, now, false) {
            Ok(_) => panic!("the key is accepted"),
            Err(error) => error.to_string(),
        }
    }

    #[rstest]
    #[case::revoked(REVOKED_PUBLIC, "is revoked")]
    #[case::expired(EXPIRED_PUBLIC, "expired on 2018-05-02")]
    #[case::expired_primary_with_a_valid_subkey(EXPIRED_PRIMARY_PUBLIC, "expired on 2024-08-22")]
    #[case::only_subkey_revoked(REVOKED_SUBKEY_PUBLIC, "no valid encryption key")]
    fn test_unusable_recipient_keys_are_refused(#[case] public: &str, #[case] reason: &str) {
        let refusal = refusal(public, &chrono::Utc::now());

        assert!(refusal.contains(reason), "{refusal}");
    }

    #[test]
    fn test_a_key_is_refused_from_its_expiry_on() {
        let key = parse_public_key(EXPIRED_PUBLIC).unwrap();

        assert!(encryption_key(&key, &at("2018-05-02T04:59:34Z"), false).is_ok());
        assert!(encryption_key(&key, &at("2018-05-02T04:59:35Z"), false).is_err());
    }

    #[test]
    fn test_a_message_for_a_revoked_key_is_not_written() {
        let revoked = parse_public_key(REVOKED_PUBLIC).unwrap();
        let (_, server_public) = keypair(SERVER_PRIVATE, SERVER_PUBLIC);

        let error = encrypt_message(b"secret", &[&server_public, &revoked], false).unwrap_err();

        assert!(error.to_string().contains("is revoked"), "{error}");
    }

    #[rstest]
    #[case::subkey_of_an_ecc_key(ERIN_PUBLIC, true)]
    #[case::primary_flagged_for_encryption(SERVER_PUBLIC, false)]
    fn test_the_encryption_key_is_the_flagged_one(#[case] public: &str, #[case] subkey: bool) {
        let key = parse_public_key(public).unwrap();

        let chosen = encryption_key(&key, &chrono::Utc::now(), false)
            .ok()
            .unwrap();

        assert_eq!(matches!(chosen, EncryptionKey::Subkey(_)), subkey);
    }

    #[test]
    fn test_the_certification_of_another_key_does_not_expire_the_key() {
        let key = parse_public_key(FOREIGN_CERTIFICATION_PUBLIC).unwrap();

        let chosen = encryption_key(&key, &chrono::Utc::now(), false);

        assert!(chosen.is_ok(), "{:?}", chosen.err());
    }

    #[test]
    fn test_the_certification_of_another_key_is_not_the_expiry_of_the_key() {
        let info = key_info(FOREIGN_CERTIFICATION_PUBLIC).unwrap();

        assert_eq!((info.expires, info.can_encrypt), (None, true));
    }

    #[test]
    fn test_the_preferences_of_a_key_are_those_it_signed() {
        let key = parse_public_key(FOREIGN_CERTIFICATION_PUBLIC).unwrap();

        let preferences = primary_self_signature(&key).unwrap();

        assert!(preferences
            .issuer_fingerprint()
            .contains(&&key.fingerprint()));
    }

    /// A signature the server key makes now, over `hash`.
    fn server_signature(hash: HashAlgorithm) -> pgp::packet::Signature {
        let server = parse_private_key(SERVER_PRIVATE).unwrap();
        DetachedSignature::sign_binary_data(
            rand::thread_rng(),
            &server.primary_key,
            &Password::empty(),
            hash,
            b"data".as_slice(),
        )
        .unwrap()
        .signature
    }

    #[rstest]
    #[case::sha256(HashAlgorithm::Sha256, true)]
    #[case::sha1(HashAlgorithm::Sha1, false)]
    #[case::md5(HashAlgorithm::Md5, false)]
    #[case::ripemd160(HashAlgorithm::Ripemd160, false)]
    fn test_a_signature_over_a_weak_hash_does_not_count(
        #[case] hash: HashAlgorithm,
        #[case] counts: bool,
    ) {
        let key = parse_public_key(SERVER_PUBLIC).unwrap();
        let signature = server_signature(hash);

        let signed = signed_by(&[&key], None, |_| Some(&signature), |_| Some(&signature));

        assert_eq!(signed, counts);
    }

    #[rstest]
    #[case::revoked(REVOKED_PUBLIC)]
    #[case::expired_when_it_signed(EXPIRED_PUBLIC)]
    fn test_the_signature_of_an_unusable_key_does_not_count(#[case] public: &str) {
        let key = parse_public_key(public).unwrap();
        let signature = server_signature(HashAlgorithm::Sha256);

        let signed = signed_by(&[&key], None, |_| Some(&signature), |_| Some(&signature));

        assert!(!signed);
    }

    #[test]
    fn test_a_subkey_bound_to_encrypt_does_not_sign() {
        let key = parse_public_key(ADA_PUBLIC).unwrap();
        let subkey = key.public_subkeys.first().unwrap();

        assert!(subkey.key.algorithm().can_sign());
        assert!(!subkey_may_sign(subkey));
    }

    fn keypair(private: &str, public: &str) -> (SignedSecretKey, SignedPublicKey) {
        (
            parse_private_key(private).unwrap(),
            parse_public_key(public).unwrap(),
        )
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let (secret, public) = keypair(SERVER_PRIVATE, SERVER_PUBLIC);

        let armored = encrypt_message(b"secret", &[&public], false).unwrap();

        assert_eq!(decrypt_message(&armored, &secret, "").unwrap(), b"secret");
    }

    #[test]
    fn test_encrypt_for_multiple_keys() {
        let (server_secret, server_public) = keypair(SERVER_PRIVATE, SERVER_PUBLIC);
        let (metadata_secret, metadata_public) = keypair(METADATA_PRIVATE, METADATA_PUBLIC);

        let armored = encrypt_message(b"both", &[&server_public, &metadata_public], false).unwrap();

        assert_eq!(
            decrypt_message(&armored, &server_secret, "").unwrap(),
            b"both"
        );
        assert_eq!(
            decrypt_message(&armored, &metadata_secret, "").unwrap(),
            b"both"
        );
    }

    #[test]
    fn test_decrypt_compressed_message() {
        use pgp::types::CompressionAlgorithm;
        let (secret, public) = keypair(SERVER_PRIVATE, SERVER_PUBLIC);
        let mut rng = rand::thread_rng();
        let mut builder = MessageBuilder::from_bytes("", &b"gpgauthv1.3.0"[..])
            .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
        builder.compression(CompressionAlgorithm::ZLIB);
        builder.encrypt_to_key(&mut rng, &public).unwrap();
        let armored = builder
            .to_armored_string(&mut rng, ArmorOptions::default())
            .unwrap();

        assert_eq!(
            decrypt_message(&armored, &secret, "").unwrap(),
            b"gpgauthv1.3.0"
        );
    }

    #[test]
    fn test_decrypt_with_another_key_fails() {
        let (_, server_public) = keypair(SERVER_PRIVATE, SERVER_PUBLIC);
        let (metadata_secret, _) = keypair(METADATA_PRIVATE, METADATA_PUBLIC);

        let armored = encrypt_message(b"secret", &[&server_public], false).unwrap();

        assert!(decrypt_message(&armored, &metadata_secret, "").is_err());
    }

    /// Decrypt `armored`, checking it is a text literal signed by exactly `signers`, over the
    /// literal data as other `OpenPGP` implementations check them.
    fn verified_text(
        armored: &str,
        secret: &SignedSecretKey,
        signers: &[&SignedPublicKey],
    ) -> String {
        let mut message = parse_message(armored)
            .unwrap()
            .decrypt(&Password::empty(), secret)
            .unwrap();
        let Message::Signed { reader, .. } = &message else {
            panic!("not signed")
        };
        assert_eq!(reader.num_signatures(), signers.len(), "signature count");
        let text = message.as_data_string().unwrap();
        assert!(
            matches!(
                message
                    .literal_data_header()
                    .map(pgp::packet::LiteralDataHeader::mode),
                Some(DataMode::Utf8)
            ),
            "not a text literal"
        );
        let verifying: Vec<&dyn VerifyingKey> = signers
            .iter()
            .map(|signer| &signer.primary_key as &dyn VerifyingKey)
            .collect();
        for (result, signer) in message
            .verify_nested(&verifying)
            .unwrap()
            .iter()
            .zip(signers)
        {
            assert!(
                matches!(result, pgp::composed::VerificationResult::Valid(_)),
                "not signed by {}",
                hex::encode_upper(signer.fingerprint().as_bytes())
            );
        }
        text.replace("\r\n", "\n")
    }

    #[test]
    fn test_sign_and_encrypt_signs_with_every_signer() {
        let (server_secret, server_public) = keypair(SERVER_PRIVATE, SERVER_PUBLIC);
        let (metadata_secret, metadata_public) = keypair(METADATA_PRIVATE, METADATA_PUBLIC);
        let signers = [
            SigningKey {
                key: &server_secret,
                passphrase: "",
            },
            SigningKey {
                key: &metadata_secret,
                passphrase: "",
            },
        ];

        let armored = sign_and_encrypt("signed é", &signers, &[&metadata_public], false).unwrap();

        assert_eq!(
            verified_text(
                &armored,
                &metadata_secret,
                &[&metadata_public, &server_public]
            ),
            "signed é"
        );
    }

    fn signed_by_server(recipient: &SignedPublicKey) -> String {
        let (server_secret, _) = keypair(SERVER_PRIVATE, SERVER_PUBLIC);
        let signer = SigningKey {
            key: &server_secret,
            passphrase: "",
        };
        sign_and_encrypt("signed", &[signer], &[recipient], false).unwrap()
    }

    #[test]
    fn test_a_message_signed_by_the_expected_key_is_verified() {
        let (metadata_secret, metadata_public) = keypair(METADATA_PRIVATE, METADATA_PUBLIC);
        let server_public = parse_public_key(SERVER_PUBLIC).unwrap();
        let armored = signed_by_server(&metadata_public);

        let plaintext =
            decrypt_and_verify(&armored, &metadata_secret, "", &[&server_public]).unwrap();

        assert_eq!(plaintext, b"signed");
    }

    #[test]
    fn test_one_of_the_expected_keys_is_enough() {
        let (metadata_secret, metadata_public) = keypair(METADATA_PRIVATE, METADATA_PUBLIC);
        let server_public = parse_public_key(SERVER_PUBLIC).unwrap();
        let armored = signed_by_server(&metadata_public);

        let plaintext = decrypt_and_verify(
            &armored,
            &metadata_secret,
            "",
            &[&metadata_public, &server_public],
        )
        .unwrap();

        assert_eq!(plaintext, b"signed");
    }

    #[test]
    fn test_a_message_signed_by_another_key_is_refused() {
        let (metadata_secret, metadata_public) = keypair(METADATA_PRIVATE, METADATA_PUBLIC);
        let armored = signed_by_server(&metadata_public);

        let error =
            decrypt_and_verify(&armored, &metadata_secret, "", &[&metadata_public]).unwrap_err();

        assert!(matches!(error, CryptoError::Verify(_)), "{error}");
    }

    #[test]
    fn test_an_unsigned_message_is_refused() {
        let (metadata_secret, metadata_public) = keypair(METADATA_PRIVATE, METADATA_PUBLIC);
        let armored = encrypt_message(b"unsigned", &[&metadata_public], false).unwrap();

        let error =
            decrypt_and_verify(&armored, &metadata_secret, "", &[&metadata_public]).unwrap_err();

        assert!(matches!(error, CryptoError::Verify(_)), "{error}");
    }

    #[test]
    fn test_a_kept_session_key_decrypts_the_message_again() {
        let (secret, public) = keypair(SERVER_PRIVATE, SERVER_PUBLIC);
        let armored = encrypt_message(b"metadata", &[&public], false).unwrap();

        let (plaintext, session_key) =
            decrypt_message_keeping_session_key(&armored, &secret, "").unwrap();
        let stored = SessionKey::parse(&session_key.to_passbolt_string()).unwrap();

        assert_eq!(plaintext, b"metadata");
        assert_eq!(
            decrypt_with_session_key(&armored, &stored).unwrap(),
            b"metadata"
        );
        assert!(session_key.to_passbolt_string().starts_with("9:"));
    }

    #[test]
    fn test_a_session_key_of_another_message_fails() {
        let (secret, public) = keypair(SERVER_PRIVATE, SERVER_PUBLIC);
        let first = encrypt_message(b"first", &[&public], false).unwrap();
        let second = encrypt_message(b"second", &[&public], false).unwrap();
        let (_, session_key) = decrypt_message_keeping_session_key(&first, &secret, "").unwrap();

        assert!(decrypt_with_session_key(&second, &session_key).is_err());
    }

    #[rstest]
    #[case::seipd_v2(SEIPD_V2_MESSAGE)]
    #[case::gnupg_aead(GNUPG_AEAD_MESSAGE)]
    fn test_aead_messages_are_decrypted(#[case] armored: &str) {
        let erin = parse_private_key(ERIN_PRIVATE).unwrap();

        let plaintext = decrypt_message(armored, &erin, "erin-passphrase").unwrap();

        assert_eq!(plaintext, b"line one\nline two");
    }

    #[rstest]
    #[case::seipd_v2(SEIPD_V2_MESSAGE, "9:")]
    #[case::gnupg_aead(GNUPG_AEAD_MESSAGE, "7:")]
    fn test_the_session_key_of_an_aead_message_decrypts_it_again(
        #[case] armored: &str,
        #[case] algorithm: &str,
    ) {
        let erin = parse_private_key(ERIN_PRIVATE).unwrap();

        let (_, session_key) =
            decrypt_message_keeping_session_key(armored, &erin, "erin-passphrase").unwrap();
        let stored = SessionKey::parse(&session_key.to_passbolt_string()).unwrap();

        assert!(
            session_key.to_passbolt_string().starts_with(algorithm),
            "{}",
            session_key.to_passbolt_string()
        );
        assert_eq!(
            decrypt_with_session_key(armored, &stored).unwrap(),
            b"line one\nline two"
        );
    }

    /// The SEIPD v2 cipher suite `armored` is written with, `None` for SEIPD v1.
    fn cipher_suite_of(armored: &str) -> Option<(SymmetricKeyAlgorithm, AeadAlgorithm)> {
        let message = parse_message(armored).unwrap();
        let Message::Encrypted {
            edata: Edata::SymEncryptedProtectedData { reader },
            ..
        } = &message
        else {
            panic!("not a SEIPD message");
        };
        match reader.config() {
            ProtectedDataConfig::Seipd(SymEncryptedProtectedDataConfig::V2 {
                sym_alg,
                aead,
                ..
            }) => Some((*sym_alg, *aead)),
            _ => None,
        }
    }

    #[rstest]
    #[case::asking_for_seipd_v2(&[ERIN_SEIPD_V2_PUBLIC], Some((SymmetricKeyAlgorithm::AES256, AeadAlgorithm::Gcm)))]
    #[case::not_asking(&[ERIN_PUBLIC], None)]
    #[case::not_all_asking(&[ERIN_SEIPD_V2_PUBLIC, SERVER_PUBLIC], None)]
    fn test_seipd_v2_is_written_when_every_recipient_asks_for_it(
        #[case] recipients: &[&str],
        #[case] cipher_suite: Option<(SymmetricKeyAlgorithm, AeadAlgorithm)>,
    ) {
        let keys: Vec<SignedPublicKey> = recipients
            .iter()
            .map(|public| parse_public_key(public).unwrap())
            .collect();

        let armored = encrypt_message(b"secret", &keys.iter().collect::<Vec<_>>(), false).unwrap();

        assert_eq!(cipher_suite_of(&armored), cipher_suite);
    }

    #[test]
    fn test_a_seipd_v2_message_is_decrypted_with_its_session_key() {
        let erin = parse_private_key(ERIN_PRIVATE).unwrap();
        let recipient = parse_public_key(ERIN_SEIPD_V2_PUBLIC).unwrap();
        let armored = encrypt_message(b"secret", &[&recipient], false).unwrap();

        let (plaintext, session_key) =
            decrypt_message_keeping_session_key(&armored, &erin, "erin-passphrase").unwrap();

        assert_eq!(plaintext, b"secret");
        assert_eq!(
            decrypt_with_session_key(&armored, &session_key).unwrap(),
            b"secret"
        );
    }

    fn erin() -> PrivateKey {
        PrivateKey {
            key: parse_private_key(ERIN_PRIVATE).unwrap(),
            unlocked: Mutex::new(None),
        }
    }

    #[test]
    fn test_the_unlocked_key_is_kept_for_its_passphrase() {
        let key = erin();

        let first = key.unlock("erin-passphrase").unwrap();
        let second = key.unlock("erin-passphrase").unwrap();

        assert!(Arc::ptr_eq(&first, &second));
    }

    #[test]
    fn test_a_wrong_passphrase_does_not_forget_the_unlocked_key() {
        let key = erin();
        let unlocked = key.unlock("erin-passphrase").unwrap();

        assert!(key.unlock("wrong").is_err());
        assert!(Arc::ptr_eq(
            &unlocked,
            &key.unlock("erin-passphrase").unwrap()
        ));
    }

    #[test]
    fn test_a_wrong_passphrase_unlocks_nothing() {
        let key = erin();

        assert!(key.unlock("wrong").is_err());
        assert!(key.unlocked.lock().unwrap().is_none());
    }

    #[test]
    fn test_the_unlocked_key_decrypts() {
        let key = erin();
        let recipient = parse_public_key(ERIN_PUBLIC).unwrap();
        let armored = encrypt_message(b"secret", &[&recipient], false).unwrap();

        let unlocked = key.unlock("erin-passphrase").unwrap();

        assert_eq!(
            decrypt_message(&armored, &unlocked, UNLOCKED).unwrap(),
            b"secret"
        );
    }

    fn private_key(armored: &str) -> PrivateKey {
        PrivateKey {
            key: parse_private_key(armored).unwrap(),
            unlocked: Mutex::new(None),
        }
    }

    /// Going to the pool costs tens of microseconds: only for the S2K and RSA.
    #[test]
    fn test_only_the_s2k_and_rsa_go_to_the_pool() {
        let erin = private_key(ERIN_PRIVATE);
        assert!(erin.is_slow("erin-passphrase"), "its S2K is still to run");
        erin.unlock("erin-passphrase").unwrap();
        assert!(!erin.is_slow("erin-passphrase"), "unlocked Ed25519/X25519");
        assert!(erin.is_slow("another passphrase"), "another S2K to run");

        let metadata = private_key(METADATA_PRIVATE);
        metadata.unlock("").unwrap();
        assert!(metadata.is_slow(""), "RSA, even unlocked");
    }
}
