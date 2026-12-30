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

//! Keys and messages written as the browser extension writes them with `OpenPGP.js`: key
//! generation, revocation, certification, password encryption, and the signatures of a message
//! one by one.
//!
//! They read and write armored keys with rPGP, whatever the engine of the client: a key the SDK
//! generates is read by every engine.

use chrono::{DateTime, TimeZone, Utc};
use pgp::composed::{
    ArmorOptions, KeyType, Message, MessageBuilder, SecretKeyParamsBuilder, SignedPublicKey,
    SignedSecretKey, SubkeyParamsBuilder,
};
use pgp::crypto::ecc_curve::ECCCurve;
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::PacketTrait;
use pgp::packet::{RevocationCode, SignatureConfig, SignatureType, Subpacket, SubpacketData};
use pgp::types::{CompressionAlgorithm, KeyDetails, Password, StringToKey, Timestamp};
use zeroize::Zeroizing;

use super::{
    parse_message, parse_private_key, parse_public_key, read, run, signed_by, FastPublic,
    SigningKey,
};
use crate::crypto::login_challenge::refuse_login_challenge;
use crate::crypto::CryptoFuture;
use crate::error::CryptoError;

/// The algorithm of a key to generate, as Passbolt generates keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyAlgorithm {
    /// An RSA key of `bits` (3072 or 4096) and its RSA encryption subkey.
    Rsa { bits: u32 },
    /// An `Ed25519` key and its `Curve25519` encryption subkey (v4, the legacy formats), as
    /// `OpenPGP.js` generates `{type: "ecc", curve: "ed25519"}` keys.
    Curve25519,
}

/// What a key is generated with.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct KeyGeneration {
    pub name: String,
    /// Not checked: the organization may accept emails a strict check refuses.
    pub email: String,
    pub algorithm: KeyAlgorithm,
    /// `None`: a key without passphrase, as the shared metadata keys are.
    pub passphrase: Option<Zeroizing<String>>,
    /// `None`: now. The browser extension takes the time of the server when the clock of the
    /// client is ahead of it.
    pub created: Option<DateTime<Utc>>,
}

impl KeyGeneration {
    #[must_use]
    pub fn new(name: impl Into<String>, email: impl Into<String>, algorithm: KeyAlgorithm) -> Self {
        Self {
            name: name.into(),
            email: email.into(),
            algorithm,
            passphrase: None,
            created: None,
        }
    }

    /// The key locked with `passphrase`.
    #[must_use]
    pub fn with_passphrase(mut self, passphrase: &str) -> Self {
        self.passphrase = Some(Zeroizing::new(passphrase.to_owned()));
        self
    }

    /// The key created at `created`.
    #[must_use]
    pub const fn created_at(mut self, created: DateTime<Utc>) -> Self {
        self.created = Some(created);
        self
    }
}

/// A key the SDK generated.
#[derive(Clone)]
#[non_exhaustive]
pub struct GeneratedKey {
    /// Armored, locked with the passphrase of the generation when it has one.
    pub private_key: Zeroizing<String>,
    pub public_key: String,
    /// In upper-case hexadecimal.
    pub fingerprint: String,
}

impl std::fmt::Debug for GeneratedKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GeneratedKey")
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

/// A certification of a key by another key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Certification {
    /// The user id it certifies.
    pub user_id: String,
    /// The fingerprint of the key that made it, in upper-case hexadecimal; `None` when the
    /// signature does not say.
    pub issuer_fingerprint: Option<String>,
    pub created: Option<DateTime<Utc>>,
    /// A key among those given verifies it.
    pub valid: bool,
}

/// A signature of a message.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SignatureCheck {
    /// The fingerprint of the key that made it, in upper-case hexadecimal; `None` when the
    /// signature does not say.
    pub issuer_fingerprint: Option<String>,
    pub created: Option<DateTime<Utc>>,
    /// A key among those given verifies it.
    pub valid: bool,
}

const CERTIFICATIONS: [SignatureType; 4] = [
    SignatureType::CertGeneric,
    SignatureType::CertPersona,
    SignatureType::CertCasual,
    SignatureType::CertPositive,
];

/// The armored key `private_key` and passphrase `passphrase`, to sign with.
pub type ArmoredSigner<'a> = (&'a str, &'a str);

fn timestamp(date: DateTime<Utc>) -> Result<Timestamp, CryptoError> {
    let seconds = u32::try_from(date.timestamp())
        .map_err(|_| CryptoError::Encrypt(format!("{date} is not a date of a key")))?;
    Ok(Timestamp::from_secs(seconds))
}

fn date_of(timestamp: Timestamp) -> Option<DateTime<Utc>> {
    Utc.timestamp_opt(i64::from(timestamp.as_secs()), 0)
        .single()
}

fn fingerprint_of(fingerprint: &pgp::types::Fingerprint) -> String {
    hex::encode_upper(fingerprint.as_bytes())
}

fn armored_public(key: &SignedPublicKey) -> Result<String, CryptoError> {
    key.to_armored_string(ArmorOptions::default())
        .map_err(|error| CryptoError::Encrypt(format!("armor: {error}")))
}

/// Generate a key, as the browser extension generates them: a primary key to certify and sign,
/// and a subkey to encrypt, both without expiry.
pub fn generate_key(generation: KeyGeneration) -> CryptoFuture<'static, GeneratedKey> {
    run(true, CryptoError::Encrypt, move || generate(&generation))
}

fn generate(generation: &KeyGeneration) -> Result<GeneratedKey, CryptoError> {
    let failed =
        |error: pgp::errors::Error| CryptoError::Encrypt(format!("key generation: {error}"));
    let (primary, subkey) = match generation.algorithm {
        KeyAlgorithm::Rsa { bits } if bits == 3072 || bits == 4096 => {
            (KeyType::Rsa(bits), KeyType::Rsa(bits))
        }
        KeyAlgorithm::Rsa { bits } => {
            return Err(CryptoError::Encrypt(format!(
                "RSA keys of {bits} bits are not generated: 3072 or 4096"
            )))
        }
        KeyAlgorithm::Curve25519 => (
            KeyType::Ed25519Legacy,
            KeyType::ECDH(ECCCurve::Curve25519Legacy),
        ),
    };
    let created = timestamp(generation.created.unwrap_or_else(Utc::now))?;
    let passphrase = generation
        .passphrase
        .as_ref()
        .map(|passphrase| passphrase.as_str().to_owned());
    if generation.name.is_empty() && generation.email.is_empty() {
        return Err(CryptoError::Encrypt(
            "a key needs a name or an email address".into(),
        ));
    }
    let user_id = if generation.email.is_empty() {
        generation.name.clone()
    } else if generation.name.is_empty() {
        format!("<{}>", generation.email)
    } else {
        format!("{} <{}>", generation.name, generation.email)
    };
    let subkey = SubkeyParamsBuilder::default()
        .key_type(subkey)
        .can_encrypt(pgp::composed::EncryptionCaps::All)
        .created_at(created)
        .passphrase(passphrase.clone())
        .build()
        .map_err(|error| CryptoError::Encrypt(format!("key generation: {error}")))?;
    let params = SecretKeyParamsBuilder::default()
        .key_type(primary)
        .can_certify(true)
        .can_sign(true)
        .created_at(created)
        .primary_user_id(user_id)
        .passphrase(passphrase)
        .preferred_symmetric_algorithms(
            vec![SymmetricKeyAlgorithm::AES256, SymmetricKeyAlgorithm::AES128].into(),
        )
        .preferred_hash_algorithms(vec![HashAlgorithm::Sha512, HashAlgorithm::Sha256].into())
        .preferred_compression_algorithms(
            vec![
                CompressionAlgorithm::Uncompressed,
                CompressionAlgorithm::ZLIB,
                CompressionAlgorithm::ZIP,
            ]
            .into(),
        )
        .subkeys(vec![subkey])
        .build()
        .map_err(|error| CryptoError::Encrypt(format!("key generation: {error}")))?;
    let key = params.generate(rand::thread_rng()).map_err(failed)?;
    let public = key.to_public_key();
    Ok(GeneratedKey {
        private_key: Zeroizing::new(
            key.to_armored_string(ArmorOptions::default())
                .map_err(failed)?,
        ),
        public_key: armored_public(&public)?,
        fingerprint: fingerprint_of(&key.fingerprint()),
    })
}

/// The armored public key of the armored `private_key`.
pub fn public_key_of(private_key: &str) -> Result<String, CryptoError> {
    armored_public(&parse_private_key(private_key)?.to_public_key())
}

/// The armored public key of `private_key`, revoked by it, as `OpenPGP.js` revokes keys
/// (no reason given).
pub fn revoke_key(private_key: &str, passphrase: &str) -> CryptoFuture<'static, String> {
    let (private_key, passphrase) = (
        Zeroizing::new(private_key.to_owned()),
        Zeroizing::new(passphrase.to_owned()),
    );
    run(true, CryptoError::Encrypt, move || {
        let key = parse_private_key(&private_key)?;
        let mut public = key.to_public_key();
        let failed =
            |error: pgp::errors::Error| CryptoError::Encrypt(format!("revocation: {error}"));
        let mut rng = rand::thread_rng();
        let mut config =
            SignatureConfig::from_key(&mut rng, &key.primary_key, SignatureType::KeyRevocation)
                .map_err(failed)?;
        config.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now()))
                .map_err(failed)?,
            Subpacket::regular(SubpacketData::IssuerFingerprint(key.fingerprint()))
                .map_err(failed)?,
            Subpacket::regular(SubpacketData::RevocationReason(
                RevocationCode::NoReason,
                pgp::bytes::Bytes::new(),
            ))
            .map_err(failed)?,
        ];
        config.unhashed_subpackets =
            vec![
                Subpacket::regular(SubpacketData::IssuerKeyId(key.legacy_key_id()))
                    .map_err(failed)?,
            ];
        let signature = config
            .sign_key(
                &key.primary_key,
                &Password::from(passphrase.as_str()),
                &key.primary_key.public_key(),
            )
            .map_err(|error| CryptoError::WrongPassphrase(format!("revocation: {error}")))?;
        public.details.revocation_signatures.push(signature);
        armored_public(&public)
    })
}

/// The armored `public_key` with every user id certified by each signer, as `OpenPGP.js`
/// `signAllUsers` certifies them (generic certifications).
pub fn certify_key(
    public_key: &str,
    signers: &[ArmoredSigner<'_>],
) -> CryptoFuture<'static, String> {
    let public_key = public_key.to_owned();
    let signers: Vec<(Zeroizing<String>, Zeroizing<String>)> = signers
        .iter()
        .map(|(key, passphrase)| {
            (
                Zeroizing::new((*key).to_owned()),
                Zeroizing::new((*passphrase).to_owned()),
            )
        })
        .collect();
    run(true, CryptoError::Encrypt, move || {
        let mut key = parse_public_key(&public_key)?;
        let signers = signers
            .iter()
            .map(|(armored, passphrase)| Ok((parse_private_key(armored)?, passphrase)))
            .collect::<Result<Vec<(SignedSecretKey, _)>, CryptoError>>()?;
        let mut rng = rand::thread_rng();
        let signee = key.primary_key.clone();
        for user in &mut key.details.users {
            for (signer, passphrase) in &signers {
                let certified = user
                    .id
                    .sign_third_party(
                        &mut rng,
                        &signer.primary_key,
                        &Password::from(passphrase.as_str()),
                        &signee,
                        SignatureType::CertGeneric,
                    )
                    .map_err(|error| {
                        CryptoError::WrongPassphrase(format!("certification: {error}"))
                    })?;
                user.signatures.extend(certified.signatures);
            }
        }
        armored_public(&key)
    })
}

/// The certifications of the user ids of `public_key` by other keys, each checked against
/// `keys` (armored public keys), as `OpenPGP.js` `verifyAllUsers` lists them.
pub fn key_certifications(
    public_key: &str,
    keys: &[&str],
) -> Result<Vec<Certification>, CryptoError> {
    let key = parse_public_key(public_key)?;
    let keys = keys
        .iter()
        .map(|armored| parse_public_key(armored))
        .collect::<Result<Vec<_>, _>>()?;
    let own = key.fingerprint();
    let mut certifications = Vec::new();
    for user in &key.details.users {
        let user_id = String::from_utf8_lossy(user.id.id()).into_owned();
        for signature in &user.signatures {
            let issuer = signature
                .issuer_fingerprint()
                .first()
                .map(|fingerprint| (*fingerprint).clone());
            if issuer.as_ref() == Some(&own)
                || !signature
                    .typ()
                    .is_some_and(|typ| CERTIFICATIONS.contains(&typ))
            {
                continue;
            }
            let valid = keys.iter().any(|signer| {
                signature
                    .verify_third_party_certification(
                        &key.primary_key,
                        &signer.primary_key,
                        user.id.tag(),
                        &user.id,
                    )
                    .is_ok()
            });
            certifications.push(Certification {
                user_id: user_id.clone(),
                issuer_fingerprint: issuer.as_ref().map(fingerprint_of),
                created: signature.created().and_then(date_of),
                valid,
            });
        }
    }
    Ok(certifications)
}

/// `plaintext` encrypted with `password` (AES-256, iterated S2K), signed by each signer, as
/// `OpenPGP.js` encrypts with `passwords`.
pub fn encrypt_with_password(
    plaintext: &str,
    password: &str,
    signers: &[ArmoredSigner<'_>],
) -> CryptoFuture<'static, String> {
    let text = Zeroizing::new(plaintext.replace("\r\n", "\n").replace('\n', "\r\n"));
    let password = Zeroizing::new(password.to_owned());
    let signers: Vec<(Zeroizing<String>, Zeroizing<String>)> = signers
        .iter()
        .map(|(key, passphrase)| {
            (
                Zeroizing::new((*key).to_owned()),
                Zeroizing::new((*passphrase).to_owned()),
            )
        })
        .collect();
    run(true, CryptoError::Encrypt, move || {
        let keys = signers
            .iter()
            .map(|(armored, _)| parse_private_key(armored))
            .collect::<Result<Vec<_>, _>>()?;
        let signers: Vec<SigningKey<'_>> = keys
            .iter()
            .zip(&signers)
            .map(|(key, (_, passphrase))| SigningKey {
                key,
                passphrase: passphrase.as_str(),
            })
            .collect();
        let mut rng = rand::thread_rng();
        let signing_keys = super::fast_signers(&signers);
        let mut builder = MessageBuilder::from_bytes("", text.as_bytes().to_vec())
            .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
        builder
            .encrypt_with_password(
                StringToKey::new_default(&mut rng),
                &Password::from(password.as_str()),
            )
            .map_err(|error| CryptoError::Encrypt(error.to_string()))?;
        super::sign_and_armor(
            builder,
            pgp::packet::DataMode::Utf8,
            &signers,
            &signing_keys,
        )
    })
}

/// The armored message decrypted with `password`; when `verification_keys` (armored public
/// keys) are given, refused unless a valid signature of one of them covers it.
pub fn decrypt_with_password(
    armored_message: &str,
    password: &str,
    verification_keys: &[&str],
) -> CryptoFuture<'static, Vec<u8>> {
    let armored_message = armored_message.to_owned();
    let password = Zeroizing::new(password.to_owned());
    let keys: Vec<String> = verification_keys
        .iter()
        .map(|key| (*key).to_owned())
        .collect();
    run(true, CryptoError::Decrypt, move || {
        let keys = keys
            .iter()
            .map(|armored| parse_public_key(armored))
            .collect::<Result<Vec<_>, _>>()?;
        let message = parse_message(&armored_message)?
            .decrypt_with_password(&Password::from(password.as_str()))
            .map_err(|error| CryptoError::Decrypt(format!("password: {error}")))?;
        let (message, data) = read(message)?;
        let data = refuse_login_challenge(data)?;
        if keys.is_empty() {
            return Ok(data);
        }
        let key_refs: Vec<&SignedPublicKey> = keys.iter().collect();
        if signature_checks(&message, &key_refs)
            .iter()
            .any(|check| check.valid)
        {
            return Ok(data);
        }
        Err(CryptoError::Verify(
            "no valid signature of the expected keys".into(),
        ))
    })
}

/// The signatures of `message`, read to the end, each checked against `signers`.
pub(super) fn signature_checks(
    message: &Message<'_>,
    signers: &[&SignedPublicKey],
) -> Vec<SignatureCheck> {
    let Message::Signed { reader, .. } = message else {
        return Vec::new();
    };
    (0..reader.num_signatures())
        .filter_map(|index| {
            let signature = reader.signature(index)?;
            Some(SignatureCheck {
                issuer_fingerprint: signature
                    .issuer_fingerprint()
                    .first()
                    .map(|fingerprint| fingerprint_of(fingerprint)),
                created: signature.created().and_then(date_of),
                valid: signed_by(
                    signers,
                    Some(signature),
                    |key| message.verify_nested_explicit(index, &FastPublic(key)).ok(),
                    |key| message.verify_nested_explicit(index, &FastPublic(key)).ok(),
                ),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use futures_executor::block_on;
    use rstest::rstest;

    use super::*;
    use crate::crypto::{self, OpenPgp};

    const ERIN_PRIVATE: &str = include_str!("../../../tests/fixtures/keys/erin_private.asc");
    const ERIN_PUBLIC: &str = include_str!("../../../tests/fixtures/keys/erin_public.asc");
    const ERIN_PASSPHRASE: &str = "erin-passphrase";
    const SERVER_PRIVATE: &str = include_str!("../../../tests/fixtures/keys/server_private.asc");
    const SERVER_PUBLIC: &str = include_str!("../../../tests/fixtures/keys/server_public.asc");
    const METADATA_PUBLIC: &str = include_str!("../../../tests/fixtures/keys/metadata_public.asc");
    /// Written by `OpenPGP.js` in the browser extension: `tests/fixtures/account_recovery`.
    const EXTENSION_BACKUP: &str =
        include_str!("../../../tests/fixtures/account_recovery/ada_private_key_backup.asc");
    const EXTENSION_BACKUP_SECRET: &str = "f7cf1fa06f973a9ecbb5f0e2bc6d1830532e53ad50da231036bd6c8c00dd7c7dc6c07b04004615cd6808bea2cb6a4ce4c46f7f36b8865292c0f7a28cd6f56112";
    const EXTENSION_ADA_PUBLIC: &str =
        include_str!("../../../tests/fixtures/account_recovery/ada_public.asc");

    fn created() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2025, 9, 16, 10, 0, 0).unwrap()
    }

    fn generated(algorithm: KeyAlgorithm) -> GeneratedKey {
        block_on(generate_key(
            KeyGeneration::new("Ada", "ada@passbolt.test", algorithm)
                .with_passphrase("ada-passphrase")
                .created_at(created()),
        ))
        .unwrap()
    }

    #[test]
    fn test_a_key_is_not_generated_for_nobody() {
        let nobody = KeyGeneration::new("", "", KeyAlgorithm::Curve25519);

        let error = block_on(generate_key(nobody)).err().unwrap();

        assert!(error.to_string().contains("a name or an email"), "{error}");
    }

    #[rstest]
    #[case::curve25519(KeyAlgorithm::Curve25519, "EdDSA")]
    #[case::rsa_3072(KeyAlgorithm::Rsa { bits: 3072 }, "RSA")]
    fn test_a_generated_key_complies_with_the_rules_of_the_server(
        #[case] algorithm: KeyAlgorithm,
        #[case] expected_algorithm: &str,
    ) {
        let key = generated(algorithm);

        let info = OpenPgp::rpgp().key_info(&key.private_key).unwrap();

        assert_eq!(info.passbolt_issues(true), vec![]);
        assert!(
            info.algorithm.contains(expected_algorithm),
            "{}",
            info.algorithm
        );
        assert_eq!(info.fingerprint, key.fingerprint);
        assert_eq!(info.created, created());
        assert_eq!(info.user_ids, vec!["Ada <ada@passbolt.test>".to_string()]);
        assert!(info.locked && info.can_encrypt);
    }

    #[cfg(feature = "openpgpjs")]
    #[test]
    fn test_a_generated_key_is_used_by_openpgpjs() {
        let key = generated(KeyAlgorithm::Curve25519);
        let openpgpjs = OpenPgp::openpgpjs().unwrap();
        let public = openpgpjs.parse_public_key(&key.public_key).unwrap();
        let private = openpgpjs.parse_private_key(&key.private_key).unwrap();

        let message = block_on(crypto::encrypt_message(b"for ada", &[&public])).unwrap();
        let plaintext = block_on(crypto::decrypt_message(
            &message,
            &private,
            "ada-passphrase",
        ))
        .unwrap();

        assert_eq!(plaintext, b"for ada");
    }

    #[test]
    fn test_another_rsa_size_is_not_generated() {
        let error = block_on(generate_key(KeyGeneration::new(
            "Ada",
            "ada@passbolt.test",
            KeyAlgorithm::Rsa { bits: 2048 },
        )))
        .unwrap_err();

        assert!(matches!(error, CryptoError::Encrypt(_)), "{error:?}");
    }

    #[test]
    fn test_a_key_generated_without_passphrase_is_not_locked() {
        let key = block_on(generate_key(KeyGeneration::new(
            "Passbolt Metadata Key",
            "no-reply+1@passbolt.com",
            KeyAlgorithm::Curve25519,
        )))
        .unwrap();

        let info = OpenPgp::rpgp().key_info(&key.private_key).unwrap();

        assert!(!info.locked);
        assert_eq!(public_key_of(&key.private_key).unwrap(), key.public_key);
    }

    #[test]
    fn test_a_revoked_key_is_revoked_and_no_message_is_written_for_it() {
        let revoked = block_on(revoke_key(ERIN_PRIVATE, ERIN_PASSPHRASE)).unwrap();

        let info = OpenPgp::rpgp().key_info(&revoked).unwrap();
        let recipient = OpenPgp::rpgp().parse_public_key(&revoked).unwrap();

        assert!(info.revoked);
        assert!(block_on(crypto::encrypt_message(b"x", &[&recipient])).is_err());
    }

    #[test]
    fn test_a_key_is_not_revoked_with_a_wrong_passphrase() {
        let error = block_on(revoke_key(ERIN_PRIVATE, "not the passphrase")).unwrap_err();

        assert!(
            matches!(error, CryptoError::WrongPassphrase(_)),
            "{error:?}"
        );
    }

    #[test]
    fn test_a_certification_is_listed_valid_for_its_issuer_only() {
        let certified = block_on(certify_key(
            METADATA_PUBLIC,
            &[(ERIN_PRIVATE, ERIN_PASSPHRASE)],
        ))
        .unwrap();
        let erin = OpenPgp::rpgp().key_info(ERIN_PUBLIC).unwrap().fingerprint;

        let by_erin = key_certifications(&certified, &[ERIN_PUBLIC]).unwrap();
        let by_server = key_certifications(&certified, &[SERVER_PUBLIC]).unwrap();

        assert_eq!(by_erin.len(), 1);
        assert_eq!(
            by_erin[0].issuer_fingerprint.as_deref(),
            Some(erin.as_str())
        );
        assert!(by_erin[0].valid);
        assert!(!by_server[0].valid);
        assert_eq!(
            key_certifications(METADATA_PUBLIC, &[ERIN_PUBLIC]).unwrap(),
            vec![]
        );
    }

    #[test]
    fn test_a_message_encrypted_with_a_password_is_decrypted_with_it_and_its_signer() {
        let message = block_on(encrypt_with_password(
            "the backup",
            "s3cr3t",
            &[(ERIN_PRIVATE, ERIN_PASSPHRASE)],
        ))
        .unwrap();

        let plaintext =
            block_on(decrypt_with_password(&message, "s3cr3t", &[ERIN_PUBLIC])).unwrap();

        assert_eq!(plaintext, b"the backup");
    }

    #[test]
    fn test_a_message_encrypted_with_a_password_is_refused_signed_by_another_key() {
        let message = block_on(encrypt_with_password(
            "the backup",
            "s3cr3t",
            &[(SERVER_PRIVATE, "")],
        ))
        .unwrap();

        let error =
            block_on(decrypt_with_password(&message, "s3cr3t", &[ERIN_PUBLIC])).unwrap_err();

        assert!(matches!(error, CryptoError::Verify(_)), "{error:?}");
    }

    #[test]
    fn test_a_message_encrypted_with_a_password_is_not_decrypted_with_another() {
        let message = block_on(encrypt_with_password("the backup", "s3cr3t", &[])).unwrap();

        assert!(block_on(decrypt_with_password(&message, "not it", &[])).is_err());
        assert_eq!(
            block_on(decrypt_with_password(&message, "s3cr3t", &[])).unwrap(),
            b"the backup"
        );
    }

    /// The backup of a private key the browser extension wrote: the SDK reads it back, its
    /// signature by the user checked.
    #[test]
    fn test_the_backup_the_extension_encrypted_with_a_password_is_decrypted() {
        let plaintext = block_on(decrypt_with_password(
            EXTENSION_BACKUP,
            EXTENSION_BACKUP_SECRET,
            &[EXTENSION_ADA_PUBLIC],
        ))
        .unwrap();

        let key = OpenPgp::rpgp()
            .key_info(std::str::from_utf8(&plaintext).unwrap())
            .unwrap();
        assert_eq!(key.fingerprint, "03F60E958F4CB29723ACDF761353B5B15D9B054F");
        assert!(key.private);
    }

    #[test]
    fn test_each_signature_of_a_message_is_checked() {
        let rpgp = OpenPgp::rpgp();
        let erin = rpgp.parse_private_key(ERIN_PRIVATE).unwrap();
        let erin_public = rpgp.parse_public_key(ERIN_PUBLIC).unwrap();
        let server = rpgp.parse_private_key(SERVER_PRIVATE).unwrap();
        let message = block_on(crypto::sign_and_encrypt(
            "signed twice",
            &[
                crypto::Signer {
                    key: &erin,
                    passphrase: ERIN_PASSPHRASE,
                },
                crypto::Signer {
                    key: &server,
                    passphrase: "",
                },
            ],
            &[&erin_public],
        ))
        .unwrap();

        let (plaintext, checks) = block_on(crypto::decrypt_with_signatures(
            &message,
            &erin,
            ERIN_PASSPHRASE,
            &[&erin_public],
        ))
        .unwrap();

        assert_eq!(plaintext, b"signed twice");
        let valid: Vec<_> = checks
            .iter()
            .map(|check| (check.issuer_fingerprint.clone().unwrap(), check.valid))
            .collect();
        assert!(
            valid.contains(&(erin.fingerprint.clone(), true)),
            "{valid:?}"
        );
        assert!(
            valid.contains(&(server.fingerprint.clone(), false)),
            "{valid:?}"
        );
    }

    #[test]
    fn test_an_unsigned_message_has_no_signature_to_check() {
        let rpgp = OpenPgp::rpgp();
        let erin = rpgp.parse_private_key(ERIN_PRIVATE).unwrap();
        let erin_public = rpgp.parse_public_key(ERIN_PUBLIC).unwrap();
        let message = block_on(crypto::encrypt_message(b"unsigned", &[&erin_public])).unwrap();

        let (_, checks) = block_on(crypto::decrypt_with_signatures(
            &message,
            &erin,
            ERIN_PASSPHRASE,
            &[&erin_public],
        ))
        .unwrap();

        assert_eq!(checks, vec![]);
    }
}
