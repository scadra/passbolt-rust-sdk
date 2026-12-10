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

//! The shared metadata keys: sharing them with the users who miss them, and trusting them, as
//! the browser extension does.
//!
//! A user trusts a shared metadata key by signing their own share of it with their key: the
//! share then carries the mark of the trust, read by every client of the user. A client also
//! keeps the fingerprint it trusts: shared metadata is written only for that key.

use std::sync::PoisonError;

use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::{uuid_segment, PassboltSdk};
use crate::crypto;
use crate::error::{AuthError, CryptoError, PassboltError};
use crate::http::HttpClient;
use crate::metadata;
use crate::types::{MetadataKey, MetadataPrivateKeyPayload, MetadataPrivateKeyShare};

const METADATA_KEYS: &str =
    "/metadata/keys.json?contain[metadata_private_keys]=1&filter[deleted]=0";

/// A user and the shared metadata keys they hold no share of.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MissingMetadataKeys {
    pub user_id: String,
    pub metadata_key_ids: Vec<String>,
}

/// The active shared metadata key, and whether it is trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MetadataKeyTrust {
    pub metadata_key_id: String,
    /// In upper-case hexadecimal, as Passbolt shows it.
    pub fingerprint: String,
    pub created: Option<DateTime<Utc>>,
    /// The fingerprint this client trusts; `None` before any is trusted.
    pub trusted_fingerprint: Option<String>,
    /// Whether shared metadata may be written for it: it is the trusted key, or none is
    /// trusted yet.
    pub trusted: bool,
    /// Whether the user's share of it is signed by the user: the key was trusted by the user,
    /// in this client or another one.
    pub signed_by_you: bool,
}

#[derive(Deserialize)]
struct UserMissingKeys {
    id: String,
    #[serde(default)]
    missing_metadata_key_ids: Vec<String>,
}

/// A share of a metadata key, decrypted for the user.
struct DecryptedShare {
    plaintext: Zeroizing<Vec<u8>>,
    /// A valid signature of the user's key covers it.
    signed_by_user: bool,
}

impl<H: HttpClient> PassboltSdk<H> {
    /// The users who miss a share of a shared metadata key, with the ids of those keys (an
    /// administrator's view).
    pub async fn users_missing_metadata_keys(
        &self,
    ) -> Result<Vec<MissingMetadataKeys>, PassboltError> {
        let users: Vec<UserMissingKeys> = self
            .get("/users.json?contain[missing_metadata_key_ids]=1")
            .await?;
        Ok(users
            .into_iter()
            .filter(|user| !user.missing_metadata_key_ids.is_empty())
            .map(|user| MissingMetadataKeys {
                user_id: user.id,
                metadata_key_ids: user.missing_metadata_key_ids,
            })
            .collect())
    }

    /// Share with `user_id` the shared metadata keys they miss and the user holds: each private
    /// key decrypted from the user's share, checked, encrypted for them, and signed by the user
    /// when the user trusts it (their share is signed by them), as the browser extension shares
    /// them. The number of keys shared.
    pub async fn share_missing_metadata_keys(&self, user_id: &str) -> Result<usize, PassboltError> {
        let id = uuid_segment(user_id)?;
        let user: UserMissingKeys = self
            .get(&format!(
                "/users/{id}.json?contain[missing_metadata_key_ids]=1"
            ))
            .await?;
        if user.missing_metadata_key_ids.is_empty() {
            return Ok(0);
        }
        let (recipient, _) =
            crate::resource::document::public_key_of(self.openpgp(), &self.get_user(id).await?)?;
        let keys: Vec<MetadataKey> = self.get(METADATA_KEYS).await?;
        let mut entries = Vec::new();
        for key in keys
            .iter()
            .filter(|key| user.missing_metadata_key_ids.contains(&key.id))
        {
            // A key the user holds no share of cannot be shared by them.
            let Some(share) = self.own_share(key) else {
                continue;
            };
            let decrypted = self.decrypt_share(key, share).await?;
            metadata::check_private_key_data(self.openpgp(), key, &decrypted.plaintext)?;
            let data = if decrypted.signed_by_user {
                let text = std::str::from_utf8(&decrypted.plaintext).map_err(|error| {
                    CryptoError::KeyParse(format!("metadata key {} share: {error}", key.id))
                })?;
                let signer = self.user_signer().await?;
                crypto::sign_and_encrypt(text, &[signer.signer()], &[&recipient]).await?
            } else {
                crypto::encrypt_message(&decrypted.plaintext, &[&recipient]).await?
            };
            entries.push(MetadataPrivateKeyPayload {
                metadata_key_id: key.id.clone(),
                user_id: user_id.to_string(),
                data,
            });
        }
        if !entries.is_empty() {
            self.share_metadata_private_keys(&entries).await?;
        }
        Ok(entries.len())
    }

    /// The active shared metadata key, the one new shared metadata is written for, and whether
    /// it is trusted: to show the user before they confirm it. `None` without an active key the
    /// user holds a share of.
    pub async fn metadata_key_trust(&self) -> Result<Option<MetadataKeyTrust>, PassboltError> {
        let keys: Vec<MetadataKey> = self.get(METADATA_KEYS).await?;
        let Some((key, share)) = self.active_held(&keys) else {
            return Ok(None);
        };
        let decrypted = self.decrypt_share(key, share).await?;
        metadata::check_private_key_data(self.openpgp(), key, &decrypted.plaintext)?;
        let fingerprint = self.fingerprint_of(key)?;
        let trusted_fingerprint = self.trusted_metadata_key();
        Ok(Some(MetadataKeyTrust {
            metadata_key_id: key.id.clone(),
            trusted: trusted_fingerprint
                .as_deref()
                .is_none_or(|trusted| trusted.eq_ignore_ascii_case(&fingerprint)),
            fingerprint,
            created: key.created,
            trusted_fingerprint,
            signed_by_you: decrypted.signed_by_user,
        }))
    }

    /// Trust the active shared metadata key, of `fingerprint`, without a new login: the key the
    /// user confirmed. Their share of it is signed by them if it is not yet (sent to the server),
    /// shared metadata is written for it from now on, and the metadata keys are read again.
    ///
    /// Refused when the active key is not of `fingerprint`: the server changed it meanwhile.
    pub async fn trust_metadata_key(&self, fingerprint: &str) -> Result<(), PassboltError> {
        let keys: Vec<MetadataKey> = self.get(METADATA_KEYS).await?;
        let (key, share) = self.active_held(&keys).ok_or_else(|| {
            PassboltError::InvalidArgument(
                "there is no active shared metadata key shared with you to trust".into(),
            )
        })?;
        let active = self.fingerprint_of(key)?;
        if !active.eq_ignore_ascii_case(fingerprint) {
            return Err(PassboltError::InvalidArgument(format!(
                "the active shared metadata key is {active}, not {fingerprint}"
            )));
        }
        let decrypted = self.decrypt_share(key, share).await?;
        metadata::check_private_key_data(self.openpgp(), key, &decrypted.plaintext)?;
        if !decrypted.signed_by_user {
            let share_id = share.id.as_deref().ok_or_else(|| {
                CryptoError::KeyParse(format!("metadata key {} share has no id", key.id))
            })?;
            let text = std::str::from_utf8(&decrypted.plaintext).map_err(|error| {
                CryptoError::KeyParse(format!("metadata key {} share: {error}", key.id))
            })?;
            let own_key = self
                .public_key
                .get()
                .ok_or(AuthError::KeyCrossCheckFailed)?;
            let signer = self.user_signer().await?;
            let data = crypto::sign_and_encrypt(text, &[signer.signer()], &[own_key]).await?;
            let _: Value = self
                .put_request(
                    &format!("/metadata/keys/private/{}.json", uuid_segment(share_id)?),
                    &json!({ "data": data }),
                )
                .await?;
        }
        *self
            .trusted_metadata_key
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(active);
        *self
            .metadata_keys
            .write()
            .unwrap_or_else(PoisonError::into_inner) = None;
        Ok(())
    }

    /// The fingerprint of the shared metadata key this client trusts; `None` before any.
    pub fn trusted_metadata_key(&self) -> Option<String> {
        self.trusted_metadata_key
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn own_share<'a>(&self, key: &'a MetadataKey) -> Option<&'a MetadataPrivateKeyShare> {
        key.metadata_private_keys
            .iter()
            .find(|share| share.user_id.as_deref() == Some(self.user_id.as_str()))
    }

    /// The newest key neither deleted nor expired the user holds a share of, as the browser
    /// extension picks the active key.
    fn active_held<'a>(
        &self,
        keys: &'a [MetadataKey],
    ) -> Option<(&'a MetadataKey, &'a MetadataPrivateKeyShare)> {
        keys.iter()
            .filter(|key| key.deleted.is_none() && key.expired.is_none())
            .filter_map(|key| Some((key, self.own_share(key)?)))
            .max_by_key(|(key, _)| key.created)
    }

    fn fingerprint_of(&self, key: &MetadataKey) -> Result<String, PassboltError> {
        if let Some(fingerprint) = key.fingerprint.as_deref().filter(|f| !f.is_empty()) {
            return Ok(fingerprint.to_uppercase());
        }
        let armored = key.armored_key.as_deref().ok_or_else(|| {
            CryptoError::KeyParse(format!("metadata key {} has no public key", key.id))
        })?;
        Ok(self.openpgp().public_key_fingerprint(armored)?)
    }

    /// `share` decrypted for the user, and whether the user signed it.
    async fn decrypt_share(
        &self,
        key: &MetadataKey,
        share: &MetadataPrivateKeyShare,
    ) -> Result<DecryptedShare, PassboltError> {
        let (private_key, passphrase) = (self.private_key(), self.passphrase().await?);
        let own_key = self
            .public_key
            .get()
            .ok_or(AuthError::KeyCrossCheckFailed)?;
        let failed = |error: CryptoError| {
            PassboltError::from(CryptoError::Decrypt(format!(
                "metadata key {} share: {error}",
                key.id
            )))
        };
        let passphrase = secrecy::ExposeSecret::expose_secret(&passphrase);
        match crypto::decrypt_and_verify(&share.data, &private_key, passphrase, &[own_key]).await {
            Ok(plaintext) => Ok(DecryptedShare {
                plaintext: Zeroizing::new(plaintext),
                signed_by_user: true,
            }),
            Err(CryptoError::Verify(_)) => {
                let plaintext = crypto::decrypt_message(&share.data, &private_key, passphrase)
                    .await
                    .map_err(failed)?;
                Ok(DecryptedShare {
                    plaintext: Zeroizing::new(plaintext),
                    signed_by_user: false,
                })
            }
            Err(error) => Err(failed(error)),
        }
    }
}
