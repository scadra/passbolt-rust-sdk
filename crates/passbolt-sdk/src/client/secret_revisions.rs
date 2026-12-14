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

//! The history of secrets (the `SecretRevisions` plugin, Passbolt 5.7): its settings, the
//! revisions of a resource, and their secrets decrypted, as the browser extension shows them.

use chrono::{DateTime, Utc};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{uuid_segment, PassboltSdk};
use crate::crypto;
use crate::error::{CryptoError, PassboltError};
use crate::http::HttpClient;
use crate::passkey;
use crate::resource::protected::{protect, ProtectedSecret};
use crate::types::{ResourceType, User};

const SETTINGS: &str = "/secret-revisions/settings.json";

/// The public keys of the writers of revisions, by user id, read once for a history; `None`
/// for a writer whose key cannot be had.
type WriterKeys = std::collections::HashMap<String, Option<crypto::PublicKey>>;

/// How many revisions of a secret the server keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SecretRevisionsSettings {
    /// The revisions kept, the current one included: 1 keeps no history.
    pub max_revisions: u32,
    /// Whether a revision is shared with the users a resource is shared with later.
    pub allow_sharing_revisions: bool,
}

impl SecretRevisionsSettings {
    #[must_use]
    pub const fn new(max_revisions: u32, allow_sharing_revisions: bool) -> Self {
        Self {
            max_revisions,
            allow_sharing_revisions,
        }
    }
}

/// A revision of the secret of a resource; the current one has no `deleted` date.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SecretRevision {
    pub id: String,
    pub resource_id: String,
    #[serde(default)]
    pub resource_type_id: Option<String>,
    #[serde(default)]
    pub created: Option<DateTime<Utc>>,
    #[serde(default)]
    pub created_by: Option<String>,
    #[serde(default)]
    pub modified: Option<DateTime<Utc>>,
    #[serde(default)]
    pub modified_by: Option<String>,
    /// When a newer revision replaced it.
    #[serde(default)]
    pub deleted: Option<DateTime<Utc>>,
    /// The user's encrypted copy, when the revisions are read with their secrets.
    #[serde(default)]
    pub secrets: Vec<RevisionSecret>,
    /// Who wrote the revision, with their profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator: Option<User>,
}

/// The encrypted secret of a revision, for one user.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RevisionSecret {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub resource_id: Option<String>,
    #[serde(default)]
    pub secret_revision_id: Option<String>,
    /// The armored message.
    #[serde(default)]
    pub data: Option<String>,
    /// Who encrypted it for the user: the author of the revision, or who shared it.
    #[serde(default)]
    pub created_by: Option<String>,
    #[serde(default)]
    pub modified_by: Option<String>,
    #[serde(default)]
    pub created: Option<DateTime<Utc>>,
    #[serde(default)]
    pub modified: Option<DateTime<Utc>>,
}

/// The decrypted secret of a revision, wiped from memory when it is dropped.
#[derive(Debug)]
#[non_exhaustive]
pub struct DecryptedSecretRevision {
    pub secret: ProtectedSecret,
    /// The user whose key signed it, among those who wrote it (`created_by` and `modified_by`
    /// of the secret and of the revision); `None` when it is unsigned or signed by none of them.
    pub signed_by: Option<String>,
}

impl<H: HttpClient> PassboltSdk<H> {
    /// The settings of the history of secrets.
    pub async fn get_secret_revisions_settings(
        &self,
    ) -> Result<SecretRevisionsSettings, PassboltError> {
        self.get(SETTINGS).await
    }

    /// Save the settings of the history of secrets (an administrator's action).
    pub async fn save_secret_revisions_settings(
        &self,
        settings: &SecretRevisionsSettings,
    ) -> Result<SecretRevisionsSettings, PassboltError> {
        self.post(SETTINGS, &serde_json::to_value(settings)?).await
    }

    /// Delete the settings of the history of secrets: the server's defaults apply again.
    pub async fn delete_secret_revisions_settings(&self) -> Result<(), PassboltError> {
        self.delete_request(SETTINGS).await
    }

    /// The revisions of the secret of the resource `resource_id`, with their author; with the
    /// user's encrypted copy of each when `with_secrets` (the server logs it as an access to the
    /// secret).
    pub async fn get_secret_revisions(
        &self,
        resource_id: &str,
        with_secrets: bool,
    ) -> Result<Vec<SecretRevision>, PassboltError> {
        let id = uuid_segment(resource_id)?;
        let secret = if with_secrets {
            "&contain[secret]=1"
        } else {
            ""
        };
        self.get(&format!(
            "/secret-revisions/resource/{id}.json?contain[creator]=1&contain[creator.profile]=1{secret}"
        ))
        .await
    }

    /// Decrypt the user's copy of the secret of `revision`, read with its secrets, and find who
    /// signed it. `None` when it holds no copy for the user.
    ///
    /// A copy altered on the server fails to decrypt. The secret of a passkey is refused.
    pub async fn decrypt_secret_revision(
        &self,
        revision: &SecretRevision,
    ) -> Result<Option<DecryptedSecretRevision>, PassboltError> {
        self.decrypt_revision(revision, &mut WriterKeys::new())
            .await
    }

    /// [`decrypt_secret_revision`](Self::decrypt_secret_revision) for each of `revisions`, in
    /// their order: the history of a resource, whose writers are read from the server once each
    /// rather than once per revision. A revision that fails does not stop the others.
    pub async fn decrypt_secret_revisions(
        &self,
        revisions: &[SecretRevision],
    ) -> Vec<Result<Option<DecryptedSecretRevision>, PassboltError>> {
        let mut writer_keys = WriterKeys::new();
        let mut decrypted = Vec::with_capacity(revisions.len());
        for revision in revisions {
            decrypted.push(self.decrypt_revision(revision, &mut writer_keys).await);
        }
        decrypted
    }

    async fn decrypt_revision(
        &self,
        revision: &SecretRevision,
        writer_keys: &mut WriterKeys,
    ) -> Result<Option<DecryptedSecretRevision>, PassboltError> {
        let Some(secret) = revision.secrets.iter().find(|secret| {
            secret
                .user_id
                .as_deref()
                .is_none_or(|id| id == self.user_id)
        }) else {
            return Ok(None);
        };
        let Some(data) = secret.data.as_deref().filter(|data| !data.is_empty()) else {
            return Ok(None);
        };
        let resource_types = self.resource_types().await?;
        let resource_type = revision.resource_type_id.as_deref().and_then(|type_id| {
            resource_types
                .iter()
                .find(|resource_type| resource_type.id == type_id)
        });
        if resource_type.is_some_and(ResourceType::is_passkey) {
            return Err(passkey::undisclosed());
        }

        let (plaintext, signed_by) = self
            .decrypt_and_find_signer(revision, secret, data, writer_keys)
            .await?;
        if std::str::from_utf8(&plaintext).is_ok_and(passkey::is_passkey_secret) {
            return Err(passkey::undisclosed());
        }
        let secret_is_string = resource_type.map(ResourceType::secret_is_string);
        Ok(Some(DecryptedSecretRevision {
            secret: protect(plaintext, secret_is_string)?,
            signed_by,
        }))
    }

    /// `data` decrypted, and the first of the writers of the revision whose key signed it.
    async fn decrypt_and_find_signer(
        &self,
        revision: &SecretRevision,
        secret: &RevisionSecret,
        data: &str,
        writer_keys: &mut WriterKeys,
    ) -> Result<(Zeroizing<Vec<u8>>, Option<String>), PassboltError> {
        let private_key = self.private_key();
        let passphrase = self.passphrase().await?;
        let failed = |error: CryptoError| {
            PassboltError::from(CryptoError::Decrypt(format!(
                "secret revision {}: {error}",
                revision.id
            )))
        };
        let mut writers: Vec<&str> = Vec::new();
        for writer in [
            &secret.modified_by,
            &secret.created_by,
            &revision.created_by,
            &revision.modified_by,
        ]
        .into_iter()
        .flatten()
        {
            if !writers.contains(&writer.as_str()) {
                writers.push(writer);
            }
        }
        for writer in writers {
            if !writer_keys.contains_key(writer) {
                writer_keys.insert(writer.to_owned(), self.writer_key(writer).await);
            }
            // A writer who left, or whose key the SDK cannot read, cannot be checked.
            let Some(Some(public_key)) = writer_keys.get(writer) else {
                continue;
            };
            match crypto::decrypt_and_verify(
                data,
                &private_key,
                passphrase.expose_secret(),
                &[public_key],
            )
            .await
            {
                Ok(plaintext) => return Ok((Zeroizing::new(plaintext), Some(writer.to_string()))),
                Err(CryptoError::Verify(_)) => {}
                Err(error) => return Err(failed(error)),
            }
        }
        let plaintext = crypto::decrypt_message(data, &private_key, passphrase.expose_secret())
            .await
            .map_err(failed)?;
        Ok((Zeroizing::new(plaintext), None))
    }

    /// The public key of the user `writer`; `None` when they left, or the SDK cannot read it.
    async fn writer_key(&self, writer: &str) -> Option<crypto::PublicKey> {
        let user = self.get_user(writer).await.ok()?;
        crate::resource::document::public_key_of(self.openpgp(), &user)
            .ok()
            .map(|(public_key, _)| public_key)
    }
}
