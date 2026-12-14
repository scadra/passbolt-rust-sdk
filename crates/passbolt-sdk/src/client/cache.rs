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

//! What a client decrypted during its session, exported and imported again: a client that
//! does not outlive its process (an MV3 service worker of the browser extension, stopped at
//! any time) starts again without decrypting everything again.
//!
//! The cache holds secrets in the clear (the shared metadata private keys, the session keys),
//! as the browser extension keeps them in `storage.session`: keep it where the passphrase is
//! kept, and drop it with it.

use std::sync::{Arc, PoisonError};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::PassboltSdk;
use crate::crypto::SessionKey;
use crate::error::{AuthError, PassboltError};
use crate::http::HttpClient;
use crate::metadata::{
    MetadataKeys, MetadataKeysCache, ResourceSessionKey, SessionKeys, SessionKeysCache,
};

const VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
struct SessionCache {
    version: u32,
    user_id: String,
    #[serde(default)]
    metadata_keys: Option<MetadataKeysCache>,
    #[serde(default)]
    session_keys: Option<SessionKeysCache>,
    /// Session keys found but not saved to the server yet: `(resource id, session key,
    /// modified)`.
    #[serde(default)]
    pending_session_keys: Vec<(String, String, Option<String>)>,
}

impl<H: HttpClient> PassboltSdk<H> {
    /// What the client decrypted (the shared metadata keys, the session keys), as JSON, to
    /// give back to [`Self::import_session_cache`] in a client of the same user: secrets in the
    /// clear, wiped from memory when dropped.
    pub fn export_session_cache(&self) -> Result<Zeroizing<String>, PassboltError> {
        let metadata_keys = self
            .metadata_keys
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|keys| keys.to_cache());
        let session_keys = self
            .session_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|keys| keys.to_cache())
            .transpose()?;
        let pending_session_keys = self
            .pending_session_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|pending| {
                (
                    pending.resource_id.clone(),
                    pending.session_key.to_passbolt_string(),
                    pending.modified.clone(),
                )
            })
            .collect();
        let cache = SessionCache {
            version: VERSION,
            user_id: self.user_id.clone(),
            metadata_keys,
            session_keys,
            pending_session_keys,
        };
        Ok(Zeroizing::new(serde_json::to_string(&cache)?))
    }

    /// Hold again what [`Self::export_session_cache`] exported, each metadata key share checked
    /// as when it was decrypted. Refused for another user, and while the client is locked: a
    /// locked client holds nothing decrypted.
    pub fn import_session_cache(&self, cache: &str) -> Result<(), PassboltError> {
        if self.is_locked() {
            return Err(AuthError::Locked.into());
        }
        let cache: SessionCache = serde_json::from_str(cache)
            .map_err(|_| PassboltError::InvalidArgument("not a session cache of the SDK".into()))?;
        if cache.version != VERSION || cache.user_id != self.user_id {
            return Err(PassboltError::InvalidArgument(
                "the session cache is of another version or another user".into(),
            ));
        }
        let metadata_keys = cache
            .metadata_keys
            .as_ref()
            .map(|keys| MetadataKeys::from_cache(&self.openpgp, keys))
            .transpose()?;
        let session_keys = cache
            .session_keys
            .as_ref()
            .map(SessionKeys::from_cache)
            .transpose()?;
        let pending = cache
            .pending_session_keys
            .iter()
            .map(|(resource_id, session_key, modified)| {
                Ok(ResourceSessionKey {
                    resource_id: resource_id.clone(),
                    session_key: SessionKey::parse(session_key)?,
                    modified: modified.clone(),
                })
            })
            .collect::<Result<Vec<_>, PassboltError>>()?;
        if let Some(keys) = metadata_keys {
            *self
                .metadata_keys
                .write()
                .unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(keys));
        }
        if let Some(keys) = session_keys {
            *self
                .session_keys
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(keys));
        }
        // The same cache imported twice holds its pending keys once.
        let mut held = self
            .pending_session_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for key in pending {
            if !held
                .iter()
                .any(|known| known.resource_id == key.resource_id)
            {
                held.push(key);
            }
        }
        drop(held);
        Ok(())
    }
}
