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

//! Locking a client without logging out: the passphrase, the unlocked private key and what was
//! decrypted with them are forgotten, the session on the server stays.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, PoisonError};

use secrecy::SecretString;

use super::PassboltSdk;
use crate::error::{AuthError, PassboltError};
use crate::http::HttpClient;

/// The future of [`PassphraseProvider::passphrase`].
pub type PassphraseFuture<'a> =
    Pin<Box<dyn Future<Output = Result<SecretString, PassboltError>> + Send + 'a>>;

/// Asked for the user's passphrase when a locked client needs it, as an interactive client asks
/// the user.
pub trait PassphraseProvider: Send + Sync {
    /// The passphrase of the user's private key. An error, or a passphrase that does not unlock
    /// the key, leaves the client locked and fails the operation that asked for it.
    fn passphrase(&self) -> PassphraseFuture<'_>;
}

impl<H: HttpClient> PassboltSdk<H> {
    /// Forget the passphrase, the unlocked private key and what was decrypted with them (the
    /// shared metadata keys, the session keys): the session on the server stays, and what needs
    /// no decryption goes on working.
    ///
    /// Until [`unlock`](Self::unlock), an operation that decrypts or signs fails with
    /// [`AuthError::Locked`], or asks the [`PassphraseProvider`] if one is set.
    ///
    /// Operations already running keep the copies they took, until they end.
    pub fn lock(&self) {
        self.locks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *self
            .passphrase
            .write()
            .unwrap_or_else(PoisonError::into_inner) = None;
        *self
            .metadata_keys
            .write()
            .unwrap_or_else(PoisonError::into_inner) = None;
        *self
            .session_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        self.pending_session_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        // The engine forgets the unlocked key with the last handle of the key it unlocked.
        if let Ok(key) = self.openpgp.parse_private_key(&self.private_key_armored) {
            *self
                .private_key
                .write()
                .unwrap_or_else(PoisonError::into_inner) = key;
        }
    }

    /// Unlock the client with `passphrase`, checked against the private key without the network:
    /// [`CryptoError::WrongPassphrase`](crate::CryptoError::WrongPassphrase) when it does not
    /// unlock it, and the client stays locked.
    pub async fn unlock(&self, passphrase: SecretString) -> Result<(), PassboltError> {
        let public_key = self
            .public_key
            .get()
            .ok_or(AuthError::KeyCrossCheckFailed)?;
        self.check_passphrase(public_key, &passphrase).await?;
        *self
            .passphrase
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(passphrase);
        Ok(())
    }

    /// Whether `passphrase` is the user's, checked against the private key without the network,
    /// whether the client is locked or not, and without unlocking it: to verify the user again,
    /// as a passkey ceremony may ask. [`CryptoError::WrongPassphrase`](crate::CryptoError::WrongPassphrase)
    /// otherwise.
    pub async fn verify_passphrase(&self, passphrase: &SecretString) -> Result<(), PassboltError> {
        let public_key = self
            .public_key
            .get()
            .ok_or(AuthError::KeyCrossCheckFailed)?;
        self.check_passphrase(public_key, passphrase).await
    }

    /// Whether the client is locked: [`lock`](Self::lock) was called, and neither
    /// [`unlock`](Self::unlock) nor the [`PassphraseProvider`] gave the passphrase since.
    pub fn is_locked(&self) -> bool {
        self.held_passphrase().is_none()
    }

    /// Ask `provider` for the passphrase when the client is locked; `None` to stop asking.
    pub fn set_passphrase_provider(&self, provider: Option<Arc<dyn PassphraseProvider>>) {
        *self
            .passphrase_provider
            .write()
            .unwrap_or_else(PoisonError::into_inner) = provider;
    }

    /// The passphrase, if the client is unlocked.
    pub(crate) fn held_passphrase(&self) -> Option<SecretString> {
        self.passphrase
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The passphrase; locked, the [`PassphraseProvider`]'s, which unlocks the client, else
    /// [`AuthError::Locked`].
    pub(crate) async fn passphrase(&self) -> Result<SecretString, PassboltError> {
        if let Some(passphrase) = self.held_passphrase() {
            return Ok(passphrase);
        }
        let provider = self
            .passphrase_provider
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or(AuthError::Locked)?;
        let passphrase = provider.passphrase().await?;
        self.unlock(passphrase.clone()).await?;
        Ok(passphrase)
    }
}
