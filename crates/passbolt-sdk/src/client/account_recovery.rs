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

//! Account recovery (Passbolt Pro), as the browser extension runs it: the policy of the
//! organization and its key, the requests of users who lost their key, and their review by an
//! administrator holding the private key of the organization.
//!
//! An approved request hands the user the secret their private key was backed up with: the
//! administrator decrypts it with the key of the organization, checks it is the one of the user
//! who asks, and encrypts it for the key of the request, signed by the organization and by them.

use std::borrow::Cow;
use std::fmt;
use std::sync::atomic::Ordering;

use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::{uuid_segment, PassboltSdk};
use crate::crypto::{self, KeyIssue, PrivateKey, Signer};
use crate::error::{CryptoError, PassboltError};
use crate::http::HttpClient;
use crate::types::User;

const POLICY: &str = "/account-recovery/organization-policies.json";
const ORGANIZATION_KEY_MODEL: &str = "AccountRecoveryOrganizationKey";
const DECRYPTED_DATA_TYPE: &str = "account-recovery-private-key-password-decrypted-data";
const REQUEST_CONTAINS: &str =
    "contain[armored_key]=1&contain[account_recovery_private_key_passwords]=1&contain[creator]=1";

macro_rules! named_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident = $text:literal),* $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(from = "String", into = "String")]
        #[non_exhaustive]
        pub enum $name {
            $($variant,)*
            /// A value this SDK does not know, as the server names it.
            Other(String),
        }

        impl From<String> for $name {
            fn from(name: String) -> Self {
                match name.as_str() {
                    $($text => Self::$variant,)*
                    _ => Self::Other(name),
                }
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                match value {
                    $($name::$variant => $text.into(),)*
                    $name::Other(name) => name,
                }
            }
        }
    };
}

named_enum!(
    /// Whether the users of the organization back up their key.
    AccountRecoveryPolicyKind {
        Disabled = "disabled",
        OptIn = "opt-in",
        OptOut = "opt-out",
        Mandatory = "mandatory",
    }
);

named_enum!(
    /// Where a request of account recovery stands.
    AccountRecoveryRequestStatus {
        Pending = "pending",
        Rejected = "rejected",
        Approved = "approved",
        Completed = "completed",
    }
);

named_enum!(
    /// What a user answered to the invitation to back up their key.
    AccountRecoveryUserSettingStatus {
        Approved = "approved",
        Rejected = "rejected",
    }
);

/// The account recovery policy of the organization.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AccountRecoveryPolicy {
    #[serde(default)]
    pub id: Option<String>,
    pub policy: AccountRecoveryPolicyKind,
    #[serde(default)]
    pub public_key_id: Option<String>,
    #[serde(default)]
    pub account_recovery_organization_public_key: Option<AccountRecoveryOrganizationPublicKey>,
    #[serde(default)]
    pub created: Option<DateTime<Utc>>,
    #[serde(default)]
    pub modified: Option<DateTime<Utc>>,
}

/// The public key of the organization, the backups are encrypted for.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AccountRecoveryOrganizationPublicKey {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    pub armored_key: String,
}

/// The request of a user who lost their key, with the key they will be given it back for.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AccountRecoveryRequest {
    pub id: String,
    pub status: AccountRecoveryRequestStatus,
    pub user_id: String,
    /// The fingerprint of the key of the request.
    #[serde(default)]
    pub fingerprint: Option<String>,
    /// The key of the request, read with a single request.
    #[serde(default)]
    pub armored_key: Option<String>,
    #[serde(default)]
    pub created: Option<DateTime<Utc>>,
    #[serde(default)]
    pub modified: Option<DateTime<Utc>>,
    #[serde(default)]
    pub created_by: Option<String>,
    #[serde(default)]
    pub modified_by: Option<String>,
    /// The backup of the user, without its data, read with a single request.
    #[serde(default)]
    pub account_recovery_private_key: Option<AccountRecoveryPrivateKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator: Option<User>,
}

/// The backup of the private key of a user; its data never leaves the server but for them.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AccountRecoveryPrivateKey {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub account_recovery_private_key_passwords: Vec<AccountRecoveryPrivateKeyPassword>,
}

/// The secret of a backup, encrypted for the key of the organization.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AccountRecoveryPrivateKeyPassword {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub private_key_id: Option<String>,
    #[serde(default)]
    pub recipient_foreign_model: Option<String>,
    #[serde(default)]
    pub recipient_fingerprint: Option<String>,
    /// The armored message.
    pub data: String,
}

/// The private key of the organization, checked against the policy and unlocked by its
/// passphrase: what an administrator reviews requests with. Its passphrase is wiped on drop.
pub struct OrganizationRecoveryKey {
    key: PrivateKey,
    passphrase: SecretString,
    fingerprint: String,
}

impl OrganizationRecoveryKey {
    /// Its fingerprint, in upper-case hexadecimal.
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    fn signer(&self) -> Signer<'_> {
        Signer {
            key: &self.key,
            passphrase: self.passphrase.expose_secret(),
        }
    }
}

impl fmt::Debug for OrganizationRecoveryKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OrganizationRecoveryKey")
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

/// The secret of a backup, as the user wrote it for the organization. The secret is read from
/// the decrypted text without a copy (128 hexadecimal digits, which JSON never escapes); the
/// rest is copied only where JSON escapes it, as some writers escape the `/` of the domain.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecryptedPassword<'a> {
    #[serde(rename = "type", borrow)]
    kind: Cow<'a, str>,
    #[serde(borrow)]
    version: Cow<'a, str>,
    #[serde(borrow)]
    domain: Cow<'a, str>,
    #[serde(borrow)]
    private_key_user_id: Cow<'a, str>,
    #[serde(borrow)]
    private_key_fingerprint: Cow<'a, str>,
    private_key_secret: &'a str,
    #[serde(borrow)]
    created: Cow<'a, str>,
}

#[derive(Deserialize)]
struct UserSettingOfMe {
    #[serde(default)]
    account_recovery_user_setting: Option<UserSetting>,
}

#[derive(Deserialize)]
struct UserSetting {
    status: AccountRecoveryUserSettingStatus,
}

fn refused(reason: impl fmt::Display) -> PassboltError {
    PassboltError::from(CryptoError::Decrypt(format!(
        "account recovery request: {reason}"
    )))
}

impl<H: HttpClient> PassboltSdk<H> {
    /// The account recovery policy of the organization; `Disabled` when it has none.
    pub async fn get_account_recovery_policy(
        &self,
    ) -> Result<AccountRecoveryPolicy, PassboltError> {
        self.get(POLICY).await
    }

    /// What Passbolt refuses in the public key of the organization of `policy`, by the strict
    /// rules the server applies to it; empty when it complies. Read with the engines that
    /// read keys ([`OpenPgp::key_info`](crate::crypto::OpenPgp::key_info)).
    pub fn account_recovery_key_issues(
        &self,
        policy: &AccountRecoveryPolicy,
    ) -> Result<Vec<KeyIssue>, PassboltError> {
        let key = organization_public_key(policy)?;
        Ok(self
            .openpgp()
            .key_info(&key.armored_key)?
            .passbolt_issues(true))
    }

    /// The requests of account recovery, of `user_id` only when given (an administrator's
    /// view).
    pub async fn get_account_recovery_requests(
        &self,
        user_id: Option<&str>,
    ) -> Result<Vec<AccountRecoveryRequest>, PassboltError> {
        let filter = match user_id {
            Some(user_id) => format!("&filter[has-users][]={}", uuid_segment(user_id)?),
            None => String::new(),
        };
        self.get(&format!(
            "/account-recovery/requests.json?contain[creator]=1{filter}"
        ))
        .await
    }

    /// A request of account recovery, with its key and the backup it asks for.
    pub async fn get_account_recovery_request(
        &self,
        id: &str,
    ) -> Result<AccountRecoveryRequest, PassboltError> {
        let id = uuid_segment(id)?;
        self.get(&format!(
            "/account-recovery/requests/{id}.json?{REQUEST_CONTAINS}"
        ))
        .await
    }

    /// The private key of the organization an administrator gives, checked as the browser
    /// extension does: it is the key of `policy`, and `passphrase` unlocks it.
    pub async fn organization_recovery_key(
        &self,
        policy: &AccountRecoveryPolicy,
        armored_private_key: &str,
        passphrase: SecretString,
    ) -> Result<OrganizationRecoveryKey, PassboltError> {
        let expected = self.fingerprint_of_organization(policy)?;
        let key = self.openpgp().parse_private_key(armored_private_key)?;
        if !key.fingerprint.eq_ignore_ascii_case(&expected) {
            return Err(PassboltError::InvalidArgument(format!(
                "the key given ({}) is not the key of the organization ({expected})",
                key.fingerprint.to_uppercase()
            )));
        }
        match crypto::check_passphrase(&key, passphrase.expose_secret()).await {
            Err(CryptoError::Unsupported(_)) => {
                self.unlock_with_probe(policy, &key, &passphrase).await?;
            }
            checked => checked?,
        }
        Ok(OrganizationRecoveryKey {
            key,
            passphrase,
            fingerprint: expected,
        })
    }

    /// Approve the pending request `request_id` with the key of the organization: the secret
    /// of the backup of the user decrypted, checked (this server, this user, their current
    /// key), and encrypted for the key of the request, signed by the organization and the user.
    ///
    /// A secret written for another server, user or key is refused, nothing sent.
    pub async fn approve_account_recovery_request(
        &self,
        request_id: &str,
        organization_key: &OrganizationRecoveryKey,
    ) -> Result<(), PassboltError> {
        let policy = self.get_account_recovery_policy().await?;
        if !organization_key
            .fingerprint
            .eq_ignore_ascii_case(&self.fingerprint_of_organization(&policy)?)
        {
            return Err(PassboltError::InvalidArgument(
                "the key of the organization changed since it was given".into(),
            ));
        }
        let request = self.get_account_recovery_request(request_id).await?;
        let password = backup_password(&request)?;
        if !password
            .recipient_fingerprint
            .as_deref()
            .is_some_and(|fingerprint| {
                fingerprint.eq_ignore_ascii_case(&organization_key.fingerprint)
            })
        {
            return Err(refused(
                "its backup is not encrypted for the key of the organization",
            ));
        }
        let plaintext = Zeroizing::new(
            crypto::decrypt_message(
                &password.data,
                &organization_key.key,
                organization_key.passphrase.expose_secret(),
            )
            .await
            .map_err(|error| refused(format!("its backup: {error}")))?,
        );
        // The errors of the parsers may quote the secret: not theirs, then.
        let text = std::str::from_utf8(&plaintext)
            .map_err(|_| refused("its backup is not a secret of a private key"))?;
        let decrypted: DecryptedPassword = serde_json::from_str(text)
            .map_err(|_| refused("its backup is not a secret of a private key"))?;
        self.check_backup(&request, &decrypted).await?;

        let armored_key = request
            .armored_key
            .as_deref()
            .ok_or_else(|| refused("it has no key"))?;
        let recipient = self.openpgp().parse_public_key(armored_key)?;
        let user_signer = self.user_signer().await?;
        let data = crypto::sign_and_encrypt(
            text,
            &[organization_key.signer(), user_signer.signer()],
            &[&recipient],
        )
        .await?;
        self.respond(&request.id, &policy, Some(data)).await
    }

    /// Reject the pending request `request_id`.
    pub async fn reject_account_recovery_request(
        &self,
        request_id: &str,
    ) -> Result<(), PassboltError> {
        let policy = self.get_account_recovery_policy().await?;
        self.respond(uuid_segment(request_id)?, &policy, None).await
    }

    /// What the user answered to the invitation to back up their key; `None` before they
    /// answered.
    pub async fn account_recovery_user_setting(
        &self,
    ) -> Result<Option<AccountRecoveryUserSettingStatus>, PassboltError> {
        let me: UserSettingOfMe = self
            .get("/users/me.json?contain[account_recovery_user_setting]=1")
            .await?;
        Ok(me
            .account_recovery_user_setting
            .map(|setting| setting.status))
    }

    /// Put off the invitation to back up the key until the next login, as the browser
    /// extension does: the server keeps no trace of it.
    pub fn postpone_account_recovery_invitation(&self) {
        self.account_recovery_postponed
            .store(true, Ordering::Relaxed);
    }

    /// Whether the user is to be invited to back up their key now, as the browser extension
    /// decides it: the policy asks for it (`OptOut` or `Mandatory`), the user has not answered,
    /// and has not put it off in this session.
    pub async fn account_recovery_invitation_due(&self) -> Result<bool, PassboltError> {
        if self.account_recovery_postponed.load(Ordering::Relaxed) {
            return Ok(false);
        }
        let policy = self.get_account_recovery_policy().await?;
        if !matches!(
            policy.policy,
            AccountRecoveryPolicyKind::OptOut | AccountRecoveryPolicyKind::Mandatory
        ) {
            return Ok(false);
        }
        Ok(self.account_recovery_user_setting().await?.is_none())
    }

    /// Whether `passphrase` unlocks `key`, with an engine that cannot tell it without a
    /// message: a probe written for the key of the organization is read back.
    async fn unlock_with_probe(
        &self,
        policy: &AccountRecoveryPolicy,
        key: &PrivateKey,
        passphrase: &SecretString,
    ) -> Result<(), PassboltError> {
        let public_key = self
            .openpgp()
            .parse_public_key(&organization_public_key(policy)?.armored_key)?;
        let probe = b"passbolt-organization-key-check";
        let encrypted = crypto::encrypt_message(probe, &[&public_key]).await?;
        match crypto::decrypt_message(&encrypted, key, passphrase.expose_secret()).await {
            Ok(decrypted) if decrypted == probe => Ok(()),
            Ok(_) => Err(CryptoError::WrongPassphrase(
                "the key of the organization did not read back its probe".into(),
            )
            .into()),
            Err(error) => Err(CryptoError::WrongPassphrase(format!(
                "the key of the organization is not unlocked by this passphrase: {error}"
            ))
            .into()),
        }
    }

    fn fingerprint_of_organization(
        &self,
        policy: &AccountRecoveryPolicy,
    ) -> Result<String, PassboltError> {
        let key = organization_public_key(policy)?;
        Ok(self
            .openpgp()
            .public_key_fingerprint(&key.armored_key)?
            .to_uppercase())
    }

    /// The secret of the backup is the one of the user who asks, of their current key, written
    /// for this server, as the browser extension checks it.
    async fn check_backup(
        &self,
        request: &AccountRecoveryRequest,
        decrypted: &DecryptedPassword<'_>,
    ) -> Result<(), PassboltError> {
        if decrypted.kind != DECRYPTED_DATA_TYPE || decrypted.version != "v1" {
            return Err(refused(format!(
                "its backup is a {} {}, not a secret of a private key",
                decrypted.kind, decrypted.version
            )));
        }
        if decrypted.domain.trim_end_matches('/') != self.base_url {
            return Err(refused(format!(
                "its backup was written for {}",
                decrypted.domain
            )));
        }
        if decrypted.private_key_user_id != request.user_id {
            return Err(refused("its backup is the one of another user"));
        }
        let secret = decrypted.private_key_secret;
        if secret.len() != 128 || !secret.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(refused("its backup holds no secret"));
        }
        if DateTime::parse_from_rfc3339(&decrypted.created).is_err() {
            return Err(refused("its backup has no date"));
        }
        let user = self.get_user(&request.user_id).await?;
        let current = user
            .gpg_key
            .as_ref()
            .and_then(|key| key.fingerprint.as_deref())
            .ok_or_else(|| refused("its user has no key"))?;
        if !decrypted
            .private_key_fingerprint
            .eq_ignore_ascii_case(current)
        {
            return Err(refused("its backup is the one of another key of the user"));
        }
        Ok(())
    }

    async fn respond(
        &self,
        request_id: &str,
        policy: &AccountRecoveryPolicy,
        data: Option<String>,
    ) -> Result<(), PassboltError> {
        let responder = policy
            .public_key_id
            .as_deref()
            .ok_or_else(|| PassboltError::InvalidArgument("account recovery is disabled".into()))?;
        let mut body = json!({
            "account_recovery_request_id": request_id,
            "responder_foreign_key": responder,
            "responder_foreign_model": ORGANIZATION_KEY_MODEL,
            "status": if data.is_some() { "approved" } else { "rejected" },
        });
        if let Some(data) = data {
            body["data"] = data.into();
        }
        let _: Value = self.post("/account-recovery/responses.json", &body).await?;
        Ok(())
    }
}

fn organization_public_key(
    policy: &AccountRecoveryPolicy,
) -> Result<&AccountRecoveryOrganizationPublicKey, PassboltError> {
    if policy.policy == AccountRecoveryPolicyKind::Disabled {
        return Err(PassboltError::InvalidArgument(
            "account recovery is disabled".into(),
        ));
    }
    policy
        .account_recovery_organization_public_key
        .as_ref()
        .ok_or_else(|| {
            PassboltError::InvalidArgument("the policy has no key of the organization".into())
        })
}

/// The only secret of the backup of the user, for the key of the organization, as the browser
/// extension asserts it.
fn backup_password(
    request: &AccountRecoveryRequest,
) -> Result<&AccountRecoveryPrivateKeyPassword, PassboltError> {
    if request.status != AccountRecoveryRequestStatus::Pending {
        return Err(PassboltError::InvalidArgument(format!(
            "the request is {}, not pending",
            String::from(request.status.clone())
        )));
    }
    let backup = request
        .account_recovery_private_key
        .as_ref()
        .ok_or_else(|| refused("its user has no backup"))?;
    if backup.user_id.as_deref() != Some(request.user_id.as_str()) {
        return Err(refused("its backup is the one of another user"));
    }
    let [password] = backup.account_recovery_private_key_passwords.as_slice() else {
        return Err(refused("its backup has not exactly one secret"));
    };
    if password.recipient_foreign_model.as_deref() != Some(ORGANIZATION_KEY_MODEL)
        || password.private_key_id != backup.id
    {
        return Err(refused("its secret is not the one of its backup"));
    }
    Ok(password)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_a_backup_is_read_with_the_slashes_of_its_domain_escaped() {
        let text = r#"{"type":"account-recovery-private-key-password-decrypted-data","version":"v1","domain":"https:\/\/passbolt.local","private_key_user_id":"f848277c-5398-58f8-a82a-72397af2d450","private_key_fingerprint":"0C1D1761110D1E33C9006D1A5B1B332ED06426D3","private_key_secret":"00","created":"2025-09-16T10:00:00+00:00"}"#;

        let decrypted: DecryptedPassword<'_> = serde_json::from_str(text).unwrap();

        assert_eq!(decrypted.domain, "https://passbolt.local");
    }
}
