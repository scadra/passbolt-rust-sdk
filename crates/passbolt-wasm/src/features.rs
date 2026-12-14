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

//! What the session of the SDK does besides resources, folders, users and groups: roles and
//! RBAC, shared metadata keys and their trust, v5 metadata and session keys, the history of
//! secrets, account recovery, the upgrade of v4 resources, and the import of CSV files.

use passbolt_sdk::exchange::import::{self, ImportOptions};
use passbolt_sdk::resource::protected::ProtectedSecret;
use passbolt_sdk::types::Resource;
use passbolt_sdk::{SecretRevision, SecretRevisionsSettings};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{json, Value};
use wasm_bindgen::prelude::*;

use crate::{object_from_js, option, to_js_error, to_js_value, PassboltSession};

fn exposed(secret: Option<&SecretString>) -> Option<&str> {
    secret.map(ExposeSecret::expose_secret)
}

/// A decrypted secret as JSON: the browser extension shows it, so it leaves the SDK here.
fn secret_json(secret: &ProtectedSecret) -> Value {
    json!({
        "text": secret.text.expose_secret(),
        "password": exposed(secret.password.as_ref()),
        "description": exposed(secret.description.as_ref()),
        "pinCode": exposed(secret.pin_code.as_ref()),
        "totp": secret.totp.as_ref().map(|totp| json!({
            "secretKey": totp.secret_key.expose_secret(),
            "algorithm": totp.algorithm,
            "digits": totp.digits,
            "period": totp.period,
        })),
        "customFields": secret.custom_fields.iter().map(|field| json!({
            "id": field.id,
            "type": field.field_type,
            "secretKey": field.secret_key,
            "secretValue": exposed(field.secret_value.as_ref()),
        })).collect::<Vec<_>>(),
    })
}

#[wasm_bindgen]
impl PassboltSession {
    // ── Roles and RBAC ───────────────────────────────────────────────────

    /// The roles of the organization.
    #[wasm_bindgen(js_name = "getRoles")]
    pub async fn get_roles(&self) -> Result<JsValue, JsValue> {
        to_js_value(&self.client.get_roles().await.map_err(to_js_error)?)
    }

    /// The rules of the role of the user, with their actions.
    #[wasm_bindgen(js_name = "getMyRbacs")]
    pub async fn get_my_rbacs(&self) -> Result<JsValue, JsValue> {
        to_js_value(&self.client.get_my_rbacs().await.map_err(to_js_error)?)
    }

    /// The rules of every role (an administrator's view).
    #[wasm_bindgen(js_name = "getRbacs")]
    pub async fn get_rbacs(&self) -> Result<JsValue, JsValue> {
        to_js_value(&self.client.get_rbacs().await.map_err(to_js_error)?)
    }

    // ── Shared metadata keys ─────────────────────────────────────────────

    /// The active shared metadata key and whether it is trusted:
    /// `{ metadataKeyId, fingerprint, created, trustedFingerprint, trusted, signedByYou }`;
    /// `undefined` without one shared with the user.
    #[wasm_bindgen(js_name = "metadataKeyTrust")]
    pub async fn metadata_key_trust(&self) -> Result<JsValue, JsValue> {
        let Some(trust) = self
            .client
            .metadata_key_trust()
            .await
            .map_err(to_js_error)?
        else {
            return Ok(JsValue::UNDEFINED);
        };
        to_js_value(&json!({
            "metadataKeyId": trust.metadata_key_id,
            "fingerprint": trust.fingerprint,
            "created": trust.created.map(|date| date.to_rfc3339()),
            "trustedFingerprint": trust.trusted_fingerprint,
            "trusted": trust.trusted,
            "signedByYou": trust.signed_by_you,
        }))
    }

    /// Trust the active shared metadata key of `fingerprint`, without a new login.
    #[wasm_bindgen(js_name = "trustMetadataKey")]
    pub async fn trust_metadata_key(&self, fingerprint: String) -> Result<(), JsValue> {
        self.client
            .trust_metadata_key(&fingerprint)
            .await
            .map_err(to_js_error)
    }

    /// The fingerprint of the shared metadata key the session trusts.
    #[wasm_bindgen(js_name = "trustedMetadataKey")]
    pub fn trusted_metadata_key(&self) -> Option<String> {
        self.client.trusted_metadata_key()
    }

    /// The users missing a share of a shared metadata key: `[{ userId, metadataKeyIds }]`.
    #[wasm_bindgen(js_name = "usersMissingMetadataKeys")]
    pub async fn users_missing_metadata_keys(&self) -> Result<JsValue, JsValue> {
        let missing = self
            .client
            .users_missing_metadata_keys()
            .await
            .map_err(to_js_error)?;
        to_js_value(
            &missing
                .iter()
                .map(
                    |user| json!({"userId": user.user_id, "metadataKeyIds": user.metadata_key_ids}),
                )
                .collect::<Vec<_>>(),
        )
    }

    /// Share with `userId` the shared metadata keys they miss; how many were shared.
    #[wasm_bindgen(js_name = "shareMissingMetadataKeys")]
    pub async fn share_missing_metadata_keys(&self, user_id: String) -> Result<u32, JsValue> {
        let shared = self
            .client
            .share_missing_metadata_keys(&user_id)
            .await
            .map_err(to_js_error)?;
        Ok(u32::try_from(shared).unwrap_or(u32::MAX))
    }

    // ── v5 metadata and session keys ─────────────────────────────────────

    /// The decrypted metadata of a v5 resource (the API resource, as JSON); `undefined` for a
    /// v4 resource. Its session key is kept, to save with `savePendingSessionKeys`.
    #[wasm_bindgen(js_name = "decryptResourceMetadata")]
    pub async fn decrypt_resource_metadata(
        &self,
        #[wasm_bindgen(unchecked_param_type = "unknown")] resource: JsValue,
    ) -> Result<JsValue, JsValue> {
        let resource: Resource = object_from_js(resource, "resource")?;
        self.client
            .decrypt_resource_metadata(&resource)
            .await
            .map_err(to_js_error)?
            .map_or_else(|| Ok(JsValue::UNDEFINED), |metadata| to_js_value(&metadata))
    }

    /// Save the session keys found since the last save in the user's bundle.
    #[wasm_bindgen(js_name = "savePendingSessionKeys")]
    pub async fn save_pending_session_keys(&self) -> Result<(), JsValue> {
        self.client
            .save_pending_session_keys()
            .await
            .map_err(to_js_error)
    }

    /// Upgrade the v4 resources the administrator reads to v5, all or the shared ones; how
    /// many were upgraded.
    #[wasm_bindgen(js_name = "upgradeResources")]
    pub async fn upgrade_resources(
        &self,
        #[wasm_bindgen(js_name = "sharedOnly")] shared_only: bool,
    ) -> Result<u32, JsValue> {
        let upgraded =
            passbolt_sdk::resource::upgrade::upgrade_resources(&self.client, shared_only)
                .await
                .map_err(to_js_error)?;
        Ok(u32::try_from(upgraded).unwrap_or(u32::MAX))
    }

    // ── History of secrets ───────────────────────────────────────────────

    /// `{ max_revisions, allow_sharing_revisions }`.
    #[wasm_bindgen(js_name = "getSecretRevisionsSettings")]
    pub async fn get_secret_revisions_settings(&self) -> Result<JsValue, JsValue> {
        to_js_value(
            &self
                .client
                .get_secret_revisions_settings()
                .await
                .map_err(to_js_error)?,
        )
    }

    /// Save `{ max_revisions, allow_sharing_revisions }` (an administrator's action).
    #[wasm_bindgen(js_name = "saveSecretRevisionsSettings")]
    pub async fn save_secret_revisions_settings(
        &self,
        #[wasm_bindgen(unchecked_param_type = "unknown")] settings: JsValue,
    ) -> Result<JsValue, JsValue> {
        let settings: SecretRevisionsSettings = object_from_js(settings, "settings")?;
        to_js_value(
            &self
                .client
                .save_secret_revisions_settings(&settings)
                .await
                .map_err(to_js_error)?,
        )
    }

    #[wasm_bindgen(js_name = "deleteSecretRevisionsSettings")]
    pub async fn delete_secret_revisions_settings(&self) -> Result<(), JsValue> {
        self.client
            .delete_secret_revisions_settings()
            .await
            .map_err(to_js_error)
    }

    /// The revisions of the secret of a resource, newest first, with the user's encrypted copy
    /// when `withSecrets`.
    #[wasm_bindgen(js_name = "getSecretRevisions")]
    pub async fn get_secret_revisions(
        &self,
        #[wasm_bindgen(js_name = "resourceId")] resource_id: String,
        #[wasm_bindgen(js_name = "withSecrets")] with_secrets: bool,
    ) -> Result<JsValue, JsValue> {
        to_js_value(
            &self
                .client
                .get_secret_revisions(&resource_id, with_secrets)
                .await
                .map_err(to_js_error)?,
        )
    }

    /// The decrypted secret of a revision read with its secrets, and who signed it:
    /// `{ secret, signedBy }`; `undefined` without a copy for the user.
    #[wasm_bindgen(js_name = "decryptSecretRevision")]
    pub async fn decrypt_secret_revision(
        &self,
        #[wasm_bindgen(unchecked_param_type = "unknown")] revision: JsValue,
    ) -> Result<JsValue, JsValue> {
        let revision: SecretRevision = object_from_js(revision, "revision")?;
        let Some(decrypted) = self
            .client
            .decrypt_secret_revision(&revision)
            .await
            .map_err(to_js_error)?
        else {
            return Ok(JsValue::UNDEFINED);
        };
        to_js_value(&json!({
            "secret": secret_json(&decrypted.secret),
            "signedBy": decrypted.signed_by,
        }))
    }

    /// `decryptSecretRevision` for each revision of a history, in their order, its writers read
    /// from the server once each: `{ secret, signedBy }`, `undefined` without a copy for the
    /// user, or `{ error }` for a revision that fails (the others are still decrypted).
    #[wasm_bindgen(
        js_name = "decryptSecretRevisions",
        unchecked_return_type = "Array<{ secret: unknown, signedBy?: string } | { error: Error } | undefined>"
    )]
    pub async fn decrypt_secret_revisions(
        &self,
        #[wasm_bindgen(unchecked_param_type = "unknown[]")] revisions: JsValue,
    ) -> Result<js_sys::Array, JsValue> {
        let revisions: Vec<SecretRevision> = object_from_js(revisions, "revisions")?;
        let decrypted = js_sys::Array::new();
        for revision in self.client.decrypt_secret_revisions(&revisions).await {
            decrypted.push(&match revision {
                Ok(Some(revision)) => to_js_value(&json!({
                    "secret": secret_json(&revision.secret),
                    "signedBy": revision.signed_by,
                }))?,
                Ok(None) => JsValue::UNDEFINED,
                Err(error) => {
                    let failed = js_sys::Object::new();
                    let _ = js_sys::Reflect::set(&failed, &"error".into(), &to_js_error(error));
                    failed.into()
                }
            });
        }
        Ok(decrypted)
    }

    // ── Account recovery ─────────────────────────────────────────────────

    #[wasm_bindgen(js_name = "getAccountRecoveryPolicy")]
    pub async fn get_account_recovery_policy(&self) -> Result<JsValue, JsValue> {
        to_js_value(
            &self
                .client
                .get_account_recovery_policy()
                .await
                .map_err(to_js_error)?,
        )
    }

    /// What the server refuses in the key of the organization (rPGP sessions).
    #[wasm_bindgen(js_name = "accountRecoveryKeyIssues")]
    pub async fn account_recovery_key_issues(&self) -> Result<JsValue, JsValue> {
        let policy = self
            .client
            .get_account_recovery_policy()
            .await
            .map_err(to_js_error)?;
        let issues = self
            .client
            .account_recovery_key_issues(&policy)
            .map_err(to_js_error)?;
        to_js_value(
            &issues
                .iter()
                .map(|issue| format!("{issue:?}"))
                .collect::<Vec<_>>(),
        )
    }

    /// The requests of account recovery, of `userId` only when given.
    #[wasm_bindgen(js_name = "getAccountRecoveryRequests")]
    pub async fn get_account_recovery_requests(
        &self,
        #[wasm_bindgen(js_name = "userId")] user_id: Option<String>,
    ) -> Result<JsValue, JsValue> {
        to_js_value(
            &self
                .client
                .get_account_recovery_requests(user_id.as_deref())
                .await
                .map_err(to_js_error)?,
        )
    }

    #[wasm_bindgen(js_name = "getAccountRecoveryRequest")]
    pub async fn get_account_recovery_request(&self, id: String) -> Result<JsValue, JsValue> {
        to_js_value(
            &self
                .client
                .get_account_recovery_request(&id)
                .await
                .map_err(to_js_error)?,
        )
    }

    /// Approve the pending request `requestId` with the private key of the organization and
    /// its passphrase, checked against the policy; the backup of the user checked as the
    /// browser extension checks it.
    #[wasm_bindgen(js_name = "approveAccountRecoveryRequest")]
    pub async fn approve_account_recovery_request(
        &self,
        #[wasm_bindgen(js_name = "requestId")] request_id: String,
        #[wasm_bindgen(js_name = "organizationPrivateKey")] organization_private_key: String,
        passphrase: String,
    ) -> Result<(), JsValue> {
        let policy = self
            .client
            .get_account_recovery_policy()
            .await
            .map_err(to_js_error)?;
        let organization_key = self
            .client
            .organization_recovery_key(
                &policy,
                &organization_private_key,
                SecretString::from(passphrase),
            )
            .await
            .map_err(to_js_error)?;
        self.client
            .approve_account_recovery_request(&request_id, &organization_key)
            .await
            .map_err(to_js_error)
    }

    #[wasm_bindgen(js_name = "rejectAccountRecoveryRequest")]
    pub async fn reject_account_recovery_request(
        &self,
        #[wasm_bindgen(js_name = "requestId")] request_id: String,
    ) -> Result<(), JsValue> {
        self.client
            .reject_account_recovery_request(&request_id)
            .await
            .map_err(to_js_error)
    }

    /// What the user answered to the invitation to back up their key: `approved`, `rejected`,
    /// or `undefined` before they answered.
    #[wasm_bindgen(js_name = "accountRecoveryUserSetting")]
    pub async fn account_recovery_user_setting(&self) -> Result<Option<String>, JsValue> {
        Ok(self
            .client
            .account_recovery_user_setting()
            .await
            .map_err(to_js_error)?
            .map(String::from))
    }

    /// Whether to invite the user to back up their key now.
    #[wasm_bindgen(js_name = "accountRecoveryInvitationDue")]
    pub async fn account_recovery_invitation_due(&self) -> Result<bool, JsValue> {
        self.client
            .account_recovery_invitation_due()
            .await
            .map_err(to_js_error)
    }

    /// Put off the invitation until the next session.
    #[wasm_bindgen(js_name = "postponeAccountRecoveryInvitation")]
    pub fn postpone_account_recovery_invitation(&self) {
        self.client.postpone_account_recovery_invitation();
    }

    // ── Import ───────────────────────────────────────────────────────────

    /// Import a CSV file of a known format (`KeePass`, `LastPass`, `1Password`, `Bitwarden`...):
    /// `options` `{ folders?, tags? }` (both by default). The report: `{ reference, resources,
    /// folders, folder_id, tag, errors, warnings }`.
    #[wasm_bindgen(js_name = "importCsv")]
    pub async fn import_csv(
        &self,
        text: String,
        #[wasm_bindgen(unchecked_param_type = "{ folders?: boolean; tags?: boolean } | undefined")]
        options: JsValue,
    ) -> Result<JsValue, JsValue> {
        let flag = |name: &str| {
            option(&options, name)
                .and_then(|value| value.as_bool())
                .unwrap_or(true)
        };
        let options = ImportOptions {
            folders: flag("folders"),
            tags: flag("tags"),
        };
        let types = self.client.resource_types().await.map_err(to_js_error)?;
        let v5 = self
            .client
            .metadata_settings()
            .await
            .map_err(to_js_error)?
            .types
            .creates_v5_resources_by_default();
        let parsed = import::parse_csv(&text, &types, v5, import::reference(chrono::Utc::now()))
            .map_err(to_js_error)?;
        let report = import::import(&self.client, parsed, options)
            .await
            .map_err(to_js_error)?;
        to_js_value(&report)
    }
}
