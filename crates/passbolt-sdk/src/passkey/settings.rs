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

//! The passkey settings of the organization and the passkey verification preference of the user,
//! as the browser extension reads them.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::client::PassboltSdk;
use crate::error::PassboltError;
use crate::http::HttpClient;

/// `passbolt.plugins.passkeyResourceTypes` of `/settings.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasskeySettings {
    /// The plugin is enabled: the server keeps passkeys.
    pub enabled: bool,
    pub user_verification_policy: UserVerificationPolicy,
    /// The browser extension may answer the passkey requests of web pages.
    pub interception_enabled: bool,
}

/// How the organization wants the users verified when a website requires it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserVerificationPolicy {
    /// The passphrase every time: also for a missing or unknown policy.
    Strict,
    /// Each user chooses, with their [`VerificationPreference`].
    UserChoice,
}

/// How a user chose to be verified when a website requires it and the organization lets them
/// choose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationPreference {
    /// The passphrase every time.
    Strict,
    /// An unlocked session counts: an SDK session, logged in with the passphrase, verifies the
    /// user.
    NonStrict,
}

impl PasskeySettings {
    /// The settings of `/settings.json`: enabled when the plugin is listed without `enabled`
    /// (servers before the flag) or with it true, as the browser extension reads them.
    #[must_use]
    pub fn from_site_settings(site_settings: &Value) -> Self {
        let plugin = site_settings.pointer("/passbolt/plugins/passkeyResourceTypes");
        let enabled = plugin.is_some_and(|plugin| {
            plugin.is_object()
                && plugin
                    .get("enabled")
                    .is_none_or(|enabled| enabled == true || enabled == "true")
        });
        let field = |name: &str| plugin.and_then(|plugin| plugin.get(name));
        let user_verification_policy =
            if field("userVerificationPolicy").and_then(Value::as_str) == Some("user_choice") {
                UserVerificationPolicy::UserChoice
            } else {
                UserVerificationPolicy::Strict
            };
        Self {
            enabled,
            user_verification_policy,
            interception_enabled: field("interceptionEnabled") == Some(&Value::Bool(true)),
        }
    }
}

/// The passkey settings of the organization.
///
/// # Errors
///
/// The errors of `GET /settings.json`.
pub async fn passkey_settings<H: HttpClient>(
    client: &PassboltSdk<H>,
) -> Result<PasskeySettings, PassboltError> {
    let site_settings: Value = client.get("/settings.json").await?;
    Ok(PasskeySettings::from_site_settings(&site_settings))
}

const PREFERENCE_PATH: &str = "/account/settings/passkey-verification.json";

/// The passkey verification preference of the user; `None` until they choose one.
///
/// # Errors
///
/// The errors of `GET /account/settings/passkey-verification.json`; a server without passkeys
/// answers 404.
pub async fn passkey_verification_preference<H: HttpClient>(
    client: &PassboltSdk<H>,
) -> Result<Option<VerificationPreference>, PassboltError> {
    let setting: Option<Value> = client.get(PREFERENCE_PATH).await?;
    Ok(setting
        .as_ref()
        .and_then(|setting| setting.get("value"))
        .and_then(|value| serde_json::from_value(value.clone()).ok()))
}

/// Choose how the user is verified when a website requires it.
///
/// # Errors
///
/// An API error 403 when the organization does not let users choose.
pub async fn set_passkey_verification_preference<H: HttpClient>(
    client: &PassboltSdk<H>,
    preference: VerificationPreference,
) -> Result<(), PassboltError> {
    let _: Value = client
        .post(PREFERENCE_PATH, &json!({ "value": preference }))
        .await?;
    Ok(())
}

/// Whether the logged-in session verifies the user, as the browser extension decides it: when
/// the organization lets users choose and the user chose `non_strict`.
///
/// # Errors
///
/// The errors of reading the settings and the preference.
pub async fn session_verifies_user<H: HttpClient>(
    client: &PassboltSdk<H>,
) -> Result<bool, PassboltError> {
    if passkey_settings(client).await?.user_verification_policy
        != UserVerificationPolicy::UserChoice
    {
        return Ok(false);
    }
    Ok(passkey_verification_preference(client).await? == Some(VerificationPreference::NonStrict))
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::listed_without_flag(json!({"passkeyResourceTypes": {"version": "1.0.0"}}), true)]
    #[case::enabled(json!({"passkeyResourceTypes": {"enabled": true}}), true)]
    #[case::enabled_as_text(json!({"passkeyResourceTypes": {"enabled": "true"}}), true)]
    #[case::disabled(json!({"passkeyResourceTypes": {"enabled": false}}), false)]
    #[case::not_listed(json!({"passkeys": {}}), false)]
    #[case::not_an_object(json!({"passkeyResourceTypes": true}), false)]
    fn test_enabled_as_the_extension_reads_it(#[case] plugins: Value, #[case] enabled: bool) {
        let settings =
            PasskeySettings::from_site_settings(&json!({"passbolt": {"plugins": plugins}}));

        assert_eq!(settings.enabled, enabled);
    }

    #[rstest]
    #[case::user_choice(json!("user_choice"), UserVerificationPolicy::UserChoice)]
    #[case::strict(json!("strict"), UserVerificationPolicy::Strict)]
    #[case::unknown(json!("sometimes"), UserVerificationPolicy::Strict)]
    #[case::missing(Value::Null, UserVerificationPolicy::Strict)]
    fn test_any_policy_but_user_choice_is_strict(
        #[case] policy: Value,
        #[case] expected: UserVerificationPolicy,
    ) {
        let site_settings = json!({"passbolt": {"plugins": {"passkeyResourceTypes": {
            "userVerificationPolicy": policy
        }}}});

        assert_eq!(
            PasskeySettings::from_site_settings(&site_settings).user_verification_policy,
            expected
        );
    }

    #[rstest]
    #[case::on(json!(true), true)]
    #[case::text(json!("true"), false)]
    #[case::missing(Value::Null, false)]
    fn test_interception_is_on_only_when_true(#[case] flag: Value, #[case] expected: bool) {
        let site_settings = json!({"passbolt": {"plugins": {"passkeyResourceTypes": {
            "interceptionEnabled": flag
        }}}});

        assert_eq!(
            PasskeySettings::from_site_settings(&site_settings).interception_enabled,
            expected
        );
    }

    #[test]
    fn test_the_preference_is_written_as_the_api_names_it() {
        assert_eq!(
            serde_json::to_value(VerificationPreference::NonStrict).unwrap(),
            json!("non_strict")
        );
    }
}
