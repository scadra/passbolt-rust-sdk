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

//! Account recovery: the review of the requests the browser extension makes, with its data.

use passbolt_sdk::crypto;
use passbolt_sdk::{
    AccountRecoveryPolicyKind, AccountRecoveryUserSettingStatus, CryptoError, OpenPgp,
    PassboltError, PassboltSdk,
};
use secrecy::SecretString;
use serde_json::{json, Value};

use crate::common::data::*;
use crate::common::*;

const POLICY: &str = "/account-recovery/organization-policies.json";
const RESPONSES: &str = "/account-recovery/responses.json";
const REQUEST_ID: &str = "1a2b3c4d-0000-4000-8000-0000000000b1";
const ORGANIZATION_KEY_ID: &str = "1a2b3c4d-0000-4000-8000-0000000000a2";

fn request_path() -> String {
    format!("/account-recovery/requests/{REQUEST_ID}.json")
}

/// The server of the extension's data, ada of the extension asking for her backup holding
/// `backup_secret`, served with `ada_key`.
fn server(backup_secret: &str, ada_key: (&str, &str)) -> FakePassbolt {
    let fake = FakePassbolt::new();
    fake.on("GET", POLICY, account_recovery_policy());
    fake.on(
        "GET",
        &request_path(),
        account_recovery_request(backup_secret),
    );
    fake.on(
        "GET",
        &format!("/users/{EXTENSION_ADA_ID}.json"),
        extension_ada(ada_key.0, ada_key.1),
    );
    fake.on("POST", RESPONSES, json!({}));
    fake
}

const EXTENSION_ADA_KEY: (&str, &str) = (EXTENSION_ADA_PUBLIC_KEY, EXTENSION_ADA_FINGERPRINT);

/// The administrator ada of the SDK, logged in on `server_url`.
async fn administrator(fake: &FakePassbolt, server_url: &str) -> Client {
    let mut config = ada_config();
    config.server_url = server_url.into();
    PassboltSdk::login(fake.clone(), &config, None, 3)
        .await
        .unwrap()
}

async fn approve(client: &Client) -> Result<(), PassboltError> {
    let policy = client.get_account_recovery_policy().await.unwrap();
    let organization_key = client
        .organization_recovery_key(
            &policy,
            ORGANIZATION_PRIVATE_KEY,
            SecretString::from(ORGANIZATION_PASSPHRASE),
        )
        .await
        .unwrap();
    client
        .approve_account_recovery_request(REQUEST_ID, &organization_key)
        .await
}

/// The cleartext of `message`, for the key of the request, checked signed by `signer`.
fn read_for_request(message: &str, signer: &str) -> String {
    let request_key = crypto::parse_private_key(REQUEST_PRIVATE_KEY).unwrap();
    let signer = crypto::parse_public_key(signer).unwrap();
    let plaintext = futures_executor::block_on(crypto::decrypt_and_verify(
        message,
        &request_key,
        REQUEST_PASSPHRASE,
        &[&signer],
    ))
    .unwrap();
    String::from_utf8(plaintext).unwrap()
}

#[tokio::test]
async fn the_policy_is_read_with_the_key_of_the_organization() {
    let fake = server(ADA_BACKUP_SECRET, EXTENSION_ADA_KEY);
    let client = login_ada(&fake).await;

    let policy = client.get_account_recovery_policy().await.unwrap();

    assert_eq!(policy.policy, AccountRecoveryPolicyKind::OptOut);
    assert_eq!(policy.public_key_id.as_deref(), Some(ORGANIZATION_KEY_ID));
}

#[tokio::test]
async fn the_key_of_the_organization_of_the_extension_complies() {
    let fake = server(ADA_BACKUP_SECRET, EXTENSION_ADA_KEY);
    let mut config = ada_config();
    config.openpgp = OpenPgp::rpgp();
    let client = PassboltSdk::login(fake.clone(), &config, None, 3)
        .await
        .unwrap();
    let policy = client.get_account_recovery_policy().await.unwrap();

    let issues = client.account_recovery_key_issues(&policy).unwrap();

    assert_eq!(issues, vec![]);
}

#[tokio::test]
async fn another_key_than_the_one_of_the_organization_is_refused() {
    let fake = server(ADA_BACKUP_SECRET, EXTENSION_ADA_KEY);
    let client = login_ada(&fake).await;
    let policy = client.get_account_recovery_policy().await.unwrap();

    let error = client
        .organization_recovery_key(&policy, ADA.private, SecretString::from(ADA.passphrase))
        .await
        .unwrap_err();

    assert!(
        matches!(error, PassboltError::InvalidArgument(_)),
        "{error:?}"
    );
}

#[tokio::test]
async fn the_key_of_the_organization_is_refused_with_a_wrong_passphrase() {
    let fake = server(ADA_BACKUP_SECRET, EXTENSION_ADA_KEY);
    let client = login_ada(&fake).await;
    let policy = client.get_account_recovery_policy().await.unwrap();

    let error = client
        .organization_recovery_key(
            &policy,
            ORGANIZATION_PRIVATE_KEY,
            SecretString::from("not the passphrase"),
        )
        .await
        .unwrap_err();

    assert!(
        matches!(
            error,
            PassboltError::Crypto(CryptoError::WrongPassphrase(_))
        ),
        "{error:?}"
    );
}

/// The scenario of the work package: a request the extension made is approved by the SDK, and
/// the user reads it back with the key of the request as the extension does.
#[tokio::test]
async fn a_request_of_the_extension_is_approved_for_its_key() {
    let fake = server(ADA_BACKUP_SECRET, EXTENSION_ADA_KEY);
    let client = administrator(&fake, EXTENSION_URL).await;

    approve(&client).await.unwrap();

    let response = fake.requests_to("POST", RESPONSES)[0].json_body().clone();
    assert_eq!(response["status"], "approved");
    assert_eq!(response["account_recovery_request_id"], REQUEST_ID);
    assert_eq!(response["responder_foreign_key"], ORGANIZATION_KEY_ID);
    assert_eq!(
        response["responder_foreign_model"],
        "AccountRecoveryOrganizationKey"
    );
    let data = response["data"].as_str().unwrap();
    let by_organization = read_for_request(data, ORGANIZATION_PUBLIC_KEY);
    let by_administrator = read_for_request(data, ADA.public);
    assert_eq!(by_organization, by_administrator);
    let secret: Value = serde_json::from_str(&by_organization).unwrap();
    assert_eq!(secret["private_key_user_id"], EXTENSION_ADA_ID);
    assert_eq!(secret["domain"], EXTENSION_URL);
    assert_eq!(secret["private_key_fingerprint"], EXTENSION_ADA_FINGERPRINT);
    assert_eq!(secret["private_key_secret"].as_str().unwrap().len(), 128);
}

#[tokio::test]
async fn a_secret_of_another_type_is_refused_without_an_answer() {
    let fake = server(SUBSTITUTED_BACKUP_SECRET, EXTENSION_ADA_KEY);
    let client = administrator(&fake, EXTENSION_URL).await;

    let error = approve(&client).await.unwrap_err();

    assert!(
        matches!(error, PassboltError::Crypto(CryptoError::Decrypt(_))),
        "{error:?}"
    );
    assert!(fake.requests_to("POST", RESPONSES).is_empty());
}

#[tokio::test]
async fn a_backup_of_another_key_of_the_user_is_refused() {
    let fake = server(
        ADA_BACKUP_SECRET,
        (EXTENSION_BETTY_PUBLIC_KEY, EXTENSION_BETTY_FINGERPRINT),
    );
    let client = administrator(&fake, EXTENSION_URL).await;

    let error = approve(&client).await.unwrap_err();

    assert!(
        matches!(error, PassboltError::Crypto(CryptoError::Decrypt(_))),
        "{error:?}"
    );
    assert!(fake.requests_to("POST", RESPONSES).is_empty());
}

#[tokio::test]
async fn a_backup_written_for_another_server_is_refused() {
    let fake = server(ADA_BACKUP_SECRET, EXTENSION_ADA_KEY);
    let client = administrator(&fake, BASE_URL).await;

    let error = approve(&client).await.unwrap_err();

    assert!(
        matches!(error, PassboltError::Crypto(CryptoError::Decrypt(_))),
        "{error:?}"
    );
    assert!(fake.requests_to("POST", RESPONSES).is_empty());
}

#[tokio::test]
async fn a_request_no_longer_pending_is_not_approved() {
    let fake = server(ADA_BACKUP_SECRET, EXTENSION_ADA_KEY);
    let mut request = account_recovery_request(ADA_BACKUP_SECRET);
    request["status"] = "completed".into();
    fake.on("GET", &request_path(), request);
    let client = administrator(&fake, EXTENSION_URL).await;

    let error = approve(&client).await.unwrap_err();

    assert!(
        matches!(error, PassboltError::InvalidArgument(_)),
        "{error:?}"
    );
    assert!(fake.requests_to("POST", RESPONSES).is_empty());
}

#[tokio::test]
async fn a_request_is_rejected_without_data() {
    let fake = server(ADA_BACKUP_SECRET, EXTENSION_ADA_KEY);
    let client = login_ada(&fake).await;

    client
        .reject_account_recovery_request(REQUEST_ID)
        .await
        .unwrap();

    assert_eq!(
        fake.requests_to("POST", RESPONSES)[0].json_body(),
        &json!({
            "account_recovery_request_id": REQUEST_ID,
            "responder_foreign_key": ORGANIZATION_KEY_ID,
            "responder_foreign_model": "AccountRecoveryOrganizationKey",
            "status": "rejected",
        })
    );
}

#[tokio::test]
async fn the_requests_of_a_user_are_listed() {
    let fake = server(ADA_BACKUP_SECRET, EXTENSION_ADA_KEY);
    let mut listed = account_recovery_request(ADA_BACKUP_SECRET);
    listed.as_object_mut().unwrap().remove("armored_key");
    listed
        .as_object_mut()
        .unwrap()
        .remove("account_recovery_private_key");
    fake.on("GET", "/account-recovery/requests.json", json!([listed]));
    let client = login_ada(&fake).await;

    let requests = client
        .get_account_recovery_requests(Some(EXTENSION_ADA_ID))
        .await
        .unwrap();

    assert_eq!(requests[0].id, REQUEST_ID);
    let request = &fake.requests_to("GET", "/account-recovery/requests.json")[0];
    assert_eq!(
        request.query_values("filter[has-users][]"),
        vec![EXTENSION_ADA_ID]
    );
}

mod invitation {
    use super::*;

    fn me_with(setting: Option<&str>) -> Value {
        let mut me = user("ada");
        if let Some(status) = setting {
            me["account_recovery_user_setting"] = json!({"status": status});
        }
        me
    }

    async fn ada_under(policy: &str, setting: Option<&str>) -> Client {
        let fake = FakePassbolt::new();
        let mut served = account_recovery_policy();
        served["policy"] = policy.into();
        fake.on("GET", POLICY, served);
        let client = login_ada(&fake).await;
        fake.on("GET", "/users/me.json", me_with(setting));
        client
    }

    #[tokio::test]
    async fn is_due_when_the_policy_asks_and_the_user_has_not_answered() {
        let client = ada_under("opt-out", None).await;

        assert!(client.account_recovery_invitation_due().await.unwrap());
        assert_eq!(client.account_recovery_user_setting().await.unwrap(), None);
    }

    #[tokio::test]
    async fn is_not_due_once_put_off() {
        let client = ada_under("mandatory", None).await;

        client.postpone_account_recovery_invitation();

        assert!(!client.account_recovery_invitation_due().await.unwrap());
    }

    #[tokio::test]
    async fn is_not_due_once_answered() {
        let client = ada_under("opt-out", Some("rejected")).await;

        assert!(!client.account_recovery_invitation_due().await.unwrap());
        assert_eq!(
            client.account_recovery_user_setting().await.unwrap(),
            Some(AccountRecoveryUserSettingStatus::Rejected)
        );
    }

    #[tokio::test]
    async fn is_not_due_when_the_user_opts_in() {
        let client = ada_under("opt-in", None).await;

        assert!(!client.account_recovery_invitation_due().await.unwrap());
    }
}
