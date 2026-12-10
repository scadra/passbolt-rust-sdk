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

//! The key and signature primitives: signatures without encryption, what a key is, its
//! passphrase. On rPGP, the engine that has them.

use rstest::rstest;

use super::*;

const ADA_PRIVATE: &str = include_str!("../../tests/fixtures/keys/ada_private.asc");
const ADA_PUBLIC: &str = include_str!("../../tests/fixtures/keys/ada_public.asc");
const ERIN_PRIVATE: &str = include_str!("../../tests/fixtures/keys/erin_private.asc");
const ERIN_PUBLIC: &str = include_str!("../../tests/fixtures/keys/erin_public.asc");
const BETTY_PUBLIC: &str = include_str!("../../tests/fixtures/keys/betty_public.asc");
const METADATA_PRIVATE: &str = include_str!("../../tests/fixtures/keys/metadata_private.asc");
const EXPIRED_PUBLIC: &str = include_str!("../../tests/fixtures/keys/expired_public.asc");
const REVOKED_PUBLIC: &str = include_str!("../../tests/fixtures/keys/revoked_public.asc");
const SIGN_ONLY_PUBLIC: &str = include_str!("../../tests/fixtures/keys/sign_only_public.asc");
const RSA_3072_PUBLIC: &str = include_str!("../../tests/fixtures/corpus/keys/rsa3072_public.asc");
const ERIN_PASSPHRASE: &str = "erin-passphrase";

fn rpgp() -> OpenPgp {
    OpenPgp::rpgp()
}

fn erin() -> (PrivateKey, PublicKey) {
    (
        rpgp().parse_private_key(ERIN_PRIVATE).unwrap(),
        rpgp().parse_public_key(ERIN_PUBLIC).unwrap(),
    )
}

// ── Signatures without encryption ───────────────────────────────────────────

#[tokio::test]
async fn test_a_cleartext_signature_gives_back_its_text() {
    let (private, public) = erin();
    let signer = Signer {
        key: &private,
        passphrase: ERIN_PASSPHRASE,
    };

    let armored = sign_cleartext("line one\nline two", &signer).await.unwrap();

    assert!(armored.starts_with("-----BEGIN PGP SIGNED MESSAGE-----"));
    assert_eq!(
        verify_cleartext(&armored, &[&public]).await.unwrap(),
        "line one\nline two"
    );
}

#[tokio::test]
async fn test_a_cleartext_signature_of_another_key_or_altered_is_refused() {
    let (private, _) = erin();
    let betty = rpgp().parse_public_key(BETTY_PUBLIC).unwrap();
    let erin_public = rpgp().parse_public_key(ERIN_PUBLIC).unwrap();
    let signer = Signer {
        key: &private,
        passphrase: ERIN_PASSPHRASE,
    };
    let armored = sign_cleartext("pay 10 euros", &signer).await.unwrap();

    let another_key = verify_cleartext(&armored, &[&betty]).await;
    let altered = verify_cleartext(&armored.replace("pay 10", "pay 99"), &[&erin_public]).await;
    let without_keys = verify_cleartext(&armored, &[]).await;

    for result in [another_key, altered, without_keys] {
        assert!(matches!(result, Err(CryptoError::Verify(_))), "{result:?}");
    }
}

#[tokio::test]
async fn test_a_detached_signature_is_checked_against_its_data() {
    let (private, public) = erin();
    let betty = rpgp().parse_public_key(BETTY_PUBLIC).unwrap();
    let signer = Signer {
        key: &private,
        passphrase: ERIN_PASSPHRASE,
    };

    let signature = sign_detached(b"the data", &signer).await.unwrap();

    assert!(signature.starts_with("-----BEGIN PGP SIGNATURE-----"));
    verify_detached(b"the data", &signature, &[&public])
        .await
        .unwrap();
    for result in [
        verify_detached(b"other data", &signature, &[&public]).await,
        verify_detached(b"the data", &signature, &[&betty]).await,
        verify_detached(b"the data", "not a signature", &[&public]).await,
        verify_detached(b"the data", &signature, &[]).await,
    ] {
        assert!(matches!(result, Err(CryptoError::Verify(_))), "{result:?}");
    }
}

#[tokio::test]
async fn test_signing_with_a_wrong_passphrase_is_refused() {
    let (private, _) = erin();
    let signer = Signer {
        key: &private,
        passphrase: "wrong",
    };

    let cleartext = sign_cleartext("text", &signer).await;
    let detached = sign_detached(b"data", &signer).await;

    assert!(matches!(cleartext, Err(CryptoError::WrongPassphrase(_))));
    assert!(matches!(detached, Err(CryptoError::WrongPassphrase(_))));
}

// ── What a key is ───────────────────────────────────────────────────────────

#[test]
fn test_an_rsa_public_key_is_described() {
    let info = rpgp().key_info(ADA_PUBLIC).unwrap();

    assert_eq!(
        info.fingerprint,
        rpgp().public_key_fingerprint(ADA_PUBLIC).unwrap()
    );
    assert_eq!(info.key_id, info.fingerprint[24..]);
    assert_eq!(info.algorithm, "RSA");
    assert_eq!(info.bits, Some(2048));
    assert_eq!(info.curve, None);
    assert!(!info.private && !info.locked && !info.revoked && info.can_encrypt);
    assert!(
        info.user_ids.iter().any(|user_id| user_id.contains("ada")),
        "{info:?}"
    );
}

#[test]
fn test_an_elliptic_curve_private_key_is_described() {
    let info = rpgp().key_info(ERIN_PRIVATE).unwrap();

    assert!(info.private && info.locked && info.can_encrypt);
    assert_eq!(info.bits, None);
    assert!(info.curve.is_some(), "{info:?}");
    assert_eq!(info.expires, None);
}

#[rstest]
#[case::expired(EXPIRED_PUBLIC, KeyIssue::Expired)]
#[case::revoked(REVOKED_PUBLIC, KeyIssue::Revoked)]
#[case::no_encryption_key(SIGN_ONLY_PUBLIC, KeyIssue::CannotEncrypt)]
#[case::unlocked_private_key(METADATA_PRIVATE, KeyIssue::NotLocked)]
fn test_what_passbolt_refuses_in_a_key_is_told(#[case] armored: &str, #[case] issue: KeyIssue) {
    let issues = rpgp().key_info(armored).unwrap().passbolt_issues(false);

    assert!(issues.contains(&issue), "{issues:?}");
}

#[test]
fn test_rsa_2048_is_accepted_but_not_by_the_strict_rules() {
    let info = rpgp().key_info(ADA_PRIVATE).unwrap();

    assert_eq!(info.passbolt_issues(false), []);
    assert_eq!(info.passbolt_issues(true), [KeyIssue::KeySize(2048)]);
}

#[test]
fn test_rsa_3072_passes_the_strict_rules() {
    let info = rpgp().key_info(RSA_3072_PUBLIC).unwrap();

    assert_eq!(info.bits, Some(3072));
    assert_eq!(info.passbolt_issues(true), []);
}

#[test]
fn test_what_is_not_a_key_is_refused() {
    assert!(matches!(
        rpgp().key_info("not a key"),
        Err(CryptoError::KeyParse(_))
    ));
}

// ── The passphrase of a key ─────────────────────────────────────────────────

#[tokio::test]
async fn test_a_passphrase_is_checked_without_a_session() {
    let (private, _) = erin();

    check_passphrase(&private, ERIN_PASSPHRASE).await.unwrap();
    assert!(matches!(
        check_passphrase(&private, "wrong").await,
        Err(CryptoError::WrongPassphrase(_))
    ));
}

#[tokio::test]
async fn test_a_key_whose_passphrase_changes_keeps_its_fingerprint_and_its_messages() {
    let (_, public) = erin();
    let before = encrypt_message(b"written before", &[&public])
        .await
        .unwrap();

    let armored = rpgp()
        .change_passphrase(ERIN_PRIVATE, ERIN_PASSPHRASE, "a new passphrase")
        .await
        .unwrap();

    let changed = rpgp().parse_private_key(&armored).unwrap();
    assert_eq!(changed.fingerprint, public.fingerprint);
    assert!(rpgp().key_info(&armored).unwrap().locked);
    assert_eq!(
        decrypt_message(&before, &changed, "a new passphrase")
            .await
            .unwrap(),
        b"written before"
    );
    assert!(matches!(
        check_passphrase(&changed, ERIN_PASSPHRASE).await,
        Err(CryptoError::WrongPassphrase(_))
    ));
}

#[tokio::test]
async fn test_a_passphrase_is_not_changed_without_the_current_one() {
    let result = rpgp()
        .change_passphrase(ERIN_PRIVATE, "wrong", "a new passphrase")
        .await;

    assert!(
        matches!(result, Err(CryptoError::WrongPassphrase(_))),
        "{result:?}"
    );
}

// ── Engines without them ────────────────────────────────────────────────────

#[cfg(all(feature = "openpgpjs", not(target_arch = "wasm32")))]
#[test]
fn test_an_engine_without_an_operation_says_so() {
    let openpgpjs = OpenPgp::openpgpjs().unwrap();

    assert!(matches!(
        openpgpjs.key_info(ERIN_PUBLIC),
        Err(CryptoError::Unsupported(_))
    ));
}
