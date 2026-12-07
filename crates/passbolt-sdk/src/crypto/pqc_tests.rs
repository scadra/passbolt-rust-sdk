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
// @since         0.1.1

//! Post-quantum keys (RFC 9980) on the rPGP engine: see `tests/fixtures/keys/README.md`.

use rstest::rstest;

use super::*;

const FRANK_PRIVATE: &str = include_str!("../../tests/fixtures/keys/frank_private.asc");
const FRANK_PUBLIC: &str = include_str!("../../tests/fixtures/keys/frank_public.asc");
const GRACE_PRIVATE: &str = include_str!("../../tests/fixtures/keys/grace_private.asc");
const GRACE_PUBLIC: &str = include_str!("../../tests/fixtures/keys/grace_public.asc");

#[rstest]
#[case::v4_with_a_post_quantum_subkey(FRANK_PRIVATE, FRANK_PUBLIC, 40)]
#[case::v6(GRACE_PRIVATE, GRACE_PUBLIC, 64)]
fn test_post_quantum_keys_are_read(
    #[case] private: &str,
    #[case] public: &str,
    #[case] fingerprint_length: usize,
) {
    let openpgp = OpenPgp::rpgp();

    let private = openpgp.parse_private_key(private).unwrap();
    let public = openpgp.parse_public_key(public).unwrap();

    assert_eq!(private.fingerprint, public.fingerprint);
    assert_eq!(public.fingerprint.len(), fingerprint_length);
}

#[rstest]
#[case::v4_with_a_post_quantum_subkey(FRANK_PRIVATE, FRANK_PUBLIC, "frank-passphrase")]
#[case::v6(GRACE_PRIVATE, GRACE_PUBLIC, "grace-passphrase")]
#[tokio::test]
async fn test_a_message_for_a_post_quantum_key_is_decrypted(
    #[case] private: &str,
    #[case] public: &str,
    #[case] passphrase: &str,
) {
    let openpgp = OpenPgp::rpgp();
    let private = openpgp.parse_private_key(private).unwrap();
    let public = openpgp.parse_public_key(public).unwrap();

    let armored = encrypt_message(b"secret", &[&public]).await.unwrap();

    assert_eq!(
        decrypt_message(&armored, &private, passphrase)
            .await
            .unwrap(),
        b"secret"
    );
}

#[rstest]
#[case::v4_with_a_post_quantum_subkey(FRANK_PRIVATE, FRANK_PUBLIC, "frank-passphrase")]
#[case::v6(GRACE_PRIVATE, GRACE_PUBLIC, "grace-passphrase")]
#[tokio::test]
async fn test_a_signed_message_for_a_post_quantum_key_is_decrypted(
    #[case] private: &str,
    #[case] public: &str,
    #[case] passphrase: &str,
) {
    let openpgp = OpenPgp::rpgp();
    let private = openpgp.parse_private_key(private).unwrap();
    let public = openpgp.parse_public_key(public).unwrap();
    let signer = Signer {
        key: &private,
        passphrase,
    };

    let armored = sign_and_encrypt("secret", &[signer], &[&public])
        .await
        .unwrap();

    assert_eq!(
        decrypt_message(&armored, &private, passphrase)
            .await
            .unwrap(),
        b"secret"
    );
}
