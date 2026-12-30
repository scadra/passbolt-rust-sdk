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
// @since         0.1.0

//! What every engine must do, run on each engine built in.

use std::sync::LazyLock;

use rstest::rstest;

use super::*;

const SERVER_PRIVATE: &str = include_str!("../../tests/fixtures/keys/server_private.asc");
const SERVER_PUBLIC: &str = include_str!("../../tests/fixtures/keys/server_public.asc");
const METADATA_PRIVATE: &str = include_str!("../../tests/fixtures/keys/metadata_private.asc");
const METADATA_PUBLIC: &str = include_str!("../../tests/fixtures/keys/metadata_public.asc");
const ERIN_PRIVATE: &str = include_str!("../../tests/fixtures/keys/erin_private.asc");
const ERIN_PUBLIC: &str = include_str!("../../tests/fixtures/keys/erin_public.asc");
const ERIN_SEIPD_V2_PUBLIC: &str =
    include_str!("../../tests/fixtures/keys/erin_seipd_v2_public.asc");
const ERIN_PASSPHRASE: &str = "erin-passphrase";
/// A v4 key with a Curve25519 and an ML-KEM-768 encryption subkey.
const FRANK_PUBLIC: &str = include_str!("../../tests/fixtures/keys/frank_public.asc");
const EXPIRED_PUBLIC: &str = include_str!("../../tests/fixtures/keys/expired_public.asc");
const REVOKED_PUBLIC: &str = include_str!("../../tests/fixtures/keys/revoked_public.asc");
/// Its only encryption subkey revoked.
const REVOKED_SUBKEY_PUBLIC: &str =
    include_str!("../../tests/fixtures/keys/revoked_subkey_public.asc");
/// An Ed25519 key without subkey: nothing to encrypt for.
const SIGN_ONLY_PUBLIC: &str = include_str!("../../tests/fixtures/keys/sign_only_public.asc");
/// Written by OpenPGP.js: see `tests/fixtures/messages/README.md`.
const SEIPD_V2_MESSAGE: &str = include_str!("../../tests/fixtures/messages/erin_seipd_v2.asc");
const GNUPG_AEAD_MESSAGE: &str = include_str!("../../tests/fixtures/messages/erin_gnupg_aead.asc");
/// Written by GnuPG, compressed: see `tests/fixtures/messages/README.md`.
const GNUPG_ZLIB_MESSAGE: &str = include_str!("../../tests/fixtures/messages/erin_gnupg_zlib.asc");
const GNUPG_BZIP2_MESSAGE: &str =
    include_str!("../../tests/fixtures/messages/erin_gnupg_bzip2.asc");

/// Every engine built in, started once for all tests.
pub(super) static ENGINES: LazyLock<Vec<OpenPgp>> = LazyLock::new(|| {
    vec![
        OpenPgp::rpgp(),
        #[cfg(all(feature = "openpgpjs", not(target_arch = "wasm32")))]
        OpenPgp::openpgpjs().unwrap(),
        #[cfg(all(feature = "gopenpgp", not(target_arch = "wasm32")))]
        OpenPgp::gopenpgp(),
        #[cfg(all(feature = "sequoia", not(target_arch = "wasm32")))]
        OpenPgp::sequoia(),
    ]
});

fn keypair(openpgp: &OpenPgp, private: &str, public: &str) -> (PrivateKey, PublicKey) {
    (
        openpgp.parse_private_key(private).unwrap(),
        openpgp.parse_public_key(public).unwrap(),
    )
}

#[test]
fn test_every_engine_reads_the_same_fingerprints() {
    for public in [SERVER_PUBLIC, ERIN_PUBLIC, METADATA_PUBLIC] {
        let fingerprints: Vec<String> = ENGINES
            .iter()
            .map(|openpgp| openpgp.public_key_fingerprint(public).unwrap())
            .collect();

        assert!(
            fingerprints.windows(2).all(|pair| pair[0] == pair[1]),
            "{fingerprints:?}"
        );
    }
}

#[rstest]
#[case::private_key_as_public_key(SERVER_PRIVATE)]
#[case::garbage("garbage data")]
fn test_what_is_not_a_public_key_is_refused(#[case] armored: &str) {
    for openpgp in ENGINES.iter() {
        assert!(openpgp.parse_public_key(armored).is_err(), "{openpgp:?}");
    }
}

#[rstest]
#[case::binary(b"secret\r\nwith CR LF".as_slice())]
#[case::empty(b"".as_slice())]
#[tokio::test]
async fn test_binary_data_comes_back_as_it_was(#[case] plaintext: &[u8]) {
    for openpgp in ENGINES.iter() {
        let (secret, public) = keypair(openpgp, SERVER_PRIVATE, SERVER_PUBLIC);

        let armored = encrypt_message(plaintext, &[&public]).await.unwrap();

        assert_eq!(
            decrypt_message(&armored, &secret, "").await.unwrap(),
            plaintext,
            "{openpgp:?}"
        );
    }
}

#[tokio::test]
async fn test_signed_text_comes_back_with_lf_line_endings() {
    for openpgp in ENGINES.iter() {
        let (secret, public) = keypair(openpgp, ERIN_PRIVATE, ERIN_PUBLIC);
        let signer = Signer {
            key: &secret,
            passphrase: ERIN_PASSPHRASE,
        };

        let armored = sign_and_encrypt("line one\r\nline two é", &[signer], &[&public])
            .await
            .unwrap();

        assert_eq!(
            decrypt_message(&armored, &secret, ERIN_PASSPHRASE)
                .await
                .unwrap(),
            "line one\nline two é".as_bytes(),
            "{openpgp:?}"
        );
    }
}

#[tokio::test]
async fn test_every_recipient_reads_the_message() {
    for openpgp in ENGINES.iter() {
        let (server_secret, server_public) = keypair(openpgp, SERVER_PRIVATE, SERVER_PUBLIC);
        let (metadata_secret, metadata_public) =
            keypair(openpgp, METADATA_PRIVATE, METADATA_PUBLIC);

        let armored = encrypt_message(b"both", &[&server_public, &metadata_public])
            .await
            .unwrap();

        for secret in [&server_secret, &metadata_secret] {
            assert_eq!(
                decrypt_message(&armored, secret, "").await.unwrap(),
                b"both",
                "{openpgp:?}"
            );
        }
    }
}

#[tokio::test]
async fn test_another_key_does_not_read_the_message() {
    for openpgp in ENGINES.iter() {
        let (_, server_public) = keypair(openpgp, SERVER_PRIVATE, SERVER_PUBLIC);
        let (metadata_secret, _) = keypair(openpgp, METADATA_PRIVATE, METADATA_PUBLIC);

        let armored = encrypt_message(b"secret", &[&server_public]).await.unwrap();

        assert!(
            decrypt_message(&armored, &metadata_secret, "")
                .await
                .is_err(),
            "{openpgp:?}"
        );
    }
}

#[tokio::test]
async fn test_a_wrong_passphrase_is_refused_even_after_the_right_one() {
    for openpgp in ENGINES.iter() {
        let (secret, public) = keypair(openpgp, ERIN_PRIVATE, ERIN_PUBLIC);
        let armored = encrypt_message(b"secret", &[&public]).await.unwrap();

        assert!(decrypt_message(&armored, &secret, ERIN_PASSPHRASE)
            .await
            .is_ok());
        assert!(
            matches!(
                decrypt_message(&armored, &secret, "wrong").await,
                Err(CryptoError::WrongPassphrase(_))
            ),
            "{openpgp:?}"
        );
    }
}

#[rstest]
#[case::revoked(REVOKED_PUBLIC)]
#[case::expired(EXPIRED_PUBLIC)]
#[case::revoked_encryption_subkey(REVOKED_SUBKEY_PUBLIC)]
#[case::no_encryption_subkey(SIGN_ONLY_PUBLIC)]
#[tokio::test]
async fn test_no_message_is_written_for_an_unusable_key(#[case] public: &str) {
    for openpgp in ENGINES.iter() {
        let key = openpgp.parse_public_key(public).unwrap();

        assert!(
            encrypt_message(b"secret", &[&key]).await.is_err(),
            "{openpgp:?}"
        );
    }
}

/// Passbolt clients write uncompressed messages; GnuPG compresses with the first algorithm of
/// the recipient's preferences, ZLIB unless the key asks for BZIP2 first.
#[rstest]
#[case::zlib(GNUPG_ZLIB_MESSAGE)]
#[case::bzip2(GNUPG_BZIP2_MESSAGE)]
#[tokio::test]
async fn test_compressed_messages_are_read(#[case] armored: &str) {
    for openpgp in ENGINES.iter() {
        let erin = openpgp.parse_private_key(ERIN_PRIVATE).unwrap();

        let plaintext = decrypt_message(armored, &erin, ERIN_PASSPHRASE).await;

        assert_eq!(
            plaintext.as_deref().map_err(ToString::to_string),
            Ok(b"line one\nline two".as_slice()),
            "{openpgp:?}"
        );
    }
}

/// The interoperability corpus: `tests/fixtures/corpus/README.md`.
#[derive(serde::Deserialize)]
struct Corpus {
    passphrase: String,
    messages: Vec<CorpusMessage>,
}

#[derive(serde::Deserialize)]
struct CorpusMessage {
    file: String,
    key: String,
    writer: String,
    compression: String,
    signed: bool,
    text: String,
}

macro_rules! corpus {
    ($path:literal) => {
        (
            $path,
            include_str!(concat!("../../tests/fixtures/corpus/", $path)),
        )
    };
}

/// The files of the corpus, in the test binary: the release runs it where it was not built (on
/// Windows, built on Linux), without the sources.
const CORPUS: &[(&str, &str)] = &[
    corpus!("manifest.json"),
    corpus!("keys/curve25519_private.asc"),
    corpus!("keys/curve25519_public.asc"),
    corpus!("keys/p256_private.asc"),
    corpus!("keys/p256_public.asc"),
    corpus!("keys/p384_private.asc"),
    corpus!("keys/p384_public.asc"),
    corpus!("keys/p521_private.asc"),
    corpus!("keys/p521_public.asc"),
    corpus!("keys/rsa3072_private.asc"),
    corpus!("keys/rsa3072_public.asc"),
    corpus!("keys/rsa4096_private.asc"),
    corpus!("keys/rsa4096_public.asc"),
    corpus!("messages/curve25519_openpgpjs_encrypted.asc"),
    corpus!("messages/curve25519_openpgpjs_encrypted_zlib.asc"),
    corpus!("messages/curve25519_openpgpjs_signed_encrypted.asc"),
    corpus!("messages/p256_openpgpjs_encrypted.asc"),
    corpus!("messages/p256_openpgpjs_encrypted_zlib.asc"),
    corpus!("messages/p256_openpgpjs_signed_encrypted.asc"),
    corpus!("messages/p384_openpgpjs_encrypted.asc"),
    corpus!("messages/p384_openpgpjs_encrypted_zlib.asc"),
    corpus!("messages/p384_openpgpjs_signed_encrypted.asc"),
    corpus!("messages/p521_openpgpjs_encrypted.asc"),
    corpus!("messages/p521_openpgpjs_encrypted_zlib.asc"),
    corpus!("messages/p521_openpgpjs_signed_encrypted.asc"),
    corpus!("messages/rsa3072_openpgpjs_encrypted.asc"),
    corpus!("messages/rsa3072_openpgpjs_encrypted_zlib.asc"),
    corpus!("messages/rsa3072_openpgpjs_signed_encrypted.asc"),
    corpus!("messages/rsa4096_openpgpjs_encrypted.asc"),
    corpus!("messages/rsa4096_openpgpjs_encrypted_zlib.asc"),
    corpus!("messages/rsa4096_openpgpjs_signed_encrypted.asc"),
];

fn corpus_file(path: &str) -> String {
    CORPUS.iter().find(|(name, _)| *name == path).map_or_else(
        || panic!("{path} is not in CORPUS: add it there"),
        |(_, content)| (*content).to_owned(),
    )
}

/// What OpenPGP.js and GnuPG write for keys of each algorithm, read by every engine; a signed
/// message is verified with the key of its writer.
#[tokio::test]
async fn test_every_engine_reads_the_corpus() {
    let corpus: Corpus = serde_json::from_str(&corpus_file("manifest.json")).unwrap();
    assert!(corpus.messages.len() >= 18, "the corpus lost messages");
    for openpgp in ENGINES.iter() {
        let mut keys = std::collections::HashMap::new();
        let mut failures = Vec::new();
        for message in &corpus.messages {
            let (private, public) = keys.entry(message.key.clone()).or_insert_with(|| {
                keypair(
                    openpgp,
                    &corpus_file(&format!("keys/{}_private.asc", message.key)),
                    &corpus_file(&format!("keys/{}_public.asc", message.key)),
                )
            });
            let armored = corpus_file(&format!("messages/{}", message.file));
            let plaintext = if message.signed {
                decrypt_and_verify(&armored, private, &corpus.passphrase, &[&*public]).await
            } else {
                decrypt_message(&armored, private, &corpus.passphrase).await
            };
            match plaintext {
                Ok(plaintext) if plaintext == message.text.as_bytes() => {}
                outcome => failures.push(format!(
                    "{} ({}, {}, signed: {}): {:?}",
                    message.file,
                    message.writer,
                    message.compression,
                    message.signed,
                    outcome.map(|plaintext| String::from_utf8_lossy(&plaintext).into_owned())
                )),
            }
        }
        assert!(failures.is_empty(), "{openpgp:?}:\n{}", failures.join("\n"));
    }
}

/// `armored` with one bit of its byte `from_end` bytes before the end flipped, armored again
/// (without checksum, which would tell the change before the engine does).
fn altered(armored: &str, from_end: usize) -> String {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    let body: String = armored
        .lines()
        .skip_while(|line| !line.is_empty())
        .skip(1)
        .take_while(|line| !line.starts_with('=') && !line.starts_with("-----"))
        .collect();
    let mut bytes = STANDARD.decode(body).unwrap();
    let index = bytes.len() - from_end;
    bytes[index] ^= 0x01;
    let encoded = STANDARD.encode(&bytes);
    let lines: Vec<&str> = encoded
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    format!(
        "-----BEGIN PGP MESSAGE-----\n\n{}\n-----END PGP MESSAGE-----\n",
        lines.join("\n")
    )
}

/// The modification detection code of SEIPD v1, the authentication tags of SEIPD v2: a bit
/// changed in the encrypted data or in its tag fails the message.
#[rstest]
#[case::seipd_v1_tag(ERIN_PUBLIC, 1)]
#[case::seipd_v1_data(ERIN_PUBLIC, 40)]
#[case::seipd_v2_tag(ERIN_SEIPD_V2_PUBLIC, 1)]
#[case::seipd_v2_data(ERIN_SEIPD_V2_PUBLIC, 40)]
#[tokio::test]
async fn test_an_altered_message_is_refused(#[case] public: &str, #[case] from_end: usize) {
    for openpgp in ENGINES.iter() {
        let (secret, public) = keypair(openpgp, ERIN_PRIVATE, public);
        let armored = encrypt_message(
            b"a secret long enough to fill the encrypted data",
            &[&public],
        )
        .await
        .unwrap();
        assert!(
            decrypt_message(&armored, &secret, ERIN_PASSPHRASE)
                .await
                .is_ok(),
            "{openpgp:?}"
        );

        let result = decrypt_message(&altered(&armored, from_end), &secret, ERIN_PASSPHRASE).await;

        assert!(result.is_err(), "{openpgp:?} read an altered message");
    }
}

/// A signed message altered in transit: refused, not returned without its signature.
#[tokio::test]
async fn test_an_altered_signed_message_is_refused() {
    for openpgp in ENGINES.iter() {
        let armored = signed_by_server(openpgp).await;
        let erin = openpgp.parse_private_key(ERIN_PRIVATE).unwrap();
        let server = openpgp.parse_public_key(SERVER_PUBLIC).unwrap();

        for from_end in [1, 40] {
            let result = decrypt_and_verify(
                &altered(&armored, from_end),
                &erin,
                ERIN_PASSPHRASE,
                &[&server],
            )
            .await;

            assert!(
                result.is_err(),
                "{openpgp:?} read an altered signed message"
            );
        }
    }
}

#[rstest]
#[case::seipd_v2(SEIPD_V2_MESSAGE, "9:")]
#[case::gnupg_aead(GNUPG_AEAD_MESSAGE, "7:")]
#[tokio::test]
async fn test_aead_messages_and_their_session_keys_are_read(
    #[case] armored: &str,
    #[case] algorithm: &str,
) {
    // Sequoia reads SEIPD v1 and v2 only, not the GnuPG AEAD (OCB) container.
    let reads = |openpgp: &&OpenPgp| armored != GNUPG_AEAD_MESSAGE || openpgp.name() != "sequoia";
    for openpgp in ENGINES.iter().filter(reads) {
        let erin = openpgp.parse_private_key(ERIN_PRIVATE).unwrap();

        let (plaintext, session_key) =
            decrypt_message_keeping_session_key(armored, &erin, ERIN_PASSPHRASE)
                .await
                .unwrap();
        let stored = SessionKey::parse(&session_key.to_passbolt_string()).unwrap();

        assert_eq!(plaintext, b"line one\nline two", "{openpgp:?}");
        assert!(
            session_key.to_passbolt_string().starts_with(algorithm),
            "{openpgp:?}"
        );
        assert_eq!(
            openpgp
                .decrypt_with_session_key(armored, &stored)
                .await
                .unwrap(),
            b"line one\nline two",
            "{openpgp:?}"
        );
    }
}

#[rstest]
#[case::seipd_v1(ERIN_PUBLIC)]
#[case::seipd_v2(ERIN_SEIPD_V2_PUBLIC)]
#[tokio::test]
async fn test_a_kept_session_key_reads_its_message_only(#[case] public: &str) {
    for openpgp in ENGINES.iter() {
        let (secret, public) = keypair(openpgp, ERIN_PRIVATE, public);
        let first = encrypt_message(b"first", &[&public]).await.unwrap();
        let second = encrypt_message(b"second", &[&public]).await.unwrap();

        let (_, session_key) =
            decrypt_message_keeping_session_key(&first, &secret, ERIN_PASSPHRASE)
                .await
                .unwrap();

        assert_eq!(
            openpgp
                .decrypt_with_session_key(&first, &session_key)
                .await
                .unwrap(),
            b"first",
            "{openpgp:?}"
        );
        assert!(
            openpgp
                .decrypt_with_session_key(&second, &session_key)
                .await
                .is_err(),
            "{openpgp:?}"
        );
    }
}

#[tokio::test]
async fn test_a_key_of_another_engine_is_refused() {
    let [first, second] = [OpenPgp::rpgp(), ENGINES.last().unwrap().clone()];
    if first.name() == second.name() {
        return;
    }
    let secret = first.parse_private_key(SERVER_PRIVATE).unwrap();
    let public = second.parse_public_key(SERVER_PUBLIC).unwrap();
    let armored = encrypt_message(b"secret", &[&public]).await.unwrap();

    assert!(decrypt_message(&armored, &secret, "").await.is_ok());
    assert!(sign_and_encrypt(
        "secret",
        &[Signer {
            key: &secret,
            passphrase: ""
        }],
        &[&public]
    )
    .await
    .is_err());
}

#[rstest]
#[case::seipd_v1(ERIN_PUBLIC)]
#[case::seipd_v2(ERIN_SEIPD_V2_PUBLIC)]
#[tokio::test]
async fn test_every_engine_reads_what_the_others_write(#[case] recipient: &str) {
    for writer in ENGINES.iter() {
        let (signing_key, public_key) = keypair(writer, ERIN_PRIVATE, recipient);
        let signer = Signer {
            key: &signing_key,
            passphrase: ERIN_PASSPHRASE,
        };
        let binary = encrypt_message(b"\x00binary\r\n", &[&public_key])
            .await
            .unwrap();
        let text = sign_and_encrypt("line one\nline two é", &[signer], &[&public_key])
            .await
            .unwrap();
        for reader in ENGINES.iter() {
            let erin = reader.parse_private_key(ERIN_PRIVATE).unwrap();
            let pair = format!("{writer:?} → {reader:?}");

            let read_binary = decrypt_message(&binary, &erin, ERIN_PASSPHRASE).await;
            let (read_text, session_key) =
                decrypt_message_keeping_session_key(&text, &erin, ERIN_PASSPHRASE)
                    .await
                    .unwrap();
            let read_again = writer.decrypt_with_session_key(&text, &session_key).await;

            assert_eq!(read_binary.unwrap(), b"\x00binary\r\n", "{pair}");
            assert_eq!(read_text, "line one\nline two é".as_bytes(), "{pair}");
            assert_eq!(
                read_again.unwrap(),
                "line one\nline two é".as_bytes(),
                "{pair}"
            );
        }
    }
}

/// A message for erin, signed by the server key, written by `openpgp`.
async fn signed_by_server(openpgp: &OpenPgp) -> String {
    let server = openpgp.parse_private_key(SERVER_PRIVATE).unwrap();
    let erin = openpgp.parse_public_key(ERIN_PUBLIC).unwrap();
    let signer = Signer {
        key: &server,
        passphrase: "",
    };
    sign_and_encrypt("signed", &[signer], &[&erin])
        .await
        .unwrap()
}

#[tokio::test]
async fn test_every_engine_verifies_what_every_engine_signs() {
    for writer in ENGINES.iter() {
        let armored = signed_by_server(writer).await;
        for reader in ENGINES.iter() {
            let erin = reader.parse_private_key(ERIN_PRIVATE).unwrap();
            let server = reader.parse_public_key(SERVER_PUBLIC).unwrap();

            let plaintext = decrypt_and_verify(&armored, &erin, ERIN_PASSPHRASE, &[&server])
                .await
                .unwrap_or_else(|error| panic!("{writer:?} to {reader:?}: {error}"));

            assert_eq!(plaintext, b"signed", "{writer:?} to {reader:?}");
        }
    }
}

#[tokio::test]
async fn test_a_message_signed_by_another_key_is_refused() {
    for openpgp in ENGINES.iter() {
        let armored = signed_by_server(openpgp).await;
        let erin = openpgp.parse_private_key(ERIN_PRIVATE).unwrap();
        let metadata = openpgp.parse_public_key(METADATA_PUBLIC).unwrap();

        let error = decrypt_and_verify(&armored, &erin, ERIN_PASSPHRASE, &[&metadata])
            .await
            .unwrap_err();

        assert!(
            matches!(error, CryptoError::Verify(_)),
            "{openpgp:?}: {error}"
        );
    }
}

#[tokio::test]
async fn test_an_unsigned_message_is_refused() {
    for openpgp in ENGINES.iter() {
        let (erin, erin_public) = keypair(openpgp, ERIN_PRIVATE, ERIN_PUBLIC);
        let armored = encrypt_message(b"unsigned", &[&erin_public]).await.unwrap();

        let error = decrypt_and_verify(&armored, &erin, ERIN_PASSPHRASE, &[&erin_public])
            .await
            .unwrap_err();

        assert!(
            matches!(error, CryptoError::Verify(_)),
            "{openpgp:?}: {error}"
        );
    }
}

#[tokio::test]
async fn test_a_message_signed_by_its_recipient_is_not_signed_by_another() {
    for openpgp in ENGINES.iter() {
        let (erin, erin_public) = keypair(openpgp, ERIN_PRIVATE, ERIN_PUBLIC);
        let server = openpgp.parse_public_key(SERVER_PUBLIC).unwrap();
        let signer = Signer {
            key: &erin,
            passphrase: ERIN_PASSPHRASE,
        };
        let armored = sign_and_encrypt("secret", &[signer], &[&erin_public])
            .await
            .unwrap();

        let error = decrypt_and_verify(&armored, &erin, ERIN_PASSPHRASE, &[&server])
            .await
            .unwrap_err();

        assert!(
            matches!(error, CryptoError::Verify(_)),
            "{openpgp:?}: {error}"
        );
    }
}

#[tokio::test]
async fn test_a_message_is_not_verified_without_keys() {
    for openpgp in ENGINES.iter() {
        let armored = signed_by_server(openpgp).await;
        let erin = openpgp.parse_private_key(ERIN_PRIVATE).unwrap();

        let error = decrypt_and_verify(&armored, &erin, ERIN_PASSPHRASE, &[])
            .await
            .unwrap_err();

        assert!(
            matches!(error, CryptoError::Verify(_)),
            "{openpgp:?}: {error}"
        );
    }
}

#[tokio::test]
async fn test_a_login_challenge_is_decrypted_only_when_allowed() {
    let challenge = "gpgauthv1.3.0|36|8f1c2d3e-0000-4000-8000-0000000000c1|gpgauthv1.3.0";
    for openpgp in ENGINES.iter() {
        let (erin, erin_public) = keypair(openpgp, ERIN_PRIVATE, ERIN_PUBLIC);
        let (server, server_public) = keypair(openpgp, SERVER_PRIVATE, SERVER_PUBLIC);
        let signer = Signer {
            key: &server,
            passphrase: "",
        };
        let armored = sign_and_encrypt(challenge, &[signer], &[&erin_public])
            .await
            .unwrap();
        let signers = [&server_public];

        let allowed =
            decrypt_message_with(&armored, &erin, ERIN_PASSPHRASE, LoginChallenge::Allow).await;
        let refused = [
            decrypt_message(&armored, &erin, ERIN_PASSPHRASE)
                .await
                .err(),
            decrypt_message_keeping_session_key(&armored, &erin, ERIN_PASSPHRASE)
                .await
                .err(),
            decrypt_and_verify(&armored, &erin, ERIN_PASSPHRASE, &signers)
                .await
                .err(),
        ];

        assert_eq!(allowed.unwrap(), challenge.as_bytes(), "{openpgp:?}");
        for error in refused {
            assert!(
                matches!(error, Some(CryptoError::LoginChallenge)),
                "{openpgp:?}: {error:?}"
            );
        }
    }
}

/// With rPGP, the only engine the SDK has these two operations for.
#[tokio::test]
async fn test_a_login_challenge_is_refused_with_signature_details_or_a_password() {
    let challenge = "gpgauthv1.3.0|36|8f1c2d3e-0000-4000-8000-0000000000c1|gpgauthv1.3.0";
    let (erin, erin_public) = keypair(&OpenPgp::rpgp(), ERIN_PRIVATE, ERIN_PUBLIC);
    let for_erin = encrypt_message(challenge.as_bytes(), &[&erin_public])
        .await
        .unwrap();
    let with_password = encrypt_with_password(challenge, "s3cr3t", &[])
        .await
        .unwrap();

    let with_signatures = decrypt_with_signatures(&for_erin, &erin, ERIN_PASSPHRASE, &[]).await;
    let by_password = decrypt_with_password(&with_password, "s3cr3t", &[]).await;

    assert!(matches!(
        with_signatures.err(),
        Some(CryptoError::LoginChallenge)
    ));
    assert!(matches!(by_password, Err(CryptoError::LoginChallenge)));
}

#[tokio::test]
async fn test_a_login_challenge_is_refused_with_its_session_key() {
    let challenge = b"gpgauthv1.3.0|36|8f1c2d3e-0000-4000-8000-0000000000c1|gpgauthv1.3.0";
    for openpgp in ENGINES.iter() {
        let (erin, erin_public) = keypair(openpgp, ERIN_PRIVATE, ERIN_PUBLIC);
        let armored = encrypt_message(challenge, &[&erin_public]).await.unwrap();
        // Asked to the engine itself, which refuses nothing.
        let (_, session_key) = openpgp
            .0
            .decrypt_keeping_session_key(&armored, &erin.handle, ERIN_PASSPHRASE)
            .await
            .unwrap();

        let error = openpgp
            .decrypt_with_session_key(&armored, &session_key)
            .await
            .unwrap_err();

        assert!(
            matches!(error, CryptoError::LoginChallenge),
            "{openpgp:?}: {error}"
        );
    }
}

/// The public key algorithm of each session key packet of `armored`.
fn recipient_algorithms(armored: &str) -> Vec<pgp::crypto::public_key::PublicKeyAlgorithm> {
    use pgp::composed::{Esk, Message};

    let (message, _) = Message::from_armor(armored.as_bytes()).unwrap();
    let Message::Encrypted { esk, .. } = message else {
        panic!("not an encrypted message");
    };
    esk.iter()
        .filter_map(|esk| match esk {
            Esk::PublicKeyEncryptedSessionKey(pkesk) => pkesk.algorithm().ok(),
            Esk::SymKeyEncryptedSessionKey(_) => None,
        })
        .collect()
}

#[tokio::test]
async fn test_every_engine_writes_for_the_classical_subkey_of_a_key_with_both() {
    for openpgp in ENGINES.iter() {
        let Ok(frank) = openpgp.parse_public_key(FRANK_PUBLIC) else {
            continue;
        };

        let armored = encrypt_message(b"secret", &[&frank]).await.unwrap();

        assert_eq!(
            recipient_algorithms(&armored),
            [pgp::crypto::public_key::PublicKeyAlgorithm::ECDH],
            "{openpgp:?}"
        );
    }
}
