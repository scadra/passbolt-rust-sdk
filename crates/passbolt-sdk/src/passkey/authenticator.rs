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

//! The authenticator of Passbolt passkeys (WebAuthn 6.3.2, 6.3.3).
//!
//! Byte for byte as the browser extension builds it: ES256 keys, "none" attestation, backed up
//! and eligible to be (synced), a counter always at zero.

use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::Engine;
use hmac::{Hmac, Mac};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use p256::{PublicKey, SecretKey};
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::cbor::Cbor;
use crate::error::PasskeyError;

/// The AAGUID of Passbolt passkeys, `cfaab5f6-fc83-4d1c-a1da-007c1c9f2c27`.
pub const PASSBOLT_AAGUID: [u8; 16] = [
    0xcf, 0xaa, 0xb5, 0xf6, 0xfc, 0x83, 0x4d, 0x1c, 0xa1, 0xda, 0x00, 0x7c, 0x1c, 0x9f, 0x2c, 0x27,
];

/// The COSE algorithm of Passbolt passkeys: ES256.
pub const ES256: i64 = -7;

const USER_PRESENT: u8 = 0x01;
const USER_VERIFIED: u8 = 0x04;
const BACKUP_ELIGIBLE: u8 = 0x08;
const BACKED_UP: u8 = 0x10;
const ATTESTED_CREDENTIAL_DATA: u8 = 0x40;

/// 16 random bytes, the least WebAuthn allows.
const CREDENTIAL_ID_LENGTH: usize = 16;
/// The length of each PRF secret, and of a PRF output.
pub(crate) const PRF_SECRET_LENGTH: usize = 32;

/// Unpadded base64url, as passkey resources and WebAuthn JSON write bytes; read with or without
/// padding, as browsers read it.
pub(crate) const BASE64URL: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);

/// The bytes of unpadded base64url `encoded`; `what` names it in the error.
pub(crate) fn from_base64url(encoded: &str, what: &str) -> Result<Vec<u8>, PasskeyError> {
    BASE64URL
        .decode(encoded)
        .map_err(|error| PasskeyError::Unsupported(format!("{what} is not base64url: {error}")))
}

/// A new credential, not stored yet.
pub struct NewCredential {
    pub credential_id: Vec<u8>,
    /// PKCS#8 DER, with the public key, as WebCrypto exports it.
    pub private_key: Zeroizing<Vec<u8>>,
    /// `SubjectPublicKeyInfo` DER.
    pub public_key: Vec<u8>,
    /// The two HMAC secrets of the Credential Exchange Format; the PRF uses the first only.
    pub cred_with_uv: Zeroizing<Vec<u8>>,
    pub cred_without_uv: Zeroizing<Vec<u8>>,
    pub authenticator_data: Vec<u8>,
    /// `{"fmt": "none", "attStmt": {}, "authData": …}`.
    pub attestation_object: Vec<u8>,
}

/// An assertion: the authenticator data and the DER signature over it and the client data hash.
pub struct Assertion {
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Create a credential for `rp_id` (`authenticatorMakeCredential`).
///
/// # Errors
///
/// [`PasskeyError::Unavailable`] if the key cannot be encoded.
pub fn make_credential(rp_id: &str, user_verified: bool) -> Result<NewCredential, PasskeyError> {
    let mut random = rand::rngs::OsRng;
    let secret_key = SecretKey::random(&mut random);
    let public_key = secret_key.public_key();
    let unavailable = |error: &dyn std::fmt::Display| PasskeyError::Unavailable(error.to_string());
    let private_key = Zeroizing::new(
        secret_key
            .to_pkcs8_der()
            .map_err(|error| unavailable(&error))?
            .as_bytes()
            .to_vec(),
    );
    let public_key_der = public_key
        .to_public_key_der()
        .map_err(|error| unavailable(&error))?
        .into_vec();
    let mut random_bytes = |length: usize| {
        let mut bytes = Zeroizing::new(vec![0; length]);
        random.fill_bytes(&mut bytes);
        bytes
    };
    let credential_id = random_bytes(CREDENTIAL_ID_LENGTH).to_vec();
    let authenticator_data = authenticator_data(
        rp_id,
        user_verified,
        Some((&credential_id, &cose_public_key(&public_key))),
    );
    let attestation_object = Cbor::Map(vec![
        (Cbor::text("fmt"), Cbor::text("none")),
        (Cbor::text("attStmt"), Cbor::Map(Vec::new())),
        (
            Cbor::text("authData"),
            Cbor::Bytes(authenticator_data.clone()),
        ),
    ])
    .encode();
    Ok(NewCredential {
        credential_id,
        private_key,
        public_key: public_key_der,
        cred_with_uv: random_bytes(PRF_SECRET_LENGTH),
        cred_without_uv: random_bytes(PRF_SECRET_LENGTH),
        authenticator_data,
        attestation_object,
    })
}

/// Sign an assertion for `rp_id` with the PKCS#8 `private_key` (`authenticatorGetAssertion`).
///
/// # Errors
///
/// [`PasskeyError::Unavailable`] if `private_key` is not a P-256 key in PKCS#8.
pub fn get_assertion(
    rp_id: &str,
    client_data_json: &[u8],
    user_verified: bool,
    private_key: &[u8],
) -> Result<Assertion, PasskeyError> {
    let secret_key = SecretKey::from_pkcs8_der(private_key).map_err(|error| {
        PasskeyError::Unavailable(format!("the passkey private key does not read: {error}"))
    })?;
    let authenticator_data = authenticator_data(rp_id, user_verified, None);
    let mut signed = authenticator_data.clone();
    signed.extend_from_slice(&Sha256::digest(client_data_json));
    let signature: Signature = SigningKey::from(&secret_key).sign(&signed);
    Ok(Assertion {
        authenticator_data,
        signature: signature.to_der().as_bytes().to_vec(),
    })
}

/// The authenticator data (WebAuthn 6.1): the relying party id hash, the flags, a zero counter,
/// then the attested credential `(id, COSE key)` of a registration.
fn authenticator_data(
    rp_id: &str,
    user_verified: bool,
    attested_credential: Option<(&[u8], &[u8])>,
) -> Vec<u8> {
    let mut flags = USER_PRESENT | BACKUP_ELIGIBLE | BACKED_UP;
    if user_verified {
        flags |= USER_VERIFIED;
    }
    if attested_credential.is_some() {
        flags |= ATTESTED_CREDENTIAL_DATA;
    }
    let mut data = Sha256::digest(rp_id.as_bytes()).to_vec();
    data.push(flags);
    data.extend_from_slice(&[0; 4]);
    if let Some((credential_id, cose_key)) = attested_credential {
        data.extend_from_slice(&PASSBOLT_AAGUID);
        // At most 1023 bytes: the length always fits.
        let length = u16::try_from(credential_id.len()).unwrap_or(u16::MAX);
        data.extend_from_slice(&length.to_be_bytes());
        data.extend_from_slice(credential_id);
        data.extend_from_slice(cose_key);
    }
    data
}

/// The COSE key of an ES256 public key (WebAuthn 6.5.1.1), 77 bytes.
fn cose_public_key(public_key: &PublicKey) -> Vec<u8> {
    use p256::elliptic_curve::sec1::ToEncodedPoint;

    let point = public_key.to_encoded_point(false);
    let coordinate = |coordinate: Option<&p256::FieldBytes>| {
        Cbor::Bytes(coordinate.map(|bytes| bytes.to_vec()).unwrap_or_default())
    };
    Cbor::Map(vec![
        (Cbor::Integer(1), Cbor::Integer(2)),
        (Cbor::Integer(3), Cbor::Integer(ES256)),
        (Cbor::Integer(-1), Cbor::Integer(1)),
        (Cbor::Integer(-2), coordinate(point.x())),
        (Cbor::Integer(-3), coordinate(point.y())),
    ])
    .encode()
}

/// The PRF output of `input` (WebAuthn 10.1.4): HMAC-SHA-256 with `secret` of
/// SHA-256("WebAuthn PRF" || 0x00 || input).
pub(crate) fn evaluate_prf(secret: &[u8], input: &[u8]) -> Result<Vec<u8>, PasskeyError> {
    let mut salt = Sha256::new();
    salt.update(b"WebAuthn PRF\0");
    salt.update(input);
    let mut mac = Hmac::<Sha256>::new_from_slice(secret)
        .map_err(|error| PasskeyError::Unavailable(format!("PRF secret: {error}")))?;
    mac.update(&salt.finalize());
    Ok(mac.finalize().into_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::VerifyingKey;
    use p256::pkcs8::DecodePublicKey;

    use super::*;

    /// SHA-256 of `example.com`.
    const EXAMPLE_COM_HASH: &str =
        "A379A6F6EEAFB9A55E378C118034E2751E682FAB9F2D30AB13D2125586CE1947";

    /// The credential private key of the WebAuthn 16.2 test vector, in PKCS#8 without its
    /// public key: 67 bytes, the 90 characters of the shortest key a passkey resource holds.
    const VECTOR_PRIVATE_KEY: &str = "3041020100301306072A8648CE3D020106082A8648CE3D030107042730250201010420\
                                      6E68E7A58484A3264F66B77F5D6DC5BC36A47085B615C9727AB334E8C369C2EE";

    /// The private key of the styleguide passkey fixture, as WebCrypto exports it.
    const FIXTURE_PRIVATE_KEY: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQguHI-5zZwXwevH0ygppdhTAlk2cjtLF2zE9iRjEyvGaChRANCAAS4os8mjfeCHpB4oL_F6b8lnsXVAiM1BhAm2ZszurCdU01PVaKuCZlUzgueiIk6bDLl60K03ykfhnHfcqiwSWsz";

    fn hex_of(bytes: &[u8]) -> String {
        hex::encode_upper(bytes)
    }

    #[test]
    fn test_assertion_data_is_the_rp_id_hash_the_flags_and_a_zero_counter() {
        assert_eq!(
            hex_of(&authenticator_data("example.com", false, None)),
            format!("{EXAMPLE_COM_HASH}1900000000")
        );
        assert_eq!(
            hex_of(&authenticator_data("example.com", true, None)),
            format!("{EXAMPLE_COM_HASH}1D00000000")
        );
    }

    #[test]
    fn test_registration_data_attests_the_credential_with_the_passbolt_aaguid() {
        let credential_id: Vec<u8> = (0..16).collect();

        let data = authenticator_data(
            "example.com",
            false,
            Some((&credential_id, &[0xA5, 0x01, 0x02])),
        );

        assert_eq!(
            hex_of(&data),
            format!(
                "{EXAMPLE_COM_HASH}5900000000CFAAB5F6FC834D1CA1DA007C1C9F2C270010\
                 000102030405060708090A0B0C0D0E0FA50102"
            )
        );
    }

    #[test]
    fn test_the_cose_key_of_the_webauthn_test_vector_is_byte_for_byte() {
        let private_key = hex::decode(VECTOR_PRIVATE_KEY).unwrap();
        let secret_key = SecretKey::from_pkcs8_der(&private_key).unwrap();

        let cose_key = cose_public_key(&secret_key.public_key());

        assert_eq!(
            hex_of(&cose_key),
            "A5010203262001215820AFEFA16F97CA9B2D23EB86CCB64098D20DB90856062EB249C33A9B672F26DF61\
             225820930A56B87A2FCA66334B03458ABF879717C12CC68ED73290AF2E2664796B9220"
        );
    }

    #[test]
    fn test_a_private_key_is_written_as_webcrypto_writes_it() {
        let private_key = BASE64URL.decode(FIXTURE_PRIVATE_KEY).unwrap();
        let secret_key = SecretKey::from_pkcs8_der(&private_key).unwrap();

        let written = secret_key.to_pkcs8_der().unwrap();

        assert_eq!(written.as_bytes(), private_key.as_slice());
    }

    #[test]
    fn test_a_new_credential_has_the_lengths_of_the_browser_extension() {
        let credential = make_credential("example.com", true).unwrap();

        assert_eq!(credential.credential_id.len(), 16);
        assert_eq!(credential.private_key.len(), 138);
        assert_eq!(credential.public_key.len(), 91);
        assert_eq!(credential.cred_with_uv.len(), 32);
        assert_eq!(credential.cred_without_uv.len(), 32);
        assert_eq!(credential.authenticator_data.len(), 148);
        assert_ne!(credential.cred_with_uv, credential.cred_without_uv);
    }

    #[test]
    fn test_a_new_credential_is_attested_with_none() {
        let credential = make_credential("example.com", true).unwrap();

        assert_eq!(
            hex_of(&credential.authenticator_data[..55]),
            format!("{EXAMPLE_COM_HASH}5D00000000CFAAB5F6FC834D1CA1DA007C1C9F2C270010")
        );
        assert_eq!(
            hex_of(&credential.attestation_object[..30]),
            "A363666D74646E6F6E656761747453746D74A06861757468446174615894"
        );
        assert_eq!(
            credential.attestation_object[30..],
            credential.authenticator_data[..]
        );
    }

    #[test]
    fn test_an_assertion_verifies_with_the_public_key_of_the_registration() {
        let credential = make_credential("example.com", false).unwrap();
        let client_data = br#"{"type":"webauthn.get","challenge":"AQID","origin":"https://example.com","crossOrigin":false}"#;

        let assertion =
            get_assertion("example.com", client_data, false, &credential.private_key).unwrap();

        let mut signed = assertion.authenticator_data.clone();
        signed.extend_from_slice(&Sha256::digest(client_data));
        let public_key = p256::PublicKey::from_public_key_der(&credential.public_key).unwrap();
        let signature = Signature::from_der(&assertion.signature).unwrap();
        assert!(VerifyingKey::from(&public_key)
            .verify(&signed, &signature)
            .is_ok());
        assert_eq!(
            hex_of(&assertion.authenticator_data),
            format!("{EXAMPLE_COM_HASH}1900000000")
        );
    }

    #[test]
    fn test_a_key_without_its_public_key_signs_too() {
        let private_key = hex::decode(VECTOR_PRIVATE_KEY).unwrap();

        assert!(get_assertion("example.com", b"{}", true, &private_key).is_ok());
    }

    #[test]
    fn test_a_key_that_is_not_pkcs8_cannot_sign() {
        assert!(matches!(
            get_assertion("example.com", b"{}", true, b"not a key"),
            Err(PasskeyError::Unavailable(_))
        ));
    }

    #[test]
    fn test_the_prf_hashes_the_input_with_the_webauthn_prefix() {
        let secret: Vec<u8> = (0..32).collect();
        let mut expected = Hmac::<Sha256>::new_from_slice(&secret).unwrap();
        expected.update(&Sha256::digest(b"WebAuthn PRF\0first"));

        let output = evaluate_prf(&secret, b"first").unwrap();

        assert_eq!(output, expected.finalize().into_bytes().to_vec());
        assert_ne!(output, evaluate_prf(&secret, b"second").unwrap());
    }

    #[test]
    fn test_base64url_is_read_with_or_without_padding() {
        assert_eq!(BASE64URL.decode("AQID").unwrap(), [1, 2, 3]);
        assert_eq!(BASE64URL.decode("AQ==").unwrap(), [1]);
        assert_eq!(BASE64URL.encode([0xfb, 0xff]), "-_8");
    }
}
