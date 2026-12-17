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

//! Decrypted secrets wiped from memory when they are dropped.
//!
//! The decrypted bytes stay in a zeroized buffer; the secret as written is moved out of it into
//! a [`SecretString`], without a copy; its JSON fields are read into strings moved into
//! [`SecretString`]s, the fields the SDK does not show skipped without being allocated.

use std::fmt;

use secrecy::SecretString;
use serde::de::{self, IgnoredAny, Visitor};
use serde::{Deserialize, Deserializer};
use zeroize::Zeroizing;

use crate::client::PassboltSdk;
use crate::error::PassboltError;
use crate::http::HttpClient;
use crate::passkey;
use crate::types::Resource;

/// A decrypted secret whose fields are wiped from memory when it is dropped.
#[derive(Debug)]
#[non_exhaustive]
pub struct ProtectedSecret {
    /// The secret as written: the password of `password-string` types, JSON otherwise.
    pub text: SecretString,
    pub password: Option<SecretString>,
    pub description: Option<SecretString>,
    pub pin_code: Option<SecretString>,
    pub totp: Option<ProtectedTotp>,
    pub custom_fields: Vec<ProtectedCustomField>,
}

/// The TOTP of a secret: its key wiped on drop, its parameters as they are.
#[derive(Debug)]
#[non_exhaustive]
pub struct ProtectedTotp {
    pub secret_key: SecretString,
    pub algorithm: Option<String>,
    pub digits: Option<u32>,
    pub period: Option<u64>,
}

/// A custom field of a secret: its value wiped on drop.
#[derive(Debug)]
#[non_exhaustive]
pub struct ProtectedCustomField {
    pub id: String,
    /// `text`, `password`, `boolean`, `number` or `uri`.
    pub field_type: String,
    pub secret_key: Option<String>,
    /// The value as text, a number or a boolean written out.
    pub secret_value: Option<SecretString>,
}

/// The JSON of a secret, as far as it is read.
#[derive(Deserialize)]
struct RawSecret {
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    pin_code: Option<String>,
    #[serde(default)]
    totp: Option<RawTotp>,
    #[serde(default)]
    custom_fields: Option<Vec<RawCustomField>>,
    #[serde(default)]
    resource_type_slug: Option<String>,
    #[serde(default)]
    passkey: Option<RawPasskey>,
}

impl RawSecret {
    fn is_passkey(&self) -> bool {
        tells_a_passkey(self.resource_type_slug.as_deref(), self.passkey.as_ref())
    }
}

/// What tells the secret of a passkey, never disclosed, as `passkey::is_passkey_secret` reads
/// it: the type it was written for, or a passkey with its private key.
#[derive(Deserialize, Default)]
struct PasskeyMarks {
    #[serde(default)]
    resource_type_slug: Option<String>,
    #[serde(default)]
    passkey: Option<RawPasskey>,
}

#[derive(Deserialize)]
struct RawPasskey {
    #[serde(default)]
    private_key: Option<IgnoredAny>,
}

impl PasskeyMarks {
    fn of(text: &str) -> Self {
        serde_json::from_str(text).unwrap_or_default()
    }

    fn is_passkey(&self) -> bool {
        tells_a_passkey(self.resource_type_slug.as_deref(), self.passkey.as_ref())
    }
}

fn tells_a_passkey(resource_type_slug: Option<&str>, passkey: Option<&RawPasskey>) -> bool {
    resource_type_slug == Some(passkey::RESOURCE_TYPE_SLUG)
        || passkey.is_some_and(|passkey| passkey.private_key.is_some())
}

#[derive(Deserialize)]
struct RawTotp {
    #[serde(default)]
    secret_key: Option<String>,
    #[serde(default)]
    algorithm: Option<String>,
    #[serde(default)]
    digits: Option<u32>,
    #[serde(default)]
    period: Option<u64>,
}

#[derive(Deserialize)]
struct RawCustomField {
    id: String,
    #[serde(rename = "type")]
    field_type: String,
    #[serde(default)]
    secret_key: Option<String>,
    #[serde(default)]
    secret_value: Option<RawValue>,
}

/// A custom field value as text: text, or a number or boolean written out. Read straight into
/// the string it is kept in, with no copy left behind.
struct RawValue(String);

impl<'de> Deserialize<'de> for RawValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(RawValueVisitor)
    }
}

struct RawValueVisitor;

impl Visitor<'_> for RawValueVisitor {
    type Value = RawValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("text, a number or a boolean")
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<RawValue, E> {
        Ok(RawValue(text.to_string()))
    }

    fn visit_string<E: de::Error>(self, text: String) -> Result<RawValue, E> {
        Ok(RawValue(text))
    }

    fn visit_bool<E: de::Error>(self, boolean: bool) -> Result<RawValue, E> {
        Ok(RawValue(boolean.to_string()))
    }

    fn visit_i64<E: de::Error>(self, number: i64) -> Result<RawValue, E> {
        Ok(RawValue(number.to_string()))
    }

    fn visit_u64<E: de::Error>(self, number: u64) -> Result<RawValue, E> {
        Ok(RawValue(number.to_string()))
    }

    fn visit_f64<E: de::Error>(self, number: f64) -> Result<RawValue, E> {
        serde_json::Number::from_f64(number)
            .map(|number| RawValue(number.to_string()))
            .ok_or_else(|| E::custom("not a finite number"))
    }
}

/// The decrypted `plaintext` of a secret as its type has it (`secret_is_string`: the password
/// itself; else JSON; `None`: JSON if it reads as such). The secret of a passkey is refused.
pub(crate) fn protect(
    plaintext: Zeroizing<Vec<u8>>,
    secret_is_string: Option<bool>,
) -> Result<ProtectedSecret, PassboltError> {
    let fields = match std::str::from_utf8(&plaintext) {
        Err(error) => {
            return Err(PassboltError::Other(format!(
                "Secret is not valid UTF-8: {error}"
            )))
        }
        Ok(_) if secret_is_string == Some(true) => None,
        Ok(text) => match serde_json::from_str::<RawSecret>(text) {
            Ok(raw) => Some(raw),
            Err(error) if secret_is_string == Some(false) => {
                return Err(PassboltError::Other(format!(
                    "The secret is not the JSON its type expects: {error}"
                )))
            }
            Err(_) => None,
        },
    };
    if fields.as_ref().is_some_and(RawSecret::is_passkey) {
        return Err(passkey::undisclosed());
    }
    let text = into_secret_string(plaintext);
    let Some(raw) = fields else {
        // The password itself.
        return Ok(ProtectedSecret {
            password: Some(text.clone()),
            text,
            description: None,
            pin_code: None,
            totp: None,
            custom_fields: Vec::new(),
        });
    };
    Ok(ProtectedSecret {
        text,
        password: raw.password.map(SecretString::from),
        description: raw.description.map(SecretString::from),
        pin_code: raw.pin_code.map(SecretString::from),
        totp: raw.totp.and_then(|totp| {
            Some(ProtectedTotp {
                secret_key: SecretString::from(totp.secret_key?),
                algorithm: totp.algorithm,
                digits: totp.digits,
                period: totp.period,
            })
        }),
        custom_fields: raw
            .custom_fields
            .unwrap_or_default()
            .into_iter()
            .map(|field| ProtectedCustomField {
                id: field.id,
                field_type: field.field_type,
                secret_key: field.secret_key,
                secret_value: field.secret_value.map(|value| SecretString::from(value.0)),
            })
            .collect(),
    })
}

/// `plaintext`, checked UTF-8, moved into a [`SecretString`] without a copy.
fn into_secret_string(mut plaintext: Zeroizing<Vec<u8>>) -> SecretString {
    let bytes = std::mem::take(&mut *plaintext);
    match String::from_utf8(bytes) {
        Ok(text) => SecretString::from(text),
        Err(error) => {
            // Checked by the caller; wiped anyway.
            drop(Zeroizing::new(error.into_bytes()));
            SecretString::from(String::new())
        }
    }
}

impl<H: HttpClient> PassboltSdk<H> {
    /// Fetch and decrypt the secret of `resource`, as
    /// [`decrypt_resource_secret`](Self::decrypt_resource_secret) does, its fields wiped from
    /// memory when it is dropped.
    ///
    /// `None` when the resource has no secret for the user. The secret of a passkey is refused.
    pub async fn decrypt_resource_secret_protected(
        &self,
        resource: &Resource,
    ) -> Result<Option<ProtectedSecret>, PassboltError> {
        let Some(plaintext) = self.decrypt_resource_secret_bytes(resource).await? else {
            return Ok(None);
        };
        let secret_is_string = self.secret_is_string(resource).await?;
        protect(plaintext, secret_is_string).map(Some)
    }

    /// The decrypted secret of `resource` as written, as
    /// [`decrypt_resource_secret_text`](Self::decrypt_resource_secret_text) gives it, wiped from
    /// memory when it is dropped.
    pub async fn decrypt_resource_secret_text_protected(
        &self,
        resource: &Resource,
    ) -> Result<Option<SecretString>, PassboltError> {
        let Some(plaintext) = self.decrypt_resource_secret_bytes(resource).await? else {
            return Ok(None);
        };
        let text = std::str::from_utf8(&plaintext)
            .map_err(|error| PassboltError::Other(format!("Secret is not valid UTF-8: {error}")))?;
        if PasskeyMarks::of(text).is_passkey() {
            return Err(passkey::undisclosed());
        }
        Ok(Some(into_secret_string(plaintext)))
    }
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;

    use super::*;

    fn protected(
        text: &str,
        secret_is_string: Option<bool>,
    ) -> Result<ProtectedSecret, PassboltError> {
        protect(Zeroizing::new(text.as_bytes().to_vec()), secret_is_string)
    }

    fn exposed(secret: Option<&SecretString>) -> Option<&str> {
        secret.map(ExposeSecret::expose_secret)
    }

    #[test]
    fn test_a_json_secret_gives_each_field_protected() {
        let text = r#"{"object_type":"PASSBOLT_SECRET_DATA","password":"s3cr3t","description":"prod","pin_code":"1234","totp":{"secret_key":"JBSWY3DP","algorithm":"SHA1","digits":6,"period":30},"custom_fields":[{"id":"f1","type":"text","secret_value":"value"},{"id":"f2","type":"number","secret_value":42},{"id":"f3","type":"boolean","secret_value":true},{"id":"f4","type":"number","secret_value":1.5},{"id":"f5","type":"text","secret_value":"a\/b"}],"unknown":{"kept":"out"}}"#;

        let secret = protected(text, Some(false)).unwrap();

        assert_eq!(secret.text.expose_secret(), text);
        assert_eq!(exposed(secret.password.as_ref()), Some("s3cr3t"));
        assert_eq!(exposed(secret.description.as_ref()), Some("prod"));
        assert_eq!(exposed(secret.pin_code.as_ref()), Some("1234"));
        let totp = secret.totp.unwrap();
        assert_eq!(totp.secret_key.expose_secret(), "JBSWY3DP");
        assert_eq!((totp.digits, totp.period), (Some(6), Some(30)));
        let values: Vec<_> = secret
            .custom_fields
            .iter()
            .map(|field| exposed(field.secret_value.as_ref()))
            .collect();
        assert_eq!(
            values,
            [
                Some("value"),
                Some("42"),
                Some("true"),
                Some("1.5"),
                Some("a/b")
            ]
        );
    }

    #[test]
    fn test_a_password_string_secret_is_the_password() {
        let secret = protected(r#"{"looks":"like json"}"#, Some(true)).unwrap();

        assert_eq!(
            exposed(secret.password.as_ref()),
            Some(r#"{"looks":"like json"}"#)
        );
        assert!(secret.description.is_none());
    }

    #[test]
    fn test_an_untyped_secret_that_is_not_json_is_the_password() {
        let secret = protected("just a password", None).unwrap();

        assert_eq!(exposed(secret.password.as_ref()), Some("just a password"));
    }

    #[test]
    fn test_a_secret_that_is_not_the_json_of_its_type_is_refused() {
        assert!(matches!(
            protected("not json", Some(false)),
            Err(PassboltError::Other(_))
        ));
    }

    #[test]
    fn test_a_secret_that_is_not_utf8_is_refused() {
        let result = protect(Zeroizing::new(vec![0xff, 0xfe]), None);

        assert!(matches!(result, Err(PassboltError::Other(_))));
    }

    #[test]
    fn test_the_secret_of_a_passkey_is_never_disclosed() {
        for text in [
            r#"{"resource_type_slug":"v5-passkey","password":"x"}"#,
            r#"{"passkey":{"private_key":"secret"}}"#,
        ] {
            assert!(
                matches!(
                    protected(text, None),
                    Err(PassboltError::InvalidArgument(_))
                ),
                "{text}"
            );
            assert!(PasskeyMarks::of(text).is_passkey(), "{text}");
        }
        assert!(!PasskeyMarks::of(r#"{"passkey":{"name":"no private key"}}"#).is_passkey());
    }
}
