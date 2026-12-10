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

//! The CBOR an authenticator writes: integers, text and byte strings, and maps, in the
//! canonical form of CTAP2 (shortest heads, sorted map keys).

/// A CBOR data item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cbor {
    Integer(i64),
    Text(String),
    Bytes(Vec<u8>),
    Map(Vec<(Self, Self)>),
}

impl Cbor {
    pub fn text(text: &str) -> Self {
        Self::Text(text.to_string())
    }

    /// The item encoded; map keys sorted by major type, then length, then bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut encoded = Vec::new();
        self.write(&mut encoded);
        encoded
    }

    fn write(&self, encoded: &mut Vec<u8>) {
        match self {
            Self::Integer(integer) => match u64::try_from(*integer) {
                Ok(positive) => write_head(encoded, 0, positive),
                // -1 - integer, without overflowing on the smallest integer.
                Err(_) => write_head(encoded, 1, !integer.cast_unsigned()),
            },
            Self::Bytes(bytes) => {
                write_head(encoded, 2, bytes.len() as u64);
                encoded.extend_from_slice(bytes);
            }
            Self::Text(text) => {
                write_head(encoded, 3, text.len() as u64);
                encoded.extend_from_slice(text.as_bytes());
            }
            Self::Map(entries) => {
                let mut entries: Vec<(Vec<u8>, &Self)> = entries
                    .iter()
                    .map(|(key, value)| (key.encode(), value))
                    .collect();
                // The major type is the top of the first byte: it sorts with the bytes.
                entries.sort_by(|(left, _), (right, _)| {
                    (left.first().map(|head| head >> 5), left.len(), left).cmp(&(
                        right.first().map(|head| head >> 5),
                        right.len(),
                        right,
                    ))
                });
                write_head(encoded, 5, entries.len() as u64);
                for (key, value) in entries {
                    encoded.extend_from_slice(&key);
                    value.write(encoded);
                }
            }
        }
    }
}

/// The major type and its argument, in the shortest of the five forms.
fn write_head(encoded: &mut Vec<u8>, major_type: u8, argument: u64) {
    let major = major_type << 5;
    let bytes = argument.to_be_bytes();
    match argument {
        0..=23 => encoded.push(major | bytes[7]),
        24..=0xff => {
            encoded.push(major | 0x18);
            encoded.extend_from_slice(&bytes[7..]);
        }
        0x100..=0xffff => {
            encoded.push(major | 0x19);
            encoded.extend_from_slice(&bytes[6..]);
        }
        0x1_0000..=0xffff_ffff => {
            encoded.push(major | 0x1a);
            encoded.extend_from_slice(&bytes[4..]);
        }
        _ => {
            encoded.push(major | 0x1b);
            encoded.extend_from_slice(&bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    fn hex_of(item: &Cbor) -> String {
        hex::encode_upper(item.encode())
    }

    fn map(entries: &[(Cbor, Cbor)]) -> Cbor {
        Cbor::Map(entries.to_vec())
    }

    // The examples of RFC 8949 appendix A the browser extension checks its encoder with.
    #[rstest]
    #[case(Cbor::Integer(0), "00")]
    #[case(Cbor::Integer(23), "17")]
    #[case(Cbor::Integer(24), "1818")]
    #[case(Cbor::Integer(100), "1864")]
    #[case(Cbor::Integer(1000), "1903E8")]
    #[case(Cbor::Integer(1_000_000), "1A000F4240")]
    #[case(Cbor::Integer(4_294_967_295), "1AFFFFFFFF")]
    #[case(Cbor::Integer(1_000_000_000_000), "1B000000E8D4A51000")]
    #[case(Cbor::Integer(-1), "20")]
    #[case(Cbor::Integer(-10), "29")]
    #[case(Cbor::Integer(-100), "3863")]
    #[case(Cbor::Integer(-1000), "3903E7")]
    #[case(Cbor::Integer(i64::MIN), "3B7FFFFFFFFFFFFFFF")]
    #[case(Cbor::text(""), "60")]
    #[case(Cbor::text("a"), "6161")]
    #[case(Cbor::text("IETF"), "6449455446")]
    #[case(Cbor::text("ü"), "62C3BC")]
    #[case(Cbor::Bytes(Vec::new()), "40")]
    #[case(Cbor::Bytes(vec![1, 2, 3, 4]), "4401020304")]
    #[case(map(&[]), "A0")]
    #[case(map(&[(Cbor::Integer(1), Cbor::Integer(2)), (Cbor::Integer(3), Cbor::Integer(4))]), "A201020304")]
    #[case(map(&[(Cbor::text("attStmt"), map(&[]))]), "A16761747453746D74A0")]
    fn test_encode(#[case] item: Cbor, #[case] expected: &str) {
        assert_eq!(hex_of(&item), expected);
    }

    #[rstest]
    #[case(32, "5820")]
    #[case(300, "59012C")]
    fn test_a_length_takes_the_shortest_head(#[case] length: usize, #[case] expected: &str) {
        let encoded = Cbor::Bytes(vec![0; length]).encode();

        assert_eq!(hex::encode_upper(&encoded[..expected.len() / 2]), expected);
    }

    #[test]
    fn test_map_keys_are_sorted_by_major_type_then_length_then_bytes() {
        let keys = [
            Cbor::text("a"),
            Cbor::Integer(-3),
            Cbor::Integer(24),
            Cbor::Integer(-1),
            Cbor::Integer(3),
            Cbor::Integer(1),
        ];
        let entries: Vec<(Cbor, Cbor)> = keys
            .into_iter()
            .map(|key| (key, Cbor::Integer(0)))
            .collect();

        assert_eq!(
            hex_of(&Cbor::Map(entries)),
            "A60100030018180020002200616100"
        );
    }
}
