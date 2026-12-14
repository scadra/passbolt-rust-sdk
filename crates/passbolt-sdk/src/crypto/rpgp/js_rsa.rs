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

//! RSA private key operations in WebAssembly on the big integers of the JavaScript engine.
//!
//! In WebAssembly, the big integers of rPGP (`num-bigint-dig`) make an RSA decryption or signature
//! several times slower than `OpenPGP.js`, whose `BigInt`s are native to the engine. Here the
//! private operation (`x^d mod n`) is made with those `BigInt`s, as `OpenPGP.js` makes it: the
//! Chinese remainder theorem, and blinding against timing attacks. rPGP does everything else
//! (padding checks of the message it decrypts, signature packets); an operation this module does
//! not cover (another algorithm, a locked key, a v6 session key) falls back to rPGP.

use js_sys::BigInt;
use pgp::composed::{PlainSessionKey, RawSessionKey};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::ser::Serialize;
use pgp::types::{Mpi, PkeskBytes, PlainSecretParams, PublicParams, SecretParams, SignatureBytes};
use rand::RngCore;
use wasm_bindgen::JsValue;
use zeroize::Zeroizing;

/// The parts of an RSA private key the private operation takes, as `BigInt`s of the engine,
/// computed once per key (see [`KEYS`]).
struct RsaKey {
    n: BigInt,
    /// The public exponent, in big-endian bytes.
    e: Vec<u8>,
    p: BigInt,
    q: BigInt,
    /// `p^-1 mod q`, as `OpenPGP` stores it.
    u: BigInt,
    /// `d mod (p - 1)` and `d mod (q - 1)`, in big-endian bytes.
    dp: Zeroizing<Vec<u8>>,
    dq: Zeroizing<Vec<u8>>,
    /// The size of the modulus, in bytes.
    size: usize,
    /// The blinding pair `(r^e, r^-1) mod n`, drawn once and squared after each operation
    /// (Kocher): an inverse per operation costs more than the operation.
    blinding: std::cell::RefCell<Option<(BigInt, BigInt)>>,
}

thread_local! {
    /// The keys converted for the engine, by their public parameters: converting a key (rPGP
    /// computes `u` with its slow big integers) costs more than the operation. The engine forgets
    /// a key here when it forgets the key (see [`forget`]).
    static KEYS: std::cell::RefCell<std::collections::HashMap<Vec<u8>, std::rc::Rc<RsaKey>>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
}

/// Forget the converted key of `public`, as the engine forgets the unlocked key.
pub(super) fn forget(public: &PublicParams) {
    if let Ok(written) = public.to_bytes() {
        KEYS.with(|keys| keys.borrow_mut().remove(&written));
    }
}

/// `bytes` (big-endian) as a `BigInt`. The hexadecimal text it goes through may be that of a
/// secret, and is wiped here; the copy the engine makes of it is out of reach.
fn big(bytes: &[u8]) -> BigInt {
    let mut text = Zeroizing::new(String::with_capacity(bytes.len() * 2 + 3));
    text.push_str("0x0");
    text.push_str(&Zeroizing::new(hex::encode(bytes)));
    BigInt::new(&JsValue::from_str(&text)).unwrap_or_else(|_| BigInt::from(0))
}

/// `value` as `size` big-endian bytes; `None` when it does not fit.
fn bytes_of(value: &BigInt, size: usize) -> Option<Zeroizing<Vec<u8>>> {
    let mut text = Zeroizing::new(String::from(value.to_string(16).ok()?));
    if text.len() % 2 == 1 {
        text.insert(0, '0');
    }
    let raw = Zeroizing::new(hex::decode(text.as_bytes()).ok()?);
    if raw.len() > size {
        return None;
    }
    let mut padded = Zeroizing::new(vec![0u8; size - raw.len()]);
    padded.extend_from_slice(&raw);
    Some(padded)
}

/// `value mod modulus`, in `[0, modulus)` even for a negative `value`.
fn modulo(value: &BigInt, modulus: &BigInt) -> BigInt {
    let rest = value % modulus;
    let zero = BigInt::from(0);
    if rest < zero {
        &rest + modulus
    } else {
        rest
    }
}

/// The `passboltModPow(base, exponent, modulus)` of the page, which the service-worker build of
/// the SDK defines (packaging/js/service-worker-bigint.js).
fn global_mod_pow() -> Option<js_sys::Function> {
    use wasm_bindgen::JsCast;
    js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str("passboltModPow"))
        .ok()?
        .dyn_into()
        .ok()
}

/// `base^exponent mod modulus`, the exponent in big-endian bytes: in one call to the
/// `passboltModPow` of the page when it has one, else here (see [`mod_pow_here`]).
fn mod_pow(base: &BigInt, exponent: &[u8], modulus: &BigInt) -> BigInt {
    use wasm_bindgen::JsCast;
    if let Some(function) = global_mod_pow() {
        let answer = function.call3(&JsValue::NULL, base, &big(exponent), modulus);
        if let Ok(result) = answer.and_then(JsCast::dyn_into::<BigInt>) {
            return result;
        }
    }
    mod_pow_here(base, exponent, modulus)
}

/// `base^exponent mod modulus` by windows of 4 bits: the bits are read here, so that each step
/// costs JavaScript a multiplication and a remainder only.
fn mod_pow_here(base: &BigInt, exponent: &[u8], modulus: &BigInt) -> BigInt {
    let one = BigInt::from(1);
    let base = modulo(base, modulus);
    let mut table = Vec::with_capacity(16);
    table.push(one.clone());
    for index in 1..16 {
        let previous: &BigInt = &table[index - 1];
        table.push(&(previous * &base) % modulus);
    }
    let mut result = one;
    for byte in exponent {
        for nibble in [byte >> 4, byte & 0x0f] {
            for _ in 0..4 {
                result = &(&result * &result) % modulus;
            }
            if nibble != 0 {
                result = &(&result * &table[usize::from(nibble)]) % modulus;
            }
        }
    }
    result
}

/// `value^-1 mod modulus`; `None` when they are not coprime.
fn mod_inverse(value: &BigInt, modulus: &BigInt) -> Option<BigInt> {
    let zero = BigInt::from(0);
    let (mut old_r, mut r) = (modulo(value, modulus), modulus.clone());
    let (mut old_s, mut s) = (BigInt::from(1), zero.clone());
    while r != zero {
        let quotient = &old_r / &r;
        let next_r = &old_r - &(&quotient * &r);
        old_r = std::mem::replace(&mut r, next_r);
        let next_s = &old_s - &(&quotient * &s);
        old_s = std::mem::replace(&mut s, next_s);
    }
    (old_r == 1).then(|| modulo(&old_s, modulus))
}

impl RsaKey {
    /// The RSA private key of unlocked secret parameters, converted once; `None` for another
    /// algorithm, or a locked key.
    fn of(secret: &SecretParams, public: &PublicParams) -> Option<std::rc::Rc<Self>> {
        let SecretParams::Plain(PlainSecretParams::RSA(secret)) = secret else {
            return None;
        };
        if !matches!(public, PublicParams::RSA(_)) {
            return None;
        }
        // The public parameters are written as the MPIs `n` then `e`.
        let written = public.to_bytes().ok()?;
        if let Some(key) = KEYS.with(|keys| keys.borrow().get(&written).cloned()) {
            return Some(key);
        }
        let (modulus, rest) = read_mpi(&written)?;
        let (exponent, _) = read_mpi(rest)?;
        let (private, prime_p, prime_q, inverse) = secret.to_bytes();
        let private = Zeroizing::new(private);
        let prime_p = Zeroizing::new(prime_p);
        let prime_q = Zeroizing::new(prime_q);
        let inverse = Zeroizing::new(inverse);
        let one = BigInt::from(1);
        let (d, p, q) = (big(&private), big(&prime_p), big(&prime_q));
        let dp = bytes_of(&modulo(&d, &(&p - &one)), prime_p.len())?;
        let dq = bytes_of(&modulo(&d, &(&q - &one)), prime_q.len())?;
        let key = std::rc::Rc::new(Self {
            size: modulus.len(),
            n: big(modulus),
            e: exponent.to_vec(),
            p,
            q,
            u: big(&inverse),
            dp,
            dq,
            blinding: std::cell::RefCell::new(None),
        });
        KEYS.with(|keys| keys.borrow_mut().insert(written, std::rc::Rc::clone(&key)));
        Some(key)
    }

    /// `input^d mod n`, blinded, with the Chinese remainder theorem.
    fn private(&self, input: &BigInt) -> Option<BigInt> {
        let (blind, blind_inverse) = self.next_blinding()?;
        let blinded = modulo(&(input * &blind), &self.n);
        let m1 = mod_pow(&blinded, &self.dp, &self.p);
        let m2 = mod_pow(&blinded, &self.dq, &self.q);
        let h = modulo(&(&self.u * &(&m2 - &m1)), &self.q);
        let result = &m1 + &(&h * &self.p);
        // A fault in the computation would leak the key: the result is checked.
        if mod_pow(&result, &self.e, &self.n) != blinded {
            return None;
        }
        Some(modulo(&(&result * &blind_inverse), &self.n))
    }

    /// The blinding pair of this operation, the next one kept: a random `r` the first time,
    /// then the squares of the previous pair.
    fn next_blinding(&self) -> Option<(BigInt, BigInt)> {
        let mut held = self.blinding.borrow_mut();
        let pair = if let Some(pair) = held.take() {
            pair
        } else {
            let mut random = Zeroizing::new(vec![0u8; self.size]);
            rand::thread_rng().fill_bytes(&mut random);
            let blind = modulo(&big(&random), &self.n);
            let one = BigInt::from(1);
            if blind <= one {
                return None;
            }
            let inverse = mod_inverse(&blind, &self.n)?;
            (mod_pow(&blind, &self.e, &self.n), inverse)
        };
        *held = Some((
            &(&pair.0 * &pair.0) % &self.n,
            &(&pair.1 * &pair.1) % &self.n,
        ));
        Some(pair)
    }
}

/// An MPI read from `bytes` (its length in bits, then its bytes), and what follows it.
fn read_mpi(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let bits = usize::from(u16::from_be_bytes([*bytes.first()?, *bytes.get(1)?]));
    let length = bits.div_ceil(8);
    let end = 2usize.checked_add(length)?;
    Some((bytes.get(2..end)?, bytes.get(end..)?))
}

/// The session key of a v3 PKESK packet `values` encrypted for an RSA key, decrypted with the
/// engine's big integers; `None` for what this module does not cover. Once the private operation
/// is made, a key always comes back: a random one for a block that does not read, so that the
/// message fails on its integrity check like any other, and neither the error nor a second
/// private operation tells who sent it whether the padding was right (Bleichenbacher).
pub(super) fn decrypt_session_key(
    secret: &SecretParams,
    public: &PublicParams,
    values: &PkeskBytes,
) -> Option<PlainSessionKey> {
    let PkeskBytes::Rsa { mpi } = values else {
        return None;
    };
    let key = RsaKey::of(secret, public)?;
    let encrypted = big(mpi.as_ref());
    if encrypted >= key.n {
        return None;
    }
    let encoded = bytes_of(&key.private(&encrypted)?, key.size)?;
    Some(session_key_of(&encoded).unwrap_or_else(|| {
        let mut random = Zeroizing::new([0u8; 32]);
        rand::thread_rng().fill_bytes(random.as_mut_slice());
        PlainSessionKey::V3_4 {
            sym_alg: SymmetricKeyAlgorithm::AES256,
            key: RawSessionKey::from(random.to_vec()),
        }
    }))
}

/// `plain` (a session key, as rPGP lays it out) encrypted for the RSA key of `public`
/// (EME-PKCS1-v1_5), with the engine's big integers; `None` for what this module does not cover.
pub(super) fn encrypt(public: &PublicParams, plain: &[u8]) -> Option<PkeskBytes> {
    let PublicParams::RSA(_) = public else {
        return None;
    };
    let written = public.to_bytes().ok()?;
    let (modulus, rest) = read_mpi(&written)?;
    let (exponent, _) = read_mpi(rest)?;
    let size = modulus.len();
    let padding = size.checked_sub(plain.len() + 3)?;
    if padding < 8 {
        return None;
    }
    let mut rng = rand::thread_rng();
    let mut encoded = Zeroizing::new(Vec::with_capacity(size));
    encoded.extend_from_slice(&[0x00, 0x02]);
    while encoded.len() < 2 + padding {
        let mut random = [0u8; 64];
        rng.fill_bytes(&mut random);
        let missing = 2 + padding - encoded.len();
        encoded.extend(random.into_iter().filter(|byte| *byte != 0).take(missing));
    }
    encoded.push(0x00);
    encoded.extend_from_slice(plain);
    let n = big(modulus);
    let encrypted = bytes_of(&mod_pow(&big(&encoded), exponent, &n), size)?;
    Some(PkeskBytes::Rsa {
        mpi: Mpi::from_slice(&encrypted),
    })
}

/// The session key of an EME-PKCS1-v1_5 block: `00 02 <nonzero padding> 00 <algorithm> <key>
/// <checksum>`, the checksum the sum of the key bytes.
fn session_key_of(encoded: &[u8]) -> Option<PlainSessionKey> {
    if encoded.first() != Some(&0) || encoded.get(1) != Some(&2) {
        return None;
    }
    let separator = encoded.iter().skip(2).position(|byte| *byte == 0)? + 2;
    if separator < 10 {
        return None;
    }
    let message = encoded.get(separator + 1..)?;
    let (algorithm, rest) = message.split_first()?;
    let (key, checksum) = rest.split_at(rest.len().checked_sub(2)?);
    let sum = key
        .iter()
        .fold(0u16, |sum, byte| sum.wrapping_add(u16::from(*byte)));
    if sum.to_be_bytes() != [checksum[0], checksum[1]] {
        return None;
    }
    Some(PlainSessionKey::V3_4 {
        sym_alg: SymmetricKeyAlgorithm::from(*algorithm),
        key: RawSessionKey::from(key.to_vec()),
    })
}

/// The DER prefix of the `DigestInfo` of `hash`, for an EMSA-PKCS1-v1_5 signature.
const fn digest_info(hash: HashAlgorithm) -> Option<&'static [u8]> {
    Some(match hash {
        HashAlgorithm::Sha1 => &[
            0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
            0x14,
        ],
        HashAlgorithm::Sha224 => &[
            0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x04, 0x05, 0x00, 0x04, 0x1c,
        ],
        HashAlgorithm::Sha256 => &[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ],
        HashAlgorithm::Sha384 => &[
            0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x02, 0x05, 0x00, 0x04, 0x30,
        ],
        HashAlgorithm::Sha512 => &[
            0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x03, 0x05, 0x00, 0x04, 0x40,
        ],
        _ => return None,
    })
}

/// An RSA signature of `digest` (EMSA-PKCS1-v1_5), made with the engine's big integers; `None`
/// for what this module does not cover.
pub(super) fn sign(
    secret: &SecretParams,
    public: &PublicParams,
    hash: HashAlgorithm,
    digest: &[u8],
) -> Option<SignatureBytes> {
    let key = RsaKey::of(secret, public)?;
    let prefix = digest_info(hash)?;
    let padding = key.size.checked_sub(prefix.len() + digest.len() + 3)?;
    if padding < 8 {
        return None;
    }
    let mut encoded = Vec::with_capacity(key.size);
    encoded.extend_from_slice(&[0x00, 0x01]);
    encoded.resize(2 + padding, 0xff);
    encoded.push(0x00);
    encoded.extend_from_slice(prefix);
    encoded.extend_from_slice(digest);
    let signature = bytes_of(&key.private(&big(&encoded))?, key.size)?;
    Some(SignatureBytes::Mpis(vec![Mpi::from_slice(&signature)]))
}

/// Whether `signature` is an RSA signature (EMSA-PKCS1-v1_5) of `digest` by the key of `public`,
/// computed with the engine's big integers; `None` for what this module does not cover. A
/// signature it does not find valid is checked again by rPGP, which tells why.
pub(super) fn verify(
    public: &PublicParams,
    hash: HashAlgorithm,
    digest: &[u8],
    signature: &SignatureBytes,
) -> Option<bool> {
    let PublicParams::RSA(_) = public else {
        return None;
    };
    let SignatureBytes::Mpis(mpis) = signature else {
        return None;
    };
    let [mpi] = mpis.as_slice() else {
        return None;
    };
    let written = public.to_bytes().ok()?;
    let (modulus, rest) = read_mpi(&written)?;
    let (exponent, _) = read_mpi(rest)?;
    let prefix = digest_info(hash)?;
    let size = modulus.len();
    let padding = size.checked_sub(prefix.len() + digest.len() + 3)?;
    if padding < 8 {
        return None;
    }
    let n = big(modulus);
    let value = big(mpi.as_ref());
    if value >= n {
        return Some(false);
    }
    let encoded = bytes_of(&mod_pow(&value, exponent, &n), size)?;
    let mut expected = Vec::with_capacity(size);
    expected.extend_from_slice(&[0x00, 0x01]);
    expected.resize(2 + padding, 0xff);
    expected.push(0x00);
    expected.extend_from_slice(prefix);
    expected.extend_from_slice(digest);
    Some(encoded.as_slice() == expected.as_slice())
}
