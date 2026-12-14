
// Big integer helper of the Passbolt SDK, appended to its service-worker build: the RSA private key
// operations of the SDK (crypto/rpgp/js_rsa.rs) compute `base^exponent mod modulus` with the BigInts
// of the JavaScript engine in one call, rather than one call per multiplication across WebAssembly.
// A script of its own, as the CSP of an extension allows no eval.
self.passboltModPow = function passboltModPow(base, exponent, modulus) {
  let result = 1n;
  base %= modulus;
  while (exponent > 0n) {
    if (exponent & 1n) {
      result = (result * base) % modulus;
    }
    exponent >>= 1n;
    base = (base * base) % modulus;
  }
  return result;
};
