
// Big integer helper of the Passbolt SDK, appended to its service-worker build: the RSA private key
// operations of the SDK (crypto/rpgp/js_rsa.rs) compute `base^exponent mod modulus` with the BigInts
// of the JavaScript engine in one call, rather than one call per multiplication across WebAssembly.
// A script of its own, as the CSP of an extension allows no eval.
//
// Odd moduli and long exponents (the CRT halves of RSA): Montgomery multiplication, R = 2^bits(n),
// which replaces the BigInt division (most of the cost of a step) by multiplications and shifts;
// fixed windows of 5 bits with a multiplication at every window, so that the sequence of operations
// does not depend on the bits of the exponent. Even moduli and short exponents (e = 65537): plain
// square-and-multiply. The Montgomery constants are not kept: they are made of the secret primes.
(function () {
  function plain(base, exponent, modulus) {
    let result = 1n;
    base %= modulus;
    for (; exponent > 0n; exponent >>= 1n) {
      if (exponent & 1n) {
        result = (result * base) % modulus;
      }
      base = (base * base) % modulus;
    }
    return result;
  }

  self.passboltModPow = function passboltModPow(base, exponent, n) {
    if ((n & 1n) === 0n || exponent < 1n << 64n) {
      return plain(base, exponent, n);
    }
    const k = n.toString(2).length;
    const bitsOfR = BigInt(k);
    const r = 1n << bitsOfR;
    // n^-1 mod 2^k by Newton: each step doubles the correct low bits.
    let inverse = 1n;
    for (let correct = 1; correct < k; correct *= 2) {
      inverse = BigInt.asUintN(k, inverse * (2n - n * inverse));
    }
    const nPrime = BigInt.asUintN(k, -inverse);
    const one = r % n;
    const rSquared = (r * r) % n;
    // a * b * R^-1 mod n.
    const multiply = (a, b) => {
      const product = a * b;
      const reduced = (product + BigInt.asUintN(k, BigInt.asUintN(k, product) * nPrime) * n) >> bitsOfR;
      return reduced >= n ? reduced - n : reduced;
    };
    const table = [one, multiply(base % n, rSquared)];
    for (let index = 2; index < 32; index++) {
      table[index] = multiply(table[index - 1], table[1]);
    }
    let bits = exponent.toString(2);
    bits = "0".repeat((5 - (bits.length % 5)) % 5) + bits;
    let result = table[parseInt(bits.slice(0, 5), 2)];
    for (let index = 5; index < bits.length; index += 5) {
      for (let square = 0; square < 5; square++) {
        result = multiply(result, result);
      }
      result = multiply(result, table[parseInt(bits.slice(index, index + 5), 2)]);
    }
    return multiply(result, 1n);
  };
})();
