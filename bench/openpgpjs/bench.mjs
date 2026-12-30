// The time of each OpenPGP operation of the SDK on OpenPGP.js in V8, as a browser runs it: the
// engine of the SDK (`openpgpjs/engine.js`) on the browser build of each version of OpenPGP.js in
// package.json. The operations, the secret and the keys are those of `examples/engine_bench.rs`.
//
//   npm ci && npm run bench
//
// BENCH_ITERATIONS (default 50) sets the runs per operation, after one warm-up run. Prints a
// Markdown table of the median and the 95th percentile, in milliseconds, then the size of the
// messages, in bytes, as armored text.
import { readFile } from "node:fs/promises";

import { createEngine } from "../../crates/passbolt-sdk/src/crypto/openpgpjs/engine.js";

const KEYS = new URL("../../crates/passbolt-sdk/tests/fixtures/keys/", import.meta.url);
const SECRET = '{"password":"correct horse battery staple","description":"The router of the office"}';
const SHARED_WITH = ["ada", "betty", "carol", "erin", "server"];
const USERS = [
  { name: "ada", algorithms: "RSA-2048" },
  { name: "erin", algorithms: "Ed25519/X25519" },
  { name: "frank", algorithms: "v4 Ed25519, X25519 + ML-KEM-768" },
  { name: "grace", algorithms: "v6 ML-DSA-65, ML-KEM-768" },
];
const iterations = Number(process.env.BENCH_ITERATIONS) || 50;

const armoredKey = (file) => readFile(new URL(`${file}.asc`, KEYS), "utf8");
const publicKeys = (names) => Promise.all(names.map((name) => armoredKey(`${name}_public`)));

async function measure(operation) {
  await operation();
  const times = [];
  for (let run = 0; run < iterations; run++) {
    const start = performance.now();
    await operation();
    times.push(performance.now() - start);
  }
  times.sort((a, b) => a - b);
  const last = times.length - 1;
  return [times[Math.floor(last / 2)], times[Math.floor((last * 95) / 100)]];
}

const { dependencies } = JSON.parse(await readFile(new URL("package.json", import.meta.url), "utf8"));
const sizes = [];

console.log(`${iterations} runs per operation, on Node.js ${process.version}, V8 ${process.versions.v8}\n`);
console.log("| OpenPGP.js | Operation | Median (ms) | p95 (ms) |");
console.log("|---|---|---:|---:|");
for (const dependency of Object.keys(dependencies)) {
  const version = dependency.replace("openpgp-", "");
  const openpgp = await import(new URL(`node_modules/${dependency}/dist/openpgp.min.mjs`, import.meta.url));
  const engine = createEngine(openpgp);
  const row = async(operation, run) => {
    const [median, percentile95] = await measure(run);
    console.log(`| ${version} | ${operation} | ${median.toFixed(3)} | ${percentile95.toFixed(3)} |`);
  };

  for (const { name, algorithms } of USERS) {
    const passphrase = `${name}-passphrase`;
    const privateKey = await armoredKey(`${name}_private`);
    const publicKey = await armoredKey(`${name}_public`);
    const signers = [{ key: privateKey, passphrase }];
    const secret = new TextEncoder().encode(SECRET);
    try {
      const message = await engine.encrypt(secret, [publicKey]);
      const signed = await engine.signAndEncrypt(SECRET, signers, [publicKey]);
      sizes.push(`| ${version} | ${algorithms} | ${message.length} | ${signed.length} |`);

      await row(`${algorithms}: read the private key`, () => openpgp.readPrivateKey({ armoredKey: privateKey }));
      await row(`${algorithms}: encrypt`, () => engine.encrypt(secret, [publicKey]));
      await row(`${algorithms}: sign and encrypt`, () => engine.signAndEncrypt(SECRET, signers, [publicKey]));
      await row(`${algorithms}: decrypt`, () => engine.decrypt(message, privateKey, passphrase));
      await row(`${algorithms}: decrypt and verify`, async() => {
        const { verifyError } = await engine.decryptAndVerify(signed, privateKey, passphrase, [publicKey]);
        if (verifyError) {
          throw new Error(verifyError);
        }
      });
    } catch (error) {
      console.error(`${version}: skips ${name}: ${error.message}`);
    }
  }
  const recipients = await publicKeys(SHARED_WITH);
  await row("share: encrypt for 5 users", () => engine.encrypt(new TextEncoder().encode(SECRET), recipients));
}

console.log("\n| OpenPGP.js | Keys | Secret | Signed secret |");
console.log("|---|---|---:|---:|");
console.log(sizes.join("\n"));
