// Usage: node service-worker.cjs <service-worker package directory> <keys fixtures directory>
// Loads the no-modules package as a classic service worker does (the script run in the global
// scope, as importScripts runs it, then the WASM instantiated from its bytes), and runs what the
// extension's crypto does.
const fs = require("fs");
const vm = require("vm");
const [dir, keys] = process.argv.slice(2);
globalThis.self = globalThis;
vm.runInThisContext(fs.readFileSync(`${dir}/passbolt_wasm.js`, "utf8") + "\nself.wasm_bindgen = wasm_bindgen;");
const sdk = globalThis.wasm_bindgen;
(async () => {
  let start = Date.now();
  await sdk({ module_or_path: fs.readFileSync(`${dir}/passbolt_wasm_bg.wasm`) });
  const loadMs = Date.now() - start;
  const key = sdk.PrivateKey.read(fs.readFileSync(`${keys}/ada_private.asc`, "utf8"));
  start = Date.now();
  await key.unlock("ada-passphrase");
  const unlockMs = Date.now() - start;
  const recipient = sdk.PublicKey.read(fs.readFileSync(`${keys}/ada_public.asc`, "utf8"));
  const message = await sdk.signAndEncrypt('{"password":"s3cr3t"}', [recipient], [key]);
  const data = await sdk.decrypt(message, key, [recipient]);
  const signature = await sdk.signDetached(new TextEncoder().encode("stored"), key);
  await sdk.verifyDetached(new TextEncoder().encode("stored"), signature, [recipient]);
  start = Date.now();
  const generated = await sdk.generateKey({ name: "Ada", email: "ada@passbolt.test", type: "ecc", passphrase: "p" });
  const generateMs = Date.now() - start;
  const assert = require("node:assert/strict");
  assert.equal(new TextDecoder().decode(data), '{"password":"s3cr3t"}');
  assert.deepEqual(sdk.PrivateKey.read(generated.privateKey).info().issues, []);
  console.log(`service worker build: loaded in ${loadMs} ms, unlocked in ${unlockMs} ms, key generated in ${generateMs} ms`);
})().catch((error) => { console.error("FAILED", error); process.exit(1); });
