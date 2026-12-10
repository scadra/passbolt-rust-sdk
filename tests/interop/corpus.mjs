// Write the interoperability corpus of crates/passbolt-sdk/tests/fixtures/corpus: a key of each
// algorithm Passbolt users have, and the messages OpenPGP.js 6 writes for it, listed in
// manifest.json. Argument: the directory to write to. corpus-gnupg.sh then adds the messages of
// GnuPG.
//
// The keys are generated anew on each run: run both scripts together.
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import * as openpgp from "openpgp";

const directory = process.argv[2];
if (!directory) {
  throw new Error("usage: node corpus.mjs <directory>");
}
const PASSPHRASE = "corpus-passphrase";

const KEYS = {
  rsa3072: { type: "rsa", rsaBits: 3072 },
  rsa4096: { type: "rsa", rsaBits: 4096 },
  curve25519: { type: "ecc", curve: "curve25519Legacy" },
  p256: { type: "ecc", curve: "nistP256" },
  p384: { type: "ecc", curve: "nistP384" },
  p521: { type: "ecc", curve: "nistP521" },
};

await mkdir(join(directory, "keys"), { recursive: true });
await mkdir(join(directory, "messages"), { recursive: true });

const messages = [];
for (const [name, options] of Object.entries(KEYS)) {
  const { privateKey: armoredPrivate, publicKey: armoredPublic } = await openpgp.generateKey({
    ...options,
    userIDs: [{ name: `Corpus ${name} (test only)`, email: `${name}@corpus.passbolt.test` }],
    passphrase: PASSPHRASE,
    format: "armored",
  });
  await writeFile(join(directory, "keys", `${name}_private.asc`), armoredPrivate);
  await writeFile(join(directory, "keys", `${name}_public.asc`), armoredPublic);

  const publicKey = await openpgp.readKey({ armoredKey: armoredPublic });
  const privateKey = await openpgp.decryptKey({
    privateKey: await openpgp.readPrivateKey({ armoredKey: armoredPrivate }),
    passphrase: PASSPHRASE,
  });

  const kinds = {
    encrypted: { compression: "uncompressed", signed: false },
    encrypted_zlib: { compression: "zlib", signed: false },
    signed_encrypted: { compression: "uncompressed", signed: true },
  };
  for (const [kind, { compression, signed }] of Object.entries(kinds)) {
    const text = `Passbolt corpus, ${name}, OpenPGP.js ${kind}\nline two`;
    const armored = await openpgp.encrypt({
      message: await openpgp.createMessage({ text }),
      encryptionKeys: publicKey,
      signingKeys: signed ? privateKey : undefined,
      config: { preferredCompressionAlgorithm: openpgp.enums.compression[compression] },
    });
    const file = `${name}_openpgpjs_${kind}.asc`;
    await writeFile(join(directory, "messages", file), armored);
    messages.push({ file, key: name, writer: "openpgpjs", compression, signed, text });
  }
}

const manifest = {
  passphrase: PASSPHRASE,
  writers: { openpgpjs: openpgp.config.versionString },
  messages,
};
await writeFile(join(directory, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
