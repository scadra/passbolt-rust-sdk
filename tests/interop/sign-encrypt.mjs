// Sign and encrypt a text with the OpenPGP.js that reads post-quantum keys (RFC 9980), for the
// key that signs it. Input (stdin, JSON): text, private_key and passphrase. Output (stdout,
// JSON): message.
import * as openpgp from "openpgp-pqc";

const chunks = [];
for await (const chunk of process.stdin) {
  chunks.push(chunk);
}
const input = JSON.parse(Buffer.concat(chunks).toString("utf8"));

const privateKey = await openpgp.decryptKey({
  privateKey: await openpgp.readPrivateKey({ armoredKey: input.private_key }),
  passphrase: input.passphrase,
});
const message = await openpgp.encrypt({
  message: await openpgp.createMessage({ text: input.text }),
  encryptionKeys: privateKey.toPublic(),
  signingKeys: privateKey,
});
process.stdout.write(JSON.stringify({ message }));
