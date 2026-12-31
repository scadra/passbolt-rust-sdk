/**
 * Passbolt ~ Open source password manager for teams
 * Copyright (c) Passbolt SA (https://www.passbolt.com)
 *
 * Licensed under GNU Affero General Public License version 3 of the or any later version.
 * For full copyright and license information, please see the LICENSE
 * Redistributions of files must retain the above copyright notice.
 *
 * @copyright     Copyright (c) Passbolt SA (https://www.passbolt.com)
 * @license       https://opensource.org/licenses/AGPL-3.0 AGPL License
 * @link          https://www.passbolt.com Passbolt(tm)
 * @since         0.1.0
 */

/*
 * The operations of the OpenPGP.js engine, as the browser extension runs them, on the OpenPGP.js
 * of QuickJS (`mod.rs`) or of the page (`page.rs`). Keys are named by their armored text and
 * read once; a private key is decrypted once per passphrase, until it is forgotten.
 */

/** The start of the message of a passphrase that does not unlock a private key. */
export const WRONG_PASSPHRASE = "wrong passphrase: ";

/**
 * @param {object} openpgp The OpenPGP.js module.
 */
export function createEngine(openpgp) {
  // As the browser extension: some secrets were encrypted for RSA keys not flagged for encryption.
  openpgp.config.allowInsecureDecryptionWithSigningKeys = true;

  const privateKeys = new Map();
  const publicKeys = new Map();
  const unlockedKeys = new Map();

  const digestOf = async(passphrase) => new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(passphrase))
  ).join();

  async function privateKey(armoredKey) {
    if (!privateKeys.has(armoredKey)) {
      privateKeys.set(armoredKey, await openpgp.readPrivateKey({ armoredKey }));
    }
    return privateKeys.get(armoredKey);
  }

  async function publicKey(armoredKey) {
    if (!publicKeys.has(armoredKey)) {
      const key = await openpgp.readKey({ armoredKey });
      if (key.isPrivate()) {
        throw new Error("a private key, not a public key");
      }
      publicKeys.set(armoredKey, key);
    }
    return publicKeys.get(armoredKey);
  }

  async function unlock(armoredKey, passphrase) {
    const digest = await digestOf(passphrase);
    const unlocked = unlockedKeys.get(armoredKey);
    if (unlocked?.digest === digest) {
      return unlocked.key;
    }
    const key = await privateKey(armoredKey);
    const decrypted = await decryptedKey(key, passphrase);
    unlockedKeys.set(armoredKey, { digest, key: decrypted });
    return decrypted;
  }

  /** The literal content of `decrypted`: text with LF line endings, binary data as it is. */
  function content(decrypted) {
    const literal = decrypted.unwrapCompressed().packets.findPacket(openpgp.enums.packet.literalData);
    if (!literal) {
      throw new Error("no literal data");
    }
    return literal.format === openpgp.enums.literal.binary
      ? literal.getBytes()
      : new TextEncoder().encode(literal.getText());
  }

  /** The symmetric algorithm of `message`, for the session keys without one (SEIPD v2). */
  function cipherOf(message) {
    const encrypted = message.packets.findPacket(openpgp.enums.packet.symEncryptedIntegrityProtectedData)
      ?? message.packets.findPacket(openpgp.enums.packet.aeadEncryptedData);
    return encrypted?.cipherAlgorithm;
  }

  /** `key`, unlocked with `passphrase`. */
  async function decryptedKey(key, passphrase) {
    return key.isDecrypted()
      ? key
      : openpgp.decryptKey({ privateKey: key, passphrase }).catch((error) => {
        throw new Error(WRONG_PASSPHRASE + error.message);
      });
  }

  /** Throws unless one of `signatures`, as OpenPGP.js verifies them, is valid. */
  async function requireValid(signatures) {
    await Promise.any(signatures.map(({ verified }) => verified)).catch(() => {
      throw new Error("no valid signature of the expected keys");
    });
  }

  const hexOf = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("").toUpperCase();

  /** What a signature of a message says, and whether one of the keys given verifies it. */
  async function check({ signature, verified }) {
    const { packets: [packet] } = await signature;
    const issuer = packet.issuerFingerprint;
    return {
      issuer: issuer ? hexOf(issuer) : null,
      created: packet.created.getTime() / 1000,
      valid: await verified.catch(() => false),
    };
  }

  const fingerprintOf = (key) => key.getFingerprint().toUpperCase();
  const recipientKeys = (armoredKeys) => Promise.all(armoredKeys.map(publicKey));

  return {
    readPrivateKey: async(armoredKey) => fingerprintOf(await privateKey(armoredKey)),

    readPublicKey: async(armoredKey) => fingerprintOf(await publicKey(armoredKey)),

    forget(armoredKey) {
      privateKeys.delete(armoredKey);
      publicKeys.delete(armoredKey);
      unlockedKeys.delete(armoredKey);
    },

    async decrypt(armoredMessage, armoredKey, passphrase) {
      const message = await openpgp.readMessage({ armoredMessage });
      return content(await message.decrypt([await unlock(armoredKey, passphrase)]));
    },

    async decryptKeepingSessionKey(armoredMessage, armoredKey, passphrase) {
      const message = await openpgp.readMessage({ armoredMessage });
      const decryptionKeys = await unlock(armoredKey, passphrase);
      const [sessionKey] = await openpgp.decryptSessionKeys({ message, decryptionKeys });
      const algorithm = sessionKey.algorithm
        ? openpgp.enums.write(openpgp.enums.symmetric, sessionKey.algorithm)
        : cipherOf(message);
      return {
        data: content(await message.decrypt(undefined, undefined, [sessionKey])),
        algorithm,
        key: sessionKey.data,
      };
    },

    /**
     * Decrypt, and check that a valid signature of one of `armoredVerifiers` covers the message.
     * Gives `{ data }`, else `{ verifyError }` and no data.
     */
    async decryptAndVerify(armoredMessage, armoredKey, passphrase, armoredVerifiers) {
      const message = await openpgp.readMessage({ armoredMessage });
      const decrypted = await message.decrypt([await unlock(armoredKey, passphrase)]);
      const data = content(decrypted);
      const signatures = await decrypted.verify(await recipientKeys(armoredVerifiers));
      const verified = await Promise.any(signatures.map(({ verified }) => verified)).catch(() => false);
      return verified
        ? { data }
        : { data: new Uint8Array(), verifyError: "no valid signature of the expected keys" };
    },

    /** Decrypt, and tell the signatures of the message: `{ data, signatures }`. */
    async decryptWithSignatures(armoredMessage, armoredKey, passphrase, armoredVerifiers) {
      const message = await openpgp.readMessage({ armoredMessage });
      const decrypted = await message.decrypt([await unlock(armoredKey, passphrase)]);
      const signatures = await decrypted.verify(await recipientKeys(armoredVerifiers));
      return { data: content(decrypted), signatures: await Promise.all(signatures.map(check)) };
    },

    async decryptWithSessionKey(armoredMessage, algorithm, key) {
      const message = await openpgp.readMessage({ armoredMessage });
      const sessionKey = { data: key, algorithm: openpgp.enums.read(openpgp.enums.symmetric, algorithm) };
      return content(await message.decrypt(undefined, undefined, [sessionKey]));
    },

    async encrypt(binary, armoredRecipients) {
      const message = await openpgp.createMessage({ binary });
      return openpgp.encrypt({ message, encryptionKeys: await recipientKeys(armoredRecipients) });
    },

    async signAndEncrypt(text, signers, armoredRecipients) {
      const signingKeys = [];
      for (const { key, passphrase } of signers) {
        signingKeys.push(await unlock(key, passphrase));
      }
      const message = await openpgp.createMessage({ text, format: "utf8" });
      return openpgp.encrypt({ message, encryptionKeys: await recipientKeys(armoredRecipients), signingKeys });
    },

    async checkPassphrase(armoredKey, passphrase) {
      await unlock(armoredKey, passphrase);
    },

    async changePassphrase(armoredKey, passphrase, newPassphrase) {
      const key = await decryptedKey(await openpgp.readPrivateKey({ armoredKey }), passphrase);
      return (await openpgp.encryptKey({ privateKey: key, passphrase: newPassphrase })).armor();
    },

    async signCleartext(text, armoredKey, passphrase) {
      const message = await openpgp.createCleartextMessage({ text });
      return openpgp.sign({ message, signingKeys: await unlock(armoredKey, passphrase) });
    },

    /** The text of a cleartext message; throws unless one of `armoredVerifiers` signed it. */
    async verifyCleartext(cleartextMessage, armoredVerifiers) {
      const message = await openpgp.readCleartextMessage({ cleartextMessage });
      await requireValid(await message.verify(await recipientKeys(armoredVerifiers)));
      return message.getText();
    },

    async signDetached(binary, armoredKey, passphrase) {
      const message = await openpgp.createMessage({ binary });
      return openpgp.sign({ message, signingKeys: await unlock(armoredKey, passphrase), detached: true });
    },

    /** Throws unless `armoredSignature` is a signature of `binary` by one of `armoredVerifiers`. */
    async verifyDetached(binary, armoredSignature, armoredVerifiers) {
      const signature = await openpgp.readSignature({ armoredSignature });
      const message = await openpgp.createMessage({ binary });
      await requireValid(await message.verifyDetached(signature, await recipientKeys(armoredVerifiers)));
    },
  };
}
