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
// @since         0.1.0

// The operations of the gopenpgp engine, as go-passbolt runs them, called from
// `src/crypto/gopenpgp.rs` with a JSON request. Keys are named by their armored text and read
// once; a private key is unlocked once per passphrase, until its last holder forgets it.
// Operations run in parallel: only the keys held are behind a lock.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
	"github.com/ProtonMail/gopenpgp/v3/constants"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

type request struct {
	Op         string   `json:"op"`
	Armored    string   `json:"armored"`
	Message    string   `json:"message"`
	Key        string   `json:"key"`
	Passphrase string   `json:"passphrase"`
	Data       []byte   `json:"data"`
	Text       string   `json:"text"`
	Algorithm  uint8    `json:"algorithm"`
	SessionKey []byte   `json:"session_key"`
	Signers    []signer `json:"signers"`
	Recipients []string `json:"recipients"`
	Verifiers  []string `json:"verifiers"`
	// The passphrase that replaces the one of a key.
	NewPassphrase string `json:"new_passphrase"`
	// An armored detached signature.
	Signature string `json:"signature"`
}

type signer struct {
	Key        string `json:"key"`
	Passphrase string `json:"passphrase"`
}

type response struct {
	Error       string `json:"error,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Data        []byte `json:"data,omitempty"`
	Message     string `json:"message,omitempty"`
	Algorithm   uint8  `json:"algorithm,omitempty"`
	SessionKey  []byte `json:"session_key,omitempty"`
	// Why the signatures of a decrypted message were refused.
	VerifyError string `json:"verify_error,omitempty"`
	// The passphrase given does not unlock the private key.
	WrongPassphrase bool `json:"wrong_passphrase,omitempty"`
	// The signatures of a decrypted message.
	Signatures []signatureCheck `json:"signatures,omitempty"`
}

type signatureCheck struct {
	Issuer  string `json:"issuer"`
	Created int64  `json:"created"`
	Valid   bool   `json:"valid"`
}

type unlockedKey struct {
	digest [sha256.Size]byte
	key    *crypto.Key
}

var (
	pgp          = crypto.PGP()
	lock         sync.Mutex
	privateKeys  = map[string]*crypto.Key{}
	publicKeys   = map[string]*crypto.Key{}
	unlockedKeys = map[string]unlockedKey{}
	// The handles held on each key, by its armored text: it is forgotten with the last one.
	holders = map[string]int{}
)

// The names of the symmetric algorithms, by OpenPGP id.
var algorithms = map[uint8]string{
	7: constants.AES128,
	8: constants.AES192,
	9: constants.AES256,
}

// Call runs the JSON `input` request and gives its JSON response.
func Call(input []byte) []byte {
	var req request
	res, err := response{}, json.Unmarshal(input, &req)
	if err == nil {
		res, err = run(&req)
	}
	if err != nil {
		var refused passphraseError
		res = response{Error: err.Error(), WrongPassphrase: errors.As(err, &refused)}
	}
	output, _ := json.Marshal(res)
	return output
}

func run(req *request) (response, error) {
	switch req.Op {
	case "readPrivateKey":
		key, err := privateKey(req.Armored)
		hold(req.Armored, err)
		return fingerprintOf(key), err
	case "readPublicKey":
		key, err := publicKey(req.Armored)
		hold(req.Armored, err)
		return fingerprintOf(key), err
	case "forget":
		forget(req.Armored)
		return response{}, nil
	case "decrypt":
		data, _, err := decrypt(req.Message, req.Key, req.Passphrase, false)
		return response{Data: data}, err
	case "decryptKeepingSessionKey":
		data, sessionKey, err := decrypt(req.Message, req.Key, req.Passphrase, true)
		if err != nil {
			return response{}, err
		}
		algorithm, err := algorithmOf(sessionKey, req.Message)
		return response{Data: data, Algorithm: algorithm, SessionKey: sessionKey.Key}, err
	case "decryptAndVerify":
		data, err := decryptAndVerify(req.Message, req.Key, req.Passphrase, req.Verifiers)
		var refused signatureError
		if errors.As(err, &refused) {
			return response{VerifyError: refused.Error()}, nil
		}
		return response{Data: data}, err
	case "decryptWithSignatures":
		data, signatures, err := decryptWithSignatures(req.Message, req.Key, req.Passphrase, req.Verifiers)
		return response{Data: data, Signatures: signatures}, err
	case "decryptWithSessionKey":
		data, err := decryptWithSessionKey(req.Message, req.Algorithm, req.SessionKey)
		return response{Data: data}, err
	case "encrypt":
		message, err := encrypt(req.Data, false, nil, req.Recipients)
		return response{Message: message}, err
	case "signAndEncrypt":
		message, err := encrypt([]byte(req.Text), true, req.Signers, req.Recipients)
		return response{Message: message}, err
	case "checkPassphrase":
		_, err := unlock(req.Key, req.Passphrase)
		return response{}, err
	case "changePassphrase":
		armored, err := changePassphrase(req.Armored, req.Passphrase, req.NewPassphrase)
		return response{Message: armored}, err
	case "signCleartext":
		message, err := signCleartext(req.Text, req.Key, req.Passphrase)
		return response{Message: message}, err
	case "verifyCleartext":
		text, err := verifyCleartext(req.Message, req.Verifiers)
		return response{Message: text}, err
	case "signDetached":
		signature, err := signDetached(req.Data, req.Key, req.Passphrase)
		return response{Message: signature}, err
	case "verifyDetached":
		return response{}, verifyDetached(req.Data, req.Signature, req.Verifiers)
	}
	return response{}, fmt.Errorf("unknown operation %q", req.Op)
}

// hold counts a handle on the key `armored` when it was read.
func hold(armored string, err error) {
	if err != nil {
		return
	}
	lock.Lock()
	defer lock.Unlock()
	holders[armored]++
}

// forget drops a handle on the key `armored`, and the key with its last handle: no operation
// uses it any more.
func forget(armored string) {
	lock.Lock()
	defer lock.Unlock()
	if holders[armored]--; holders[armored] > 0 {
		return
	}
	delete(holders, armored)
	delete(privateKeys, armored)
	delete(publicKeys, armored)
	if unlocked, held := unlockedKeys[armored]; held {
		unlocked.key.ClearPrivateParams()
		delete(unlockedKeys, armored)
	}
}

func fingerprintOf(key *crypto.Key) response {
	if key == nil {
		return response{}
	}
	return response{Fingerprint: strings.ToUpper(key.GetFingerprint())}
}

func privateKey(armored string) (*crypto.Key, error) {
	lock.Lock()
	key, held := privateKeys[armored]
	lock.Unlock()
	if held {
		return key, nil
	}
	key, err := crypto.NewKeyFromArmored(armored)
	if err != nil {
		return nil, err
	}
	if !key.IsPrivate() {
		return nil, errors.New("a public key, not a private key")
	}
	lock.Lock()
	privateKeys[armored] = key
	lock.Unlock()
	return key, nil
}

func publicKey(armored string) (*crypto.Key, error) {
	lock.Lock()
	key, held := publicKeys[armored]
	lock.Unlock()
	if held {
		return key, nil
	}
	key, err := crypto.NewKeyFromArmored(armored)
	if err != nil {
		return nil, err
	}
	if key.IsPrivate() {
		return nil, errors.New("a private key, not a public key")
	}
	lock.Lock()
	publicKeys[armored] = key
	lock.Unlock()
	return key, nil
}

func unlock(armored, passphrase string) (*crypto.Key, error) {
	digest := sha256.Sum256([]byte(passphrase))
	lock.Lock()
	unlocked, held := unlockedKeys[armored]
	lock.Unlock()
	if held && unlocked.digest == digest {
		return unlocked.key, nil
	}
	key, err := privateKey(armored)
	if err != nil {
		return nil, err
	}
	locked, err := key.IsLocked()
	if err != nil {
		return nil, err
	}
	if locked {
		if key, err = key.Unlock([]byte(passphrase)); err != nil {
			return nil, passphraseError{err}
		}
	}
	// Unlocked out of the lock, which a passphrase derivation would hold for long.
	lock.Lock()
	unlockedKeys[armored] = unlockedKey{digest: digest, key: key}
	lock.Unlock()
	return key, nil
}

func keyRing(keys ...*crypto.Key) (*crypto.KeyRing, error) {
	ring, err := crypto.NewKeyRing(nil)
	if err != nil {
		return nil, err
	}
	for _, key := range keys {
		if err := ring.AddKey(key); err != nil {
			return nil, err
		}
	}
	return ring, nil
}

// The literal content of `result`: text with LF line endings, binary data as it is.
func content(result *crypto.VerifiedDataResult) []byte {
	data := result.Bytes()
	if result.Metadata().IsUtf8() {
		return bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	}
	return data
}

// As the browser extension: some secrets were encrypted for RSA keys not flagged for encryption.
func decryption() *crypto.DecryptionHandleBuilder {
	return pgp.Decryption().InsecureAllowDecryptionWithSigningKeys()
}

func decrypt(message, armored, passphrase string, keepSessionKey bool) ([]byte, *crypto.SessionKey, error) {
	key, err := unlock(armored, passphrase)
	if err != nil {
		return nil, nil, err
	}
	builder := decryption().DecryptionKey(key)
	if keepSessionKey {
		builder = builder.RetrieveSessionKey()
	}
	handle, err := builder.New()
	if err != nil {
		return nil, nil, err
	}
	result, err := handle.Decrypt([]byte(message), crypto.Armor)
	if err != nil {
		return nil, nil, err
	}
	return content(result), result.SessionKey(), nil
}

// passphraseError tells that a passphrase does not unlock a private key.
type passphraseError struct{ error }

// signatureError tells why the signatures of a decrypted message were refused.
type signatureError struct{ error }

// decryptAndVerify decrypts `message`, refused with a signatureError unless a valid signature of
// one of the keys `armoredVerifiers` covers it.
func decryptAndVerify(message, armored, passphrase string, armoredVerifiers []string) ([]byte, error) {
	result, ring, err := decryptCheckingSignatures(message, armored, passphrase, armoredVerifiers)
	if err != nil {
		return nil, err
	}
	for _, verified := range result.Signatures {
		if isValid(verified, ring) {
			return content(result), nil
		}
	}
	return nil, signatureError{errors.New("no valid signature of the expected keys")}
}

// isValid tells whether a key of `verifiers` made the signature `verified`. gopenpgp also accepts
// a signature of the key the message is decrypted with, whoever is expected.
func isValid(verified *crypto.VerifiedSignature, verifiers *crypto.KeyRing) bool {
	if verified.SignatureError != nil || verified.SignedBy == nil {
		return false
	}
	for _, verifier := range verifiers.GetKeys() {
		if verifier.GetFingerprint() == verified.SignedBy.GetFingerprint() {
			return true
		}
	}
	return false
}

// decryptWithSignatures decrypts `message`, and tells which of its signatures the keys
// `armoredVerifiers` verify.
func decryptWithSignatures(message, armored, passphrase string, armoredVerifiers []string) ([]byte, []signatureCheck, error) {
	result, ring, err := decryptCheckingSignatures(message, armored, passphrase, armoredVerifiers)
	if err != nil {
		return nil, nil, err
	}
	checks := make([]signatureCheck, 0, len(result.Signatures))
	for _, verified := range result.Signatures {
		// Announced by the message, but missing.
		if verified.Signature == nil {
			continue
		}
		checks = append(checks, signatureCheck{
			Issuer:  strings.ToUpper(hex.EncodeToString(verified.Signature.IssuerFingerprint)),
			Created: verified.Signature.CreationTime.Unix(),
			Valid:   isValid(verified, ring),
		})
	}
	return content(result), checks, nil
}

func decryptCheckingSignatures(message, armored, passphrase string, armoredVerifiers []string) (*crypto.VerifiedDataResult, *crypto.KeyRing, error) {
	key, err := unlock(armored, passphrase)
	if err != nil {
		return nil, nil, err
	}
	ring, err := publicKeyRing(armoredVerifiers)
	if err != nil {
		return nil, nil, err
	}
	handle, err := decryption().DecryptionKey(key).VerificationKeys(ring).New()
	if err != nil {
		return nil, nil, err
	}
	result, err := handle.Decrypt([]byte(message), crypto.Armor)
	return result, ring, err
}

func publicKeyRing(armoredKeys []string) (*crypto.KeyRing, error) {
	keys := make([]*crypto.Key, 0, len(armoredKeys))
	for _, armored := range armoredKeys {
		key, err := publicKey(armored)
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keyRing(keys...)
}

// changePassphrase gives the private key `armored` locked with `newPassphrase`; neither is held.
func changePassphrase(armored, passphrase, newPassphrase string) (string, error) {
	key, err := crypto.NewKeyFromArmored(armored)
	if err != nil {
		return "", err
	}
	if !key.IsPrivate() {
		return "", errors.New("a public key, not a private key")
	}
	locked, err := key.IsLocked()
	if err != nil {
		return "", err
	}
	if locked {
		if key, err = key.Unlock([]byte(passphrase)); err != nil {
			return "", passphraseError{err}
		}
	}
	defer key.ClearPrivateParams()
	relocked, err := pgp.LockKey(key, []byte(newPassphrase))
	if err != nil {
		return "", err
	}
	return relocked.Armor()
}

func signCleartext(text, armored, passphrase string) (string, error) {
	key, err := unlock(armored, passphrase)
	if err != nil {
		return "", err
	}
	handle, err := pgp.Sign().SigningKey(key).New()
	if err != nil {
		return "", err
	}
	message, err := handle.SignCleartext([]byte(text))
	return string(message), err
}

// verifyCleartext gives the text of `message`, once one of the keys `armoredVerifiers` signed it.
func verifyCleartext(message string, armoredVerifiers []string) (string, error) {
	ring, err := publicKeyRing(armoredVerifiers)
	if err != nil {
		return "", err
	}
	handle, err := pgp.Verify().VerificationKeys(ring).New()
	if err != nil {
		return "", err
	}
	result, err := handle.VerifyCleartext([]byte(message))
	if err != nil {
		return "", err
	}
	if err := result.SignatureError(); err != nil {
		return "", err
	}
	return strings.ReplaceAll(string(result.Cleartext()), "\r\n", "\n"), nil
}

func signDetached(data []byte, armored, passphrase string) (string, error) {
	key, err := unlock(armored, passphrase)
	if err != nil {
		return "", err
	}
	handle, err := pgp.Sign().SigningKey(key).Detached().New()
	if err != nil {
		return "", err
	}
	signature, err := handle.Sign(data, crypto.Armor)
	return string(signature), err
}

func verifyDetached(data []byte, signature string, armoredVerifiers []string) error {
	ring, err := publicKeyRing(armoredVerifiers)
	if err != nil {
		return err
	}
	handle, err := pgp.Verify().VerificationKeys(ring).New()
	if err != nil {
		return err
	}
	result, err := handle.VerifyDetached(data, []byte(signature), crypto.Armor)
	if err != nil {
		return err
	}
	return result.SignatureError()
}

// The OpenPGP id of the symmetric algorithm of `sessionKey`, that of the SEIPD v2 container of
// `message` for a session key without one.
func algorithmOf(sessionKey *crypto.SessionKey, message string) (uint8, error) {
	if sessionKey == nil {
		return 0, errors.New("no session key")
	}
	algorithm, err := sessionKey.GetCipherFuncInt()
	if err == nil {
		return uint8(algorithm), nil
	}
	parsed, err := crypto.NewPGPMessageFromArmored(message)
	if err != nil {
		return 0, err
	}
	return seipdV2Algorithm(parsed.DataPacket)
}

func seipdV2Algorithm(dataPacket []byte) (uint8, error) {
	read, err := packet.Read(bytes.NewReader(dataPacket))
	if err != nil {
		return 0, err
	}
	encrypted, isSeipd := read.(*packet.SymmetricallyEncrypted)
	if !isSeipd || encrypted.Version != 2 {
		return 0, errors.New("a session key without algorithm outside SEIPD v2")
	}
	return uint8(encrypted.Cipher), nil
}

func decryptWithSessionKey(message string, algorithm uint8, key []byte) ([]byte, error) {
	name, known := algorithms[algorithm]
	if !known {
		return nil, fmt.Errorf("unsupported session key algorithm %d", algorithm)
	}
	handle, err := decryption().SessionKey(crypto.NewSessionKeyFromToken(key, name)).New()
	if err != nil {
		return nil, err
	}
	result, err := handle.Decrypt([]byte(message), crypto.Armor)
	if err != nil {
		return nil, err
	}
	return content(result), nil
}

func encrypt(data []byte, text bool, signers []signer, armoredRecipients []string) (string, error) {
	recipients := make([]*crypto.Key, 0, len(armoredRecipients))
	for _, armored := range armoredRecipients {
		key, err := publicKey(armored)
		if err != nil {
			return "", err
		}
		if key, err = classicalFirst(key); err != nil {
			return "", err
		}
		recipients = append(recipients, key)
	}
	recipientRing, err := keyRing(recipients...)
	if err != nil {
		return "", err
	}
	builder := pgp.Encryption().Recipients(recipientRing)
	if text {
		signingKeys := make([]*crypto.Key, 0, len(signers))
		for _, signer := range signers {
			key, err := unlock(signer.Key, signer.Passphrase)
			if err != nil {
				return "", err
			}
			signingKeys = append(signingKeys, key)
		}
		signingRing, err := keyRing(signingKeys...)
		if err != nil {
			return "", err
		}
		builder = builder.SigningKeys(signingRing).Utf8()
	}
	handle, err := builder.New()
	if err != nil {
		return "", err
	}
	encrypted, err := handle.Encrypt(data)
	if err != nil {
		return "", err
	}
	return encrypted.Armor()
}

// isPostQuantum tells whether `algorithm` is an ML-KEM one (RFC 9980).
func isPostQuantum(algorithm packet.PublicKeyAlgorithm) bool {
	return algorithm == packet.PubKeyAlgoMlkem768X25519 || algorithm == packet.PubKeyAlgoMlkem1024X448
}

// classicalFirst gives `key` without its ML-KEM subkeys when it has a classical one too: a message
// is written for the classical subkey, as Passbolt writes messages today and the browser extension
// reads them. go-crypto would choose the newest subkey, whatever its algorithm.
func classicalFirst(key *crypto.Key) (*crypto.Key, error) {
	entity := key.GetEntity()
	classical := make([]openpgp.Subkey, 0, len(entity.Subkeys))
	for _, subkey := range entity.Subkeys {
		if !isPostQuantum(subkey.PublicKey.PubKeyAlgo) {
			classical = append(classical, subkey)
		}
	}
	hasClassicalEncryption := false
	for _, subkey := range classical {
		if subkey.PublicKey.PubKeyAlgo.CanEncrypt() {
			hasClassicalEncryption = true
		}
	}
	if !hasClassicalEncryption || len(classical) == len(entity.Subkeys) {
		return key, nil
	}
	withoutPostQuantum := *entity
	withoutPostQuantum.Subkeys = classical
	return crypto.NewKeyFromEntity(&withoutPostQuantum)
}
