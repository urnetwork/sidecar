// The recovery code and the keys it derives (§5.9's Recovery code, D-CORE-10, D-CORE-14, R-CORE-15, I-1; owner
// decisions 23, 62, 127, 149, 821; plan-CORE-recovery-derivation #1 and #2, the second decided by the owner as
// QD-010).
//
// A code is 128 random bits, shown once per membership as 12 BIP-39 words: the 16 bytes E, then the first 4 bits of
// SHA-256(E), cut into twelve 11-bit indexes into the English list (keys_recovery_words.go). One membership draws one
// code, so no recovery key links a person's networks (owner decision 23), and no device keeps it: nothing here writes
// a code, a word or a derived private key to any store, and the code erases itself once its keys are derived.
//
// The keys come from E, never from the words and with no BIP-39 PBKDF2 step (QD-010):
//
//	sign_seed  = HKDF-SHA256(ikm E, no salt, info "urnetwork-sidecar-v1/recovery-sign", 32 B)
//	xwing_seed = HKDF-SHA256(ikm E, no salt, info "urnetwork-sidecar-v1/recovery-xwing", 32 B)
//
// the first the seed of a double signing key (§6.9; owner decision 821), whose Ed25519 and ML-DSA-65 halves derive
// from it as bridge.NewSigningKey derives every such key's, and the second crypto/hpke's
// MLKEM768X25519().NewPrivateKey(xwing_seed). A RecoveryBind binds both public keys to the member (§7.9), its
// genesis_sig the signing key's double signature over
//
//	"urnetwork-sidecar-v1/recovery-genesis" || network_id || SHA-256(Signed Genesis)
//
// which is §7.9's recovery anchor: a code-only device checks it before it acts (CORE-M2-06). The binding's name in the
// log and in rows is the signing key's hash, §6.9's SHA-256("urnetwork-sidecar-v1/signing-key" || 0x00 || key)
// (RecoveryKeys.KeySha256), and a statement the key signs carries signer_id its member, key_id that hash and the
// 1,984-byte key itself in public_key, which a verifier matches to the member's row (bridge.VerifyRecoverySigned).
// testdata/recovery/ pins a code to both public keys and a genesis_sig, byte-equal on every leg, the signature's
// ML-DSA half deterministic there and hedged everywhere else.
//
// testHookSecret sees E and each seed. On every leg: root Id, no connect type.

package sidecar

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The format's values.
const (
	recoveryCodeByteCount = 16
	recoveryCodeWordCount = 12
	// the checksum's bits: one per 32 bits of E (BIP-39)
	recoveryCodeChecksumBitCount = 4
	recoveryWordBitCount         = 11
	// the longest word of the English list
	recoveryWordMaxByteCount = 8
	recoverySeedByteCount    = 32

	recoverySignInfo     = "urnetwork-sidecar-v1/recovery-sign"
	recoveryXwingInfo    = "urnetwork-sidecar-v1/recovery-xwing"
	recoveryGenesisLabel = "urnetwork-sidecar-v1/recovery-genesis"
)

var (
	// Not 12 words of the list: a count, a word no list holds (RecoveryCodeWordError says which), or text that is no
	// words at all. The error never repeats what was typed.
	ErrRecoveryCodeWords = errors.New("a recovery code is 12 words of the list")
	// 12 list words whose checksum fails: one is wrong, or two changed places.
	ErrRecoveryCodeChecksum = errors.New("the recovery code's checksum fails: a word is wrong or out of order")
	// The code derived its keys, or was erased: it holds nothing more.
	ErrRecoveryCodeErased = errors.New("the recovery code was erased")
	// A genesis_sig that does not verify under the signing key for this network and genesis.
	ErrRecoveryGenesisSig = errors.New("the recovery key's genesis signature does not verify")
	// Keys that were erased, or key bytes of the wrong shape.
	ErrRecoveryKeys = errors.New("the recovery keys are erased or malformed")
)

// The first word that is not on the list, by its place from 1 and never by what was typed. Is ErrRecoveryCodeWords.
type RecoveryCodeWordError struct {
	Position int
}

// Says which word of the recovery code is not on the list.
func (self *RecoveryCodeWordError) Error() string {
	return fmt.Sprintf("word %d is not on the recovery code's list", self.Position)
}

// Matches ErrRecoveryCodeWords.
func (self *RecoveryCodeWordError) Unwrap() error {
	return ErrRecoveryCodeWords
}

// One membership's recovery code: 128 bits a person writes down as 12 words. Held only in the memory of the process
// that draws or reads it, until Keys or Erase. Not safe for concurrent use.
type RecoveryCode struct {
	entropy [recoveryCodeByteCount]byte
	erased  bool
}

// A fresh code from random.
func NewRecoveryCode(random io.Reader) (*RecoveryCode, error) {
	code := &RecoveryCode{}
	if _, err := io.ReadFull(random, code.entropy[:]); err != nil {
		return nil, fmt.Errorf("no randomness for a recovery code: %w", err)
	}
	testHookSecret("recovery_code", code.entropy[:])
	return code, nil
}

// The code a person typed: 12 words of the list, in any case, apart by any white space. A bad checksum refuses at
// entry (QD-283). The error never repeats the text.
func ParseRecoveryCode(text string) (*RecoveryCode, error) {
	typed := []byte(text)
	defer clear(typed)
	return ParseRecoveryCodeBytes(typed)
}

// ParseRecoveryCode of bytes that the caller clears: no copy of them is left in memory.
func ParseRecoveryCodeBytes(typed []byte) (*RecoveryCode, error) {
	words := bytes.Fields(typed)
	if len(words) != recoveryCodeWordCount {
		return nil, ErrRecoveryCodeWords
	}
	wordIndexes := recoveryWordIndexes()
	// 132 bits, most significant first: E, then the checksum
	var bits [recoveryCodeByteCount + 1]byte
	defer clear(bits[:])
	for i, word := range words {
		var lower [recoveryWordMaxByteCount]byte
		if len(lower) < len(word) {
			return nil, &RecoveryCodeWordError{Position: i + 1}
		}
		for j, letter := range word {
			if 'A' <= letter && letter <= 'Z' {
				letter += 'a' - 'A'
			}
			lower[j] = letter
		}
		index, ok := wordIndexes[string(lower[:len(word)])]
		clear(lower[:])
		if !ok {
			return nil, &RecoveryCodeWordError{Position: i + 1}
		}
		for bit := 0; bit < recoveryWordBitCount; bit += 1 {
			if index&(1<<(recoveryWordBitCount-1-bit)) != 0 {
				position := i*recoveryWordBitCount + bit
				bits[position/8] |= 1 << (7 - position%8)
			}
		}
	}
	code := &RecoveryCode{}
	copy(code.entropy[:], bits[:recoveryCodeByteCount])
	digest := sha256.Sum256(code.entropy[:])
	if bits[recoveryCodeByteCount]>>(8-recoveryCodeChecksumBitCount) != digest[0]>>(8-recoveryCodeChecksumBitCount) {
		code.Erase()
		return nil, ErrRecoveryCodeChecksum
	}
	testHookSecret("recovery_code", code.entropy[:])
	return code, nil
}

// The code's 12 words, to show once.
func (self *RecoveryCode) Words() ([]string, error) {
	if self.erased {
		return nil, ErrRecoveryCodeErased
	}
	var bits [recoveryCodeByteCount + 1]byte
	defer clear(bits[:])
	copy(bits[:], self.entropy[:])
	digest := sha256.Sum256(self.entropy[:])
	bits[recoveryCodeByteCount] = digest[0] >> (8 - recoveryCodeChecksumBitCount) << (8 - recoveryCodeChecksumBitCount)
	wordList := recoveryWordList()
	words := make([]string, 0, recoveryCodeWordCount)
	for i := 0; i < recoveryCodeWordCount; i += 1 {
		index := 0
		for bit := 0; bit < recoveryWordBitCount; bit += 1 {
			position := i*recoveryWordBitCount + bit
			index <<= 1
			if bits[position/8]&(1<<(7-position%8)) != 0 {
				index |= 1
			}
		}
		words = append(words, wordList[index])
	}
	return words, nil
}

// Derives the code's keys and erases the code, so E lives no longer than the derivation (QD-010).
func (self *RecoveryCode) Keys() (*RecoveryKeys, error) {
	if self.erased {
		return nil, ErrRecoveryCodeErased
	}
	defer self.Erase()
	return deriveRecoveryKeys(self.entropy[:])
}

// A copy, which is erased by itself.
func (self *RecoveryCode) Clone() *RecoveryCode {
	return &RecoveryCode{entropy: self.entropy, erased: self.erased}
}

// Zeroes the code.
func (self *RecoveryCode) Erase() {
	clear(self.entropy[:])
	self.erased = true
}

// The recovery keys of one membership: the double signing key that signs its genesis_sig and its recovery statements,
// and the X-Wing key its device root and repo key generations are wrapped to (§5.9, §10.8). Held in memory only, by
// the process that derived them, until Erase. Not safe for concurrent use.
type RecoveryKeys struct {
	signingKey     *bridge.SigningKey
	xwingKey       hpke.PrivateKey
	xwingPublicKey []byte
}

// QD-010's derivation, the one place a code becomes keys. entropy is E's 16 bytes, which the caller erases.
func deriveRecoveryKeys(entropy []byte) (*RecoveryKeys, error) {
	if len(entropy) != recoveryCodeByteCount {
		return nil, ErrRecoveryKeys
	}
	testHookSecret("recovery_code", entropy)
	signSeed, err := hkdf.Key(sha256.New, entropy, nil, recoverySignInfo, recoverySeedByteCount)
	if err != nil {
		return nil, err
	}
	defer clear(signSeed)
	testHookSecret("recovery_sign_seed", signSeed)
	xwingSeed, err := hkdf.Key(sha256.New, entropy, nil, recoveryXwingInfo, recoverySeedByteCount)
	if err != nil {
		return nil, err
	}
	testHookSecret("recovery_xwing_seed", xwingSeed)
	// the key keeps its seed, so it is cloned for it and this copy erased
	xwingKey, err := hpke.MLKEM768X25519().NewPrivateKey(bytes.Clone(xwingSeed))
	clear(xwingSeed)
	if err != nil {
		return nil, err
	}
	// the key keeps its two halves, which derive from the seed, and not the seed itself
	signingKey, err := bridge.NewSigningKey(signSeed)
	if err != nil {
		return nil, err
	}
	return &RecoveryKeys{
		signingKey:     signingKey,
		xwingKey:       xwingKey,
		xwingPublicKey: xwingKey.PublicKey().Bytes(),
	}, nil
}

// The double signing key's public key, 1,984 bytes, the Ed25519 half's then the ML-DSA-65 half's:
// RecoveryBindBody.signing_public_key, and the Signed.public_key of what the key signs.
func (self *RecoveryKeys) SigningPublicKey() []byte {
	if self.signingKey == nil {
		return nil
	}
	return self.signingKey.PublicKey()
}

// The X-Wing public key, 1,216 bytes: RecoveryBindBody.xwing_public_key.
func (self *RecoveryKeys) XwingPublicKey() []byte {
	return bytes.Clone(self.xwingPublicKey)
}

// The binding's name in the log and in rows: the signing key's hash (RecoveryBind.signing_key_sha256,
// MemberRow.recovery_key_sha256, and the key_id of what the key signs).
func (self *RecoveryKeys) KeySha256() []byte {
	if self.signingKey == nil {
		return nil
	}
	return RecoveryKeySha256(self.signingKey.PublicKey())
}

// A recovery binding's name from its 1,984-byte signing public key: §6.9's key hash (bridge.SigningKeyHash). nil for
// a key of another length, which names no binding.
func RecoveryKeySha256(signingPublicKey []byte) []byte {
	if len(signingPublicKey) != bridge.SigningPublicKeySize {
		return nil
	}
	digest := bridge.SigningKeyHash(signingPublicKey)
	return digest[:]
}

// The X-Wing private key, which opens what was wrapped to this membership's recovery key: this network's
// keychain.wrap copy (keys_recovery_seal.go) and its member's RecoveryWraps (§10.8, KEYS-M2-24). The caller must not
// keep it past Erase.
func (self *RecoveryKeys) XwingPrivateKey() (hpke.PrivateKey, error) {
	if self.xwingKey == nil {
		return nil, ErrRecoveryKeys
	}
	return self.xwingKey, nil
}

// The bytes a genesis_sig signs.
func recoveryGenesisBytes(networkId Id, genesisSha256 []byte) ([]byte, error) {
	if len(genesisSha256) != sha256.Size {
		return nil, fmt.Errorf("%w: a genesis hash of %d bytes", ErrRecoveryGenesisSig, len(genesisSha256))
	}
	signedBytes := make([]byte, 0, len(recoveryGenesisLabel)+len(networkId)+sha256.Size)
	signedBytes = append(signedBytes, recoveryGenesisLabel...)
	signedBytes = append(signedBytes, networkId[:]...)
	return append(signedBytes, genesisSha256...), nil
}

// RecoveryBindBody.genesis_sig: this key's double signature, 3,373 bytes, over the label, the network and
// A_0 = SHA-256(Signed Genesis), §7.9's recovery anchor. Its ML-DSA half is hedged, so two signatures of one genesis
// differ and each verifies.
func (self *RecoveryKeys) SignGenesis(networkId Id, genesisSha256 []byte) ([]byte, error) {
	return self.signGenesis(networkId, genesisSha256, false)
}

// SignGenesis, its ML-DSA half deterministic: testdata/recovery/'s vectors only, which every leg rebuilds to the byte.
func (self *RecoveryKeys) signGenesis(networkId Id, genesisSha256 []byte, deterministic bool) ([]byte, error) {
	if self.signingKey == nil {
		return nil, ErrRecoveryKeys
	}
	signedBytes, err := recoveryGenesisBytes(networkId, genesisSha256)
	if err != nil {
		return nil, err
	}
	if deterministic {
		return self.signingKey.SignMessageDeterministic(signedBytes)
	}
	return self.signingKey.SignMessage(signedBytes)
}

// Checks a genesis_sig under a binding's 1,984-byte signing public key, both halves: what a device signing a binding
// checks before it signs, and what a code-only device's anchor checks (§5.6's genesis row, step 3).
func VerifyRecoveryGenesisSig(signingPublicKey []byte, networkId Id, genesisSha256 []byte, genesisSig []byte) error {
	if len(signingPublicKey) != bridge.SigningPublicKeySize {
		return fmt.Errorf("%w: a key of %d bytes", ErrRecoveryGenesisSig, len(signingPublicKey))
	}
	signedBytes, err := recoveryGenesisBytes(networkId, genesisSha256)
	if err != nil {
		return err
	}
	if err := bridge.VerifyMessage(signingPublicKey, signedBytes, genesisSig); err != nil {
		return fmt.Errorf("%w: %w", ErrRecoveryGenesisSig, err)
	}
	return nil
}

// §6.9's Signed over body by the recovery key, standing for memberId: signer_id the member, key_id the key's hash,
// which is what rows hold, and public_key the key itself, which a verifier holds to that hash
// (bridge.VerifyRecoverySigned). A recovery key signs only what §7.9's Recovery lets it, a SidecarAdmit, an
// AuthorityProposal or an AuthorityCosign, which its verifiers hold it to; it carries no presence countersignature.
// The signature's ML-DSA half is hedged. body is copied.
func (self *RecoveryKeys) Sign(memberId Id, purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
	if self.signingKey == nil {
		return nil, ErrRecoveryKeys
	}
	switch signedType {
	case bridge.SignedType_SIGNED_SIDECAR_ADMIT, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, bridge.SignedType_SIGNED_AUTHORITY_COSIGN:
	default:
		return nil, fmt.Errorf("%w: a recovery key signs no type %#x", ErrSidecarSignRefused, int32(signedType))
	}
	if purpose != bridge.SignedPurposeAuthority {
		return nil, fmt.Errorf("%w: a recovery key signs under purpose %s", ErrSidecarSignRefused, bridge.SignedPurposeAuthority)
	}
	signature, err := self.signingKey.Sign(purpose, signedType, body)
	if err != nil {
		return nil, err
	}
	return &bridge.Signed{
		Body:      bytes.Clone(body),
		SignerId:  memberId.Bytes(),
		KeyId:     self.KeySha256(),
		Signature: signature,
		Type:      uint32(signedType),
		PublicKey: self.SigningPublicKey(),
	}, nil
}

// Drops the signing key and the X-Wing key, whose bytes bridge and crypto/hpke hold and the collector frees.
func (self *RecoveryKeys) Erase() {
	// neither key exposes an erase; dropping them leaves their bytes to the collector
	self.signingKey = nil
	self.xwingKey = nil
}
