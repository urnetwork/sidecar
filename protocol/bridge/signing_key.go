// The double signing key (§6.9, D-PROTO-27; owner decision 821): one 32-byte seed, two halves, Ed25519 and
// ML-DSA-65, and a signature that is both, each over the same signed bytes. Both must verify: a half missing, short,
// long or wrong refuses the whole, so neither half ever stands alone.
//
// Each kind of key decision 821 names moved to it as its switch track landed (SIGNATURES-821.md §2), the identity key
// last, which took the signing seam's names with it (signing_seam.go). New code signs and checks only through these
// functions, never through crypto/ed25519 or crypto/mldsa itself.

package bridge

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"google.golang.org/protobuf/proto"
)

const (
	// A signing key's seed: all a keychain, an auth key's bundle or a recovery code holds.
	SigningKeySeedSize = 32
	// The ML-DSA-65 half's public key (FIPS 204).
	signingMlDsaPublicKeySize = 1952
	// The ML-DSA-65 half's signature (FIPS 204).
	signingMlDsaSignatureSize = 3309
	// Ed25519 (32) || ML-DSA-65 (1,952).
	SigningPublicKeySize = ed25519.PublicKeySize + signingMlDsaPublicKeySize
	// Ed25519 (64) || ML-DSA-65 (3,309).
	SigningSignatureSize = ed25519.SignatureSize + signingMlDsaSignatureSize
	// SHA-256 of the domain and the public key: what rows, pins, links and fixed layouts hold.
	SigningKeyHashSize = sha256.Size
)

// The HKDF infos of the two halves, and the ML-DSA context and key hash's domain (§6.9).
const (
	signingEd25519Info    = "urnetwork-sidecar-v1/sig-ed25519"
	signingMlDsa65Info    = "urnetwork-sidecar-v1/sig-mldsa65"
	signingMlDsaContext   = "urnetwork-sidecar-v1/double"
	signingKeyHashContext = "urnetwork-sidecar-v1/signing-key"
)

// A seed of another length.
var ErrSigningKeySeed = errors.New("signing key seed refused")

// A double signing key. Safe for concurrent use.
type SigningKey struct {
	ed25519Key ed25519.PrivateKey
	mlDsaKey   *mldsa.PrivateKey
	publicKey  []byte
}

// The key a 32-byte seed holds: each half's seed is HKDF-SHA256(seed, salt empty, its info, 32 B).
func NewSigningKey(seed []byte) (*SigningKey, error) {
	if len(seed) != SigningKeySeedSize {
		return nil, fmt.Errorf("%w: %d bytes", ErrSigningKeySeed, len(seed))
	}
	ed25519Seed, err := hkdf.Key(sha256.New, seed, nil, signingEd25519Info, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	mlDsaSeed, err := hkdf.Key(sha256.New, seed, nil, signingMlDsa65Info, mldsa.PrivateKeySize)
	if err != nil {
		return nil, err
	}
	mlDsaKey, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), mlDsaSeed)
	if err != nil {
		return nil, err
	}
	ed25519Key := ed25519.NewKeyFromSeed(ed25519Seed)
	publicKey := make([]byte, 0, SigningPublicKeySize)
	publicKey = append(publicKey, ed25519Key.Public().(ed25519.PublicKey)...)
	publicKey = append(publicKey, mlDsaKey.PublicKey().Bytes()...)
	return &SigningKey{ed25519Key: ed25519Key, mlDsaKey: mlDsaKey, publicKey: publicKey}, nil
}

// 1,984 B: the Ed25519 key || the ML-DSA-65 key. A copy.
func (key *SigningKey) PublicKey() []byte {
	return bytes.Clone(key.publicKey)
}

// The byte strings a leak of the key of seed would show, for a secret matcher (I-7): the seed itself, the Ed25519
// half's seed and its 64-byte private key, and the ML-DSA-65 half's seed. Copies, which the caller clears.
func SigningKeySecretForms(seed []byte) ([][]byte, error) {
	if len(seed) != SigningKeySeedSize {
		return nil, fmt.Errorf("%w: %d bytes", ErrSigningKeySeed, len(seed))
	}
	ed25519Seed, err := hkdf.Key(sha256.New, seed, nil, signingEd25519Info, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	mlDsaSeed, err := hkdf.Key(sha256.New, seed, nil, signingMlDsa65Info, mldsa.PrivateKeySize)
	if err != nil {
		clear(ed25519Seed)
		return nil, err
	}
	return [][]byte{bytes.Clone(seed), ed25519Seed, []byte(ed25519.NewKeyFromSeed(ed25519Seed)), mlDsaSeed}, nil
}

// SHA-256("urnetwork-sidecar-v1/signing-key" || 0x00 || publicKey), 32 B. It hashes whatever it is given; a caller
// that needs a valid key checks its length first.
func SigningKeyHash(publicKey []byte) [SigningKeyHashSize]byte {
	hash := sha256.New()
	hash.Write([]byte(signingKeyHashContext))
	hash.Write([]byte{0x00})
	hash.Write(publicKey)
	return [SigningKeyHashSize]byte(hash.Sum(nil))
}

// The double signature over SignedBytes(purpose, signedType, body), 3,373 B, its ML-DSA half hedged.
func (key *SigningKey) Sign(purpose string, signedType SignedType, body []byte) ([]byte, error) {
	return key.sign(purpose, signedType, body, false)
}

// Sign, its ML-DSA half deterministic: for test vectors only, so every leg rebuilds them to the byte.
func (key *SigningKey) signDeterministic(purpose string, signedType SignedType, body []byte) ([]byte, error) {
	return key.sign(purpose, signedType, body, true)
}

func (key *SigningKey) sign(purpose string, signedType SignedType, body []byte, deterministic bool) ([]byte, error) {
	if !signedPurposeUsable(purpose) {
		return nil, fmt.Errorf("%w: %q", ErrSignedPurpose, purpose)
	}
	return key.signMessage(SignedBytes(purpose, signedType, body), deterministic)
}

// The double signature over message as it is, 3,373 B, its ML-DSA half hedged: for a layout that signs bytes other
// than SignedBytes, as §7.9's genesis_sig does. Both halves sign it as they sign SignedBytes, ML-DSA under the same
// context, so such a message keeps itself apart from every SignedBytes by a label of its own.
func (key *SigningKey) SignMessage(message []byte) ([]byte, error) {
	return key.signMessage(message, false)
}

// SignMessage, its ML-DSA half deterministic (FIPS 204's deterministic variant): for test vectors only, which every
// leg rebuilds to the byte, as §6.9 has them; what the product signs is hedged (SignMessage).
func (key *SigningKey) SignMessageDeterministic(message []byte) ([]byte, error) {
	return key.signMessage(message, true)
}

func (key *SigningKey) signMessage(message []byte, deterministic bool) ([]byte, error) {
	options := &mldsa.Options{Context: signingMlDsaContext}
	var mlDsaSignature []byte
	var err error
	if deterministic {
		mlDsaSignature, err = key.mlDsaKey.SignDeterministic(message, options)
	} else {
		mlDsaSignature, err = key.mlDsaKey.Sign(nil, message, options)
	}
	if err != nil {
		return nil, err
	}
	signature := make([]byte, 0, SigningSignatureSize)
	signature = append(signature, ed25519.Sign(key.ed25519Key, message)...)
	return append(signature, mlDsaSignature...), nil
}

// Checks a double signature over SignedBytes(purpose, signedType, body) under a 1,984-byte public key: both lengths,
// then Ed25519, the cheaper, then ML-DSA-65. Returns ErrSignedKey for a key of another length or one ML-DSA refuses,
// ErrSignedSignature for a signature of another length or either half failing.
func Verify(publicKey []byte, purpose string, signedType SignedType, body []byte, signature []byte) error {
	return verifyDouble(publicKey, SignedBytes(purpose, signedType, body), signature)
}

// Checks a double signature over message as it is, as SignMessage made it, with Verify's checks and refusals.
func VerifyMessage(publicKey []byte, message []byte, signature []byte) error {
	return verifyDouble(publicKey, message, signature)
}

func verifyDouble(publicKey []byte, signedBytes []byte, signature []byte) error {
	if len(publicKey) != SigningPublicKeySize {
		return fmt.Errorf("%w: double public key of %d bytes", ErrSignedKey, len(publicKey))
	}
	if len(signature) != SigningSignatureSize {
		return fmt.Errorf("%w: double signature of %d bytes", ErrSignedSignature, len(signature))
	}
	ed25519Key := ed25519.PublicKey(publicKey[:ed25519.PublicKeySize])
	if !ed25519.Verify(ed25519Key, signedBytes, signature[:ed25519.SignatureSize]) {
		return ErrSignedSignature
	}
	mlDsaKey, err := mldsa.NewPublicKey(mldsa.MLDSA65(), publicKey[ed25519.PublicKeySize:])
	if err != nil {
		return fmt.Errorf("%w: %w", ErrSignedKey, err)
	}
	options := &mldsa.Options{Context: signingMlDsaContext}
	if err := mldsa.Verify(mlDsaKey, signedBytes, signature[ed25519.SignatureSize:], options); err != nil {
		return ErrSignedSignature
	}
	return nil
}

// The check cache's limit, a settings field (QD-702).
type SignedCheckCacheSettings struct {
	// The most checks kept; past it the oldest goes. Positive.
	MaxEntryCount int
}

// 4,096 checks, about 160 KiB of keys.
func DefaultSignedCheckCacheSettings() *SignedCheckCacheSettings {
	return &SignedCheckCacheSettings{MaxEntryCount: 4096}
}

// Keeps a double check's result so a verifier that reads the same Signed again does not run ML-DSA again (§6.9). The
// key is the SHA-256 of the Signed's bytes as received together with everything else the check reads: the purpose,
// type, algorithm and the record's key. A hash of the Signed alone is no identity of a check (SignedBytesSha256), so
// the same bytes under another key or purpose never meet a kept result. Only a pass is kept: a refusal costs at most
// the Ed25519 half for a forger, and keeping it would let a flood of junk push passes out. Safe for concurrent use.
type SignedCheckCache struct {
	settings *SignedCheckCacheSettings
	mutex    sync.Mutex
	passed   map[[sha256.Size]byte]struct{}
	order    [][sha256.Size]byte
}

func NewSignedCheckCache(settings *SignedCheckCacheSettings) (*SignedCheckCache, error) {
	if settings == nil || settings.MaxEntryCount <= 0 {
		return nil, errors.New("signed check cache: max entry count must be positive")
	}
	return &SignedCheckCache{settings: settings, passed: map[[sha256.Size]byte]struct{}{}}, nil
}

// VerifySigned of signedBytes, the Signed as received, through the cache.
func (cache *SignedCheckCache) VerifySigned(
	signedBytes []byte,
	purpose string,
	expectedType SignedType,
	keyAlg SignedKeyAlg,
	publicKey []byte,
) (*Signed, error) {
	signed := &Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSignedMissing, err)
	}
	checkKey := signedCheckKey(signedBytes, purpose, expectedType, keyAlg, publicKey)
	cache.mutex.Lock()
	_, ok := cache.passed[checkKey]
	cache.mutex.Unlock()
	if ok {
		return signed, nil
	}
	if err := VerifySigned(signed, purpose, expectedType, keyAlg, publicKey); err != nil {
		return nil, err
	}
	cache.mutex.Lock()
	defer cache.mutex.Unlock()
	if _, ok := cache.passed[checkKey]; !ok {
		for len(cache.order) >= cache.settings.MaxEntryCount {
			delete(cache.passed, cache.order[0])
			cache.order = cache.order[1:]
		}
		cache.passed[checkKey] = struct{}{}
		cache.order = append(cache.order, checkKey)
	}
	return signed, nil
}

// How many passes are kept.
func (cache *SignedCheckCache) Len() int {
	cache.mutex.Lock()
	defer cache.mutex.Unlock()
	return len(cache.passed)
}

// SHA-256 of the check's inputs, each length-prefixed so no two inputs encode alike.
func signedCheckKey(signedBytes []byte, purpose string, expectedType SignedType, keyAlg SignedKeyAlg, publicKey []byte) [sha256.Size]byte {
	signedSha256 := sha256.Sum256(signedBytes)
	hash := sha256.New()
	for _, part := range [][]byte{signedSha256[:], []byte(purpose), publicKey} {
		hash.Write(binary.BigEndian.AppendUint32(nil, uint32(len(part))))
		hash.Write(part)
	}
	hash.Write(binary.BigEndian.AppendUint32(nil, uint32(expectedType)))
	hash.Write(binary.BigEndian.AppendUint32(nil, uint32(keyAlg)))
	return [sha256.Size]byte(hash.Sum(nil))
}
