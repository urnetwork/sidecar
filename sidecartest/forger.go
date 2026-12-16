// FS-150's forger F (§22.8; owner decision 821; D-TRUST-14; SIGNATURES-821.md §3). F holds every Ed25519, P-256 and
// ClientKey private half the test network made, never an ML-DSA-65, RSA or P-384 one, and serves what api, gkm, sockets
// and a relay serve, so every true statement passing them is F's to keep (Observe). With those F makes what §22.8's
// row lists: its own statements, each signed with the half it holds and the other half dropped, zeroed, truncated or
// taken from another body, type or key (Forge), and every true statement it served with that half changed the same
// ways (Mutate). The mirror forger holds every ML-DSA-65 half and no Ed25519 one, and changes the Ed25519 half. A
// double signature passes only when both halves are true over the bytes a verifier expects, under the key its record
// binds (bridge.Verify), so every verifier must refuse each of them, and change nothing.
//
// F also signs with a presence key alone (SignWithPresence), which decides nothing but a KeyRegister's own proof
// (D-MCP-43; owner decision 821's answer 2), and with a key that stays Ed25519, a ClientKey's or a ticket key's
// (SignEd25519), which no double signature's record takes.
//
// Exported so SAFE-3, the integration developer's end-to-end run, drives against real processes the same forger that
// FS-150's schedules drive against T2's (sidecartest/fault/fs_signatures.go). It signs half by half with
// crypto/ed25519 and crypto/mldsa itself, which nothing in the product may: making one half without the other is what
// a forger is, and bridge has no function for it by design. sig-old-out's inventory of where a 256-bit curve may still
// appear names this file for that reason. Every key it holds is a test network's fixture.
//
// What F does not make yet, each waiting on the track that builds its format: a session proof over another session,
// epoch, pair or direction, and F between two sidecars (sig-session-proof), and a ticket whose signature is true and
// whose MAC is not (sig-tickets).
//
// Safe for concurrent use.

package sidecartest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"fmt"
	"slices"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Which halves a forger holds.
type ForgerHolds int

const (
	// Every Ed25519, P-256 and ClientKey private half, and no ML-DSA-65 one: §22.8's F.
	ForgerHoldsClassical ForgerHolds = iota + 1
	// Every ML-DSA-65 half and no Ed25519 one: the row's mirror. It holds no classical key at all.
	ForgerHoldsMlDsa
)

func (self ForgerHolds) String() string {
	switch self {
	case ForgerHoldsClassical:
		return "classical"
	case ForgerHoldsMlDsa:
		return "ml-dsa"
	default:
		return fmt.Sprintf("holds(%d)", int(self))
	}
}

// What a forger does to the half it does not hold.
type ForgeMutation int

const (
	// The signature is the held half alone.
	ForgeHalfDropped ForgeMutation = iota + 1
	// The other half's bytes are all zero, at its full length.
	ForgeHalfZeroed
	// The other half is cut short at its end (ForgerSettings.TruncatedByteCount).
	ForgeHalfTruncated
	// The other half is a true one by the same key over another body, under the same purpose and type: one F served.
	ForgeHalfFromAnotherBody
	// The other half is a true one by the same key over the same body under another purpose or type: one F served.
	ForgeHalfFromAnotherType
	// The other half is a true one over the same signed bytes by another key: F's own, whole, as an insider's device
	// key is.
	ForgeHalfFromAnotherKey
)

// Every mutation, in order, for a schedule that tries each.
var ForgeMutations = []ForgeMutation{
	ForgeHalfDropped,
	ForgeHalfZeroed,
	ForgeHalfTruncated,
	ForgeHalfFromAnotherBody,
	ForgeHalfFromAnotherType,
	ForgeHalfFromAnotherKey,
}

func (self ForgeMutation) String() string {
	switch self {
	case ForgeHalfDropped:
		return "dropped"
	case ForgeHalfZeroed:
		return "zeroed"
	case ForgeHalfTruncated:
		return "truncated"
	case ForgeHalfFromAnotherBody:
		return "from another body"
	case ForgeHalfFromAnotherType:
		return "from another type"
	case ForgeHalfFromAnotherKey:
		return "from another key"
	default:
		return fmt.Sprintf("mutation(%d)", int(self))
	}
}

// The ML-DSA-65 half's context (bridge's signingMlDsaContext, §6.9): a cryptographic constant both halves are made
// under, so F's true ML-DSA half is one a verifier would take beside a true Ed25519 half. TestForgerHeldHalfIsTrue
// holds it to bridge's.
const forgerMlDsaContext = "urnetwork-sidecar-v1/double"

var (
	// A key the forger holds no half of, or a seed or key of another form.
	ErrForgerKey = errors.New("forger holds no half of this key")
	// The forger served no true statement to take the other half from.
	ErrForgerUnobserved = errors.New("forger observed no true statement to take the half from")
	// A statement Observe was given that is no true double signature.
	ErrForgerNotTrue = errors.New("forger observes only true statements")
	// A signature of another length than a double signature's, given to Mutate.
	ErrForgerSignature = errors.New("forger mutates only a double signature")
)

// A forger's limits, a settings object (QD-702).
type ForgerSettings struct {
	// The bytes a truncated half lacks at its end. Positive, and below the Ed25519 half's 64.
	TruncatedByteCount int
	// The most true statements Observe keeps; past it the oldest goes. Positive.
	MaxObservedCount int
	// The label of F's own whole double key (bridge.TestSigningKey), the other key a half is taken from.
	OwnKeyLabel string
}

// FS-150's values: one byte short, 4,096 statements kept, F's own key from its label.
func DefaultForgerSettings() *ForgerSettings {
	return &ForgerSettings{
		TruncatedByteCount: 1,
		MaxObservedCount:   4096,
		OwnKeyLabel:        "fs150 forger's own key",
	}
}

// One true statement F served: its key's hash, what it was signed as, and its double signature.
type forgerObserved struct {
	keyHash    [bridge.SigningKeyHashSize]byte
	purpose    string
	signedType bridge.SignedType
	body       []byte
	signature  []byte
}

// The forger. See the file header.
type Forger struct {
	holds    ForgerHolds
	settings *ForgerSettings
	own      *bridge.SigningSeamKey

	stateLock sync.Mutex
	// the halves held, by the double key's hash: Ed25519 for a classical forger, ML-DSA-65 for the mirror
	ed25519Halves map[[bridge.SigningKeyHashSize]byte]ed25519.PrivateKey
	mlDsaHalves   map[[bridge.SigningKeyHashSize]byte]*mldsa.PrivateKey
	// keys that stay Ed25519 (ClientKeys, ticket keys), by public key
	plainKeys map[string]ed25519.PrivateKey
	// presence keys, by key_id
	presenceKeys map[string]*FixturePresenceKey
	// the true statements served, oldest first
	observed []*forgerObserved
}

// A forger holding nothing yet, which holds what Hold... gives it.
func NewForger(holds ForgerHolds, settings *ForgerSettings) (*Forger, error) {
	if holds != ForgerHoldsClassical && holds != ForgerHoldsMlDsa {
		return nil, fmt.Errorf("forger holding %s: no such holding", holds)
	}
	if settings == nil {
		settings = DefaultForgerSettings()
	}
	if settings.TruncatedByteCount <= 0 || ed25519.SignatureSize <= settings.TruncatedByteCount {
		return nil, fmt.Errorf("forger settings: truncated byte count %d is not within 1 to %d", settings.TruncatedByteCount, ed25519.SignatureSize-1)
	}
	if settings.MaxObservedCount <= 0 {
		return nil, fmt.Errorf("forger settings: max observed count %d is not positive", settings.MaxObservedCount)
	}
	if settings.OwnKeyLabel == "" {
		return nil, errors.New("forger settings: no own key label")
	}
	return &Forger{
		holds:         holds,
		settings:      settings,
		own:           bridge.TestSigningKey(settings.OwnKeyLabel),
		ed25519Halves: map[[bridge.SigningKeyHashSize]byte]ed25519.PrivateKey{},
		mlDsaHalves:   map[[bridge.SigningKeyHashSize]byte]*mldsa.PrivateKey{},
		plainKeys:     map[string]ed25519.PrivateKey{},
		presenceKeys:  map[string]*FixturePresenceKey{},
	}, nil
}

// Which halves the forger holds.
func (self *Forger) Holds() ForgerHolds {
	return self.holds
}

// The public key of F's own whole double key, the other key ForgeHalfFromAnotherKey takes a half from.
func (self *Forger) OwnPublicKey() []byte {
	return self.own.PublicKey()
}

// Takes the half of seed's double key this forger holds and keeps nothing else: the seed and the other half's seed
// are read once, to check the halves against the public key, and cleared. Returns the double public key.
func (self *Forger) HoldSeed(seed []byte) ([]byte, error) {
	forms, err := bridge.SigningKeySecretForms(seed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrForgerKey, err)
	}
	defer func() {
		for _, form := range forms {
			clear(form)
		}
	}()
	// the order SigningKeySecretForms states: the seed, the Ed25519 half's seed and 64-byte key, the ML-DSA half's seed
	if len(forms) != 4 || len(forms[2]) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: a seed's secret forms are not the four bridge states", ErrForgerKey)
	}
	ed25519Key := ed25519.PrivateKey(bytes.Clone(forms[2]))
	mlDsaKey, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), forms[3])
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrForgerKey, err)
	}
	publicKey := slices.Concat([]byte(ed25519Key.Public().(ed25519.PublicKey)), mlDsaKey.PublicKey().Bytes())
	if len(publicKey) != bridge.SigningPublicKeySize {
		return nil, fmt.Errorf("%w: a double public key of %d bytes", ErrForgerKey, len(publicKey))
	}
	keyHash := bridge.SigningKeyHash(publicKey)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch self.holds {
	case ForgerHoldsClassical:
		self.ed25519Halves[keyHash] = ed25519Key
	case ForgerHoldsMlDsa:
		clear(ed25519Key)
		self.mlDsaHalves[keyHash] = mlDsaKey
	}
	return publicKey, nil
}

// HoldSeed for a fixture's identity, recovery, Delegation or share key held as an ed25519.PrivateKey, whose seed is the
// double key's (SigningKeyOf).
func (self *Forger) HoldFixtureKey(key ed25519.PrivateKey) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: a fixture key of %d bytes", ErrForgerKey, len(key))
	}
	return self.HoldSeed(key.Seed())
}

// Takes a key that stays Ed25519, a ClientKey's or a ticket key's. A classical forger's alone: the mirror holds no
// classical key.
func (self *Forger) HoldEd25519(key ed25519.PrivateKey) error {
	if self.holds != ForgerHoldsClassical {
		return fmt.Errorf("%w: the %s forger holds no Ed25519 key", ErrForgerKey, self.holds)
	}
	if len(key) != ed25519.PrivateKeySize {
		return fmt.Errorf("%w: an Ed25519 key of %d bytes", ErrForgerKey, len(key))
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.plainKeys[string(key.Public().(ed25519.PublicKey))] = bytes.Clone(key)
	return nil
}

// Takes a presence key, a passkey's or a chip's P-256 key. A classical forger's alone.
func (self *Forger) HoldPresenceKey(key *FixturePresenceKey) error {
	if self.holds != ForgerHoldsClassical {
		return fmt.Errorf("%w: the %s forger holds no P-256 key", ErrForgerKey, self.holds)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.presenceKeys[string(key.KeyId)] = key
	return nil
}

// Keeps a true statement F served as api, gkm, sockets or a relay: its double signature over SignedBytes(purpose,
// signedType, body) under publicKey. One that does not verify is refused, ErrForgerNotTrue, since a half taken from it
// would be no true half.
func (self *Forger) Observe(publicKey []byte, purpose string, signedType bridge.SignedType, body []byte, signature []byte) error {
	if err := bridge.Verify(publicKey, purpose, signedType, body, signature); err != nil {
		return fmt.Errorf("%w: %w", ErrForgerNotTrue, err)
	}
	observed := &forgerObserved{
		keyHash:    bridge.SigningKeyHash(publicKey),
		purpose:    purpose,
		signedType: signedType,
		body:       bytes.Clone(body),
		signature:  bytes.Clone(signature),
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.observed = append(self.observed, observed)
	if excess := len(self.observed) - self.settings.MaxObservedCount; 0 < excess {
		self.observed = slices.Delete(self.observed, 0, excess)
	}
	return nil
}

// Observe for a Signed whose key is publicKey and whose type is its own.
func (self *Forger) ObserveSigned(signed *bridge.Signed, purpose string, publicKey []byte) error {
	return self.Observe(publicKey, purpose, bridge.SignedType(signed.GetType()), signed.GetBody(), signed.GetSignature())
}

// F's own statement as the holder of publicKey: SignedBytes(purpose, signedType, body), the half F holds true and the
// other changed by mutation. ErrForgerKey when F holds no half of publicKey, ErrForgerUnobserved when mutation takes a
// half from a statement F has not served.
func (self *Forger) Forge(publicKey []byte, purpose string, signedType bridge.SignedType, body []byte, mutation ForgeMutation) ([]byte, error) {
	if len(publicKey) != bridge.SigningPublicKeySize {
		return nil, fmt.Errorf("%w: a double public key of %d bytes", ErrForgerKey, len(publicKey))
	}
	keyHash := bridge.SigningKeyHash(publicKey)
	message := bridge.SignedBytes(purpose, signedType, body)
	held, err := self.signHeld(keyHash, message)
	if err != nil {
		return nil, err
	}
	other, err := self.otherHalf(keyHash, purpose, signedType, body, nil, mutation)
	if err != nil {
		return nil, err
	}
	return self.assemble(held, other), nil
}

// A true statement F served with the half F does not hold changed by mutation; the half it holds stays as the signer
// made it, so this needs no key of F's. ErrForgerSignature for a signature that is no double signature,
// ErrForgerUnobserved as Forge.
func (self *Forger) Mutate(publicKey []byte, purpose string, signedType bridge.SignedType, body []byte, signature []byte, mutation ForgeMutation) ([]byte, error) {
	if len(signature) != bridge.SigningSignatureSize {
		return nil, fmt.Errorf("%w: %d bytes", ErrForgerSignature, len(signature))
	}
	keyHash := bridge.SigningKeyHash(publicKey)
	held, trueOther := self.split(signature)
	other, err := self.otherHalf(keyHash, purpose, signedType, body, trueOther, mutation)
	if err != nil {
		return nil, err
	}
	return self.assemble(bytes.Clone(held), other), nil
}

// A copy of signed whose signature is Forge's over its own type and body under publicKey.
func (self *Forger) ForgeSigned(signed *bridge.Signed, purpose string, publicKey []byte, mutation ForgeMutation) (*bridge.Signed, error) {
	signature, err := self.Forge(publicKey, purpose, bridge.SignedType(signed.GetType()), signed.GetBody(), mutation)
	if err != nil {
		return nil, err
	}
	return forgerWithSignature(signed, signature), nil
}

// A copy of signed, a true statement under publicKey, whose signature is Mutate's.
func (self *Forger) MutateSigned(signed *bridge.Signed, purpose string, publicKey []byte, mutation ForgeMutation) (*bridge.Signed, error) {
	signature, err := self.Mutate(publicKey, purpose, bridge.SignedType(signed.GetType()), signed.GetBody(), signed.GetSignature(), mutation)
	if err != nil {
		return nil, err
	}
	return forgerWithSignature(signed, signature), nil
}

// body as signedType under purpose, signed by the presence key keyId names alone, as FixturePresenceKey.Sign signs:
// what decides nothing (D-MCP-43).
func (self *Forger) SignWithPresence(keyId []byte, purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
	self.stateLock.Lock()
	key, found := self.presenceKeys[string(keyId)]
	self.stateLock.Unlock()
	if !found {
		return nil, fmt.Errorf("%w: no presence key %x", ErrForgerKey, keyId)
	}
	return key.Sign(purpose, signedType, body), nil
}

// message signed by the Ed25519 key publicKey names, one that stays Ed25519 (HoldEd25519).
func (self *Forger) SignEd25519(publicKey []byte, message []byte) ([]byte, error) {
	self.stateLock.Lock()
	key, found := self.plainKeys[string(publicKey)]
	self.stateLock.Unlock()
	if !found {
		return nil, fmt.Errorf("%w: no Ed25519 key %x", ErrForgerKey, publicKey)
	}
	return ed25519.Sign(key, message), nil
}

// The half F holds of keyHash's key, signed over message.
func (self *Forger) signHeld(keyHash [bridge.SigningKeyHashSize]byte, message []byte) ([]byte, error) {
	self.stateLock.Lock()
	ed25519Key := self.ed25519Halves[keyHash]
	mlDsaKey := self.mlDsaHalves[keyHash]
	self.stateLock.Unlock()
	switch {
	case self.holds == ForgerHoldsClassical && ed25519Key != nil:
		return ed25519.Sign(ed25519Key, message), nil
	case self.holds == ForgerHoldsMlDsa && mlDsaKey != nil:
		return mlDsaKey.SignDeterministic(message, &mldsa.Options{Context: forgerMlDsaContext})
	default:
		return nil, fmt.Errorf("%w: key %x", ErrForgerKey, keyHash[:8])
	}
}

// The half F does not hold, as mutation makes it: nil when dropped. trueHalf is the true statement's own half, for
// Mutate's truncation, or nil for F's own statement, whose truncated half is F's own key's.
func (self *Forger) otherHalf(
	keyHash [bridge.SigningKeyHashSize]byte,
	purpose string,
	signedType bridge.SignedType,
	body []byte,
	trueHalf []byte,
	mutation ForgeMutation,
) ([]byte, error) {
	otherSize := bridge.SigningSignatureSize - ed25519.SignatureSize
	if self.holds == ForgerHoldsMlDsa {
		otherSize = ed25519.SignatureSize
	}
	switch mutation {
	case ForgeHalfDropped:
		return nil, nil
	case ForgeHalfZeroed:
		return make([]byte, otherSize), nil
	case ForgeHalfTruncated:
		if trueHalf == nil {
			ownHalf, err := self.ownHalf(purpose, signedType, body)
			if err != nil {
				return nil, err
			}
			trueHalf = ownHalf
		}
		return bytes.Clone(trueHalf[:len(trueHalf)-self.settings.TruncatedByteCount]), nil
	case ForgeHalfFromAnotherBody, ForgeHalfFromAnotherType:
		observed := self.findObserved(keyHash, purpose, signedType, body, mutation)
		if observed == nil {
			return nil, fmt.Errorf("%w: %s of key %x as %s", ErrForgerUnobserved, mutation, keyHash[:8], signedType)
		}
		_, half := self.split(observed.signature)
		return bytes.Clone(half), nil
	case ForgeHalfFromAnotherKey:
		return self.ownHalf(purpose, signedType, body)
	default:
		return nil, fmt.Errorf("forger: no mutation %s", mutation)
	}
}

// The half F does not hold of another key's, F's own, true signature over the same signed bytes.
func (self *Forger) ownHalf(purpose string, signedType bridge.SignedType, body []byte) ([]byte, error) {
	signature := self.own.Sign(purpose, signedType, body)
	if len(signature) != bridge.SigningSignatureSize {
		return nil, fmt.Errorf("%w: F's own key signs no %s as %q", ErrForgerKey, signedType, purpose)
	}
	_, half := self.split(signature)
	return half, nil
}

// The newest true statement by keyHash's key that mutation takes a half from: over another body as the same purpose
// and type, or over the same body as another purpose or type.
func (self *Forger) findObserved(
	keyHash [bridge.SigningKeyHashSize]byte,
	purpose string,
	signedType bridge.SignedType,
	body []byte,
	mutation ForgeMutation,
) *forgerObserved {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for i := len(self.observed) - 1; 0 <= i; i -= 1 {
		observed := self.observed[i]
		if observed.keyHash != keyHash {
			continue
		}
		sameStatement := observed.purpose == purpose && observed.signedType == signedType
		sameBody := bytes.Equal(observed.body, body)
		switch {
		case mutation == ForgeHalfFromAnotherBody && sameStatement && !sameBody:
			return observed
		case mutation == ForgeHalfFromAnotherType && !sameStatement && sameBody:
			return observed
		}
	}
	return nil
}

// A double signature's halves as this forger sees them: the one it holds, then the other.
func (self *Forger) split(signature []byte) (held []byte, other []byte) {
	if self.holds == ForgerHoldsMlDsa {
		return signature[ed25519.SignatureSize:], signature[:ed25519.SignatureSize]
	}
	return signature[:ed25519.SignatureSize], signature[ed25519.SignatureSize:]
}

// The held and other halves in a double signature's order, Ed25519 first.
func (self *Forger) assemble(held []byte, other []byte) []byte {
	if self.holds == ForgerHoldsMlDsa {
		return slices.Concat(other, held)
	}
	return slices.Concat(held, other)
}

// A copy of signed with signature in place of its own.
func forgerWithSignature(signed *bridge.Signed, signature []byte) *bridge.Signed {
	forged := &bridge.Signed{
		Body:      bytes.Clone(signed.GetBody()),
		SignerId:  bytes.Clone(signed.GetSignerId()),
		KeyId:     bytes.Clone(signed.GetKeyId()),
		Signature: signature,
		Type:      signed.GetType(),
		PublicKey: bytes.Clone(signed.GetPublicKey()),
	}
	if signed.GetWebauthn() != nil {
		forged.Webauthn = proto.CloneOf(signed.GetWebauthn())
	}
	return forged
}
