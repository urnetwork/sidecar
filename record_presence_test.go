// §22.7's presence row at the root (FS-124; D-MCP-19, D-MCP-43): VerifyPresenceSigned, VerifyPresenceCountersignature
// and VerifyPresenceRegistration from a key's row, each refusal spoiling one input of something that verifies, so a test
// cannot pass on an unrelated failure. Both §16.6 profiles run every rule they share, and a presence key's signature
// alone decides nothing.
//
// The root verifies against the release's origin table, which these tests cannot replace, so every assertion here
// reports https://ur.io, QD-073's origin for iOS, macOS, Windows and every CTAP client; the keys are fixed synthetic
// values no network registers, so their assertions verify under no real row. testdata/presence/vectors.json holds the
// fixed inputs and the exact bytes they give, embedded, since a Worker has no file system. A format change regenerates
// it:
//
//	go test -run TestPresenceVectors . -args -update-presence-vectors
//
// which is a format change, and is read as one in review.

package sidecar

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

//go:embed testdata/presence/vectors.json
var presenceVectorsJson []byte

// webauthn-rs256's, a file of their own, so what the two P-256 profiles' vectors hold did not move when it came.
//
//go:embed testdata/presence/vectors_rs256.json
var presenceRs256VectorsJson []byte

var updatePresenceVectors = flag.Bool("update-presence-vectors", false, "rewrite testdata/presence's vectors")

// QD-073's origin for every host but Android, the one the release table holds.
const testPresenceOrigin = "https://ur.io"

// ur.io's key origin (owner decision 1437).
var testPresenceKeyOrigin = "https://sidecar." + strings.TrimPrefix(testPresenceOrigin, "https://")

// What sidecartest.FixturePresenceKey derives a key's scalar and key_id from, so the two derivations agree on a seed and
// its test can hold them to these vectors.
const (
	testPresenceScalarDomain = "urnetwork-sidecar-test/presence-key"
	testPresenceKeyIdDomain  = "urnetwork-sidecar-test/presence-key-id"
	testPresenceRsaDomain    = "urnetwork-sidecar-test/presence-rsa-key"
)

// A presence key of one profile, from a seed.
type testPresenceKey struct {
	seed  string
	alg   bridge.KeyAlg
	keyId []byte
	// What signs: privateKey, or a webauthn-rs256 key's RSA one, which leaves privateKey nil.
	signer     crypto.Signer
	privateKey *ecdsa.PrivateKey
	publicKey  []byte
}

// The RSA keys made so far, by seed, since finding two primes takes a while.
var testPresenceRsaKeys sync.Map

// The RSA-2048 key of seed, for the vectors to stay the same bytes: each of its two primes, "p" and "q", is the first
// at or after 1,024 bits of SHA-256(domain || seed || "/" || name || "/" || block), blocks "0" to "3", with their two
// top bits and the last one set.
func newTestPresenceRsaKey(t testing.TB, seed string) *rsa.PrivateKey {
	if key, ok := testPresenceRsaKeys.Load(seed); ok {
		return key.(*rsa.PrivateKey)
	}
	const exponent = 65537
	one, two := big.NewInt(1), big.NewInt(2)
	primes, totient, modulus := []*big.Int{}, big.NewInt(1), big.NewInt(1)
	for _, name := range []string{"p", "q"} {
		candidate := []byte{}
		for block := range 4 {
			hash := sha256.Sum256(fmt.Appendf(nil, "%s%s/%s/%d", testPresenceRsaDomain, seed, name, block))
			candidate = append(candidate, hash[:]...)
		}
		candidate[0] |= 0xc0
		candidate[len(candidate)-1] |= 0x01
		prime := new(big.Int).SetBytes(candidate)
		for !prime.ProbablyPrime(20) {
			prime.Add(prime, two)
		}
		primes = append(primes, prime)
		totient.Mul(totient, new(big.Int).Sub(prime, one))
		modulus.Mul(modulus, prime)
	}
	key := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: modulus, E: exponent},
		D:         new(big.Int).ModInverse(big.NewInt(exponent), totient),
		Primes:    primes,
	}
	key.Precompute()
	if err := key.Validate(); err != nil {
		t.Fatal(err)
	}
	testPresenceRsaKeys.Store(seed, key)
	return key
}

// The key of seed for alg: its scalar is SHA-256(domain || seed), its key_id the first 16 bytes of SHA-256(domain ||
// seed), its public key a SEC 1 uncompressed point (QD-445). A webauthn-rs256 key is newTestPresenceRsaKey's, its
// public key the modulus.
func newTestPresenceKey(t testing.TB, seed string, alg bridge.KeyAlg) *testPresenceKey {
	keyIdHash := sha256.Sum256([]byte(testPresenceKeyIdDomain + seed))
	if alg == bridge.KeyAlg_KEY_ALG_WEBAUTHN_RS256 {
		rsaKey := newTestPresenceRsaKey(t, seed)
		return &testPresenceKey{seed: seed, alg: alg, keyId: keyIdHash[:16], signer: rsaKey, publicKey: rsaKey.N.Bytes()}
	}
	scalar := sha256.Sum256([]byte(testPresenceScalarDomain + seed))
	privateKey, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar[:])
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := privateKey.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return &testPresenceKey{
		seed:       seed,
		alg:        alg,
		keyId:      keyIdHash[:16],
		signer:     privateKey,
		privateKey: privateKey,
		publicKey:  publicKey,
	}
}

// Whether the key signs WebAuthn's evidence, whose challenge is checked before the signature.
func (self *testPresenceKey) webAuthn() bool {
	return self.alg != bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256
}

// The row a member device's state holds for the key once its KeyRegister applies.
func (self *testPresenceKey) row() *bridge.KeyRow {
	return &bridge.KeyRow{
		KeyId:     bytes.Clone(self.keyId),
		MemberId:  bytes.Repeat([]byte{0x4d}, 16),
		Alg:       self.alg,
		PublicKey: bytes.Clone(self.publicKey),
		Purpose:   bridge.KeyPurpose_KEY_PURPOSE_PRESENCE,
		Signer:    bytes.Repeat([]byte{0x5d}, 16),
		At:        7,
	}
}

// A DER signature over digest, a nil rand making it RFC 6979 deterministic, or an RSA key's RSASSA-PKCS1-v1_5 one,
// which always is, so vectors are fixed.
func (self *testPresenceKey) signDigest(t testing.TB, digest []byte) []byte {
	signature, err := self.signer.Sign(nil, digest, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return signature
}

// What a WebAuthn authenticator reports, each input one a test may spoil.
type testPresenceAssertion struct {
	rpId       string
	flags      byte
	signCount  uint32
	clientType string
	origin     string
	// the page above the document that asked, "" for none
	topOrigin string
	// The message whose SHA-256 is the challenge, when it is not the one signed.
	challengeMessage []byte
}

// What every check passes: rp id ur.io, UP and UV, webauthn.get and the release origin.
func testGoodPresenceAssertion() *testPresenceAssertion {
	return &testPresenceAssertion{
		rpId:       "ur.io",
		flags:      0x01 | 0x04,
		signCount:  7,
		clientType: "webauthn.get",
		origin:     testPresenceOrigin,
	}
}

// The same in ur.io's key origin, in its frame on ur.io's page, as a browser's own passkey is asked for.
func testKeyOriginAssertion() *testPresenceAssertion {
	assertion := testGoodPresenceAssertion()
	assertion.origin, assertion.topOrigin = testPresenceKeyOrigin, testPresenceOrigin
	return assertion
}

// The evidence and signature the key's assertion makes over message.
func (self *testPresenceKey) assert(t testing.TB, assertion *testPresenceAssertion, message []byte) (*bridge.WebAuthnEvidence, []byte) {
	rpIdHash := sha256.Sum256([]byte(assertion.rpId))
	authenticatorData := append(rpIdHash[:], assertion.flags)
	authenticatorData = binary.BigEndian.AppendUint32(authenticatorData, assertion.signCount)
	challengeMessage := message
	if assertion.challengeMessage != nil {
		challengeMessage = assertion.challengeMessage
	}
	challenge := sha256.Sum256(challengeMessage)
	clientDataJson := fmt.Appendf(
		nil,
		`{"type":%q,"challenge":%q,"origin":%q,"crossOrigin":%t`,
		assertion.clientType,
		base64.RawURLEncoding.EncodeToString(challenge[:]),
		assertion.origin,
		assertion.topOrigin != "",
	)
	if assertion.topOrigin != "" {
		clientDataJson = fmt.Appendf(clientDataJson, `,"topOrigin":%q`, assertion.topOrigin)
	}
	clientDataJson = append(clientDataJson, '}')
	clientDataHash := sha256.Sum256(clientDataJson)
	digest := sha256.Sum256(append(bytes.Clone(authenticatorData), clientDataHash[:]...))
	evidence := &bridge.WebAuthnEvidence{AuthenticatorData: authenticatorData, ClientDataJson: clientDataJson}
	return evidence, self.signDigest(t, digest[:])
}

// The key's own Signed of a statement (§16.6's per use): for a WebAuthn key an assertion over the signed bytes, for
// ecdsa-p256-sha256 a DER signature over their SHA-256. assertion is ignored for ecdsa-p256-sha256.
func (self *testPresenceKey) sign(
	t testing.TB,
	assertion *testPresenceAssertion,
	purpose string,
	signedType bridge.SignedType,
	body []byte,
) *bridge.Signed {
	signedBytes := bridge.SignedBytes(purpose, signedType, body)
	signed := &bridge.Signed{Body: bytes.Clone(body), KeyId: bytes.Clone(self.keyId), Type: uint32(signedType)}
	if self.webAuthn() {
		signed.Webauthn, signed.Signature = self.assert(t, assertion, signedBytes)
	} else {
		digest := sha256.Sum256(signedBytes)
		signed.Signature = self.signDigest(t, digest[:])
	}
	return signed
}

// One statement of an act, as its signer built it.
type testPresenceActStatement struct {
	purpose string
	signed  *bridge.Signed
}

// Puts the key's countersignature over the act of statements, in act order, on each (§7.9's act), as signer_id
// signerId: the act's root over each statement's signed bytes, one check over the countersigned bytes, and each
// statement's index and path.
func (self *testPresenceKey) countersign(t testing.TB, assertion *testPresenceAssertion, signerId []byte, statements []*testPresenceActStatement) {
	statementDigests := make([][sha256.Size]byte, len(statements))
	for i, statement := range statements {
		statement.signed.SignerId = bytes.Clone(signerId)
		statementDigests[i] = bridge.SignedBytesSha256(
			statement.purpose,
			bridge.SignedType(statement.signed.GetType()),
			statement.signed.GetBody(),
		)
	}
	root, err := bridge.PresenceActRoot(statementDigests)
	if err != nil {
		t.Fatal(err)
	}
	countersignedBytes := bridge.PresenceActBytes(signerId, uint32(len(statements)), root)
	var assertionEvidence *bridge.WebAuthnEvidence
	var signature []byte
	if self.webAuthn() {
		assertionEvidence, signature = self.assert(t, assertion, countersignedBytes)
	} else {
		digest := sha256.Sum256(countersignedBytes)
		signature = self.signDigest(t, digest[:])
	}
	for i, statement := range statements {
		path, err := bridge.PresenceActPath(statementDigests, uint32(i))
		if err != nil {
			t.Fatal(err)
		}
		statement.signed.Webauthn = &bridge.WebAuthnEvidence{
			AuthenticatorData: assertionEvidence.GetAuthenticatorData(),
			ClientDataJson:    assertionEvidence.GetClientDataJson(),
			KeyId:             bytes.Clone(self.keyId),
			Signature:         signature,
			ActSize:           uint32(len(statements)),
			ActIndex:          uint32(i),
			ActPath:           path,
		}
	}
}

// A KeyRegister body that registers the key, with its own proof (QD-086): the deterministic encoding of fields 1 to 8,
// then field 9's signature and, for a WebAuthn key, field 10's evidence, over the key-proof signed bytes of the
// fields before them.
func (self *testPresenceKey) registerBody(t testing.TB, assertion *testPresenceAssertion, notAfter int64) []byte {
	register := &protocol.KeyRegister{
		Header: &bridge.StatementHeader{
			NetworkId:  bytes.Repeat([]byte{0x4e}, 16),
			At:         &bridge.AuthPin{Version: 6, Chain: bytes.Repeat([]byte{0xc6}, 32)},
			Nonce:      bytes.Repeat([]byte{0x6e}, 16),
			NotAfterMs: 1767225600000,
		},
		MemberId:  bytes.Repeat([]byte{0x4d}, 16),
		KeyId:     bytes.Clone(self.keyId),
		Alg:       self.alg,
		PublicKey: bytes.Clone(self.publicKey),
		Purpose:   bridge.KeyPurpose_KEY_PURPOSE_PRESENCE,
		NotAfter:  notAfter,
	}
	prefix, err := proto.MarshalOptions{Deterministic: true}.Marshal(register)
	if err != nil {
		t.Fatal(err)
	}
	proof := self.sign(t, assertion, PresenceKeyProofPurpose, bridge.SignedType_SIGNED_KEY_REGISTER, prefix)
	body := protowire.AppendTag(bytes.Clone(prefix), 9, protowire.BytesType)
	body = protowire.AppendBytes(body, proof.GetSignature())
	if proof.GetWebauthn() != nil {
		evidence, err := proto.MarshalOptions{Deterministic: true}.Marshal(proof.GetWebauthn())
		if err != nil {
			t.Fatal(err)
		}
		body = protowire.AppendTag(body, 10, protowire.BytesType)
		body = protowire.AppendBytes(body, evidence)
	}
	return body
}

// The KeyRegister statement around body, as its registering device's identity key would carry it; the identity
// signature is not this file's to check, so it is a placeholder.
func testPresenceRegisterSigned(body []byte) *bridge.Signed {
	return &bridge.Signed{
		Body:      body,
		SignerId:  bytes.Repeat([]byte{0x5d}, 16),
		Signature: []byte("an identity signature this file does not check"),
		Type:      uint32(bridge.SignedType_SIGNED_KEY_REGISTER),
	}
}

// body parsed as ParseConfigStatement parses a KeyRegister.
func testPresenceParseRegister(t testing.TB, body []byte) *protocol.KeyRegister {
	message, err := ParseConfigStatement(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_KEY_REGISTER, body)
	if err != nil {
		t.Fatal(err)
	}
	return message.(*protocol.KeyRegister)
}

// Every profile's key, fixed.
func testPresenceKeys(t testing.TB) []*testPresenceKey {
	return append(testPresenceP256Keys(t), newTestPresenceKey(t, "webauthn-rs256 key a", bridge.KeyAlg_KEY_ALG_WEBAUTHN_RS256))
}

// The two P-256 profiles' keys, fixed.
func testPresenceP256Keys(t testing.TB) []*testPresenceKey {
	return []*testPresenceKey{
		newTestPresenceKey(t, "webauthn-es256 key a", bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256),
		newTestPresenceKey(t, "ecdsa-p256-sha256 key a", bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256),
	}
}

// A decision's body, as a presence decision carries one.
var testPresenceDecisionBody = []byte("a synthetic approval decision")

// The action a decision over testPresenceDecisionBody does not approve.
var testPresenceOtherDecisionBody = []byte("a synthetic approval decision for another action")

// The deciding device whose identity key signs a presence decision: its sidecar id, and the seeds of its double key and
// of another device's.
var (
	testPresenceDeviceId        = bytes.Repeat([]byte{0x5d}, 16)
	testPresenceDeviceSeed      = bytes.Repeat([]byte{0x5e}, bridge.SigningSeedByteCount)
	testPresenceOtherDeviceSeed = bytes.Repeat([]byte{0x5f}, bridge.SigningSeedByteCount)
)

// The deciding device's double key, deterministic.
func testPresenceDeviceKey() *bridge.SigningSeamKey {
	return testSigningKeyFromSeed(testPresenceDeviceSeed)
}

// A presence decision over body as §16.6's presence channel has one signed (D-MCP-43): the deciding device's double
// signature, with the key's countersignature over the act of that one statement beside it, its signer_id the device's.
func (self *testPresenceKey) decide(t testing.TB, assertion *testPresenceAssertion, body []byte) *bridge.Signed {
	signed := &bridge.Signed{
		Body:      bytes.Clone(body),
		Signature: testPresenceDeviceKey().Sign(ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, body),
		Type:      uint32(bridge.SignedType_SIGNED_APPROVAL_DECISION),
	}
	self.countersign(t, assertion, testPresenceDeviceId, []*testPresenceActStatement{{purpose: ApprovalPurpose, signed: signed}})
	return signed
}

// VerifyPresenceSigned on a decision, under the deciding device's key.
func testVerifyPresenceDecision(signed *bridge.Signed, row *bridge.KeyRow) error {
	return VerifyPresenceSigned(
		signed,
		ApprovalPurpose,
		bridge.SignedType_SIGNED_APPROVAL_DECISION,
		testPresenceDeviceKey().PublicKey(),
		row,
	)
}

// Each profile's presence decision, the device's double signature with the key's countersignature over the decision's
// act of one beside it, passes from the device's key and the key's row. No signCount is compared: an assertion
// reporting none passes, and so does the same count twice.
func TestVerifyPresenceSignedPasses(t *testing.T) {
	for _, key := range testPresenceKeys(t) {
		signed := key.decide(t, testGoodPresenceAssertion(), testPresenceDecisionBody)
		evidence := signed.GetWebauthn()
		if evidence.GetActSize() != 1 || evidence.GetActIndex() != 0 || len(evidence.GetActPath()) != 0 {
			t.Errorf("%s: an act of %d at %d, %d hashes", key.alg, evidence.GetActSize(), evidence.GetActIndex(), len(evidence.GetActPath()))
		}
		for range 2 {
			if err := testVerifyPresenceDecision(signed, key.row()); err != nil {
				t.Errorf("%s: %v", key.alg, err)
			}
		}
		noCounter := testGoodPresenceAssertion()
		noCounter.signCount = 0
		if err := testVerifyPresenceDecision(key.decide(t, noCounter, testPresenceDecisionBody), key.row()); err != nil {
			t.Errorf("%s with no counter: %v", key.alg, err)
		}
	}
}

// A row the countersign check and a presence decision's check refuse before reading the statement: none, another
// purpose, revoked, or an algorithm no presence profile has, an SSH key's among them.
func TestPresenceKeyAlgRefusesRows(t *testing.T) {
	key := newTestPresenceKey(t, "webauthn-es256 key a", bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
	signed := key.decide(t, testGoodPresenceAssertion(), testPresenceDecisionBody)
	sshsig := key.row()
	sshsig.Purpose = bridge.KeyPurpose_KEY_PURPOSE_SSHSIG
	noPurpose := key.row()
	noPurpose.Purpose = bridge.KeyPurpose_KEY_PURPOSE_UNSPECIFIED
	revoked := key.row()
	revoked.RevokedAt = 9
	rows := []*bridge.KeyRow{nil, sshsig, noPurpose, revoked}
	for _, alg := range []bridge.KeyAlg{
		bridge.KeyAlg_KEY_ALG_SSH_ED25519,
		bridge.KeyAlg_KEY_ALG_SSH_RSA,
		bridge.KeyAlg_KEY_ALG_SSH_MLDSA44_ED25519,
		bridge.KeyAlg_KEY_ALG_UNSPECIFIED,
		bridge.KeyAlg(99),
	} {
		row := key.row()
		row.Alg = alg
		rows = append(rows, row)
	}
	for _, row := range rows {
		if err := testVerifyPresenceDecision(signed, row); !errors.Is(err, ErrPresenceKey) {
			t.Errorf("a decision under %v: %v", row, err)
		}
		if err := VerifyPresenceCountersignature(signed, ApprovalPurpose, row); !errors.Is(err, ErrPresenceKey) {
			t.Errorf("countersignature under %v: %v", row, err)
		}
	}
}

// D-MCP-43, a passkey never approves alone: each profile's own signature over a decision's bytes, valid as a signature
// over them, decides nothing. VerifyPresenceSigned refuses it before any key is read, whatever device key it is given,
// and bridge.VerifySigned under the key's own algorithm and public key refuses it too, as a decision, as a cancel and
// under any purpose but a KeyRegister proof's.
func TestVerifyPresenceSignedRefusesAPresenceSignatureAlone(t *testing.T) {
	for _, key := range testPresenceKeys(t) {
		keyAlg, err := PresenceKeyAlg(key.row())
		if err != nil {
			t.Fatal(err)
		}
		alone := key.sign(t, testGoodPresenceAssertion(), ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, testPresenceDecisionBody)
		if err := testVerifyPresenceDecision(alone, key.row()); !errors.Is(err, bridge.ErrSignedKey) {
			t.Errorf("%s alone: %v", key.alg, err)
		}
		// with the device's id beside it, still no identity signature
		claimed := proto.Clone(alone).(*bridge.Signed)
		claimed.SignerId = bytes.Clone(testPresenceDeviceId)
		if err := testVerifyPresenceDecision(claimed, key.row()); !errors.Is(err, bridge.ErrSignedKey) {
			t.Errorf("%s alone, naming the device: %v", key.alg, err)
		}
		err = bridge.VerifySigned(alone, ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, keyAlg, key.publicKey)
		if !errors.Is(err, bridge.ErrSignedKey) {
			t.Errorf("%s as its own signer: %v", key.alg, err)
		}
		cancel := key.sign(t, testGoodPresenceAssertion(), ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_CANCEL, testPresenceDecisionBody)
		err = bridge.VerifySigned(cancel, ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_CANCEL, keyAlg, key.publicKey)
		if !errors.Is(err, bridge.ErrSignedKey) {
			t.Errorf("%s cancelling alone: %v", key.alg, err)
		}
		register := key.sign(t, testGoodPresenceAssertion(), bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_KEY_REGISTER, testPresenceDecisionBody)
		err = bridge.VerifySigned(register, bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_KEY_REGISTER, keyAlg, key.publicKey)
		if !errors.Is(err, bridge.ErrSignedKey) {
			t.Errorf("%s registering under authority: %v", key.alg, err)
		}
		// and its proof, the one statement it signs alone, verifies
		proof := key.sign(t, testGoodPresenceAssertion(), PresenceKeyProofPurpose, bridge.SignedType_SIGNED_KEY_REGISTER, testPresenceDecisionBody)
		err = bridge.VerifySigned(proof, PresenceKeyProofPurpose, bridge.SignedType_SIGNED_KEY_REGISTER, keyAlg, key.publicKey)
		if err != nil {
			t.Errorf("%s over its proof: %v", key.alg, err)
		}
	}
}

// The identity signature comes first, and the countersignature does not stand in for it: a countersignature that
// verifies beside no identity signature, a spoiled one or another device's is refused as a signature, and an identity
// signature beside no countersignature, a countersignature by another key, over another decision's act or of another
// signer's is refused, each by the check that sees it.
func TestVerifyPresenceSignedNeedsBothSignatures(t *testing.T) {
	otherDevice := testSigningKeyFromSeed(testPresenceOtherDeviceSeed)
	for _, key := range testPresenceKeys(t) {
		other := newTestPresenceKey(t, "another key", key.alg)
		// countersigned bytes other than the key's: a WebAuthn key's challenge, checked first, misses them, and an
		// ecdsa-p256-sha256 signature fails over them
		wantOtherBytes := bridge.ErrSignedSignature
		if key.webAuthn() {
			wantOtherBytes = bridge.ErrSignedEvidence
		}
		cases := []struct {
			name  string
			spoil func(signed *bridge.Signed)
			want  error
		}{
			{
				name:  "no identity signature",
				spoil: func(signed *bridge.Signed) { signed.Signature = nil },
				want:  bridge.ErrSignedSignature,
			},
			{
				name: "a spoiled identity signature",
				spoil: func(signed *bridge.Signed) {
					signed.Signature[len(signed.Signature)-1] ^= 0x01
				},
				want: bridge.ErrSignedSignature,
			},
			{
				name: "another device's identity signature",
				spoil: func(signed *bridge.Signed) {
					signed.Signature = otherDevice.Sign(ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, signed.GetBody())
				},
				want: bridge.ErrSignedSignature,
			},
			{
				name: "the countersignature where the identity signature belongs",
				spoil: func(signed *bridge.Signed) {
					signed.Signature = bytes.Clone(signed.GetWebauthn().GetSignature())
				},
				want: bridge.ErrSignedSignature,
			},
			{
				name:  "no countersignature",
				spoil: func(signed *bridge.Signed) { signed.Webauthn = nil },
				want:  bridge.ErrSignedEvidence,
			},
			{
				name: "another key's countersignature",
				spoil: func(signed *bridge.Signed) {
					countersigned := other.decide(t, testGoodPresenceAssertion(), testPresenceDecisionBody)
					signed.Webauthn = countersigned.GetWebauthn()
					signed.Webauthn.KeyId = bytes.Clone(key.keyId)
				},
				want: bridge.ErrSignedSignature,
			},
			{
				name: "a countersignature over another decision's act",
				spoil: func(signed *bridge.Signed) {
					signed.Webauthn = key.decide(t, testGoodPresenceAssertion(), testPresenceOtherDecisionBody).GetWebauthn()
				},
				want: wantOtherBytes,
			},
			{
				name: "a countersignature of another signer's act",
				spoil: func(signed *bridge.Signed) {
					signed.SignerId = []byte("another-synthetic-signer")
				},
				want: wantOtherBytes,
			},
		}
		for _, c := range cases {
			signed := key.decide(t, testGoodPresenceAssertion(), testPresenceDecisionBody)
			c.spoil(signed)
			if err := testVerifyPresenceDecision(signed, key.row()); !errors.Is(err, c.want) {
				t.Errorf("%s, %s: %v, want %v", key.alg, c.name, err, c.want)
			}
		}
		// the device's identity signature with a countersignature beside it decides nothing under another device's key
		signed := key.decide(t, testGoodPresenceAssertion(), testPresenceDecisionBody)
		err := VerifyPresenceSigned(signed, ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, otherDevice.PublicKey(), key.row())
		if !errors.Is(err, bridge.ErrSignedSignature) {
			t.Errorf("%s under another device's key: %v", key.alg, err)
		}
		// nor read as a cancel, or under another purpose
		err = VerifyPresenceSigned(signed, ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_CANCEL, testPresenceDeviceKey().PublicKey(), key.row())
		if !errors.Is(err, bridge.ErrSignedTypeMismatch) {
			t.Errorf("%s as a cancel: %v", key.alg, err)
		}
		err = VerifyPresenceSigned(signed, RecordEntryPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, testPresenceDeviceKey().PublicKey(), key.row())
		if !errors.Is(err, bridge.ErrSignedSignature) {
			t.Errorf("%s under another purpose: %v", key.alg, err)
		}
		if err := VerifyPresenceSigned(nil, ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, testPresenceDeviceKey().PublicKey(), key.row()); !errors.Is(err, bridge.ErrSignedMissing) {
			t.Errorf("%s no statement: %v", key.alg, err)
		}
	}
}

// Each WebAuthn input the countersign profile fixes, spoiled alone in a decision's countersignature: UP or UV
// clear, another rp id, a create assertion's type, and an origin off the release table, Android's among them until its
// hash lands (QD-073).
func TestVerifyPresenceSignedRefusesSpoiledAssertions(t *testing.T) {
	androidHash := sha256.Sum256([]byte("synthetic release signing certificate"))
	cases := []struct {
		name  string
		spoil func(assertion *testPresenceAssertion)
	}{
		{name: "UP clear", spoil: func(assertion *testPresenceAssertion) { assertion.flags = 0x04 }},
		{name: "UV clear", spoil: func(assertion *testPresenceAssertion) { assertion.flags = 0x01 }},
		{name: "UP and UV clear", spoil: func(assertion *testPresenceAssertion) { assertion.flags = 0x00 }},
		{name: "another rp", spoil: func(assertion *testPresenceAssertion) { assertion.rpId = "presence.example" }},
		{name: "a subdomain's rp", spoil: func(assertion *testPresenceAssertion) { assertion.rpId = "app.ur.io" }},
		{name: "a create", spoil: func(assertion *testPresenceAssertion) { assertion.clientType = "webauthn.create" }},
		{name: "a fixture origin", spoil: func(assertion *testPresenceAssertion) { assertion.origin = "https://presence.example" }},
		{name: "a subdomain origin", spoil: func(assertion *testPresenceAssertion) { assertion.origin = "https://app.ur.io" }},
		{name: "a port", spoil: func(assertion *testPresenceAssertion) { assertion.origin = "https://ur.io:8443" }},
		{name: "plain http", spoil: func(assertion *testPresenceAssertion) { assertion.origin = "http://ur.io" }},
		{
			name: "an android origin",
			spoil: func(assertion *testPresenceAssertion) {
				assertion.origin = "android:apk-key-hash:" + base64.RawURLEncoding.EncodeToString(androidHash[:])
			},
		},
	}
	for _, key := range testPresenceKeys(t) {
		if !key.webAuthn() {
			continue
		}
		for _, c := range cases {
			assertion := testGoodPresenceAssertion()
			c.spoil(assertion)
			err := testVerifyPresenceDecision(key.decide(t, assertion, testPresenceDecisionBody), key.row())
			if !errors.Is(err, bridge.ErrSignedEvidence) {
				t.Errorf("%s, %s: %v", key.alg, c.name, err)
			}
		}
	}
}

// The row fixes a key's kind and the message never does: a decision's countersignature decides under no row that has
// another profile's algorithm, whether the row holds the key that signed or a key of that profile under its key_id.
func TestVerifyPresenceSignedNeverTakesAKeyAsAnotherKind(t *testing.T) {
	keys := testPresenceKeys(t)
	for _, key := range keys {
		signed := key.decide(t, testGoodPresenceAssertion(), testPresenceDecisionBody)
		for _, other := range keys {
			if other.alg == key.alg {
				continue
			}
			asOther := key.row()
			asOther.Alg = other.alg
			if err := testVerifyPresenceDecision(signed, asOther); err == nil {
				t.Errorf("a %s key's decision under its own key as %s", key.alg, other.alg)
			}
			exchanged := other.row()
			exchanged.KeyId = bytes.Clone(key.keyId)
			if err := testVerifyPresenceDecision(signed, exchanged); err == nil {
				t.Errorf("a %s key's decision under a %s key with its key_id", key.alg, other.alg)
			}
			// nor does a registration's proof hold for another kind
			body := key.registerBody(t, testGoodPresenceAssertion(), 1798761600000)
			register := testPresenceParseRegister(t, body)
			register.Alg = other.alg
			if err := VerifyPresenceRegistration(register, testPresenceRegisterSigned(body)); !errors.Is(err, ErrPresenceRegistration) {
				t.Errorf("a %s key's registration read as %s: %v", key.alg, other.alg, err)
			}
		}
	}
}

// A decision's countersignature under a row of the other profile: an ES256 assertion presented to a key the row says
// is ecdsa-p256-sha256 is refused as evidence beside that algorithm, and an ecdsa-p256-sha256 countersignature to a
// webauthn-es256 row carries no assertion.
func TestVerifyPresenceSignedRefusesTheOtherProfile(t *testing.T) {
	webAuthnKey := newTestPresenceKey(t, "webauthn-es256 key a", bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
	asEcdsa := webAuthnKey.row()
	asEcdsa.Alg = bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256
	err := testVerifyPresenceDecision(webAuthnKey.decide(t, testGoodPresenceAssertion(), testPresenceDecisionBody), asEcdsa)
	if !errors.Is(err, bridge.ErrSignedEvidence) {
		t.Errorf("webauthn as ecdsa: %v", err)
	}
	ecdsaKey := newTestPresenceKey(t, "ecdsa-p256-sha256 key a", bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	asWebAuthn := ecdsaKey.row()
	asWebAuthn.Alg = bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256
	err = testVerifyPresenceDecision(ecdsaKey.decide(t, testGoodPresenceAssertion(), testPresenceDecisionBody), asWebAuthn)
	if !errors.Is(err, bridge.ErrSignedEvidence) {
		t.Errorf("ecdsa as webauthn: %v", err)
	}
}

// Five statements of several purposes and types, as §7.9's act gives them.
func testPresenceActStatements() []*testPresenceActStatement {
	kinds := []struct {
		purpose    string
		signedType bridge.SignedType
	}{
		{purpose: bridge.SignedPurposeAuthority, signedType: bridge.SignedType_SIGNED_SIDECAR_REVOKE},
		{purpose: bridge.SignedPurposeAcl, signedType: bridge.SignedType_SIGNED_SUSPEND},
		{purpose: bridge.SignedPurposeAuthority, signedType: bridge.SignedType_SIGNED_KEY_REVOKE},
		{purpose: bridge.SignedPurposeAuthority, signedType: bridge.SignedType_SIGNED_RECOVERY_VETO},
		{purpose: bridge.SignedPurposeAcl, signedType: bridge.SignedType_SIGNED_OWNER_CONFIRM},
	}
	statements := make([]*testPresenceActStatement, len(kinds))
	for i, kind := range kinds {
		statements[i] = &testPresenceActStatement{
			purpose: kind.purpose,
			signed: &bridge.Signed{
				Body:      fmt.Appendf(nil, "synthetic covered statement %d", i),
				Signature: []byte("an identity signature this file does not check"),
				Type:      uint32(kind.signedType),
			},
		}
	}
	return statements
}

// A five-statement act passes each statement alone, in any order, from the key's row, for every profile; a
// countersignature's signCount, low or zero, is never compared.
func TestVerifyPresenceCountersignatureFiveStatementAct(t *testing.T) {
	for _, key := range testPresenceKeys(t) {
		for _, signCount := range []uint32{7, 0} {
			assertion := testGoodPresenceAssertion()
			assertion.signCount = signCount
			statements := testPresenceActStatements()
			key.countersign(t, assertion, []byte("synthetic-signer"), statements)
			for _, i := range []int{3, 0, 4, 2, 1} {
				statement := statements[i]
				if err := VerifyPresenceCountersignature(statement.signed, statement.purpose, key.row()); err != nil {
					t.Errorf("%s, signCount %d, statement %d: %v", key.alg, signCount, i, err)
				}
			}
		}
	}
}

// The countersign check refuses a forged, altered or foreign assertion, and what only an act has: a path that misses
// its leaf, another act's root, another signer's act and a size over 65,535. No signCount is compared (D-MCP-19).
func TestVerifyPresenceCountersignatureRefuses(t *testing.T) {
	for _, key := range testPresenceKeys(t) {
		other := newTestPresenceKey(t, "another key", key.alg)
		fresh := func(assertion *testPresenceAssertion) []*testPresenceActStatement {
			statements := testPresenceActStatements()
			key.countersign(t, assertion, []byte("synthetic-signer"), statements)
			return statements
		}
		// countersigned bytes other than the key's: a WebAuthn key's challenge, checked first, misses them, and an
		// ecdsa-p256-sha256 signature fails over them
		wantOtherBytes := bridge.ErrSignedSignature
		if key.webAuthn() {
			wantOtherBytes = bridge.ErrSignedEvidence
		}
		cases := []struct {
			name  string
			spoil func() (*testPresenceActStatement, *bridge.KeyRow)
			want  error
		}{
			{
				name: "another key's row",
				spoil: func() (*testPresenceActStatement, *bridge.KeyRow) {
					row := other.row()
					row.KeyId = bytes.Clone(key.keyId)
					return fresh(testGoodPresenceAssertion())[1], row
				},
				want: bridge.ErrSignedSignature,
			},
			{
				name: "evidence naming another key",
				spoil: func() (*testPresenceActStatement, *bridge.KeyRow) {
					statement := fresh(testGoodPresenceAssertion())[1]
					statement.signed.Webauthn.KeyId = bytes.Clone(other.keyId)
					return statement, key.row()
				},
				want: bridge.ErrSignedEvidence,
			},
			{
				name: "a path that misses its leaf",
				spoil: func() (*testPresenceActStatement, *bridge.KeyRow) {
					statements := fresh(testGoodPresenceAssertion())
					statements[1].signed.Webauthn.ActPath = statements[2].signed.GetWebauthn().GetActPath()
					return statements[1], key.row()
				},
				want: wantOtherBytes,
			},
			{
				// the statement is not in the act whose evidence it carries, so its leaf walks to no root the key
				// signed
				name: "another act's root",
				spoil: func() (*testPresenceActStatement, *bridge.KeyRow) {
					statements := fresh(testGoodPresenceAssertion())
					others := testPresenceActStatements()
					others[1].signed.Body = []byte("a statement of another act")
					key.countersign(t, testGoodPresenceAssertion(), []byte("synthetic-signer"), others)
					statements[1].signed.Webauthn = others[1].signed.GetWebauthn()
					return statements[1], key.row()
				},
				want: wantOtherBytes,
			},
			{
				name: "another signer's act",
				spoil: func() (*testPresenceActStatement, *bridge.KeyRow) {
					statement := fresh(testGoodPresenceAssertion())[1]
					statement.signed.SignerId = []byte("another-synthetic-signer")
					return statement, key.row()
				},
				want: wantOtherBytes,
			},
			{
				name: "an act over 65,535",
				spoil: func() (*testPresenceActStatement, *bridge.KeyRow) {
					statement := fresh(testGoodPresenceAssertion())[1]
					statement.signed.Webauthn.ActSize = 65536
					return statement, key.row()
				},
				want: bridge.ErrSignedAct,
			},
		}
		if key.webAuthn() {
			for _, spoiled := range []struct {
				name  string
				spoil func(assertion *testPresenceAssertion)
			}{
				{name: "UV clear", spoil: func(assertion *testPresenceAssertion) { assertion.flags = 0x01 }},
				{name: "UP clear", spoil: func(assertion *testPresenceAssertion) { assertion.flags = 0x04 }},
				{name: "another rp", spoil: func(assertion *testPresenceAssertion) { assertion.rpId = "presence.example" }},
				{name: "an unlisted origin", spoil: func(assertion *testPresenceAssertion) { assertion.origin = "https://presence.example" }},
				{
					name: "a replayed challenge",
					spoil: func(assertion *testPresenceAssertion) {
						assertion.challengeMessage = []byte("another act's countersigned bytes")
					},
				},
			} {
				cases = append(cases, struct {
					name  string
					spoil func() (*testPresenceActStatement, *bridge.KeyRow)
					want  error
				}{
					name: spoiled.name,
					spoil: func() (*testPresenceActStatement, *bridge.KeyRow) {
						assertion := testGoodPresenceAssertion()
						spoiled.spoil(assertion)
						return fresh(assertion)[1], key.row()
					},
					want: bridge.ErrSignedEvidence,
				})
			}
			cases = append(cases, struct {
				name  string
				spoil func() (*testPresenceActStatement, *bridge.KeyRow)
				want  error
			}{
				name: "a WebAuthn countersignature as ecdsa-p256-sha256",
				spoil: func() (*testPresenceActStatement, *bridge.KeyRow) {
					row := key.row()
					row.Alg = bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256
					return fresh(testGoodPresenceAssertion())[1], row
				},
				want: bridge.ErrSignedEvidence,
			})
		}
		for _, c := range cases {
			statement, row := c.spoil()
			err := VerifyPresenceCountersignature(statement.signed, statement.purpose, row)
			if !errors.Is(err, c.want) {
				t.Errorf("%s, %s: %v, want %v", key.alg, c.name, err, c.want)
			}
		}
	}
}

// Each profile's KeyRegister with its own proof passes, parsed as the log parses it.
func TestVerifyPresenceRegistrationPasses(t *testing.T) {
	for _, key := range testPresenceKeys(t) {
		body := key.registerBody(t, testGoodPresenceAssertion(), 1798761600000)
		signed := testPresenceRegisterSigned(body)
		if err := VerifyPresenceRegistration(testPresenceParseRegister(t, body), signed); err != nil {
			t.Errorf("%s: %v", key.alg, err)
		}
	}
}

// What a registration's proof refuses: each a body that differs from a passing one in one way.
func TestVerifyPresenceRegistrationRefuses(t *testing.T) {
	for _, key := range testPresenceKeys(t) {
		good := key.registerBody(t, testGoodPresenceAssertion(), 1798761600000)
		prefixSize, keySignature, keyWebAuthn, err := presenceRegistrationProof(good)
		if err != nil {
			t.Fatal(err)
		}
		prefix := good[:prefixSize]
		appendField := func(body []byte, number protowire.Number, value []byte) []byte {
			body = protowire.AppendTag(bytes.Clone(body), number, protowire.BytesType)
			return protowire.AppendBytes(body, value)
		}
		other := newTestPresenceKey(t, "another key", key.alg)
		otherBody := other.registerBody(t, testGoodPresenceAssertion(), 1798761600000)
		_, otherSignature, otherWebAuthn, err := presenceRegistrationProof(otherBody)
		if err != nil {
			t.Fatal(err)
		}

		cases := []struct {
			name string
			body []byte
		}{
			{name: "no proof", body: prefix},
			{name: "an empty key_signature", body: appendField(appendField(prefix, 9, nil), 10, keyWebAuthn)},
			{name: "field 10 first", body: appendField(appendField(prefix, 10, keyWebAuthn), 9, keySignature)},
			{name: "field 10 alone", body: appendField(prefix, 10, keyWebAuthn)},
			{name: "a field after the proof", body: appendField(good, 11, []byte("trailing"))},
			{name: "field 9 twice", body: appendField(good, 9, keySignature)},
			{name: "a header after the proof", body: appendField(good, 1, nil)},
			{name: "another key's proof", body: appendField(appendField(prefix, 9, otherSignature), 10, otherWebAuthn)},
			{
				name: "field 9 as a varint",
				body: protowire.AppendVarint(protowire.AppendTag(bytes.Clone(prefix), 9, protowire.VarintType), 1),
			},
			{name: "a truncated proof", body: good[:len(good)-1]},
		}
		if key.webAuthn() {
			cases = append(cases, struct {
				name string
				body []byte
			}{name: "no evidence", body: appendField(prefix, 9, keySignature)})
			for _, spoiled := range []struct {
				name  string
				spoil func(assertion *testPresenceAssertion)
			}{
				{name: "UV clear", spoil: func(assertion *testPresenceAssertion) { assertion.flags = 0x01 }},
				{name: "UP clear", spoil: func(assertion *testPresenceAssertion) { assertion.flags = 0x04 }},
				{name: "another rp", spoil: func(assertion *testPresenceAssertion) { assertion.rpId = "presence.example" }},
				{name: "an unlisted origin", spoil: func(assertion *testPresenceAssertion) { assertion.origin = "https://presence.example" }},
			} {
				assertion := testGoodPresenceAssertion()
				spoiled.spoil(assertion)
				cases = append(cases, struct {
					name string
					body []byte
				}{name: spoiled.name, body: key.registerBody(t, assertion, 1798761600000)})
			}
			// evidence a countersignature would carry is no registration's
			evidence := &bridge.WebAuthnEvidence{}
			if err := proto.Unmarshal(keyWebAuthn, evidence); err != nil {
				t.Fatal(err)
			}
			evidence.KeyId = bytes.Clone(key.keyId)
			countersignShaped, err := proto.Marshal(evidence)
			if err != nil {
				t.Fatal(err)
			}
			cases = append(cases, struct {
				name string
				body []byte
			}{name: "a countersignature's evidence", body: appendField(appendField(prefix, 9, keySignature), 10, countersignShaped)})
		} else {
			cases = append(cases, struct {
				name string
				body []byte
			}{name: "evidence beside ecdsa-p256-sha256", body: appendField(good, 10, []byte{})})
		}
		for _, c := range cases {
			register := &protocol.KeyRegister{}
			if err := proto.Unmarshal(c.body, register); err != nil {
				// a body proto cannot parse is refused before the proof: the prefix's register stands in
				register = testPresenceParseRegister(t, good)
			}
			err := VerifyPresenceRegistration(register, testPresenceRegisterSigned(c.body))
			if !errors.Is(err, ErrPresenceRegistration) {
				t.Errorf("%s, %s: %v", key.alg, c.name, err)
			}
		}
	}
}

// The proof covers the bytes as received: a prefix that parses alike but encodes otherwise, a key read from another
// body, another statement type or another purpose's proof fails.
func TestVerifyPresenceRegistrationCoversTheBytes(t *testing.T) {
	for _, key := range testPresenceKeys(t) {
		good := key.registerBody(t, testGoodPresenceAssertion(), 1798761600000)
		prefixSize, _, _, err := presenceRegistrationProof(good)
		if err != nil {
			t.Fatal(err)
		}
		proof := good[prefixSize:]

		// not_after again at the prefix's end: proto reads the same message, and the key signed other bytes
		register := testPresenceParseRegister(t, good)
		notAfter := protowire.AppendTag(nil, 8, protowire.VarintType)
		notAfter = protowire.AppendVarint(notAfter, uint64(register.GetNotAfter()))
		reencoded := append(append(bytes.Clone(good[:prefixSize]), notAfter...), proof...)
		if !proto.Equal(testPresenceParseRegister(t, reencoded), register) {
			t.Fatal("the re-encoded body parses as another register")
		}
		if err := VerifyPresenceRegistration(register, testPresenceRegisterSigned(reencoded)); !errors.Is(err, ErrPresenceRegistration) {
			t.Errorf("%s, re-encoded: %v", key.alg, err)
		}

		// a register that is not the statement's body
		other := newTestPresenceKey(t, "another key", key.alg)
		otherRegister := testPresenceParseRegister(t, other.registerBody(t, testGoodPresenceAssertion(), 1798761600000))
		if err := VerifyPresenceRegistration(otherRegister, testPresenceRegisterSigned(good)); !errors.Is(err, ErrPresenceRegistration) {
			t.Errorf("%s, another register: %v", key.alg, err)
		}

		// another type around the body
		wrongType := testPresenceRegisterSigned(good)
		wrongType.Type = uint32(bridge.SignedType_SIGNED_KEY_REVOKE)
		if err := VerifyPresenceRegistration(register, wrongType); !errors.Is(err, ErrPresenceRegistration) {
			t.Errorf("%s, another type: %v", key.alg, err)
		}

		// a proof the key made under the statement's own purpose rather than key-proof
		misdirected := key.sign(t, testGoodPresenceAssertion(), bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_KEY_REGISTER, good[:prefixSize])
		body := protowire.AppendTag(bytes.Clone(good[:prefixSize]), 9, protowire.BytesType)
		body = protowire.AppendBytes(body, misdirected.GetSignature())
		if misdirected.GetWebauthn() != nil {
			evidence, err := proto.Marshal(misdirected.GetWebauthn())
			if err != nil {
				t.Fatal(err)
			}
			body = protowire.AppendTag(body, 10, protowire.BytesType)
			body = protowire.AppendBytes(body, evidence)
		}
		if err := VerifyPresenceRegistration(register, testPresenceRegisterSigned(body)); !errors.Is(err, ErrPresenceRegistration) {
			t.Errorf("%s, purpose authority: %v", key.alg, err)
		}
	}
}

// A KeyRegister that is no presence key's carries no proof to check: sshsig, and algorithms no profile has.
func TestVerifyPresenceRegistrationRefusesOtherKeys(t *testing.T) {
	key := newTestPresenceKey(t, "webauthn-es256 key a", bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
	body := key.registerBody(t, testGoodPresenceAssertion(), 1798761600000)
	for _, spoil := range []func(register *protocol.KeyRegister){
		func(register *protocol.KeyRegister) { register.Purpose = bridge.KeyPurpose_KEY_PURPOSE_SSHSIG },
		func(register *protocol.KeyRegister) { register.Alg = bridge.KeyAlg_KEY_ALG_SSH_ED25519 },
		func(register *protocol.KeyRegister) { register.Alg = bridge.KeyAlg_KEY_ALG_UNSPECIFIED },
	} {
		register := testPresenceParseRegister(t, body)
		spoil(register)
		if err := VerifyPresenceRegistration(register, testPresenceRegisterSigned(body)); !errors.Is(err, ErrPresenceRegistration) {
			t.Errorf("%v: %v", register, err)
		}
	}
	if err := VerifyPresenceRegistration(nil, testPresenceRegisterSigned(body)); !errors.Is(err, ErrPresenceRegistration) {
		t.Errorf("no register: %v", err)
	}
	if err := VerifyPresenceRegistration(testPresenceParseRegister(t, body), nil); !errors.Is(err, ErrPresenceRegistration) {
		t.Errorf("no statement: %v", err)
	}
}

// One key of the vectors.
type presenceKeyVector struct {
	Name      string   `json:"name"`
	Seed      string   `json:"seed"`
	Alg       string   `json:"alg"`
	KeyId     hexBytes `json:"key_id"`
	PublicKey hexBytes `json:"public_key"`
}

// The device whose identity key signs the vectors' decisions: its sidecar id, its double key's seed and the key
// (D-PROTO-27), as signer_id and the signature name them.
type presenceDeviceVector struct {
	Name      string   `json:"name"`
	SidecarId hexBytes `json:"sidecar_id"`
	Seed      hexBytes `json:"seed"`
	PublicKey hexBytes `json:"public_key"`
}

// One presence decision (D-MCP-43): the Signed, as encoded, under the deciding device's double key and the presence
// key's row, and what it gives.
type presenceDecisionVector struct {
	Name    string   `json:"name"`
	Device  string   `json:"device"`
	Key     string   `json:"key"`
	Purpose string   `json:"purpose"`
	Type    uint32   `json:"type"`
	Signed  hexBytes `json:"signed"`
	Refusal string   `json:"refusal"`
}

// One countersignature: a statement of an act, as encoded, under the key's row.
type presenceCountersignVector struct {
	Name    string   `json:"name"`
	Key     string   `json:"key"`
	Purpose string   `json:"purpose"`
	Signed  hexBytes `json:"signed"`
	Refusal string   `json:"refusal"`
}

// One KeyRegister statement's body with its proof.
type presenceRegistrationVector struct {
	Name    string   `json:"name"`
	Key     string   `json:"key"`
	Body    hexBytes `json:"body"`
	Refusal string   `json:"refusal"`
}

// The file's shape.
type presenceVectorFile struct {
	Comment           string                        `json:"comment"`
	Keys              []*presenceKeyVector          `json:"keys"`
	Devices           []*presenceDeviceVector       `json:"devices"`
	Decisions         []*presenceDecisionVector     `json:"decisions"`
	Countersignatures []*presenceCountersignVector  `json:"countersignatures"`
	Registrations     []*presenceRegistrationVector `json:"registrations"`
}

// What a refusal names, so a vector says which error and not only that one came.
var presenceRefusals = map[string]error{
	"presence_key":          ErrPresenceKey,
	"presence_registration": ErrPresenceRegistration,
	"signed_key":            bridge.ErrSignedKey,
	"signed_evidence":       bridge.ErrSignedEvidence,
	"signed_signature":      bridge.ErrSignedSignature,
	"signed_act":            bridge.ErrSignedAct,
}

// One of the checked-in files: where it stands, what it holds, the keys it is computed from and how it says those are
// derived.
type presenceVectorSet struct {
	path       string
	encoded    []byte
	keys       []*testPresenceKey
	derivation string
}

// The files of testdata/presence.
func testPresenceVectorSets(t *testing.T) []*presenceVectorSet {
	return []*presenceVectorSet{
		{
			path:    "testdata/presence/vectors.json",
			encoded: presenceVectorsJson,
			keys:    testPresenceP256Keys(t),
			derivation: "Keys are synthetic: a key's P-256 scalar is SHA-256(\"" + testPresenceScalarDomain + "\" || seed) and its " +
				"key_id the first 16 bytes of SHA-256(\"" + testPresenceKeyIdDomain + "\" || seed), as " +
				"sidecartest.FixturePresenceKey derives them; public keys are SEC 1 uncompressed. Signatures are RFC 6979 " +
				"deterministic, and a device's double signatures deterministic in their ML-DSA half. ",
		},
		{
			path:    "testdata/presence/vectors_rs256.json",
			encoded: presenceRs256VectorsJson,
			keys:    []*testPresenceKey{newTestPresenceKey(t, "webauthn-rs256 key a", bridge.KeyAlg_KEY_ALG_WEBAUTHN_RS256)},
			derivation: "Keys are synthetic: an RSA-2048 key's primes, named p and q, are each the first at or after the 1,024 " +
				"bits of SHA-256(\"" + testPresenceRsaDomain + "\" || seed || \"/\" || name || \"/\" || block), blocks 0 to 3 in " +
				"decimal, with the two top bits and the last one set, and its key_id is the first 16 bytes of SHA-256(\"" +
				testPresenceKeyIdDomain + "\" || seed); a public key is the modulus alone, big-endian, the exponent being 65537. " +
				"Signatures are RSASSA-PKCS1-v1_5 with SHA-256, and a device's double signatures deterministic in their ML-DSA " +
				"half. ",
		},
	}
}

// A key's profile as the vectors name it.
func testPresenceProfileName(alg bridge.KeyAlg) string {
	switch alg {
	case bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256:
		return DaemonPresenceAlgEcdsaP256Sha256
	case bridge.KeyAlg_KEY_ALG_WEBAUTHN_RS256:
		return DaemonPresenceAlgWebAuthnRs256
	}
	return DaemonPresenceAlgWebAuthnEs256
}

// The vectors this leg computes from fixed inputs, for one file.
func testPresenceVectorFile(t *testing.T, set *presenceVectorSet) *presenceVectorFile {
	t.Helper()
	marshal := func(signed *bridge.Signed) hexBytes {
		encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	file := &presenceVectorFile{
		Comment: "Fixed vectors for the root's VerifyPresenceSigned, VerifyPresenceCountersignature and " +
			"VerifyPresenceRegistration (§16.6's profiles, §7.9's presence row; D-MCP-19, D-MCP-43, FS-124, QD-086). " +
			set.derivation + "Every assertion reports " +
			"origin https://ur.io, QD-073's for every host but Android, which the release table holds. A decision is the " +
			"device's double signature with a key's countersignature over the decision's act of one beside it, checked " +
			"under the device's public key and the key's row; a presence key's signature alone decides nothing, and no " +
			"signCount is compared. Bytes are lowercase hex. go test -run TestPresenceVectors -update-presence-vectors " +
			"rewrites this file, which is a format change.",
	}
	keyNames := map[*testPresenceKey]string{}
	keys := set.keys
	for _, key := range keys {
		name := testPresenceProfileName(key.alg)
		keyNames[key] = name
		file.Keys = append(file.Keys, &presenceKeyVector{
			Name:      name,
			Seed:      key.seed,
			Alg:       name,
			KeyId:     key.keyId,
			PublicKey: key.publicKey,
		})
	}

	file.Devices = append(file.Devices, &presenceDeviceVector{
		Name:      "device",
		SidecarId: testPresenceDeviceId,
		Seed:      testPresenceDeviceSeed,
		PublicKey: testPresenceDeviceKey().PublicKey(),
	})
	decision := bridge.SignedType_SIGNED_APPROVAL_DECISION
	otherDevice := testSigningKeyFromSeed(testPresenceOtherDeviceSeed)
	decide := func(vector *presenceDecisionVector) {
		vector.Device = "device"
		if vector.Purpose == "" {
			vector.Purpose = ApprovalPurpose
		}
		if vector.Type == 0 {
			vector.Type = uint32(decision)
		}
		file.Decisions = append(file.Decisions, vector)
	}
	for _, key := range keys {
		name := keyNames[key]
		// a WebAuthn key's challenge misses other countersigned bytes before its signature is read
		otherBytesRefusal := "signed_signature"
		if key.webAuthn() {
			otherBytesRefusal = "signed_evidence"
		}
		good := key.decide(t, testGoodPresenceAssertion(), testPresenceDecisionBody)
		decide(&presenceDecisionVector{Name: name + " decides", Key: name, Signed: marshal(good)})
		if key.webAuthn() {
			noCounter := testGoodPresenceAssertion()
			noCounter.signCount = 0
			decide(&presenceDecisionVector{
				Name: name + " decides with no counter", Key: name,
				Signed: marshal(key.decide(t, noCounter, testPresenceDecisionBody)),
			})
			noUv := testGoodPresenceAssertion()
			noUv.flags = 0x01
			decide(&presenceDecisionVector{
				Name: name + " UV clear", Key: name,
				Signed: marshal(key.decide(t, noUv, testPresenceDecisionBody)), Refusal: "signed_evidence",
			})
		}
		decide(&presenceDecisionVector{
			Name: name + " its signature alone", Key: name,
			Signed:  marshal(key.sign(t, testGoodPresenceAssertion(), ApprovalPurpose, decision, testPresenceDecisionBody)),
			Refusal: "signed_key",
		})
		noIdentity := proto.Clone(good).(*bridge.Signed)
		noIdentity.Signature = nil
		decide(&presenceDecisionVector{
			Name: name + " its countersignature beside no identity signature", Key: name,
			Signed: marshal(noIdentity), Refusal: "signed_signature",
		})
		otherIdentity := proto.Clone(good).(*bridge.Signed)
		otherIdentity.Signature = otherDevice.Sign(ApprovalPurpose, decision, testPresenceDecisionBody)
		decide(&presenceDecisionVector{
			Name: name + " its countersignature beside another device's signature", Key: name,
			Signed: marshal(otherIdentity), Refusal: "signed_signature",
		})
		noCountersignature := proto.Clone(good).(*bridge.Signed)
		noCountersignature.Webauthn = nil
		decide(&presenceDecisionVector{
			Name: name + " the identity signature alone", Key: name,
			Signed: marshal(noCountersignature), Refusal: "signed_evidence",
		})
		otherAct := proto.Clone(good).(*bridge.Signed)
		otherAct.Webauthn = key.decide(t, testGoodPresenceAssertion(), testPresenceOtherDecisionBody).GetWebauthn()
		decide(&presenceDecisionVector{
			Name: name + " a countersignature over another decision's act", Key: name,
			Signed: marshal(otherAct), Refusal: otherBytesRefusal,
		})
		other := newTestPresenceKey(t, "another key", key.alg)
		otherKey := proto.Clone(good).(*bridge.Signed)
		otherKey.Webauthn = other.decide(t, testGoodPresenceAssertion(), testPresenceDecisionBody).GetWebauthn()
		otherKey.Webauthn.KeyId = bytes.Clone(key.keyId)
		decide(&presenceDecisionVector{
			Name: name + " another key's countersignature", Key: name,
			Signed: marshal(otherKey), Refusal: "signed_signature",
		})
	}
	// a WebAuthn countersignature presented to a row of another kind: the key's decision, under a row that is the key's
	// but for its algorithm. An ecdsa-p256-sha256 row takes no evidence, and webauthn-es256's takes no modulus
	asAnother := func(name string, alg string, refusal string) {
		file.Decisions = append(file.Decisions, &presenceDecisionVector{
			Name:    name,
			Device:  "device",
			Key:     keyNames[keys[0]] + testPresenceVectorAs + alg,
			Purpose: ApprovalPurpose,
			Type:    uint32(decision),
			Signed:  marshal(keys[0].decide(t, testGoodPresenceAssertion(), testPresenceDecisionBody)),
			Refusal: refusal,
		})
	}
	if keys[0].alg == bridge.KeyAlg_KEY_ALG_WEBAUTHN_RS256 {
		asAnother("an rs256 countersignature as ecdsa-p256-sha256", DaemonPresenceAlgEcdsaP256Sha256, "signed_evidence")
		asAnother("an rs256 countersignature as webauthn-es256", DaemonPresenceAlgWebAuthnEs256, "signed_key")
	} else {
		asAnother("an es256 countersignature as ecdsa-p256-sha256", DaemonPresenceAlgEcdsaP256Sha256, "signed_evidence")
	}

	for _, key := range keys {
		name := keyNames[key]
		// a WebAuthn key's challenge misses other countersigned bytes before its signature is read
		otherBytesRefusal := "signed_signature"
		if key.webAuthn() {
			otherBytesRefusal = "signed_evidence"
		}
		statements := testPresenceActStatements()
		key.countersign(t, testGoodPresenceAssertion(), []byte("synthetic-signer"), statements)
		for i, statement := range statements {
			file.Countersignatures = append(file.Countersignatures, &presenceCountersignVector{
				Name:    fmt.Sprintf("%s act of five, statement %d", name, i),
				Key:     name,
				Purpose: statement.purpose,
				Signed:  marshal(statement.signed),
			})
		}
		missed := proto.Clone(statements[1].signed).(*bridge.Signed)
		missed.Webauthn.ActPath = statements[2].signed.GetWebauthn().GetActPath()
		file.Countersignatures = append(file.Countersignatures, &presenceCountersignVector{
			Name: name + " a path that misses its leaf", Key: name, Purpose: statements[1].purpose,
			Signed: marshal(missed), Refusal: otherBytesRefusal,
		})
		otherSigner := proto.Clone(statements[1].signed).(*bridge.Signed)
		otherSigner.SignerId = []byte("another-synthetic-signer")
		file.Countersignatures = append(file.Countersignatures, &presenceCountersignVector{
			Name: name + " another signer's act", Key: name, Purpose: statements[1].purpose,
			Signed: marshal(otherSigner), Refusal: otherBytesRefusal,
		})
		oversized := proto.Clone(statements[1].signed).(*bridge.Signed)
		oversized.Webauthn.ActSize = 65536
		file.Countersignatures = append(file.Countersignatures, &presenceCountersignVector{
			Name: name + " an act over 65,535", Key: name, Purpose: statements[1].purpose,
			Signed: marshal(oversized), Refusal: "signed_act",
		})
		if key.webAuthn() {
			noUv := testGoodPresenceAssertion()
			noUv.flags = 0x01
			spoiled := testPresenceActStatements()
			key.countersign(t, noUv, []byte("synthetic-signer"), spoiled)
			file.Countersignatures = append(file.Countersignatures, &presenceCountersignVector{
				Name: name + " UV clear", Key: name, Purpose: spoiled[1].purpose,
				Signed: marshal(spoiled[1].signed), Refusal: "signed_evidence",
			})
		}
	}

	for _, key := range keys {
		name := keyNames[key]
		file.Registrations = append(file.Registrations, &presenceRegistrationVector{
			Name: name + " registers", Key: name, Body: key.registerBody(t, testGoodPresenceAssertion(), 1798761600000),
		})
		other := newTestPresenceKey(t, "another key", key.alg)
		good := key.registerBody(t, testGoodPresenceAssertion(), 1798761600000)
		prefixSize, _, _, err := presenceRegistrationProof(good)
		if err != nil {
			t.Fatal(err)
		}
		otherBody := other.registerBody(t, testGoodPresenceAssertion(), 1798761600000)
		otherPrefixSize, _, _, err := presenceRegistrationProof(otherBody)
		if err != nil {
			t.Fatal(err)
		}
		file.Registrations = append(file.Registrations, &presenceRegistrationVector{
			Name: name + " another key's proof", Key: name,
			Body:    append(bytes.Clone(good[:prefixSize]), otherBody[otherPrefixSize:]...),
			Refusal: "presence_registration",
		})
		file.Registrations = append(file.Registrations, &presenceRegistrationVector{
			Name: name + " no proof", Key: name, Body: bytes.Clone(good[:prefixSize]), Refusal: "presence_registration",
		})
		if key.webAuthn() {
			noUv := testGoodPresenceAssertion()
			noUv.flags = 0x01
			file.Registrations = append(file.Registrations, &presenceRegistrationVector{
				Name: name + " UV clear", Key: name, Body: key.registerBody(t, noUv, 1798761600000),
				Refusal: "presence_registration",
			})
		}
	}
	return file
}

// What stands in a vector's key name between a key and the profile its row says instead of the key's own.
const testPresenceVectorAs = " as "

// The row a vector's key name gives.
func testPresenceVectorRow(t *testing.T, file *presenceVectorFile, name string) *bridge.KeyRow {
	t.Helper()
	keyName, asAlg, exchanged := strings.Cut(name, testPresenceVectorAs)
	for _, key := range file.Keys {
		if key.Name != keyName {
			continue
		}
		algName := key.Alg
		if exchanged {
			algName = asAlg
		}
		alg, ok := daemonPresenceKeyAlg(algName)
		if !ok {
			t.Fatalf("%q: no profile %q", name, algName)
		}
		return &bridge.KeyRow{
			KeyId:     key.KeyId,
			Alg:       alg,
			PublicKey: key.PublicKey,
			Purpose:   bridge.KeyPurpose_KEY_PURPOSE_PRESENCE,
		}
	}
	t.Fatalf("no key %q", name)
	return nil
}

// Checks err against a vector's refusal name.
func testPresenceVectorVerdict(t *testing.T, name string, refusal string, err error) {
	t.Helper()
	if refusal == "" {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		return
	}
	want, ok := presenceRefusals[refusal]
	if !ok {
		t.Fatalf("%s: no refusal named %q", name, refusal)
	}
	if !errors.Is(err, want) {
		t.Errorf("%s: %v, want %v", name, err, want)
	}
}

// The file as checked in, with what this leg computes from the same inputs beside it.
func TestPresenceVectorsAreByteEqual(t *testing.T) {
	for _, set := range testPresenceVectorSets(t) {
		encoded, err := json.MarshalIndent(testPresenceVectorFile(t, set), "", "\t")
		if err != nil {
			t.Fatal(err)
		}
		encoded = append(encoded, '\n')
		if *updatePresenceVectors {
			if err := os.WriteFile(set.path, encoded, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if !bytes.Equal(encoded, set.encoded) {
			t.Errorf("a vector moved: this leg computes other bytes than %s holds", set.path)
		}
	}
}

// Each checked-in vector gets its verdict from the bytes alone, with every refusal named.
func TestPresenceVectorsVerify(t *testing.T) {
	for _, set := range testPresenceVectorSets(t) {
		testPresenceVectorsVerify(t, set)
	}
}

// One file's vectors.
func testPresenceVectorsVerify(t *testing.T, set *presenceVectorSet) {
	t.Helper()
	file := &presenceVectorFile{}
	if err := json.Unmarshal(set.encoded, file); err != nil {
		t.Fatalf("%s: %v", set.path, err)
	}
	if len(file.Keys) != len(set.keys) || len(file.Devices) != 1 || len(file.Decisions) == 0 || len(file.Countersignatures) == 0 ||
		len(file.Registrations) == 0 {
		t.Fatalf("%s holds %d keys, %d devices, %d decisions, %d countersignatures, %d registrations", set.path,
			len(file.Keys), len(file.Devices), len(file.Decisions), len(file.Countersignatures), len(file.Registrations))
	}
	device := file.Devices[0]
	deviceKey := testSigningKeyFromSeed(device.Seed)
	if !bytes.Equal(deviceKey.PublicKey(), device.PublicKey) {
		t.Errorf("%s: the seed holds another key", device.Name)
	}
	refusalNames := map[string]bool{}
	for _, vector := range file.Decisions {
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(vector.Signed, signed); err != nil {
			t.Fatalf("%s: %v", vector.Name, err)
		}
		if vector.Device != device.Name {
			t.Fatalf("%s: no device %q", vector.Name, vector.Device)
		}
		row := testPresenceVectorRow(t, file, vector.Key)
		err := VerifyPresenceSigned(signed, vector.Purpose, bridge.SignedType(vector.Type), device.PublicKey, row)
		testPresenceVectorVerdict(t, vector.Name, vector.Refusal, err)
		refusalNames[vector.Refusal] = true
	}
	for _, vector := range file.Countersignatures {
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(vector.Signed, signed); err != nil {
			t.Fatalf("%s: %v", vector.Name, err)
		}
		err := VerifyPresenceCountersignature(signed, vector.Purpose, testPresenceVectorRow(t, file, vector.Key))
		testPresenceVectorVerdict(t, vector.Name, vector.Refusal, err)
		refusalNames[vector.Refusal] = true
	}
	for _, vector := range file.Registrations {
		register := &protocol.KeyRegister{}
		if err := proto.Unmarshal(vector.Body, register); err != nil {
			t.Fatalf("%s: %v", vector.Name, err)
		}
		err := VerifyPresenceRegistration(register, testPresenceRegisterSigned(vector.Body))
		testPresenceVectorVerdict(t, vector.Name, vector.Refusal, err)
		refusalNames[vector.Refusal] = true
	}
	for _, name := range []string{"", "signed_key", "presence_registration", "signed_evidence", "signed_signature", "signed_act"} {
		if !refusalNames[name] {
			t.Errorf("%s: no vector of verdict %q", set.path, name)
		}
	}
	// each file's keys are its profiles, a P-256 one a 65-byte point and an RSA one a modulus of 2,048 bits
	algs, wantAlgs := []string{}, []string{}
	for _, key := range set.keys {
		wantAlgs = append(wantAlgs, testPresenceProfileName(key.alg))
	}
	for _, key := range file.Keys {
		algs = append(algs, key.Alg)
		if key.Alg == DaemonPresenceAlgWebAuthnRs256 {
			if len(key.PublicKey) != 256 || key.PublicKey[0]&0x80 == 0 {
				t.Errorf("%s: a modulus of %d bytes", key.Name, len(key.PublicKey))
			}
		} else if len(key.PublicKey) != 65 || key.PublicKey[0] != 0x04 {
			t.Errorf("%s: public key of %d bytes", key.Name, len(key.PublicKey))
		}
	}
	if !slices.Equal(algs, wantAlgs) {
		t.Errorf("%s: profiles %v", set.path, algs)
	}
}
