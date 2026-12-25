// VerifySigned's and VerifyRecoverySigned's refusals, and what names a statement. Each refusal asserts why, so a test
// cannot pass on an unrelated failure, such as a type-confusion case that only ever met a bad key. Keys are fixed
// synthetic values, and the signatures are deterministic but a recovery key's ML-DSA halves, hedged as the product's
// are.

package bridge

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const (
	testPurpose      = "bridge"
	testOtherPurpose = "acl"
)

// The one place a presence key signs alone, its KeyRegister's own proof (D-MCP-43): every test of a presence key's
// signature profile signs there, since VerifySigned refuses one anywhere else.
const (
	testProofPurpose = SignedPurposeKeyProof
	testProofType    = SignedType_SIGNED_KEY_REGISTER
)

var (
	testBody = []byte("a synthetic statement body")
	// A statement's signer, a double key as every identity key is (§6.9, D-PROTO-27), from a fixed synthetic seed.
	testIdentityKey = testFixedDoubleKey("identity")
	testP256Scalar  = bytes.Repeat([]byte{0x22}, 32)
)

// Relative to this package, as go test runs it on every leg.
const testSignedOriginsPath = "../../testdata/signed/origins.json"

// Reads the fixture origins once, since the fuzz targets reach them on every input.
var testReadFixtureOrigins = sync.OnceValues(func() ([]string, error) {
	encoded, err := os.ReadFile(testSignedOriginsPath)
	if err != nil {
		return nil, err
	}
	file := struct {
		Origins []string `json:"origins"`
	}{}
	if err := json.Unmarshal(encoded, &file); err != nil {
		return nil, err
	}
	// the tests take an https origin first and an Android one second, the two forms a release table holds
	if len(file.Origins) != 2 || !strings.HasPrefix(file.Origins[0], "https://") ||
		!strings.HasPrefix(file.Origins[1], "android:apk-key-hash:") {
		return nil, fmt.Errorf("%s: want an https origin, then an android one: %q", testSignedOriginsPath, file.Origins)
	}
	return file.Origins, nil
})

// testdata/signed/origins.json's list, which every test verifies a webauthn-es256 assertion against in place of
// webAuthnOrigins (QD-073), so no test or vector carries a release's value.
func testFixtureOrigins(t testing.TB) []string {
	origins, err := testReadFixtureOrigins()
	if err != nil {
		t.Fatal(err)
	}
	return slices.Clone(origins)
}

// What a debug-signed build of the Android app reports: the Android form over another certificate than the fixture's
// release one, so only the origin tells the two builds apart.
func testDebugBuildOrigin() string {
	certificateSha256 := sha256.Sum256([]byte("synthetic debug signing certificate"))
	return "android:apk-key-hash:" + base64.RawURLEncoding.EncodeToString(certificateSha256[:])
}

// The double key of SHA-256("bridge test double key " || label), for a package-level fixture.
func testFixedDoubleKey(label string) *SigningKey {
	seed := sha256.Sum256([]byte("bridge test double key " + label))
	key, err := NewSigningKey(seed[:])
	if err != nil {
		panic(err)
	}
	return key
}

// testIdentityKey's 1,984-byte public key, as a key record would hold it.
func testIdentityPublic() []byte {
	return testIdentityKey.PublicKey()
}

// Signs as a sidecar would, with testIdentityKey's double signature over SignedBytes, its ML-DSA half deterministic so
// every run and leg signs the same bytes, and every refusal below starts from a statement that verifies. It signs
// under a purpose SigningKey.Sign refuses too, as a forger would, so only the verifier's own rule can refuse that.
func testSignIdentity(purpose string, signedType SignedType, body []byte) *Signed {
	signature, err := testIdentityKey.signMessage(SignedBytes(purpose, signedType, body), true)
	if err != nil {
		panic(err)
	}
	return &Signed{
		Body:      body,
		SignerId:  []byte("synthetic-signer"),
		KeyId:     []byte("synthetic-key"),
		Signature: signature,
		Type:      uint32(signedType),
	}
}

// What an Ed25519 key signing alone made of a statement: the single-signature form owner decision 821 withdrew, which
// no verifier takes (§2.6's Algorithms). The signature verifies as Ed25519, so only that rule can refuse it.
func testSignEd25519Alone(purpose string, signedType SignedType, body []byte) (*Signed, ed25519.PublicKey) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, ed25519.SeedSize))
	return &Signed{
		Body:      body,
		SignerId:  []byte("synthetic-signer"),
		KeyId:     []byte("synthetic-key"),
		Signature: ed25519.Sign(key, SignedBytes(purpose, signedType, body)),
		Type:      uint32(signedType),
	}, key.Public().(ed25519.PublicKey)
}

// The fixed P-256 key, with its public half as VerifySigned takes it: a SEC 1 uncompressed point.
func testP256Key(t testing.TB) (*ecdsa.PrivateKey, []byte) {
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), testP256Scalar)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return key, publicKey
}

// A P-256 key's DER signature, a nil rand making it RFC 6979 deterministic, or an RSA key's RSASSA-PKCS1-v1_5 one.
func testSignDigest(t testing.TB, key crypto.Signer, digest []byte) []byte {
	signature, err := key.Sign(nil, digest, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return signature
}

// Signs as ecdsa-p256-sha256 does: a DER signature over the signed bytes' SHA-256 (§16.6).
func testSignP256(t testing.TB, key *ecdsa.PrivateKey, purpose string, signedType SignedType, body []byte) *Signed {
	digest := sha256.Sum256(SignedBytes(purpose, signedType, body))
	return &Signed{
		Body:      body,
		Signature: testSignDigest(t, key, digest[:]),
		Type:      uint32(signedType),
	}
}

// What a platform authenticator would produce, with each input a test may spoil.
type testWebAuthnAssertion struct {
	rpId            string
	flags           byte
	clientType      string
	challenge       string
	origin          string
	clientDataJson  []byte
	authData        func(authenticatorData []byte) []byte // rewrites the data before it is signed
	signSignedBytes bool                                  // signs the message itself, not the evidence
}

// An assertion every check passes against the fixture origins, for a test to spoil one input of.
func testGoodWebAuthnAssertion(t testing.TB, purpose string, signedType SignedType, body []byte) *testWebAuthnAssertion {
	challenge := sha256.Sum256(SignedBytes(purpose, signedType, body))
	return &testWebAuthnAssertion{
		rpId:       webAuthnRpId,
		flags:      webAuthnFlagUserPresent | webAuthnFlagUserVerified,
		clientType: webAuthnClientDataTypeGet,
		challenge:  base64.RawURLEncoding.EncodeToString(challenge[:]),
		origin:     testFixtureOrigins(t)[0],
	}
}

// The evidence and signature this assertion makes over message, the signature valid over whatever was spoiled, so a
// refusal comes from the check a test aims at and not from the signature.
func (self *testWebAuthnAssertion) assert(t testing.TB, key crypto.Signer, message []byte) (*WebAuthnEvidence, []byte) {
	rpIdHash := sha256.Sum256([]byte(self.rpId))
	authenticatorData := append(rpIdHash[:], self.flags, 0x00, 0x00, 0x00, 0x07)
	if self.authData != nil {
		authenticatorData = self.authData(authenticatorData)
	}
	clientDataJson := self.clientDataJson
	if clientDataJson == nil {
		clientDataJson = fmt.Appendf(
			nil,
			`{"type":%q,"challenge":%q,"origin":%q}`,
			self.clientType,
			self.challenge,
			self.origin,
		)
	}
	clientDataHash := sha256.Sum256(clientDataJson)
	digest := sha256.New()
	digest.Write(authenticatorData)
	digest.Write(clientDataHash[:])
	signedDigest := digest.Sum(nil)
	if self.signSignedBytes {
		messageDigest := sha256.Sum256(message)
		signedDigest = messageDigest[:]
	}
	evidence := &WebAuthnEvidence{AuthenticatorData: authenticatorData, ClientDataJson: clientDataJson}
	return evidence, testSignDigest(t, key, signedDigest)
}

// The Signed this assertion makes for a statement.
func (self *testWebAuthnAssertion) sign(
	t testing.TB,
	key crypto.Signer,
	purpose string,
	signedType SignedType,
	body []byte,
) *Signed {
	evidence, signature := self.assert(t, key, SignedBytes(purpose, signedType, body))
	return &Signed{Body: body, Signature: signature, Webauthn: evidence, Type: uint32(signedType)}
}

// Every value but 0, from the enum itself, so a value an owner adds joins each pair test by being declared.
func testRegisteredTypes() []SignedType {
	signedTypes := make([]SignedType, 0, len(SignedType_name))
	for number := range SignedType_name {
		if number != 0 {
			signedTypes = append(signedTypes, SignedType(number))
		}
	}
	slices.Sort(signedTypes)
	return signedTypes
}

// A vector's bytes.
func testFromHex(t testing.TB, value string) []byte {
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

// Pins §6.9's layout byte by byte: every signer and verifier on every leg must produce exactly this.
func TestSignedBytesLayout(t *testing.T) {
	want := []byte("urnetwork-sidecar-v1/bridge\x00\x00\x00\x19\x07a synthetic statement body")
	got := SignedBytes(testPurpose, SignedType_SIGNED_BRIDGE_WITHDRAW, testBody)
	if !bytes.Equal(got, want) {
		t.Fatalf("signed bytes %x, want %x", got, want)
	}
}

// Fixed vectors, so a change to the layout or a primitive cannot pass by changing signer and verifier
// together. A presence key, of either profile, signs its KeyRegister's own proof, the one statement it signs alone; the
// same presence keys' signatures over a statement, valid as signatures, are refused (D-MCP-43), and so is an Ed25519
// key's valid signature over a statement alone, the single-signature form owner decision 821 withdrew, whether the
// verifier names the withdrawn algorithm or takes its key as a double key's record (§2.6's Algorithms). The double
// key's own fixed vectors are testdata/signed/vectors.json's.
func TestVerifySignedFixedVectors(t *testing.T) {
	origins := testFixtureOrigins(t)
	p256Public := "04d65a93977caa3d1b081852ff57a79e465f1660577304baead505dd3a48589cf3" +
		"50185e895372df6221ea3a137557e473fddb6755f05bd507c3c533fce9c91285"
	cases := []struct {
		name       string
		alg        SignedKeyAlg
		publicKey  string
		purpose    string
		signedType SignedType
		signature  string
		evidence   *WebAuthnEvidence
		want       error
	}{
		{
			name:       "ed25519 alone over a statement, as the withdrawn algorithm",
			alg:        testWithdrawnEd25519KeyAlg,
			publicKey:  "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737",
			purpose:    testPurpose,
			signedType: SignedType_SIGNED_BRIDGE_WITHDRAW,
			signature: "7be88830ddc0cb0462f0f79f11c92a5204d570662387dde958194a071905f4f5" +
				"3012e611406a373ca8561dd39419b960f3bbbbfca14153e5a22e9e65685bec0c",
			want: ErrSignedKey,
		},
		{
			name:       "ed25519 alone over a statement, its key as a double key's record",
			alg:        SignedKeyAlgDouble,
			publicKey:  "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737",
			purpose:    testPurpose,
			signedType: SignedType_SIGNED_BRIDGE_WITHDRAW,
			signature: "7be88830ddc0cb0462f0f79f11c92a5204d570662387dde958194a071905f4f5" +
				"3012e611406a373ca8561dd39419b960f3bbbbfca14153e5a22e9e65685bec0c",
			want: ErrSignedKey,
		},
		{
			name:       "ecdsa-p256-sha256 over its KeyRegister's proof",
			alg:        SignedKeyAlgEcdsaP256,
			publicKey:  p256Public,
			purpose:    testProofPurpose,
			signedType: testProofType,
			signature: "3044022074de7b56b4d781f00f9ce7baa85282a90fef1adfcef46817600f6b24a9a92cd6" +
				"022002694e3af3cad8b03a0e5f3074700944a6585fcb06300c95ab6bb9c1037dabaa",
		},
		{
			name:       "webauthn-es256 over its KeyRegister's proof",
			alg:        SignedKeyAlgWebAuthnEs256,
			publicKey:  p256Public,
			purpose:    testProofPurpose,
			signedType: testProofType,
			signature: "304402202bd6358b92b273ee241ac92c0433b83dfb0856738f0ed6fb6687adbe363b6fc6" +
				"0220045b5d67a9d9cfc3c15df1da739fbe82f5f29200cec088fd7407a5b8f29dcc80",
			evidence: &WebAuthnEvidence{
				AuthenticatorData: testFromHex(t, "b70e6f0e528a7b4e942210fb178091e069f512f53fb3ea0c8eb1702ddefcec7d0500000007"),
				// the first of testdata/signed/origins.json's
				ClientDataJson: []byte(`{"type":"webauthn.get",` +
					`"challenge":"allBKZYZrwriQ2tKxaNGaESoRGyOf-dmAmFduczZx-s",` +
					`"origin":"https://presence.example"}`),
			},
		},
		{
			name:       "ecdsa-p256-sha256 over a statement",
			alg:        SignedKeyAlgEcdsaP256,
			publicKey:  p256Public,
			purpose:    testPurpose,
			signedType: SignedType_SIGNED_BRIDGE_WITHDRAW,
			signature: "3045022066287e1ad9db490faa0f181d3023c99829363da0dade5434d9989b887470bd38" +
				"022100f2e90469fb031b3464e663c8778437b07d04f8dde95b02fc404d577d8447c182",
			want: ErrSignedKey,
		},
		{
			name:       "webauthn-es256 over a statement",
			alg:        SignedKeyAlgWebAuthnEs256,
			publicKey:  p256Public,
			purpose:    testPurpose,
			signedType: SignedType_SIGNED_BRIDGE_WITHDRAW,
			signature: "3045022100bfb5b55ea81ac12b531db8cea944c9e092c703a7036b4ce5ca463a4b4cad7ff5" +
				"022058a36f868c21fc42f9fc0b50e4286df7cecd6562926d0e66a7e97cf84da2dd0f",
			evidence: &WebAuthnEvidence{
				AuthenticatorData: testFromHex(t, "b70e6f0e528a7b4e942210fb178091e069f512f53fb3ea0c8eb1702ddefcec7d0500000007"),
				ClientDataJson: []byte(`{"type":"webauthn.get",` +
					`"challenge":"Wgf1L4DyViZmREZLUP7fKmjcUFWB9BsnogEEUW0v6fs",` +
					`"origin":"https://presence.example"}`),
			},
			want: ErrSignedKey,
		},
	}
	for _, c := range cases {
		signed := &Signed{
			Body:      testBody,
			Signature: testFromHex(t, c.signature),
			Webauthn:  c.evidence,
			Type:      uint32(c.signedType),
		}
		err := verifySigned(signed, c.purpose, c.signedType, c.alg, testFromHex(t, c.publicKey), origins)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}

// A presence key never signs alone (D-MCP-43; owner decision 821's answer 2): a signature of either profile that is
// valid over its bytes verifies at its KeyRegister's own proof alone, purpose key-proof and type SIGNED_KEY_REGISTER,
// and is refused, ErrSignedKey and before its evidence or signature is read, at every other type under that purpose, at
// that type under every other purpose, and as a decision or a cancel, a passkey's approval alone.
func TestVerifySignedTakesAPresenceKeyOnlyForItsProof(t *testing.T) {
	origins := testFixtureOrigins(t)
	p256Key, p256Public := testP256Key(t)
	rsaKey, rsaPublic := testRsaKey(t)
	sign := func(alg SignedKeyAlg, purpose string, signedType SignedType) *Signed {
		if alg == SignedKeyAlgEcdsaP256 {
			return testSignP256(t, p256Key, purpose, signedType, testBody)
		}
		key := crypto.Signer(p256Key)
		if alg == SignedKeyAlgWebAuthnRs256 {
			key = rsaKey
		}
		return testGoodWebAuthnAssertion(t, purpose, signedType, testBody).sign(t, key, purpose, signedType, testBody)
	}
	positions := []struct {
		purpose    string
		signedType SignedType
	}{
		{purpose: "approval", signedType: SignedType_SIGNED_APPROVAL_DECISION},
		{purpose: "approval", signedType: SignedType_SIGNED_APPROVAL_CANCEL},
		{purpose: SignedPurposeAuthority, signedType: SignedType_SIGNED_KEY_REGISTER},
		{purpose: SignedPurposeAuthority, signedType: SignedType_SIGNED_KEY_REVOKE},
		{purpose: SignedPurposeAcl, signedType: SignedType_SIGNED_GRANT_ACTIVATE},
		{purpose: testPurpose, signedType: SignedType_SIGNED_BRIDGE_WITHDRAW},
		{purpose: testProofPurpose, signedType: SignedType_SIGNED_KEY_REVOKE},
		{purpose: testProofPurpose, signedType: SignedType_SIGNED_SIDECAR_ADMIT},
	}
	for _, alg := range []SignedKeyAlg{SignedKeyAlgEcdsaP256, SignedKeyAlgWebAuthnEs256, SignedKeyAlgWebAuthnRs256} {
		publicKey := p256Public
		if alg == SignedKeyAlgWebAuthnRs256 {
			publicKey = rsaPublic
		}
		proof := sign(alg, testProofPurpose, testProofType)
		if err := verifySigned(proof, testProofPurpose, testProofType, alg, publicKey, origins); err != nil {
			t.Errorf("alg %d over its proof: %v", alg, err)
		}
		for _, position := range positions {
			signed := sign(alg, position.purpose, position.signedType)
			err := verifySigned(signed, position.purpose, position.signedType, alg, publicKey, origins)
			if !errors.Is(err, ErrSignedKey) {
				t.Errorf("alg %d as %s %s: %v", alg, position.purpose, position.signedType, err)
			}
		}
		// and through VerifySigned, the release's own table, which a caller reaches
		decision := sign(alg, "approval", SignedType_SIGNED_APPROVAL_DECISION)
		err := VerifySigned(decision, "approval", SignedType_SIGNED_APPROVAL_DECISION, alg, publicKey)
		if !errors.Is(err, ErrSignedKey) {
			t.Errorf("alg %d, a decision through VerifySigned: %v", alg, err)
		}
	}
}

// §22.6: every registered type pair is refused as another type.
func TestVerifySignedRefusesEveryOtherType(t *testing.T) {
	publicKey := testIdentityPublic()
	signedTypes := testRegisteredTypes()
	for _, signedType := range signedTypes {
		signed := testSignIdentity(testPurpose, signedType, testBody)
		if err := VerifySigned(signed, testPurpose, signedType, SignedKeyAlgDouble, publicKey); err != nil {
			t.Fatalf("%s as itself: %v", signedType, err)
		}
		for _, otherType := range signedTypes {
			if otherType == signedType {
				continue
			}
			err := VerifySigned(signed, testPurpose, otherType, SignedKeyAlgDouble, publicKey)
			if !errors.Is(err, ErrSignedTypeMismatch) {
				t.Errorf("%s as %s: %v", signedType, otherType, err)
			}
		}
	}
}

// The other half of the same rule: a relay rewrites Signed.type to what the verifier expects. Nothing
// but the signed bytes can catch this, because Signed.type is outside the signature's field.
func TestVerifySignedRefusesRewrittenType(t *testing.T) {
	publicKey := testIdentityPublic()
	signedTypes := testRegisteredTypes()
	for _, signedType := range signedTypes {
		signed := testSignIdentity(testPurpose, signedType, testBody)
		for _, otherType := range signedTypes {
			if otherType == signedType {
				continue
			}
			rewritten := &Signed{Body: signed.Body, Signature: signed.Signature, Type: uint32(otherType)}
			err := VerifySigned(rewritten, testPurpose, otherType, SignedKeyAlgDouble, publicKey)
			if !errors.Is(err, ErrSignedSignature) {
				t.Errorf("%s rewritten to %s: %v", signedType, otherType, err)
			}
		}
	}
}

// §6.11: a verifier refuses 0 and an unknown value. Each statement really is signed under that value, so
// only the enum can refuse it.
func TestVerifySignedRefusesUnknownTypes(t *testing.T) {
	publicKey := testIdentityPublic()
	for _, signedType := range []SignedType{0, 1, 0x1100, 0x12FF, 0x14FF, 0x7FFFFFFF, -1} {
		signed := testSignIdentity(testPurpose, signedType, testBody)
		err := VerifySigned(signed, testPurpose, signedType, SignedKeyAlgDouble, publicKey)
		if !errors.Is(err, ErrSignedTypeUnknown) {
			t.Errorf("type %d: %v", signedType, err)
		}
	}
}

// A statement carrying 0 is a statement with no type, whatever the caller expects.
func TestVerifySignedRefusesZeroTypeOnTheWire(t *testing.T) {
	signed := testSignIdentity(testPurpose, SignedType_SIGNED_BRIDGE_WITHDRAW, testBody)
	signed.Type = 0
	err := VerifySigned(
		signed,
		testPurpose,
		SignedType_SIGNED_BRIDGE_WITHDRAW,
		SignedKeyAlgDouble,
		testIdentityPublic(),
	)
	if !errors.Is(err, ErrSignedTypeMismatch) {
		t.Fatal(err)
	}
}

// A type above int32's range must not wrap onto a registered value.
func TestVerifySignedRefusesTypeAboveInt32(t *testing.T) {
	signed := testSignIdentity(testPurpose, SignedType_SIGNED_BRIDGE_WITHDRAW, testBody)
	signed.Type = uint32(SignedType_SIGNED_BRIDGE_WITHDRAW) | 0x80000000
	err := VerifySigned(
		signed,
		testPurpose,
		SignedType_SIGNED_BRIDGE_WITHDRAW,
		SignedKeyAlgDouble,
		testIdentityPublic(),
	)
	if !errors.Is(err, ErrSignedTypeMismatch) {
		t.Fatal(err)
	}
}

// Each statement is signed under the purpose it is presented with, so only this rule refuses it.
// presence-act would otherwise put VerifySigned's input in the countersigned bytes' domain, and a 0x00 in a
// purpose would let two purposes and types encode alike.
func TestVerifySignedRefusesUnusablePurposes(t *testing.T) {
	publicKey := testIdentityPublic()
	signedType := SignedType_SIGNED_SIDECAR_REVOKE
	for _, purpose := range []string{
		"",
		"presence-act",
		"\x00",
		"authority\x00",
		"authority\x00\x00\x00\x12\x06",
	} {
		signed := testSignIdentity(purpose, signedType, testBody)
		err := VerifySigned(signed, purpose, signedType, SignedKeyAlgDouble, publicKey)
		if !errors.Is(err, ErrSignedPurpose) {
			t.Errorf("purpose %q: %v", purpose, err)
		}
	}
}

// Purpose is in the signed bytes, so a statement signed for one purpose never verifies under another,
// whatever the type.
func TestVerifySignedRefusesSignatureFromAnotherPurpose(t *testing.T) {
	publicKey := testIdentityPublic()
	for _, signedType := range testRegisteredTypes() {
		signed := testSignIdentity(testPurpose, signedType, testBody)
		err := VerifySigned(signed, testOtherPurpose, signedType, SignedKeyAlgDouble, publicKey)
		if !errors.Is(err, ErrSignedSignature) {
			t.Errorf("%s: %v", signedType, err)
		}
	}
}

// A type mismatch answers before the signature runs, as §6.9 orders the two.
func TestVerifySignedChecksTypeBeforeSignature(t *testing.T) {
	signed := &Signed{
		Body:      testBody,
		Signature: []byte("not a signature"),
		Type:      uint32(SignedType_SIGNED_SUSPEND),
	}
	err := VerifySigned(
		signed,
		testOtherPurpose,
		SignedType_SIGNED_UNSUSPEND,
		SignedKeyAlgDouble,
		testIdentityPublic(),
	)
	if !errors.Is(err, ErrSignedTypeMismatch) {
		t.Fatal(err)
	}
}

// A caller that lost its statement gets a refusal and no panic.
func TestVerifySignedRefusesNilSigned(t *testing.T) {
	err := VerifySigned(
		nil,
		testPurpose,
		SignedType_SIGNED_BRIDGE_WITHDRAW,
		SignedKeyAlgDouble,
		testIdentityPublic(),
	)
	if !errors.Is(err, ErrSignedMissing) {
		t.Fatal(err)
	}
}

// Every bit of the body and of the signature is covered, on both plain algorithms: the double key over a statement,
// both halves, and ecdsa-p256-sha256 over its KeyRegister's own proof, the one place it signs alone.
func TestVerifySignedRefusesEveryBitFlip(t *testing.T) {
	origins := testFixtureOrigins(t)
	p256Key, p256Public := testP256Key(t)
	cases := []struct {
		alg        SignedKeyAlg
		publicKey  []byte
		purpose    string
		signedType SignedType
		signed     *Signed
	}{
		{
			alg: SignedKeyAlgDouble, publicKey: testIdentityPublic(), purpose: testPurpose,
			signedType: SignedType_SIGNED_BRIDGE_WITHDRAW,
			signed:     testSignIdentity(testPurpose, SignedType_SIGNED_BRIDGE_WITHDRAW, testBody),
		},
		{
			alg: SignedKeyAlgEcdsaP256, publicKey: p256Public, purpose: testProofPurpose, signedType: testProofType,
			signed: testSignP256(t, p256Key, testProofPurpose, testProofType, testBody),
		},
	}
	for _, c := range cases {
		purpose, signedType := c.purpose, c.signedType
		if err := verifySigned(c.signed, purpose, signedType, c.alg, c.publicKey, origins); err != nil {
			t.Fatalf("alg %d: %v", c.alg, err)
		}
		for _, field := range [][]byte{c.signed.Body, c.signed.Signature} {
			for i := range field {
				for bit := range 8 {
					field[i] ^= 1 << bit
					if verifySigned(c.signed, purpose, signedType, c.alg, c.publicKey, origins) == nil {
						t.Errorf("alg %d: byte %d bit %d flipped and still verified", c.alg, i, bit)
					}
					field[i] ^= 1 << bit
				}
			}
		}
	}
}

// A good signature under a key other than the record's is refused, a double signature's and a presence key's.
func TestVerifySignedRefusesAnotherKey(t *testing.T) {
	purpose := testPurpose
	signedType := SignedType_SIGNED_BRIDGE_WITHDRAW
	err := VerifySigned(
		testSignIdentity(purpose, signedType, testBody),
		purpose,
		signedType,
		SignedKeyAlgDouble,
		testFixedDoubleKey("other").PublicKey(),
	)
	if !errors.Is(err, ErrSignedSignature) {
		t.Errorf("double: %v", err)
	}

	p256Key, _ := testP256Key(t)
	otherP256, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), bytes.Repeat([]byte{0x44}, 32))
	if err != nil {
		t.Fatal(err)
	}
	otherP256Public, err := otherP256.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	// a presence key's signature, over its KeyRegister's own proof, the one place it signs alone
	err = VerifySigned(
		testSignP256(t, p256Key, testProofPurpose, testProofType, testBody),
		testProofPurpose,
		testProofType,
		SignedKeyAlgEcdsaP256,
		otherP256Public,
	)
	if !errors.Is(err, ErrSignedSignature) {
		t.Errorf("p256: %v", err)
	}
}

// A key record is input, and the double check slices its halves out of it: a malformed one must be a refusal, never a
// crash of the verifier. An Ed25519 key's 32 bytes are a key hash's size, so a record of them holds a hash, and with
// no key carried beside it that refuses too.
func TestVerifySignedRefusesMalformedDoubleKeys(t *testing.T) {
	purpose := testPurpose
	signedType := SignedType_SIGNED_BRIDGE_WITHDRAW
	signed := testSignIdentity(purpose, signedType, testBody)
	for _, size := range []int{0, 1, 31, 32, 33, 64, SigningPublicKeySize - 1, SigningPublicKeySize + 1} {
		err := VerifySigned(signed, purpose, signedType, SignedKeyAlgDouble, make([]byte, size))
		if !errors.Is(err, ErrSignedKey) {
			t.Errorf("key of %d bytes: %v", size, err)
		}
	}
	if err := VerifySigned(signed, purpose, signedType, SignedKeyAlgDouble, nil); !errors.Is(err, ErrSignedKey) {
		t.Errorf("nil key: %v", err)
	}
}

// The number the withdrawn algorithm, an Ed25519 key signing alone, had (signed.go's SignedKeyAlg).
const testWithdrawnEd25519KeyAlg SignedKeyAlg = 1

// No single-signature form of any statement is accepted, by any verifier (§2.6's Algorithms, D-TRUST-14; owner decision
// 821): an Ed25519 signature that verifies over a statement's signed bytes is refused under the withdrawn algorithm's
// number, which names no algorithm any more, and under the double key whether the record holds the Ed25519 key, a
// 32-byte record and so a hash, or the double key whose Ed25519 half signed alone. The streaming check refuses the
// withdrawn number before it reads a byte of the body, and the only Ed25519 check left, a socket ticket's evidence,
// takes no other type.
func TestVerifySignedTakesNoSingleSignatureForm(t *testing.T) {
	purpose := testPurpose
	for _, signedType := range testRegisteredTypes() {
		single, ed25519Public := testSignEd25519Alone(purpose, signedType, testBody)
		if !ed25519.Verify(ed25519Public, SignedBytes(purpose, signedType, testBody), single.GetSignature()) {
			t.Fatal("the fixture must verify as Ed25519, or this proves nothing")
		}
		if err := VerifySigned(single, purpose, signedType, testWithdrawnEd25519KeyAlg, ed25519Public); !errors.Is(err, ErrSignedKey) {
			t.Errorf("%s as the withdrawn algorithm: %v", signedType, err)
		}
		if err := VerifySigned(single, purpose, signedType, SignedKeyAlgDouble, ed25519Public); !errors.Is(err, ErrSignedKey) {
			t.Errorf("%s under its Ed25519 key as a double record: %v", signedType, err)
		}
		carried := proto.CloneOf(single)
		carried.PublicKey = ed25519Public
		keyHash := SigningKeyHash(ed25519Public)
		if err := VerifySigned(carried, purpose, signedType, SignedKeyAlgDouble, keyHash[:]); !errors.Is(err, ErrSignedKey) {
			t.Errorf("%s carrying its Ed25519 key beside that key's hash: %v", signedType, err)
		}
		if signedType == SignedType_SIGNED_SOCKET_TICKET {
			continue
		}
		if err := VerifyTicketEvidence(single, purpose, ed25519Public); !errors.Is(err, ErrSignedTypeMismatch) {
			t.Errorf("%s as a ticket's evidence: %v", signedType, err)
		}
	}

	// the double key's own Ed25519 half, signing alone
	signedType := SignedType_SIGNED_SIDECAR_REVOKE
	double := testSignIdentity(purpose, signedType, testBody)
	halfAlone := proto.CloneOf(double)
	halfAlone.Signature = halfAlone.Signature[:ed25519.SignatureSize]
	if !ed25519.Verify(testIdentityPublic()[:ed25519.PublicKeySize], SignedBytes(purpose, signedType, testBody), halfAlone.GetSignature()) {
		t.Fatal("the half must verify as Ed25519, or this proves nothing")
	}
	if err := VerifySigned(halfAlone, purpose, signedType, SignedKeyAlgDouble, testIdentityPublic()); !errors.Is(err, ErrSignedSignature) {
		t.Errorf("the double key's Ed25519 half alone: %v", err)
	}
	if err := VerifySigned(halfAlone, purpose, signedType, testWithdrawnEd25519KeyAlg, testIdentityPublic()[:ed25519.PublicKeySize]); !errors.Is(err, ErrSignedKey) {
		t.Errorf("the double key's Ed25519 half as the withdrawn algorithm: %v", err)
	}

	// the streaming identity check, which takes the double key alone
	envelope := proto.CloneOf(double)
	envelope.Body = nil
	body := io.NewSectionReader(bytes.NewReader(testBody), 0, int64(len(testBody)))
	if _, err := VerifySignedIdentityFrom(envelope, purpose, signedType, SignedKeyAlgDouble, testIdentityPublic(), body); err != nil {
		t.Fatalf("the double key, streamed: %v", err)
	}
	single, ed25519Public := testSignEd25519Alone(purpose, signedType, nil)
	_, err := VerifySignedIdentityFrom(single, purpose, signedType, testWithdrawnEd25519KeyAlg, ed25519Public, body)
	if !errors.Is(err, ErrSignedKey) {
		t.Errorf("the withdrawn algorithm, streamed: %v", err)
	}
}

// Anything but an uncompressed point on the curve is a refusal for both P-256 algorithms, before any signature runs,
// at the KeyRegister proof a presence key signs.
func TestVerifySignedRefusesMalformedP256Keys(t *testing.T) {
	origins := testFixtureOrigins(t)
	purpose := testProofPurpose
	signedType := testProofType
	p256Key, p256Public := testP256Key(t)

	compressed := elliptic.MarshalCompressed(elliptic.P256(), p256Key.X, p256Key.Y)
	offCurve := bytes.Clone(p256Public)
	offCurve[len(offCurve)-1] ^= 0x01
	wrongPrefix := bytes.Clone(p256Public)
	wrongPrefix[0] = 0x05
	publicKeys := [][]byte{nil, {}, {0x00}, compressed, offCurve, wrongPrefix, p256Public[1:], testIdentityPublic()}

	signed := testSignP256(t, p256Key, purpose, signedType, testBody)
	assertion := testGoodWebAuthnAssertion(t, purpose, signedType, testBody)
	webAuthnSigned := assertion.sign(t, p256Key, purpose, signedType, testBody)
	for i, publicKey := range publicKeys {
		err := VerifySigned(signed, purpose, signedType, SignedKeyAlgEcdsaP256, publicKey)
		if !errors.Is(err, ErrSignedKey) {
			t.Errorf("ecdsa key %d: %v", i, err)
		}
		err = verifySigned(webAuthnSigned, purpose, signedType, SignedKeyAlgWebAuthnEs256, publicKey, origins)
		if !errors.Is(err, ErrSignedKey) {
			t.Errorf("webauthn key %d: %v", i, err)
		}
	}
}

// Zero is unset, so a caller that forgot to read the key record fails closed.
func TestVerifySignedRefusesUnknownAlg(t *testing.T) {
	origins := testFixtureOrigins(t)
	purpose := testPurpose
	signedType := SignedType_SIGNED_BRIDGE_WITHDRAW
	signed := testSignIdentity(purpose, signedType, testBody)
	// none, the withdrawn single Ed25519 one, one past the last, and a negative
	for _, alg := range []SignedKeyAlg{0, testWithdrawnEd25519KeyAlg, SignedKeyAlgWebAuthnRs256 + 1, -1} {
		err := verifySigned(signed, purpose, signedType, alg, testIdentityPublic(), origins)
		if !errors.Is(err, ErrSignedKey) {
			t.Errorf("alg %d: %v", alg, err)
		}
	}
}

// §16.6 fixes DER. A raw r || s, or DER with anything after it, is not a signature here.
func TestVerifySignedRefusesNonDerEcdsaSignatures(t *testing.T) {
	purpose := testProofPurpose
	signedType := testProofType
	p256Key, p256Public := testP256Key(t)
	good := testSignP256(t, p256Key, purpose, signedType, testBody)

	raw := make([]byte, 64)
	copy(raw, good.Signature[4:36])
	trailing := append(bytes.Clone(good.Signature), 0x00)

	for i, signature := range [][]byte{nil, {}, raw, trailing, {0x30, 0x00}} {
		signed := &Signed{Body: testBody, Signature: signature, Type: uint32(signedType)}
		err := VerifySigned(signed, purpose, signedType, SignedKeyAlgEcdsaP256, p256Public)
		if !errors.Is(err, ErrSignedSignature) {
			t.Errorf("signature %d: %v", i, err)
		}
	}
}

// §6.9's rule: evidence without its key_id only for a WebAuthn signer, and with it, a
// countersignature, only beside an identity key's signature. Every case signs at a KeyRegister's own proof, the one
// position a presence key signs at alone (D-MCP-43), so each algorithm's evidence rule is in reach.
func TestVerifySignedEvidenceMustFit(t *testing.T) {
	origins := testFixtureOrigins(t)
	purpose := testProofPurpose
	signedType := testProofType
	p256Key, p256Public := testP256Key(t)
	doubleSigned := func(evidence *WebAuthnEvidence) *Signed {
		signed := testSignIdentity(purpose, signedType, testBody)
		signed.Webauthn = evidence
		return signed
	}
	p256Signed := func(evidence *WebAuthnEvidence) *Signed {
		signed := testSignP256(t, p256Key, purpose, signedType, testBody)
		signed.Webauthn = evidence
		return signed
	}
	webAuthnSigned := func(mutate func(evidence *WebAuthnEvidence)) *Signed {
		assertion := testGoodWebAuthnAssertion(t, purpose, signedType, testBody)
		signed := assertion.sign(t, p256Key, purpose, signedType, testBody)
		if mutate != nil {
			mutate(signed.Webauthn)
		}
		return signed
	}
	countersignature := &WebAuthnEvidence{KeyId: []byte("synthetic-presence-key")}

	cases := []struct {
		name      string
		signed    *Signed
		alg       SignedKeyAlg
		publicKey []byte
		want      error
	}{
		{
			name:      "double alone",
			signed:    doubleSigned(nil),
			alg:       SignedKeyAlgDouble,
			publicKey: testIdentityPublic(),
		},
		{
			name:      "double with a countersignature",
			signed:    doubleSigned(countersignature),
			alg:       SignedKeyAlgDouble,
			publicKey: testIdentityPublic(),
		},
		{
			name:      "double with empty evidence",
			signed:    doubleSigned(&WebAuthnEvidence{}),
			alg:       SignedKeyAlgDouble,
			publicKey: testIdentityPublic(),
			want:      ErrSignedEvidence,
		},
		{
			name:      "double with an assertion but no key_id",
			signed:    doubleSigned(webAuthnSigned(nil).Webauthn),
			alg:       SignedKeyAlgDouble,
			publicKey: testIdentityPublic(),
			want:      ErrSignedEvidence,
		},
		{
			name:      "ecdsa alone",
			signed:    p256Signed(nil),
			alg:       SignedKeyAlgEcdsaP256,
			publicKey: p256Public,
		},
		{
			name:      "ecdsa with a countersignature",
			signed:    p256Signed(countersignature),
			alg:       SignedKeyAlgEcdsaP256,
			publicKey: p256Public,
			want:      ErrSignedEvidence,
		},
		{
			name:      "ecdsa with empty evidence",
			signed:    p256Signed(&WebAuthnEvidence{}),
			alg:       SignedKeyAlgEcdsaP256,
			publicKey: p256Public,
			want:      ErrSignedEvidence,
		},
		{
			name:      "webauthn with its assertion",
			signed:    webAuthnSigned(nil),
			alg:       SignedKeyAlgWebAuthnEs256,
			publicKey: p256Public,
		},
		{
			name: "webauthn with no evidence",
			signed: func() *Signed {
				signed := webAuthnSigned(nil)
				signed.Webauthn = nil
				return signed
			}(),
			alg:       SignedKeyAlgWebAuthnEs256,
			publicKey: p256Public,
			want:      ErrSignedEvidence,
		},
		{
			name: "webauthn with a key_id",
			signed: webAuthnSigned(func(evidence *WebAuthnEvidence) {
				evidence.KeyId = []byte("synthetic-presence-key")
			}),
			alg:       SignedKeyAlgWebAuthnEs256,
			publicKey: p256Public,
			want:      ErrSignedEvidence,
		},
		{
			name: "webauthn with a countersignature's signature",
			signed: webAuthnSigned(func(evidence *WebAuthnEvidence) {
				evidence.Signature = []byte{0x30}
			}),
			alg:       SignedKeyAlgWebAuthnEs256,
			publicKey: p256Public,
			want:      ErrSignedEvidence,
		},
		{
			name: "webauthn with an act size",
			signed: webAuthnSigned(func(evidence *WebAuthnEvidence) {
				evidence.ActSize = 1
			}),
			alg:       SignedKeyAlgWebAuthnEs256,
			publicKey: p256Public,
			want:      ErrSignedEvidence,
		},
		{
			name: "webauthn with an act index",
			signed: webAuthnSigned(func(evidence *WebAuthnEvidence) {
				evidence.ActIndex = 1
			}),
			alg:       SignedKeyAlgWebAuthnEs256,
			publicKey: p256Public,
			want:      ErrSignedEvidence,
		},
		{
			name: "webauthn with an act path",
			signed: webAuthnSigned(func(evidence *WebAuthnEvidence) {
				evidence.ActPath = [][]byte{make([]byte, sha256.Size)}
			}),
			alg:       SignedKeyAlgWebAuthnEs256,
			publicKey: p256Public,
			want:      ErrSignedEvidence,
		},
	}
	for _, c := range cases {
		err := verifySigned(c.signed, purpose, signedType, c.alg, c.publicKey, origins)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}

// §7.9: a countersignature its presence row does not require is ignored, so a garbage one must not refuse
// the statement. The other side of that is why VerifySigned's comment tells a caller the presence row
// covers to check it apart: a nil here says nothing about the countersignature.
func TestVerifySignedLeavesCountersignatureUnchecked(t *testing.T) {
	purpose := "authority"
	signedType := SignedType_SIGNED_SIDECAR_REVOKE
	signed := testSignIdentity(purpose, signedType, testBody)
	signed.Webauthn = &WebAuthnEvidence{
		KeyId:     []byte("synthetic-presence-key"),
		Signature: []byte("not a signature"),
		ActSize:   7,
		ActIndex:  9,
		ActPath:   [][]byte{[]byte("short")},
	}
	if err := VerifySigned(signed, purpose, signedType, SignedKeyAlgDouble, testIdentityPublic()); err != nil {
		t.Fatal(err)
	}
}

// Every clause of §16.6's webauthn-es256 profile that needs no state, over a KeyRegister's own proof, the one
// statement a presence key signs alone (D-MCP-43), each spoiled before signing, so the signature itself stays valid
// and only the clause can refuse it. The origin is one of them (QD-073): it must equal a listed one exactly, and a
// refused origin names itself.
func TestVerifySignedWebAuthnProfile(t *testing.T) {
	purpose := testProofPurpose
	signedType := testProofType
	otherBytes := sha256.Sum256(SignedBytes(purpose, SignedType_SIGNED_KEY_REVOKE, testBody))
	body := sha256.Sum256(testBody)
	good := testGoodWebAuthnAssertion(t, purpose, signedType, testBody)
	origins := testFixtureOrigins(t)

	cases := []struct {
		name   string
		mutate func(assertion *testWebAuthnAssertion)
		want   error
		reason string
	}{
		{
			name: "good",
		},
		{
			name: "other flags set too",
			mutate: func(assertion *testWebAuthnAssertion) {
				assertion.flags |= 0x08 | 0x40
			},
		},
		{
			name: "another rp id",
			mutate: func(assertion *testWebAuthnAssertion) {
				assertion.rpId = "rp.example"
			},
			want: ErrSignedEvidence,
		},
		{
			name: "user present unset",
			mutate: func(assertion *testWebAuthnAssertion) {
				assertion.flags = webAuthnFlagUserVerified
			},
			want: ErrSignedEvidence,
		},
		{
			name: "user verified unset",
			mutate: func(assertion *testWebAuthnAssertion) {
				assertion.flags = webAuthnFlagUserPresent
			},
			want: ErrSignedEvidence,
		},
		{
			name: "no flags",
			mutate: func(assertion *testWebAuthnAssertion) {
				assertion.flags = 0
			},
			want: ErrSignedEvidence,
		},
		{
			name: "webauthn.create",
			mutate: func(assertion *testWebAuthnAssertion) {
				assertion.clientType = "webauthn.create"
			},
			want: ErrSignedEvidence,
		},
		{
			name: "no client type",
			mutate: func(assertion *testWebAuthnAssertion) {
				assertion.clientType = ""
			},
			want: ErrSignedEvidence,
		},
		{
			name: "client type that only begins webauthn.get",
			mutate: func(assertion *testWebAuthnAssertion) {
				assertion.clientType = "webauthn.get.other"
			},
			want: ErrSignedEvidence,
		},
		{
			name: "client type that only ends webauthn.get",
			mutate: func(assertion *testWebAuthnAssertion) {
				assertion.clientType = "other.webauthn.get"
			},
			want: ErrSignedEvidence,
		},
		{
			name: "challenge of another type's signed bytes",
			mutate: func(assertion *testWebAuthnAssertion) {
				assertion.challenge = base64.RawURLEncoding.EncodeToString(otherBytes[:])
			},
			want: ErrSignedEvidence,
		},
		{
			name: "challenge of the body alone",
			mutate: func(assertion *testWebAuthnAssertion) {
				assertion.challenge = base64.RawURLEncoding.EncodeToString(body[:])
			},
			want: ErrSignedEvidence,
		},
		{
			name: "padded challenge",
			mutate: func(assertion *testWebAuthnAssertion) {
				assertion.challenge = good.challenge + "="
			},
			want: ErrSignedEvidence,
		},
		{
			name: "no challenge",
			mutate: func(assertion *testWebAuthnAssertion) {
				assertion.challenge = ""
			},
			want: ErrSignedEvidence,
		},
		{
			name: "client data not json",
			mutate: func(assertion *testWebAuthnAssertion) {
				assertion.clientDataJson = []byte(`{"type":"webauthn.get"`)
			},
			want: ErrSignedEvidence,
		},
		{
			name: "client data empty",
			mutate: func(assertion *testWebAuthnAssertion) {
				assertion.clientDataJson = []byte{}
			},
			want: ErrSignedEvidence,
		},
		{
			name: "client data json of the wrong shape",
			mutate: func(assertion *testWebAuthnAssertion) {
				assertion.clientDataJson = []byte(`["webauthn.get"]`)
			},
			want: ErrSignedEvidence,
		},
		{
			name: "the other listed origin, an android one",
			mutate: func(assertion *testWebAuthnAssertion) {
				assertion.origin = origins[1]
			},
		},
		{
			name: "an unlisted origin",
			mutate: func(assertion *testWebAuthnAssertion) {
				assertion.origin = "https://phish.example"
			},
			want:   ErrSignedEvidence,
			reason: "origin",
		},
		{
			name: "no origin",
			mutate: func(assertion *testWebAuthnAssertion) {
				assertion.origin = ""
			},
			want:   ErrSignedEvidence,
			reason: "origin",
		},
		{
			name: "an origin that only begins a listed one",
			mutate: func(assertion *testWebAuthnAssertion) {
				assertion.origin = origins[0] + ".example"
			},
			want:   ErrSignedEvidence,
			reason: "origin",
		},
		{
			name: "a subdomain of a listed origin",
			mutate: func(assertion *testWebAuthnAssertion) {
				assertion.origin = strings.Replace(origins[0], "https://", "https://sub.", 1)
			},
			want:   ErrSignedEvidence,
			reason: "origin",
		},
		{
			name: "a listed origin's host over another scheme",
			mutate: func(assertion *testWebAuthnAssertion) {
				assertion.origin = strings.Replace(origins[0], "https://", "http://", 1)
			},
			want:   ErrSignedEvidence,
			reason: "origin",
		},
		{
			name: "a listed origin with a path",
			mutate: func(assertion *testWebAuthnAssertion) {
				assertion.origin = origins[0] + "/"
			},
			want:   ErrSignedEvidence,
			reason: "origin",
		},
		{
			name: "a debug-signed android build",
			mutate: func(assertion *testWebAuthnAssertion) {
				assertion.origin = testDebugBuildOrigin()
			},
			want:   ErrSignedEvidence,
			reason: "origin",
		},
		{
			name: "the listed android hash padded",
			mutate: func(assertion *testWebAuthnAssertion) {
				assertion.origin = origins[1] + "="
			},
			want:   ErrSignedEvidence,
			reason: "origin",
		},
		{
			name: "signature over the signed bytes, not the evidence",
			mutate: func(assertion *testWebAuthnAssertion) {
				assertion.signSignedBytes = true
			},
			want: ErrSignedSignature,
		},
	}
	p256Key, p256Public := testP256Key(t)
	for _, c := range cases {
		assertion := testGoodWebAuthnAssertion(t, purpose, signedType, testBody)
		if c.mutate != nil {
			c.mutate(assertion)
		}
		signed := assertion.sign(t, p256Key, purpose, signedType, testBody)
		err := verifySigned(signed, purpose, signedType, SignedKeyAlgWebAuthnEs256, p256Public, origins)
		if !errors.Is(err, c.want) || (c.reason != "" && !strings.Contains(err.Error(), c.reason)) {
			t.Errorf("%s: got %v, want %v for %q", c.name, err, c.want, c.reason)
		}
	}
}

// WebAuthn §6.1's fixed head is the rp id hash's 32 bytes, a flags byte and a 4-byte counter, signCount at bytes 33 to
// 37, so 37 is the least that passes, whether or not anything reads the count. The sizes are written here, not read
// from the constant under test, and every assertion is validly signed, so only the size can refuse it. What follows
// the counter is extension data, which nothing here reads.
func TestVerifySignedWebAuthnAuthenticatorDataFloor(t *testing.T) {
	origins := testFixtureOrigins(t)
	purpose := testProofPurpose
	signedType := testProofType
	p256Key, p256Public := testP256Key(t)
	signedOfSize := func(size int) *Signed {
		assertion := testGoodWebAuthnAssertion(t, purpose, signedType, testBody)
		assertion.authData = func(authenticatorData []byte) []byte {
			return append(authenticatorData, make([]byte, 64)...)[:size]
		}
		return assertion.sign(t, p256Key, purpose, signedType, testBody)
	}
	for size := range 37 {
		err := verifySigned(signedOfSize(size), purpose, signedType, SignedKeyAlgWebAuthnEs256, p256Public, origins)
		if !errors.Is(err, ErrSignedEvidence) {
			t.Errorf("%d bytes: %v", size, err)
		}
	}
	for _, size := range []int{37, 38, 64} {
		err := verifySigned(signedOfSize(size), purpose, signedType, SignedKeyAlgWebAuthnEs256, p256Public, origins)
		if err != nil {
			t.Errorf("%d bytes: %v", size, err)
		}
	}
}

// The evidence is what the signature covers, so changing it after signing is a signature failure, and
// the challenge in it is what ties it to this statement.
func TestVerifySignedWebAuthnEvidenceIsSigned(t *testing.T) {
	origins := testFixtureOrigins(t)
	purpose := testProofPurpose
	signedType := testProofType
	p256Key, p256Public := testP256Key(t)
	signed := testGoodWebAuthnAssertion(t, purpose, signedType, testBody).sign(t, p256Key, purpose, signedType, testBody)

	// The counter sits past every field the profile reads, so only the signature can see it change.
	counter := len(signed.Webauthn.AuthenticatorData) - 1
	signed.Webauthn.AuthenticatorData[counter] ^= 0x01
	err := verifySigned(signed, purpose, signedType, SignedKeyAlgWebAuthnEs256, p256Public, origins)
	if !errors.Is(err, ErrSignedSignature) {
		t.Errorf("counter: %v", err)
	}
	signed.Webauthn.AuthenticatorData[counter] ^= 0x01

	// Another listed origin, so the origin check passes and only the signature can refuse it.
	clientDataJson := signed.Webauthn.ClientDataJson
	signed.Webauthn.ClientDataJson = bytes.Replace(clientDataJson, []byte(origins[0]), []byte(origins[1]), 1)
	err = verifySigned(signed, purpose, signedType, SignedKeyAlgWebAuthnEs256, p256Public, origins)
	if !errors.Is(err, ErrSignedSignature) {
		t.Errorf("origin: %v", err)
	}
}

// §6.9: WebAuthn's challenge is the SHA-256 of the signed bytes, so it covers the type. An assertion an authenticator
// made over another type's bytes under purpose key-proof, rewritten to a KeyRegister's proof, carries a challenge for
// the wrong bytes.
func TestVerifySignedWebAuthnChallengeCoversType(t *testing.T) {
	origins := testFixtureOrigins(t)
	purpose := testProofPurpose
	signedType := SignedType_SIGNED_KEY_REVOKE
	p256Key, p256Public := testP256Key(t)
	signed := testGoodWebAuthnAssertion(t, purpose, signedType, testBody).sign(t, p256Key, purpose, signedType, testBody)
	signed.Type = uint32(testProofType)
	err := verifySigned(signed, purpose, testProofType, SignedKeyAlgWebAuthnEs256, p256Public, origins)
	if !errors.Is(err, ErrSignedEvidence) {
		t.Fatal(err)
	}
}

// §22.6: signatures verify over the received bytes, never a re-marshal. The body here is an AuthPin with
// its fields reversed and a non-minimal varint, which proto.Unmarshal takes and proto.Marshal would rewrite.
func TestVerifySignedCoversReceivedBytesNeverAReMarshal(t *testing.T) {
	purpose := "authority"
	signedType := SignedType_SIGNED_RECOVERY_VETO
	var body []byte
	body = protowire.AppendTag(body, 2, protowire.BytesType)
	body = protowire.AppendBytes(body, []byte("synthetic chain"))
	body = protowire.AppendTag(body, 1, protowire.VarintType)
	body = append(body, 0x87, 0x80, 0x00)

	signed := testSignIdentity(purpose, signedType, body)
	if err := VerifySigned(signed, purpose, signedType, SignedKeyAlgDouble, testIdentityPublic()); err != nil {
		t.Fatal(err)
	}

	pin := &AuthPin{}
	if err := proto.Unmarshal(body, pin); err != nil {
		t.Fatal(err)
	}
	if pin.GetVersion() != 7 {
		t.Fatalf("version %d", pin.GetVersion())
	}
	reMarshalled, err := proto.Marshal(pin)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(reMarshalled, body) {
		t.Fatal("the fixture must not survive a re-marshal, or this proves nothing")
	}
	signed.Body = reMarshalled
	err = VerifySigned(signed, purpose, signedType, SignedKeyAlgDouble, testIdentityPublic())
	if !errors.Is(err, ErrSignedSignature) {
		t.Fatal(err)
	}
}

// A Signed crosses the wire and still verifies, an unknown field in the wrapper included, because the
// signature covers only purpose, type and body and §6.4 skips what it does not know. That same openness is why a
// Signed's own hash names no statement (TestSignedBytesSha256NamesEveryRewrittenSigned).
func TestVerifySignedAfterWireRoundTrip(t *testing.T) {
	purpose := testPurpose
	signedType := SignedType_SIGNED_BRIDGE_WITHDRAW
	encoded, err := proto.Marshal(testSignIdentity(purpose, signedType, testBody))
	if err != nil {
		t.Fatal(err)
	}
	encoded = protowire.AppendTag(encoded, 100, protowire.BytesType)
	encoded = protowire.AppendBytes(encoded, []byte("a later field"))

	decoded := &Signed{}
	if err := proto.Unmarshal(encoded, decoded); err != nil {
		t.Fatal(err)
	}
	if err := VerifySigned(decoded, purpose, signedType, SignedKeyAlgDouble, testIdentityPublic()); err != nil {
		t.Fatal(err)
	}
}

// Pins the hash against the fixed vector's WebAuthn challenge, which §6.9 defines as this value, so it cannot change
// with SignedBytes unnoticed.
func TestSignedBytesSha256FixedVector(t *testing.T) {
	want := testFromHex(t, "5a07f52f80f256266644464b50fedf2a68dc505581f41b27a20104516d2fe9fb")
	got := SignedBytesSha256(testPurpose, SignedType_SIGNED_BRIDGE_WITHDRAW, testBody)
	if !bytes.Equal(got[:], want) {
		t.Fatalf("got %x, want %x", got, want)
	}
}

// One RepoGrant written every way a relay can write it. Each form encodes apart and verifies, so a replay check
// keyed on the hash of what arrived, §7.9's as written, takes each for a statement it has not seen, and a server
// could carry the grant again after its RepoRevoke. The signed bytes' hash is the same for all of them, so a check
// keyed on it refuses every one after the first. ECDSA's (r, n - s) is one more form, which only a presence key's
// signature has, so it is written of the one statement such a key signs alone, its KeyRegister's own proof (D-MCP-43).
func TestSignedBytesSha256NamesEveryRewrittenSigned(t *testing.T) {
	origins := testFixtureOrigins(t)
	purpose := testOtherPurpose
	signedType := SignedType_SIGNED_REPO_GRANT
	p256Key, p256Public := testP256Key(t)
	marshal := func(signed *Signed) []byte {
		encoded, err := proto.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}

	plain := marshal(testSignIdentity(purpose, signedType, testBody))
	unknownField := protowire.AppendBytes(protowire.AppendTag(bytes.Clone(plain), 100, protowire.BytesType), []byte("x"))
	repeatedBody := protowire.AppendBytes(protowire.AppendTag(bytes.Clone(plain), 1, protowire.BytesType), testBody)
	countersigned := testSignIdentity(purpose, signedType, testBody)
	countersigned.Webauthn = &WebAuthnEvidence{KeyId: []byte("not a key"), Signature: []byte("not a signature")}
	otherIds := testSignIdentity(purpose, signedType, testBody)
	otherIds.SignerId, otherIds.KeyId = otherIds.KeyId, otherIds.SignerId

	p256Signed := testSignP256(t, p256Key, testProofPurpose, testProofType, testBody)
	var rs struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(p256Signed.Signature, &rs); err != nil {
		t.Fatal(err)
	}
	rs.S.Sub(elliptic.P256().Params().N, rs.S)
	otherSignature, err := asn1.Marshal(rs)
	if err != nil {
		t.Fatal(err)
	}
	p256Other := &Signed{Body: testBody, Signature: otherSignature, Type: uint32(testProofType)}

	type form struct {
		name      string
		encoded   []byte
		alg       SignedKeyAlg
		publicKey []byte
	}
	statements := []struct {
		purpose    string
		signedType SignedType
		forms      []form
	}{
		{
			purpose:    purpose,
			signedType: signedType,
			forms: []form{
				{name: "as signed", encoded: plain, alg: SignedKeyAlgDouble, publicKey: testIdentityPublic()},
				{name: "an unknown field", encoded: unknownField, alg: SignedKeyAlgDouble, publicKey: testIdentityPublic()},
				{name: "the body twice", encoded: repeatedBody, alg: SignedKeyAlgDouble, publicKey: testIdentityPublic()},
				{
					name:      "a countersignature no row asks for",
					encoded:   marshal(countersigned),
					alg:       SignedKeyAlgDouble,
					publicKey: testIdentityPublic(),
				},
				{name: "other ids", encoded: marshal(otherIds), alg: SignedKeyAlgDouble, publicKey: testIdentityPublic()},
			},
		},
		{
			purpose:    testProofPurpose,
			signedType: testProofType,
			forms: []form{
				{name: "ecdsa's (r, s)", encoded: marshal(p256Signed), alg: SignedKeyAlgEcdsaP256, publicKey: p256Public},
				{name: "ecdsa's (r, n - s)", encoded: marshal(p256Other), alg: SignedKeyAlgEcdsaP256, publicKey: p256Public},
			},
		},
	}

	for _, statement := range statements {
		want := SignedBytesSha256(statement.purpose, statement.signedType, testBody)
		encodingNames := map[[sha256.Size]byte]string{}
		for _, c := range statement.forms {
			decoded := &Signed{}
			if err := proto.Unmarshal(c.encoded, decoded); err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			err := verifySigned(decoded, statement.purpose, statement.signedType, c.alg, c.publicKey, origins)
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
			// Two forms alike would prove less than this claims.
			encoding := sha256.Sum256(c.encoded)
			if other, ok := encodingNames[encoding]; ok {
				t.Errorf("%s encodes as %s does", c.name, other)
			}
			encodingNames[encoding] = c.name
			got := SignedBytesSha256(statement.purpose, SignedType(decoded.GetType()), decoded.GetBody())
			if got != want {
				t.Errorf("%s: got %x, want %x", c.name, got, want)
			}
		}
	}
}

// What the signature covers is what the hash covers, so two statements never share one.
func TestSignedBytesSha256CoversPurposeTypeAndBody(t *testing.T) {
	signedType := SignedType_SIGNED_REPO_GRANT
	statement := SignedBytesSha256(testOtherPurpose, signedType, testBody)
	for name, other := range map[string][sha256.Size]byte{
		"purpose": SignedBytesSha256(testPurpose, signedType, testBody),
		"type":    SignedBytesSha256(testOtherPurpose, SignedType_SIGNED_REPO_REVOKE, testBody),
		"body":    SignedBytesSha256(testOtherPurpose, signedType, []byte("another synthetic body")),
	} {
		if other == statement {
			t.Errorf("another %s hashes alike", name)
		}
	}
}

// Signs as a recovered device does (§6.9's signers, §7.9's Recovery): the member in signer_id, the key's hash in key_id
// and the 1,984-byte double key itself in public_key.
func testSignRecovery(t testing.TB, key *SigningKey, purpose string, signedType SignedType, body []byte) *Signed {
	signature, err := key.Sign(purpose, signedType, body)
	if err != nil {
		t.Fatal(err)
	}
	keyHash := SigningKeyHash(key.PublicKey())
	return &Signed{
		Body:      body,
		SignerId:  []byte("synthetic-member"),
		KeyId:     keyHash[:],
		Signature: signature,
		Type:      uint32(signedType),
		PublicKey: key.PublicKey(),
	}
}

// A recovery key from a seed of one byte repeated.
func testRecoveryKey(t testing.TB, seedByte byte) *SigningKey {
	key, err := NewSigningKey(bytes.Repeat([]byte{seedByte}, SigningKeySeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// The fixed double vector's key standing as a recovery key (testdata/signed/vectors.json's statement whose record holds
// the hash and which carries the key), with the hash a RecoveryBind shows for it written out, so the match is §6.9's
// key hash of the 1,984 key bytes and both halves verify on every leg. key_id and signer_id are no part of the signed
// bytes, so the vector's signature stands for the recovery form unchanged.
func TestVerifyRecoverySignedFixedVector(t *testing.T) {
	recoveryKeySha256 := testFromHex(t, "803797e9f3f37848b8d0987898b2824a9489ad2834613cba975156a9f29ecaed")
	var vector *testDoubleVector
	for _, double := range testReadSignedVectors(t).Double {
		if double.Record == "hash" && double.Refusal == "" {
			vector = double
		}
	}
	if vector == nil {
		t.Fatal("no double vector carries its key")
	}
	signed := testParseVectorSigned(t, vector.Signed)
	signed.SignerId = []byte("synthetic-member")
	signed.KeyId = recoveryKeySha256
	err := VerifyRecoverySigned(signed, vector.Purpose, SignedType(vector.ExpectedType), recoveryKeySha256)
	if err != nil {
		t.Fatal(err)
	}
	// the same statement under the row's hash with key_id still empty, as the vector carries it, names no recovery key
	unnamed := testParseVectorSigned(t, vector.Signed)
	unnamed.SignerId = []byte("synthetic-member")
	if err := VerifyRecoverySigned(unnamed, vector.Purpose, SignedType(vector.ExpectedType), recoveryKeySha256); !errors.Is(err, ErrSignedKey) {
		t.Errorf("no key_id: %v", err)
	}
}

// §7.9 has api and readers match the carried key to the row's hash. Each key below signs for itself, so a verifier
// that took the carried key on trust would pass it, and only the match refuses: every wrong hash, whether in the row,
// in key_id or of the carried key, refuses with ErrSignedKey before either half is checked.
func TestVerifyRecoverySignedRefusesKeysItsRowDoesNotBind(t *testing.T) {
	purpose := "authority"
	signedType := SignedType_SIGNED_AUTHORITY_COSIGN
	key := testRecoveryKey(t, 0x66)
	otherKey := testRecoveryKey(t, 0x77)
	keySha256 := SigningKeyHash(key.PublicKey())
	otherSha256 := SigningKeyHash(otherKey.PublicKey())
	signed := testSignRecovery(t, key, purpose, signedType, testBody)
	if err := VerifyRecoverySigned(signed, purpose, signedType, keySha256[:]); err != nil {
		t.Fatal(err)
	}

	otherSigned := testSignRecovery(t, otherKey, purpose, signedType, testBody)
	if err := VerifyRecoverySigned(otherSigned, purpose, signedType, keySha256[:]); !errors.Is(err, ErrSignedKey) {
		t.Errorf("another key: %v", err)
	}
	// A member with no binding has no hash to match, whatever signs, and a row's hash of another length matches nothing.
	for _, noBinding := range [][]byte{nil, {}, keySha256[:31], append(bytes.Clone(keySha256[:]), 0)} {
		if err := VerifyRecoverySigned(signed, purpose, signedType, noBinding); !errors.Is(err, ErrSignedKey) {
			t.Errorf("a row's hash of %d bytes: %v", len(noBinding), err)
		}
	}
	// The plain SHA-256 of the key, the hash a seam key's row holds, is not §6.9's key hash.
	plainSha256 := sha256.Sum256(key.PublicKey())
	plain := testSignRecovery(t, key, purpose, signedType, testBody)
	plain.KeyId = plainSha256[:]
	if err := VerifyRecoverySigned(plain, purpose, signedType, plainSha256[:]); !errors.Is(err, ErrSignedKey) {
		t.Errorf("the key's plain SHA-256: %v", err)
	}
	// key_id must name the row's binding, even when the statement carries the right public key.
	flipped := bytes.Clone(keySha256[:])
	flipped[0] ^= 0x01
	for name, keyId := range map[string][]byte{
		"another key's hash": otherSha256[:],
		"the raw key":        key.PublicKey(),
		"the Ed25519 half":   key.PublicKey()[:ed25519.PublicKeySize],
		"no key_id":          nil,
		"one bit off":        flipped,
		"one byte short":     keySha256[:31],
		"one byte long":      append(bytes.Clone(keySha256[:]), 0),
		"64 bytes":           make([]byte, 64),
	} {
		named := testSignRecovery(t, key, purpose, signedType, testBody)
		named.KeyId = keyId
		if err := VerifyRecoverySigned(named, purpose, signedType, keySha256[:]); !errors.Is(err, ErrSignedKey) {
			t.Errorf("key_id %s: %v", name, err)
		}
	}
	// The carried key must hash to key_id: another key, none, or one cut short, long, or one bit off.
	flippedKey := key.PublicKey()
	flippedKey[len(flippedKey)-1] ^= 0x01
	for name, publicKey := range map[string][]byte{
		"another key":      otherKey.PublicKey(),
		"no key":           nil,
		"its ed25519 half": key.PublicKey()[:32],
		"one byte short":   key.PublicKey()[:SigningPublicKeySize-1],
		"one byte long":    append(key.PublicKey(), 0),
		"one bit off":      flippedKey,
	} {
		carrying := testSignRecovery(t, key, purpose, signedType, testBody)
		carrying.PublicKey = publicKey
		if err := VerifyRecoverySigned(carrying, purpose, signedType, keySha256[:]); !errors.Is(err, ErrSignedKey) {
			t.Errorf("carrying %s: %v", name, err)
		}
	}
	// Another key carried under its own hash, in key_id and in the row: the other key's statement passes for the other
	// row only.
	otherSigned.KeyId = otherSha256[:]
	if err := VerifyRecoverySigned(otherSigned, purpose, signedType, otherSha256[:]); err != nil {
		t.Errorf("the other key under its own row: %v", err)
	}
	if err := VerifyRecoverySigned(nil, purpose, signedType, keySha256[:]); !errors.Is(err, ErrSignedMissing) {
		t.Errorf("nil: %v", err)
	}
}

// A bound key is one more double signer: VerifySigned's rules hold it as they hold any other, both halves.
func TestVerifyRecoverySignedKeepsVerifySignedsRules(t *testing.T) {
	purpose := "authority"
	signedType := SignedType_SIGNED_AUTHORITY_PROPOSAL
	key := testRecoveryKey(t, 0x66)
	otherKey := testRecoveryKey(t, 0x77)
	keySha256 := SigningKeyHash(key.PublicKey())
	otherSigned := testSignRecovery(t, otherKey, purpose, signedType, testBody)

	cases := []struct {
		name         string
		mutate       func(signed *Signed)
		purpose      string
		expectedType SignedType
		want         error
	}{
		{name: "good", purpose: purpose, expectedType: signedType},
		{
			name:         "as another type",
			purpose:      purpose,
			expectedType: SignedType_SIGNED_ADMIN_SET,
			want:         ErrSignedTypeMismatch,
		},
		{
			name:         "as another purpose",
			purpose:      testOtherPurpose,
			expectedType: signedType,
			want:         ErrSignedSignature,
		},
		{name: "a refused purpose", purpose: presenceActPurpose, expectedType: signedType, want: ErrSignedPurpose},
		{
			name: "another body",
			mutate: func(signed *Signed) {
				signed.Body = []byte("another synthetic body")
			},
			purpose:      purpose,
			expectedType: signedType,
			want:         ErrSignedSignature,
		},
		{
			name: "an assertion beside a double signature",
			mutate: func(signed *Signed) {
				signed.Webauthn = &WebAuthnEvidence{}
			},
			purpose:      purpose,
			expectedType: signedType,
			want:         ErrSignedEvidence,
		},
		{
			name: "a presence countersignature beside a recovery signature",
			mutate: func(signed *Signed) {
				signed.Webauthn = &WebAuthnEvidence{KeyId: bytes.Repeat([]byte{0x08}, SigningKeyHashSize)}
			},
			purpose:      purpose,
			expectedType: signedType,
			want:         ErrSignedEvidence,
		},
		{
			name: "the ed25519 half alone",
			mutate: func(signed *Signed) {
				signed.Signature = signed.Signature[:64]
			},
			purpose:      purpose,
			expectedType: signedType,
			want:         ErrSignedSignature,
		},
		{
			name: "the ml-dsa-65 half alone",
			mutate: func(signed *Signed) {
				signed.Signature = signed.Signature[64:]
			},
			purpose:      purpose,
			expectedType: signedType,
			want:         ErrSignedSignature,
		},
		{
			name: "the ed25519 half wrong",
			mutate: func(signed *Signed) {
				signed.Signature[0] ^= 0x01
			},
			purpose:      purpose,
			expectedType: signedType,
			want:         ErrSignedSignature,
		},
		{
			name: "the ml-dsa-65 half wrong",
			mutate: func(signed *Signed) {
				signed.Signature[100] ^= 0x01
			},
			purpose:      purpose,
			expectedType: signedType,
			want:         ErrSignedSignature,
		},
		{
			name: "the ml-dsa-65 half another key's",
			mutate: func(signed *Signed) {
				signed.Signature = append(signed.Signature[:64], otherSigned.Signature[64:]...)
			},
			purpose:      purpose,
			expectedType: signedType,
			want:         ErrSignedSignature,
		},
	}
	for _, c := range cases {
		signed := testSignRecovery(t, key, purpose, signedType, testBody)
		if c.mutate != nil {
			c.mutate(signed)
		}
		err := VerifyRecoverySigned(signed, c.purpose, c.expectedType, keySha256[:])
		if !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}

// One input for FuzzVerifySigned, with what VerifySigned must answer for it.
type testFuzzSeed struct {
	name     string
	encoded  []byte
	expected SignedType
	alg      SignedKeyAlg
	want     error
}

// The statement every fuzz input is judged against, under an identity key's algorithm.
const testFuzzType = SignedType_SIGNED_BRIDGE_WITHDRAW

// Where FuzzVerifySigned judges an input under each algorithm: a presence key's signature verifies only as its
// KeyRegister's own proof (D-MCP-43), so its inputs are judged there, and every other algorithm's at testPurpose.
func testFuzzPurpose(alg SignedKeyAlg) string {
	if alg == SignedKeyAlgEcdsaP256 || alg == SignedKeyAlgWebAuthnEs256 || alg == SignedKeyAlgWebAuthnRs256 {
		return testProofPurpose
	}
	return testPurpose
}

// The one type each algorithm's fuzz input may verify as: a presence key's proof, and the fixed statement otherwise.
func testFuzzVerifiedType(alg SignedKeyAlg) SignedType {
	if testFuzzPurpose(alg) == testProofPurpose {
		return testProofType
	}
	return testFuzzType
}

// The key FuzzVerifySigned verifies under for each algorithm, so each algorithm's checks are in reach of an input.
func testFuzzPublicKeys(t testing.TB) map[SignedKeyAlg][]byte {
	_, p256Public := testP256Key(t)
	_, rsaPublic := testRsaKey(t)
	return map[SignedKeyAlg][]byte{
		SignedKeyAlgDouble:        testIdentityPublic(),
		SignedKeyAlgEcdsaP256:     p256Public,
		SignedKeyAlgWebAuthnEs256: p256Public,
		SignedKeyAlgWebAuthnRs256: rsaPublic,
	}
}

// A statement that verifies on each algorithm, and one that stops at each kind of check after it, so the corpus starts
// past every branch rather than hoping a mutation finds a valid signature. A presence key's seeds sign its KeyRegister's
// own proof, where testFuzzPurpose judges them, and one of each signs another statement, which is refused unread.
func testFuzzSeeds(t testing.TB) []testFuzzSeed {
	purpose := testPurpose
	p256Key, _ := testP256Key(t)
	marshal := func(signed *Signed) []byte {
		encoded, err := proto.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	doubleGood := marshal(testSignIdentity(purpose, testFuzzType, testBody))
	doubleProof := marshal(testSignIdentity(testProofPurpose, testProofType, testBody))
	countersigned := testSignIdentity(purpose, testFuzzType, testBody)
	countersigned.Webauthn = &WebAuthnEvidence{KeyId: []byte("synthetic-presence-key")}

	p256Signed := testSignP256(t, p256Key, testProofPurpose, testProofType, testBody)
	p256Good := marshal(p256Signed)
	p256Signed.Signature[len(p256Signed.Signature)-1] ^= 0x01
	p256Spoiled := marshal(p256Signed)
	p256Statement := marshal(testSignP256(t, p256Key, testProofPurpose, testFuzzType, testBody))

	webAuthn := func(mutate func(assertion *testWebAuthnAssertion)) []byte {
		assertion := testGoodWebAuthnAssertion(t, testProofPurpose, testProofType, testBody)
		if mutate != nil {
			mutate(assertion)
		}
		return marshal(assertion.sign(t, p256Key, testProofPurpose, testProofType, testBody))
	}
	webAuthnGood := webAuthn(nil)
	webAuthnStatement := marshal(
		testGoodWebAuthnAssertion(t, testProofPurpose, testFuzzType, testBody).
			sign(t, p256Key, testProofPurpose, testFuzzType, testBody),
	)
	rsaKey, _ := testRsaKey(t)
	rsaGood := marshal(
		testGoodWebAuthnAssertion(t, testProofPurpose, testProofType, testBody).
			sign(t, rsaKey, testProofPurpose, testProofType, testBody),
	)
	withAssertion := testSignIdentity(purpose, testFuzzType, testBody)
	withAssertion.Webauthn = &WebAuthnEvidence{AuthenticatorData: []byte("not an assertion")}
	webAuthnEvidence := func(mutate func(evidence *WebAuthnEvidence)) []byte {
		signed := testGoodWebAuthnAssertion(t, testProofPurpose, testProofType, testBody).
			sign(t, p256Key, testProofPurpose, testProofType, testBody)
		mutate(signed.Webauthn)
		return marshal(signed)
	}

	return []testFuzzSeed{
		{name: "double", encoded: doubleGood, expected: testFuzzType, alg: SignedKeyAlgDouble},
		{
			name:     "double with a countersignature",
			encoded:  marshal(countersigned),
			expected: testFuzzType,
			alg:      SignedKeyAlgDouble,
		},
		{
			name:     "double with an assertion",
			encoded:  marshal(withAssertion),
			expected: testFuzzType,
			alg:      SignedKeyAlgDouble,
			want:     ErrSignedEvidence,
		},
		{
			name:     "double as another type",
			encoded:  doubleGood,
			expected: SignedType_SIGNED_BRIDGE_MAP,
			alg:      SignedKeyAlgDouble,
			want:     ErrSignedTypeMismatch,
		},
		{name: "no type", encoded: doubleGood, alg: SignedKeyAlgDouble, want: ErrSignedTypeUnknown},
		{name: "no algorithm", encoded: doubleGood, expected: testFuzzType, want: ErrSignedKey},
		{
			name:     "double as ecdsa",
			encoded:  doubleProof,
			expected: testProofType,
			alg:      SignedKeyAlgEcdsaP256,
			want:     ErrSignedSignature,
		},
		{
			name:     "double as webauthn",
			encoded:  doubleProof,
			expected: testProofType,
			alg:      SignedKeyAlgWebAuthnEs256,
			want:     ErrSignedEvidence,
		},
		{name: "ecdsa", encoded: p256Good, expected: testProofType, alg: SignedKeyAlgEcdsaP256},
		{
			name:     "ecdsa, spoiled",
			encoded:  p256Spoiled,
			expected: testProofType,
			alg:      SignedKeyAlgEcdsaP256,
			want:     ErrSignedSignature,
		},
		{
			name:     "ecdsa over a statement",
			encoded:  p256Statement,
			expected: testFuzzType,
			alg:      SignedKeyAlgEcdsaP256,
			want:     ErrSignedKey,
		},
		{
			name:     "ecdsa as ed25519",
			encoded:  p256Good,
			expected: testProofType,
			alg:      SignedKeyAlgDouble,
			want:     ErrSignedSignature,
		},
		{name: "webauthn", encoded: webAuthnGood, expected: testProofType, alg: SignedKeyAlgWebAuthnEs256},
		{name: "webauthn-rs256", encoded: rsaGood, expected: testProofType, alg: SignedKeyAlgWebAuthnRs256},
		{
			name:     "webauthn-rs256 as webauthn-es256",
			encoded:  rsaGood,
			expected: testProofType,
			alg:      SignedKeyAlgWebAuthnEs256,
			want:     ErrSignedSignature,
		},
		{
			name:     "webauthn-es256 as webauthn-rs256",
			encoded:  webAuthnGood,
			expected: testProofType,
			alg:      SignedKeyAlgWebAuthnRs256,
			want:     ErrSignedSignature,
		},
		{
			name:     "webauthn over a statement",
			encoded:  webAuthnStatement,
			expected: testFuzzType,
			alg:      SignedKeyAlgWebAuthnEs256,
			want:     ErrSignedKey,
		},
		{
			name:     "webauthn as ecdsa",
			encoded:  webAuthnGood,
			expected: testProofType,
			alg:      SignedKeyAlgEcdsaP256,
			want:     ErrSignedEvidence,
		},
		{
			name: "webauthn with a countersignature's key_id",
			encoded: webAuthnEvidence(func(evidence *WebAuthnEvidence) {
				evidence.KeyId = []byte("synthetic-presence-key")
			}),
			expected: testProofType,
			alg:      SignedKeyAlgWebAuthnEs256,
			want:     ErrSignedEvidence,
		},
		{
			name: "webauthn with a countersignature's fields",
			encoded: webAuthnEvidence(func(evidence *WebAuthnEvidence) {
				evidence.ActSize = 1
			}),
			expected: testProofType,
			alg:      SignedKeyAlgWebAuthnEs256,
			want:     ErrSignedEvidence,
		},
		{
			name: "webauthn, short authenticator data",
			encoded: webAuthn(func(assertion *testWebAuthnAssertion) {
				assertion.authData = func(authenticatorData []byte) []byte {
					return authenticatorData[:len(authenticatorData)-1]
				}
			}),
			expected: testProofType,
			alg:      SignedKeyAlgWebAuthnEs256,
			want:     ErrSignedEvidence,
		},
		{
			name: "webauthn, another rp id",
			encoded: webAuthn(func(assertion *testWebAuthnAssertion) {
				assertion.rpId = "rp.example"
			}),
			expected: testProofType,
			alg:      SignedKeyAlgWebAuthnEs256,
			want:     ErrSignedEvidence,
		},
		{
			name: "webauthn, user not verified",
			encoded: webAuthn(func(assertion *testWebAuthnAssertion) {
				assertion.flags = webAuthnFlagUserPresent
			}),
			expected: testProofType,
			alg:      SignedKeyAlgWebAuthnEs256,
			want:     ErrSignedEvidence,
		},
		{
			name: "webauthn, client data not json",
			encoded: webAuthn(func(assertion *testWebAuthnAssertion) {
				assertion.clientDataJson = []byte(`{"type":"webauthn.get"`)
			}),
			expected: testProofType,
			alg:      SignedKeyAlgWebAuthnEs256,
			want:     ErrSignedEvidence,
		},
		{
			name: "webauthn, another client type",
			encoded: webAuthn(func(assertion *testWebAuthnAssertion) {
				assertion.clientType = "webauthn.create"
			}),
			expected: testProofType,
			alg:      SignedKeyAlgWebAuthnEs256,
			want:     ErrSignedEvidence,
		},
		{
			name: "webauthn, another challenge",
			encoded: webAuthn(func(assertion *testWebAuthnAssertion) {
				assertion.challenge = "c3ludGhldGlj"
			}),
			expected: testProofType,
			alg:      SignedKeyAlgWebAuthnEs256,
			want:     ErrSignedEvidence,
		},
		{
			name: "webauthn, an unlisted origin",
			encoded: webAuthn(func(assertion *testWebAuthnAssertion) {
				assertion.origin = testDebugBuildOrigin()
			}),
			expected: testProofType,
			alg:      SignedKeyAlgWebAuthnEs256,
			want:     ErrSignedEvidence,
		},
		{
			name: "webauthn, signature over the signed bytes",
			encoded: webAuthn(func(assertion *testWebAuthnAssertion) {
				assertion.signSignedBytes = true
			}),
			expected: testProofType,
			alg:      SignedKeyAlgWebAuthnEs256,
			want:     ErrSignedSignature,
		},
	}
}

// Holds the corpus to its purpose: if a change to a seed or to the target left an algorithm's verifier out of reach,
// as a single Ed25519 key once did, its seeds would stop answering as written here.
func TestFuzzSeedsReachEveryCheck(t *testing.T) {
	origins := testFixtureOrigins(t)
	publicKeys := testFuzzPublicKeys(t)
	for _, seed := range testFuzzSeeds(t) {
		signed := &Signed{}
		if err := proto.Unmarshal(seed.encoded, signed); err != nil {
			t.Fatalf("%s: %v", seed.name, err)
		}
		err := verifySigned(signed, testFuzzPurpose(seed.alg), seed.expected, seed.alg, publicKeys[seed.alg], origins)
		if !errors.Is(err, seed.want) {
			t.Errorf("%s: got %v, want %v", seed.name, err, seed.want)
		}
	}
}

// Decoding and verifying are total on arbitrary input under every algorithm, and only the fixed statement's own bytes
// pass: whatever a mutation does to a Signed, a nil result means the body and type are the ones that were signed, a
// presence key's being its KeyRegister's own proof, and no presence key's signature passes at any other purpose.
func FuzzVerifySigned(f *testing.F) {
	origins := testFixtureOrigins(f)
	seeds := testFuzzSeeds(f)
	for _, seed := range seeds {
		f.Add(seed.encoded, int32(seed.expected), int(seed.alg))
	}
	good := seeds[0].encoded
	f.Add(good[:len(good)/2], int32(testFuzzType), int(SignedKeyAlgDouble))
	f.Add([]byte{}, int32(testFuzzType), 0)

	publicKeys := testFuzzPublicKeys(f)
	f.Fuzz(func(t *testing.T, encoded []byte, expected int32, alg int) {
		signed := &Signed{}
		if proto.Unmarshal(encoded, signed) != nil {
			return
		}
		expectedType := SignedType(expected)
		keyAlg := SignedKeyAlg(alg)
		purpose := testFuzzPurpose(keyAlg)
		// A key record is input too, so this must not panic, whatever it answers: an input may hold its own key.
		_ = verifySigned(signed, purpose, expectedType, keyAlg, signed.GetKeyId(), origins)

		if purpose == testProofPurpose {
			if verifySigned(signed, testPurpose, expectedType, keyAlg, publicKeys[keyAlg], origins) == nil {
				t.Fatalf("a presence key's signature verified as type %d under %q", expected, testPurpose)
			}
		}
		err := verifySigned(signed, purpose, expectedType, keyAlg, publicKeys[keyAlg], origins)
		if err != nil {
			return
		}
		if expectedType != testFuzzVerifiedType(keyAlg) || !bytes.Equal(signed.GetBody(), testBody) {
			t.Fatalf("verified type %d with body %x", expected, signed.GetBody())
		}
	})
}

// key_id and public_key are input here, the one place a key comes from the message, so a nil result must also mean
// they are the bound key's hash and the bound key.
func FuzzVerifyRecoverySigned(f *testing.F) {
	purpose := "authority"
	signedType := SignedType_SIGNED_AUTHORITY_COSIGN
	key := testRecoveryKey(f, 0x66)
	publicKey := key.PublicKey()
	publicKeySha256 := SigningKeyHash(publicKey)
	otherKey := testRecoveryKey(f, 0x77)

	for _, signed := range []*Signed{
		testSignRecovery(f, key, purpose, signedType, testBody),
		testSignRecovery(f, otherKey, purpose, signedType, testBody),
	} {
		encoded, err := proto.Marshal(signed)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(encoded, int32(signedType))
		f.Add(encoded, int32(SignedType_SIGNED_SIDECAR_ADMIT))
		f.Add(encoded[:len(encoded)/2], int32(signedType))
	}
	f.Add([]byte{}, int32(signedType))

	f.Fuzz(func(t *testing.T, encoded []byte, expected int32) {
		signed := &Signed{}
		if proto.Unmarshal(encoded, signed) != nil {
			return
		}
		expectedType := SignedType(expected)
		err := VerifyRecoverySigned(signed, purpose, expectedType, publicKeySha256[:])
		if err != nil {
			return
		}
		if !bytes.Equal(signed.GetKeyId(), publicKeySha256[:]) || !bytes.Equal(signed.GetPublicKey(), publicKey) ||
			expectedType != signedType || !bytes.Equal(signed.GetBody(), testBody) {
			t.Fatalf("verified type %d with key_id %x and body %x", expected, signed.GetKeyId(), signed.GetBody())
		}
	})
}
