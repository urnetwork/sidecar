// VerifyWindowDelegation's forwarding path (§17.9's verify row, D-BRIDGE-17, owner decision 197; DESIGN-DETAILS
// 4.2.2): a delegation whose signer_id is a 32-byte delegation_id verifies only under the forwarding key the host's
// state lists for that id, for the sidecar it is listed under, with key_id that key's SigningKeyHash. The forwarding
// key is a double signing key (§6.9; owner decision 821): both halves of its signature must verify, and a key the
// Signed carries must be the listed one. Each mismatch alone refuses beside its positive twin, the path is chosen by
// the signer's length and never by trying keys (QD-093), and testdata/bridge/delegation/forwarding_vectors.json holds
// fixed vectors, their ML-DSA halves deterministic, a verifier on any leg reads as a consumer does.
//
// To rewrite the file after a deliberate format change, with its diff reviewed:
//
//	go test ./protocol/bridge -run '^TestForwardingDelegationVectorsAreByteEqual$' -update-delegation-vectors

package bridge

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"google.golang.org/protobuf/proto"
)

// Relative to this package, as go test runs it on every leg.
const testForwardVectorsPath = "../../testdata/bridge/delegation/forwarding_vectors.json"

// Synthetic forwarding Delegations: the subject's live one, another sidecar's live one, and one the state lists
// nowhere, as a superseded or revoked one is. Their keys are double signing keys.
var (
	testForwardDelegationId      = bytes.Repeat([]byte{0xf1}, sha256.Size)
	testForwardKey               = testForwardDoubleKey(bytes.Repeat([]byte{0xf2}, SigningKeySeedSize))
	testForwardOtherDelegationId = bytes.Repeat([]byte{0xe1}, sha256.Size)
	testForwardOtherKey          = testForwardDoubleKey(bytes.Repeat([]byte{0xe2}, SigningKeySeedSize))
	testForwardGoneDelegationId  = bytes.Repeat([]byte{0xd1}, sha256.Size)
	testForwardGoneKey           = testForwardDoubleKey(bytes.Repeat([]byte{0xd2}, SigningKeySeedSize))
)

// The forwarding key of a test seed: a double signing key, as every forwarding key is (owner decision 821).
func testForwardDoubleKey(seed []byte) *SigningKey {
	key, err := NewSigningKey(seed)
	if err != nil {
		panic(err)
	}
	return key
}

// key's double signature over body as signedType under purpose window-delegation, its ML-DSA half deterministic so
// the vectors rebuild to the byte.
func testForwardSignature(t testing.TB, key *SigningKey, signedType SignedType, body []byte) []byte {
	t.Helper()
	signature, err := key.signDeterministic(SignedPurposeWindowDelegation, signedType, body)
	if err != nil {
		t.Fatal(err)
	}
	return signature
}

// The host's check with the subject's and another sidecar's forwarding Delegations live.
func testForwardCheck() *WindowDelegationCheck {
	check := testDelegationCheck()
	check.ForwardingKey = func(delegationId []byte) ([]byte, []byte, bool) {
		switch {
		case bytes.Equal(delegationId, testForwardDelegationId):
			return testDelegationSubjectId, testForwardKey.PublicKey(), true
		case bytes.Equal(delegationId, testForwardOtherDelegationId):
			return testDelegationOtherId, testForwardOtherKey.PublicKey(), true
		default:
			return nil, nil, false
		}
	}
	return check
}

// A Signed's bytes over body as signedType, by key, as a forwarding signer writes one: signer_id the Delegation's id,
// key_id the SigningKeyHash of keyOf, and keyOf carried in public_key, the key the signer claims.
func testForwardSign(t testing.TB, key *SigningKey, delegationId []byte, keyOf []byte, signedType SignedType, body []byte) []byte {
	t.Helper()
	keyHash := SigningKeyHash(keyOf)
	return testDelegationMarshal(t, &Signed{
		Body:      body,
		SignerId:  delegationId,
		KeyId:     keyHash[:],
		Signature: testForwardSignature(t, key, signedType, body),
		Type:      uint32(signedType),
		PublicKey: bytes.Clone(keyOf),
	})
}

// A delegation signed by the subject's live forwarding key.
func testForwardSigned(t testing.TB, delegation *WindowDelegation) []byte {
	t.Helper()
	return testForwardSign(t, testForwardKey, testForwardDelegationId, testForwardKey.PublicKey(),
		SignedType_SIGNED_WINDOW_DELEGATION, testDelegationBody(t, delegation))
}

// body signed by the subject's forwarding key under its 16-byte sidecar_id, as the identity key signs: the path that
// takes the identity key alone.
func testForwardUnderSidecarId(t testing.TB, body []byte) []byte {
	t.Helper()
	return testDelegationMarshal(t, &Signed{
		Body:      body,
		SignerId:  testDelegationSubjectId,
		Signature: testForwardSignature(t, testForwardKey, SignedType_SIGNED_WINDOW_DELEGATION, body),
		Type:      uint32(SignedType_SIGNED_WINDOW_DELEGATION),
	})
}

// The file. Every bytes value is lowercase hex.
type testForwardVectors struct {
	Comment string `json:"comment"`
	NowMs   int64  `json:"now_ms"`
	// the one admitted subject, its identity key, and the forwarding Delegation the state lists live for it
	SubjectSidecarId    string                `json:"subject_sidecar_id"`
	SubjectPublicKey    string                `json:"subject_public_key"`
	ForwardDelegationId string                `json:"forward_delegation_id"`
	ForwardPublicKey    string                `json:"forward_public_key"`
	NetworkId           string                `json:"network_id"`
	WindowClientId      string                `json:"window_client_id"`
	WindowClientKey     string                `json:"window_client_public_key"`
	TargetSidecarId     string                `json:"target_sidecar_id"`
	Cases               []*testDelegationCase `json:"cases"`
}

// The cases, built from fixed seeds: the positive twin first, then each fault alone. The file's host lists one
// forwarding Delegation, the subject's, so another sidecar's and a superseded or revoked one are ids it does not list.
func testForwardVectorCases(t testing.TB) []*testDelegationCase {
	t.Helper()
	cases := []*testDelegationCase{}
	add := func(name string, signedBytes []byte, refusal string) {
		cases = append(cases, &testDelegationCase{Name: name, Signed: hex.EncodeToString(signedBytes), Refusal: refusal})
	}
	forwardPublicKey := testForwardKey.PublicKey()
	body := testDelegationBody(t, testDelegation())

	add("valid under the forwarding key", testForwardSigned(t, testDelegation()), "")
	add("a forwarding Delegation the state does not list", testForwardSign(t, testForwardGoneKey, testForwardGoneDelegationId,
		testForwardGoneKey.PublicKey(), SignedType_SIGNED_WINDOW_DELEGATION, body), "signer")
	add("another key under the forwarding Delegation's id", testForwardSign(t, testForwardGoneKey, testForwardDelegationId,
		forwardPublicKey, SignedType_SIGNED_WINDOW_DELEGATION, body), "signature")
	add("a key_id that is another key's", testForwardSign(t, testForwardKey, testForwardDelegationId,
		testForwardGoneKey.PublicKey(), SignedType_SIGNED_WINDOW_DELEGATION, body), "signer")
	forwardKeyHash := SigningKeyHash(forwardPublicKey)
	add("the identity key under the forwarding Delegation's id", testDelegationMarshal(t, &Signed{
		Body:      body,
		SignerId:  testForwardDelegationId,
		KeyId:     forwardKeyHash[:],
		Signature: testDelegationSubjectKey.Sign(SignedPurposeWindowDelegation, SignedType_SIGNED_WINDOW_DELEGATION, body),
		Type:      uint32(SignedType_SIGNED_WINDOW_DELEGATION),
		PublicKey: forwardPublicKey,
	}), "signature")
	add("the forwarding key under the subject's sidecar_id", testForwardUnderSidecarId(t, body), "signature")

	// a double signature with one half that is not the key's: each half alone refuses the whole
	for _, half := range []struct {
		name  string
		start int
	}{{"its Ed25519 half", 0}, {"its ML-DSA-65 half", ed25519.SignatureSize}} {
		signed := &Signed{}
		if err := proto.Unmarshal(testForwardSigned(t, testDelegation()), signed); err != nil {
			t.Fatal(err)
		}
		signed.Signature[half.start] ^= 0x01
		add("a double signature with "+half.name+" broken", testDelegationMarshal(t, signed), "signature")
	}
	edOnly := &Signed{}
	if err := proto.Unmarshal(testForwardSigned(t, testDelegation()), edOnly); err != nil {
		t.Fatal(err)
	}
	edOnly.Signature = edOnly.Signature[:ed25519.SignatureSize]
	add("the Ed25519 half of the signature alone", testDelegationMarshal(t, edOnly), "signature")
	add("share certificate type", testForwardSign(t, testForwardKey, testForwardDelegationId, forwardPublicKey,
		SignedType_SIGNED_SHARE_CERT, body), "type")

	shortKeyId := &Signed{}
	if err := proto.Unmarshal(testForwardSigned(t, testDelegation()), shortKeyId); err != nil {
		t.Fatal(err)
	}
	shortKeyId.KeyId = shortKeyId.KeyId[:16]
	add("a 32-byte signer with a 16-byte key_id", testDelegationMarshal(t, shortKeyId), "malformed")

	noKeyId := &Signed{}
	if err := proto.Unmarshal(testForwardSigned(t, testDelegation()), noKeyId); err != nil {
		t.Fatal(err)
	}
	noKeyId.KeyId = nil
	add("a 32-byte signer with no key_id", testDelegationMarshal(t, noKeyId), "malformed")

	otherSubject := testDelegation()
	otherSubject.SubjectSidecarId = testDelegationOtherId
	add("another subject than the forwarding Delegation's sidecar", testForwardSigned(t, otherSubject), "signer")

	expired := testDelegation()
	expired.NotAfterMs = testDelegationNowMs
	add("expired", testForwardSigned(t, expired), "expired")

	wrongTarget := testDelegation()
	wrongTarget.TargetSidecarId = testDelegationOtherId
	add("wrong target", testForwardSigned(t, wrongTarget), "mismatch")

	share := testDelegation()
	share.ShareId = testDelegationOtherId
	add("a share", testForwardSigned(t, share), "share")
	return cases
}

// The whole file's bytes, built on this leg.
func testForwardVectorBytes(t testing.TB) []byte {
	t.Helper()
	check := testDelegationCheck()
	vectors := &testForwardVectors{
		Comment: "WindowDelegation vectors for the forwarding path (sidecar design §17.9, D-BRIDGE-17, owner decisions " +
			"197 and 821): each case's signed is the Signed bytes a contract carries, verified against the host's view below " +
			"at now_ms, where subject_sidecar_id is the one admitted identity and forward_delegation_id the one forwarding " +
			"Delegation the state lists live, for that subject, with forward_public_key, a double signing key (Ed25519 || " +
			"ML-DSA-65, 1,984 bytes) whose signature is both halves (3,373 bytes); refusal names the check that refuses it, " +
			"empty for one that verifies. Synthetic ids and keys from fixed seeds, the ML-DSA halves signed deterministically.",
		NowMs:               check.NowMs,
		SubjectSidecarId:    hex.EncodeToString(testDelegationSubjectId),
		SubjectPublicKey:    hex.EncodeToString(testDelegationSubjectKey.PublicKey()),
		ForwardDelegationId: hex.EncodeToString(testForwardDelegationId),
		ForwardPublicKey:    hex.EncodeToString(testForwardKey.PublicKey()),
		NetworkId:           hex.EncodeToString(check.NetworkId),
		WindowClientId:      hex.EncodeToString(check.WindowClientId),
		WindowClientKey:     hex.EncodeToString(check.WindowClientPublicKey),
		TargetSidecarId:     hex.EncodeToString(check.TargetSidecarId),
		Cases:               testForwardVectorCases(t),
	}
	encoded, err := json.MarshalIndent(vectors, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(encoded, '\n')
}

func TestForwardingDelegationVectorsAreByteEqual(t *testing.T) {
	built := testForwardVectorBytes(t)
	if *testUpdateDelegationVectors {
		if err := os.WriteFile(testForwardVectorsPath, built, 0644); err != nil {
			t.Fatal(err)
		}
		return
	}
	held, err := os.ReadFile(testForwardVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(built, held) {
		t.Fatalf("%s differs from what this leg builds; rewrite it with -update-delegation-vectors and read the diff", testForwardVectorsPath)
	}
}

// The file read as a consumer reads it, with the public keys it holds and nothing else.
func TestForwardingDelegationVectorsVerify(t *testing.T) {
	held, err := os.ReadFile(testForwardVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	vectors := &testForwardVectors{}
	if err := json.Unmarshal(held, vectors); err != nil {
		t.Fatal(err)
	}
	decode := func(value string) []byte {
		decoded, err := hex.DecodeString(value)
		if err != nil {
			t.Fatal(err)
		}
		return decoded
	}
	subjectId, subjectKey := decode(vectors.SubjectSidecarId), decode(vectors.SubjectPublicKey)
	forwardDelegationId, forwardKey := decode(vectors.ForwardDelegationId), decode(vectors.ForwardPublicKey)
	check := &WindowDelegationCheck{
		NetworkId:             decode(vectors.NetworkId),
		WindowClientId:        decode(vectors.WindowClientId),
		WindowClientPublicKey: decode(vectors.WindowClientKey),
		TargetSidecarId:       decode(vectors.TargetSidecarId),
		NowMs:                 vectors.NowMs,
		IdentityKey: func(sidecarId []byte) ([]byte, bool) {
			return subjectKey, bytes.Equal(sidecarId, subjectId)
		},
		ForwardingKey: func(delegationId []byte) ([]byte, []byte, bool) {
			return subjectId, forwardKey, bytes.Equal(delegationId, forwardDelegationId)
		},
	}
	if len(vectors.Cases) < 2 || vectors.Cases[0].Refusal != "" {
		t.Fatal("the file holds no positive twin first")
	}
	for _, testCase := range vectors.Cases {
		admission, err := VerifyWindowDelegationAdmission(decode(testCase.Signed), check)
		if got := testDelegationRefusal(err); got != testCase.Refusal {
			t.Errorf("%s: refusal %q, want %q", testCase.Name, got, testCase.Refusal)
		}
		if (err == nil) != (admission != nil) {
			t.Errorf("%s: an admission beside the error %v", testCase.Name, err)
		}
		if admission != nil && !bytes.Equal(admission.ForwardDelegationId, forwardDelegationId) {
			t.Errorf("%s: admitted without naming the forwarding Delegation", testCase.Name)
		}
	}
}

// The positive twin: the delegation as signed, and the forwarding Delegation whose key admitted it. The identity path
// names none.
func TestVerifyForwardingDelegationPasses(t *testing.T) {
	admission, err := VerifyWindowDelegationAdmission(testForwardSigned(t, testDelegation()), testForwardCheck())
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(admission.Delegation, testDelegation()) || !bytes.Equal(admission.ForwardDelegationId, testForwardDelegationId) {
		t.Fatalf("admitted %v under %x", admission.Delegation, admission.ForwardDelegationId)
	}
	identity, err := VerifyWindowDelegationAdmission(testDelegationSigned(t, testDelegation()), testForwardCheck())
	if err != nil {
		t.Fatal(err)
	}
	if len(identity.ForwardDelegationId) != 0 {
		t.Fatalf("an identity-key delegation named the forwarding Delegation %x", identity.ForwardDelegationId)
	}
}

// Each fault of the forwarding path alone refuses with its own error, and the twin of each passes: another sidecar's
// forwarding key, a superseded or revoked one, which the state lists nowhere, a host that admits no forwarding key, a
// share certificate's type, a 32-byte signer with a 16-byte key_id, a listed key that is no double key, a carried key
// that is not the listed one, and a signature's Ed25519 half alone.
func TestVerifyForwardingDelegationRefusesEachMismatchAlone(t *testing.T) {
	forwardPublicKey := testForwardKey.PublicKey()
	otherPublicKey := testForwardOtherKey.PublicKey()
	body := testDelegationBody(t, testDelegation())
	valid := testForwardSigned(t, testDelegation())
	shortKeyId := &Signed{}
	if err := proto.Unmarshal(valid, shortKeyId); err != nil {
		t.Fatal(err)
	}
	shortKeyId.KeyId = shortKeyId.KeyId[:16]
	carriedOther := &Signed{}
	if err := proto.Unmarshal(valid, carriedOther); err != nil {
		t.Fatal(err)
	}
	carriedOther.PublicKey = otherPublicKey
	edOnly := &Signed{}
	if err := proto.Unmarshal(valid, edOnly); err != nil {
		t.Fatal(err)
	}
	edOnly.Signature = edOnly.Signature[:ed25519.SignatureSize]
	withEvidence := &Signed{}
	if err := proto.Unmarshal(valid, withEvidence); err != nil {
		t.Fatal(err)
	}
	withEvidence.Webauthn = &WebAuthnEvidence{KeyId: bytes.Repeat([]byte{1}, SigningKeyHashSize)}
	cases := []struct {
		name    string
		signed  []byte
		mutate  func(check *WindowDelegationCheck)
		refusal error
	}{
		{
			// its Delegation is live, for the other sidecar, and it names this subject
			name: "another sidecar's forwarding key",
			signed: testForwardSign(t, testForwardOtherKey, testForwardOtherDelegationId, otherPublicKey,
				SignedType_SIGNED_WINDOW_DELEGATION, body),
			refusal: ErrWindowDelegationSigner,
		},
		{
			name: "another sidecar's forwarding key under the subject's Delegation",
			signed: testForwardSign(t, testForwardOtherKey, testForwardDelegationId, forwardPublicKey,
				SignedType_SIGNED_WINDOW_DELEGATION, body),
			refusal: ErrSignedSignature,
		},
		{
			name: "a superseded forwarding key",
			signed: testForwardSign(t, testForwardGoneKey, testForwardGoneDelegationId, testForwardGoneKey.PublicKey(),
				SignedType_SIGNED_WINDOW_DELEGATION, body),
			refusal: ErrWindowDelegationSigner,
		},
		{
			name:   "a revoked forwarding key",
			signed: valid,
			mutate: func(check *WindowDelegationCheck) {
				check.ForwardingKey = func(delegationId []byte) ([]byte, []byte, bool) { return nil, nil, false }
			},
			refusal: ErrWindowDelegationSigner,
		},
		{
			name:    "a host that admits no forwarding key",
			signed:  valid,
			mutate:  func(check *WindowDelegationCheck) { check.ForwardingKey = nil },
			refusal: ErrWindowDelegationSigner,
		},
		{
			name: "a share certificate's type",
			signed: testForwardSign(t, testForwardKey, testForwardDelegationId, forwardPublicKey,
				SignedType_SIGNED_SHARE_CERT, body),
			refusal: ErrSignedTypeMismatch,
		},
		{
			name:    "a 32-byte signer with a 16-byte key_id",
			signed:  testDelegationMarshal(t, shortKeyId),
			refusal: ErrWindowDelegationMalformed,
		},
		{
			name: "a key_id that is not the listed key's",
			signed: testForwardSign(t, testForwardKey, testForwardDelegationId, otherPublicKey,
				SignedType_SIGNED_WINDOW_DELEGATION, body),
			refusal: ErrWindowDelegationSigner,
		},
		{
			name:   "a listed key of the wrong length",
			signed: valid,
			mutate: func(check *WindowDelegationCheck) {
				check.ForwardingKey = func(delegationId []byte) ([]byte, []byte, bool) {
					return testDelegationSubjectId, forwardPublicKey[:16], true
				}
			},
			refusal: ErrWindowDelegationSigner,
		},
		{
			// one form at a landing: a forwarding key is a double key, never its Ed25519 half alone
			name:   "an Ed25519 key listed for the Delegation",
			signed: valid,
			mutate: func(check *WindowDelegationCheck) {
				check.ForwardingKey = func(delegationId []byte) ([]byte, []byte, bool) {
					return testDelegationSubjectId, forwardPublicKey[:ed25519.PublicKeySize], true
				}
			},
			refusal: ErrWindowDelegationSigner,
		},
		{
			name:    "a carried key that is not the listed one",
			signed:  testDelegationMarshal(t, carriedOther),
			refusal: ErrSignedKey,
		},
		{
			name:    "the Ed25519 half of the signature alone",
			signed:  testDelegationMarshal(t, edOnly),
			refusal: ErrSignedSignature,
		},
		{
			name:    "presence evidence beside a forwarding signature",
			signed:  testDelegationMarshal(t, withEvidence),
			refusal: ErrSignedEvidence,
		},
	}
	for _, testCase := range cases {
		check := testForwardCheck()
		if testCase.mutate != nil {
			testCase.mutate(check)
		}
		if _, err := VerifyWindowDelegationAdmission(testCase.signed, check); !errors.Is(err, testCase.refusal) {
			t.Errorf("%s: %v, want %v", testCase.name, err, testCase.refusal)
		}
		// the twin: the subject's own forwarding key, against the same host unchanged
		if _, err := VerifyWindowDelegationAdmission(valid, testForwardCheck()); err != nil {
			t.Errorf("%s's twin: %v", testCase.name, err)
		}
	}
}

// QD-093: the path is the signer_id's length. A 16-byte signer asks only for an identity key and a 32-byte one only
// for a forwarding key, whatever either would have answered, and each is asked once.
func TestWindowDelegationPathIsBySignerLength(t *testing.T) {
	identityLookups, forwardLookups := 0, 0
	check := testForwardCheck()
	identityKey, forwardingKey := check.IdentityKey, check.ForwardingKey
	check.IdentityKey = func(sidecarId []byte) ([]byte, bool) {
		identityLookups += 1
		return identityKey(sidecarId)
	}
	check.ForwardingKey = func(delegationId []byte) ([]byte, []byte, bool) {
		forwardLookups += 1
		return forwardingKey(delegationId)
	}
	if _, err := VerifyWindowDelegationAdmission(testForwardSigned(t, testDelegation()), check); err != nil {
		t.Fatal(err)
	}
	if identityLookups != 0 || forwardLookups != 1 {
		t.Fatalf("a 32-byte signer made %d identity and %d forwarding lookups", identityLookups, forwardLookups)
	}
	identityLookups, forwardLookups = 0, 0
	// the forwarding key under the subject's sidecar_id: the identity key alone is tried, and refuses it
	crossed := testForwardUnderSidecarId(t, testDelegationBody(t, testDelegation()))
	if _, err := VerifyWindowDelegationAdmission(crossed, check); !errors.Is(err, ErrSignedSignature) {
		t.Fatalf("the forwarding key under a sidecar_id: %v", err)
	}
	if identityLookups != 1 || forwardLookups != 0 {
		t.Fatalf("a 16-byte signer made %d identity and %d forwarding lookups", identityLookups, forwardLookups)
	}
}

// What WindowDelegationSigned writes for a forwarding signer verifies, and it refuses a signer whose ids no verifier
// reads.
func TestWindowDelegationSignedByAForwardingKey(t *testing.T) {
	keyId := SigningKeyHash(testForwardKey.PublicKey())
	sign := func(signerId []byte, keyId []byte) func(purpose string, signedType SignedType, body []byte) (*Signed, error) {
		return func(purpose string, signedType SignedType, body []byte) (*Signed, error) {
			signature, err := testForwardKey.signDeterministic(purpose, signedType, body)
			if err != nil {
				return nil, err
			}
			return &Signed{
				Body:      body,
				SignerId:  signerId,
				KeyId:     keyId,
				Signature: signature,
				Type:      uint32(signedType),
				PublicKey: testForwardKey.PublicKey(),
			}, nil
		}
	}
	signedBytes, err := WindowDelegationSigned(testDelegation(), sign(testForwardDelegationId, keyId[:]), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(signedBytes, testForwardSigned(t, testDelegation())) {
		t.Fatal("not the bytes a forwarding signer writes")
	}
	if _, err := VerifyWindowDelegationAdmission(signedBytes, testForwardCheck()); err != nil {
		t.Fatal(err)
	}
	refused := []struct {
		name     string
		signerId []byte
		keyId    []byte
	}{
		{name: "a 32-byte signer with no key_id", signerId: testForwardDelegationId},
		{name: "a 32-byte signer with a 16-byte key_id", signerId: testForwardDelegationId, keyId: keyId[:16]},
		{name: "a signer of another length", signerId: testForwardDelegationId[:20], keyId: keyId[:]},
	}
	for _, testCase := range refused {
		if _, err := WindowDelegationSigned(testDelegation(), sign(testCase.signerId, testCase.keyId), nil); !errors.Is(err, ErrWindowDelegationMalformed) {
			t.Errorf("%s: %v", testCase.name, err)
		}
	}
	// a share signer's shape on a delegation that names no share is a share's refusal (share_cert_test.go)
	if _, err := WindowDelegationSigned(testDelegation(), sign(testDelegationSubjectId, keyId[:]), nil); !errors.Is(err, ErrWindowDelegationShare) {
		t.Errorf("a 16-byte signer with a key_id: %v", err)
	}
	// a format limit below what a delegation takes refuses it, at the signer and at the verifier
	small := &WindowDelegationSettings{MaxByteCount: 64}
	if _, err := WindowDelegationSigned(testDelegation(), sign(testForwardDelegationId, keyId[:]), small); !errors.Is(err, ErrWindowDelegationMalformed) {
		t.Fatalf("past the signer's bound: %v", err)
	}
	check := testForwardCheck()
	check.Settings = small
	if _, err := VerifyWindowDelegationAdmission(signedBytes, check); !errors.Is(err, ErrWindowDelegationMalformed) {
		t.Fatalf("past the verifier's bound: %v", err)
	}
}
