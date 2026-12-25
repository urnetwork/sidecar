package cli

// Windows Hello's half of the presence provider on a fake of webauthn.dll: keys of both kinds registering and signing in
// the bytes §16.6's profiles verify, and each refusal's reason for an app's page.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An authenticator in memory that makes keys of one kind.
type testWebauthnCalls struct {
	t       testing.TB
	coseAlg int64
	// the RSA keys' size and the COSE key's exponent
	rsaBitCount int
	exponent    []byte
	flags       byte
	isReady     bool
	readyErr    error
	// what every prompt answers, nil to sign
	err error

	credentialIdKeys map[string]crypto.Signer
	// the types of the client data it was asked over
	ceremonies []string
}

func newTestWebauthnCalls(t testing.TB, coseAlg int64) *testWebauthnCalls {
	return &testWebauthnCalls{
		t: t, coseAlg: coseAlg, rsaBitCount: 2048, exponent: []byte{1, 0, 1}, flags: urFidoFlagUserPresent | urFidoFlagUserVerified, isReady: true,
		credentialIdKeys: map[string]crypto.Signer{},
	}
}

func (self *testWebauthnCalls) isSetUp() (bool, error) {
	return self.isReady, self.readyErr
}

func (self *testWebauthnCalls) authenticatorData(flags byte, attested []byte) []byte {
	rpIdHash := sha256.Sum256([]byte("ur.io"))
	return append(append(append(rpIdHash[:], flags), 0, 0, 0, 1), attested...)
}

func (self *testWebauthnCalls) saw(clientData []byte) {
	ceremony := struct {
		Type   string `json:"type"`
		Origin string `json:"origin"`
	}{}
	if err := json.Unmarshal(clientData, &ceremony); err != nil || ceremony.Origin != "https://ur.io" {
		self.t.Errorf("client data %s: %v", clientData, err)
	}
	self.ceremonies = append(self.ceremonies, ceremony.Type)
}

func (self *testWebauthnCalls) makeCredential(ctx context.Context, clientData []byte, userId []byte, coseAlgs []int64) ([]byte, error) {
	self.saw(clientData)
	if self.err != nil {
		return nil, self.err
	}
	if !slices.Contains(coseAlgs, self.coseAlg) || len(userId) != 16 {
		self.t.Fatalf("asked for %v, user id %x", coseAlgs, userId)
	}
	var key crypto.Signer
	var coseKey urCborMap
	switch self.coseAlg {
	case urFidoCoseEs256:
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			self.t.Fatal(err)
		}
		point, err := ecKey.PublicKey.Bytes()
		if err != nil {
			self.t.Fatal(err)
		}
		key, coseKey = ecKey, urCborMap{
			{Key: int64(1), Value: urFidoCoseKeyTypeEc2}, {Key: int64(3), Value: self.coseAlg}, {Key: int64(-1), Value: urFidoCoseCurveP256},
			{Key: int64(-2), Value: point[1:33]}, {Key: int64(-3), Value: point[33:]},
		}
	default:
		rsaKey, err := rsa.GenerateKey(rand.Reader, self.rsaBitCount)
		if err != nil {
			self.t.Fatal(err)
		}
		key, coseKey = rsaKey, urCborMap{
			{Key: int64(1), Value: urWebauthnCoseKeyTypeRsa}, {Key: int64(3), Value: self.coseAlg},
			{Key: int64(-1), Value: rsaKey.N.Bytes()}, {Key: int64(-2), Value: self.exponent},
		}
	}
	credentialId := make([]byte, 32)
	if _, err := rand.Read(credentialId); err != nil {
		self.t.Fatal(err)
	}
	self.credentialIdKeys[string(credentialId)] = key
	attested := binary.BigEndian.AppendUint16(bytes.Repeat([]byte{0xa6}, 16), uint16(len(credentialId)))
	attested, err := urCborAppend(append(attested, credentialId...), coseKey)
	if err != nil {
		self.t.Fatal(err)
	}
	return self.authenticatorData(self.flags|urFidoFlagAttested, attested), nil
}

func (self *testWebauthnCalls) getAssertion(ctx context.Context, clientData []byte, credentialId []byte) ([]byte, []byte, error) {
	self.saw(clientData)
	if self.err != nil {
		return nil, nil, self.err
	}
	key, ok := self.credentialIdKeys[string(credentialId)]
	if !ok {
		return nil, nil, &urWebauthnError{code: urWebauthnKeyNotFound}
	}
	authenticatorData := self.authenticatorData(self.flags, nil)
	clientDataHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(bytes.Clone(authenticatorData), clientDataHash[:]...))
	signature, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
	return authenticatorData, signature, err
}

func (self *testWebauthnCalls) deleteCredential(credentialId []byte) error {
	delete(self.credentialIdKeys, string(credentialId))
	return nil
}

func newTestWebauthnProvider(t *testing.T, calls urWebauthnCalls) *urWebauthnProvider {
	return newUrWebauthnProvider(t.TempDir(), calls, defaultUrFidoSettings(), sidecar.NewNoopLogger())
}

// What a page is told of err, "" for a failure without a reason.
func testRefusedAs(err error) string {
	if change, err := urPresenceKeyChangeOf(err); err == nil {
		return change.Refused
	}
	return ""
}

// A key of either kind registers in its profile's form and countersigns a decision that VerifyPresenceSigned passes,
// ES256 with a fmt none attestation that hides the authenticator's model and RS256 with none; it is held across a fresh
// provider on the same directory, and a removal takes it out of the system's list too.
func TestWebauthnKeysOfBothKindsVerify(t *testing.T) {
	for coseAlg, alg := range map[int64]bridge.KeyAlg{
		urFidoCoseEs256: bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256, urWebauthnCoseRs256: bridge.KeyAlg_KEY_ALG_WEBAUTHN_RS256,
	} {
		t.Run(alg.String(), func(t *testing.T) {
			calls := newTestWebauthnCalls(t, coseAlg)
			provider := newTestWebauthnProvider(t, calls)
			if reason := provider.presenceReason(); reason != "" {
				t.Fatalf("no key can be made: %q", reason)
			}
			handle, err := provider.Register(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if handle.Alg != alg || len(handle.KeyId) != 16 || !provider.Holds(handle.KeyId) {
				t.Fatalf("the handle: %+v", handle)
			}
			if label, err := sidecar.VerifyPresenceAttestation(testFidoKeyRegister(handle), time.Now().UnixMilli()); err != nil || label != sidecar.PresenceLabelAsserted {
				t.Errorf("the attestation: %s, %v", label, err)
			}
			if (len(handle.Attestation) == 0) != (alg == bridge.KeyAlg_KEY_ALG_WEBAUTHN_RS256) || bytes.Contains(handle.Attestation, bytes.Repeat([]byte{0xa6}, 16)) {
				t.Errorf("the attestation: %x", handle.Attestation)
			}
			row := &bridge.KeyRow{KeyId: handle.KeyId, Alg: handle.Alg, PublicKey: handle.PublicKey, Purpose: bridge.KeyPurpose_KEY_PURPOSE_PRESENCE}
			identityKey := bridge.TestSigningKey("ur webauthn deciding device")
			signerId := sidecar.NewId().Bytes()
			body := []byte("a decision's body, as signed")
			decisionType := bridge.SignedType_SIGNED_APPROVAL_DECISION
			root, err := bridge.PresenceActRoot([][sha256.Size]byte{bridge.SignedBytesSha256(sidecar.ApprovalPurpose, decisionType, body)})
			if err != nil {
				t.Fatal(err)
			}
			evidence, err := provider.Assert(t.Context(), handle.KeyId, bridge.PresenceActBytes(signerId, 1, root))
			if err != nil {
				t.Fatal(err)
			}
			evidence.ActSize = 1
			signed := &bridge.Signed{
				Body: body, SignerId: signerId, Signature: identityKey.Sign(sidecar.ApprovalPurpose, decisionType, body),
				Type: uint32(decisionType), Webauthn: evidence,
			}
			if err := sidecar.VerifyPresenceSigned(signed, sidecar.ApprovalPurpose, decisionType, identityKey.PublicKey(), row); err != nil {
				t.Errorf("the assertion does not verify: %v", err)
			}
			if !slices.Equal(calls.ceremonies, []string{"webauthn.create", "webauthn.get"}) {
				t.Errorf("asked for %v", calls.ceremonies)
			}

			reopened := newUrWebauthnProvider(filepath.Dir(provider.credentials.path), calls, defaultUrFidoSettings(), sidecar.NewNoopLogger())
			if !reopened.Holds(handle.KeyId) || reopened.Holds([]byte("another key")) {
				t.Error("the credentials file does not hold its key, or holds another")
			}
			if err := reopened.Remove(handle.KeyId); err != nil || reopened.Holds(handle.KeyId) || len(calls.credentialIdKeys) != 0 {
				t.Errorf("removal: %v, %d keys stay", err, len(calls.credentialIdKeys))
			}
			if _, err := reopened.Assert(t.Context(), handle.KeyId, body); !errors.Is(err, sidecar.ErrPresenceNoKey) {
				t.Errorf("an assertion of a removed key: %v", err)
			}
		})
	}
}

// A page says why Windows made or signed nothing, and a failure that nobody can act on stays an error.
func TestWebauthnNamesWhatRefused(t *testing.T) {
	calls := newTestWebauthnCalls(t, urFidoCoseEs256)
	provider := newTestWebauthnProvider(t, calls)
	handle, err := provider.Register(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		err       error
		making    string
		asserting string
	}{
		{&urWebauthnError{code: urWebauthnCancelled}, "refused", "refused"},
		{&urWebauthnError{code: urWebauthnCancelledByPerson}, "refused", "refused"},
		{&urWebauthnError{code: urWebauthnTimeout}, "refused", "refused"},
		{context.DeadlineExceeded, "refused", "refused"},
		{&urWebauthnError{code: urWebauthnKeyNotFound}, "unsupported", "lost"},
		{&urWebauthnError{code: urWebauthnDeviceNotFound}, "unsupported", "lost"},
		{&urWebauthnError{code: urWebauthnNotSupported}, "unsupported", "unsupported"},
		{&urWebauthnError{code: urWebauthnKeyNotSupported}, "unsupported", "unsupported"},
		{&urWebauthnError{code: 0x80090027}, "", ""},
		{context.Canceled, "", ""},
	} {
		calls.err = test.err
		if _, err := provider.Register(t.Context()); !errors.Is(err, test.err) || testRefusedAs(err) != test.making {
			t.Errorf("making, %v: %q, want %q", test.err, testRefusedAs(err), test.making)
		}
		if _, err := provider.Assert(t.Context(), handle.KeyId, []byte("m")); !errors.Is(err, test.err) || testRefusedAs(err) != test.asserting {
			t.Errorf("asserting, %v: %q, want %q", test.err, testRefusedAs(err), test.asserting)
		}
	}
	calls.isReady = false
	if reason := provider.presenceReason(); reason != "no_passcode" {
		t.Errorf("Windows Hello isn't set up: %q", reason)
	}
	calls.readyErr = &urWebauthnError{code: urWebauthnNotSupported}
	if reason := provider.presenceReason(); reason != "unsupported" {
		t.Errorf("Windows doesn't say: %q", reason)
	}
}

// What is no key of §16.6's profiles registers nothing: a key made without the person's check, an RSA key that is too
// short or has another exponent, and an algorithm nobody asked for.
func TestWebauthnRefusesAKeyOfNoProfile(t *testing.T) {
	for name, change := range map[string]func(calls *testWebauthnCalls){
		"unverified":     func(calls *testWebauthnCalls) { calls.flags = urFidoFlagUserPresent },
		"1024 bits":      func(calls *testWebauthnCalls) { calls.rsaBitCount = 1024 },
		"exponent 3":     func(calls *testWebauthnCalls) { calls.exponent = []byte{3} },
		"exponent as 0s": func(calls *testWebauthnCalls) { calls.exponent = []byte{0, 1, 0, 1} },
	} {
		calls := newTestWebauthnCalls(t, urWebauthnCoseRs256)
		change(calls)
		if handle, err := newTestWebauthnProvider(t, calls).Register(t.Context()); err == nil {
			t.Errorf("%s registered: %+v", name, handle)
		}
	}
	// an assertion the person wasn't checked for
	calls := newTestWebauthnCalls(t, urWebauthnCoseRs256)
	provider := newTestWebauthnProvider(t, calls)
	handle, err := provider.Register(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	calls.flags = urFidoFlagUserPresent
	if _, err := provider.Assert(t.Context(), handle.KeyId, []byte("m")); !errors.Is(err, errUrFidoUnverified) {
		t.Errorf("an unverified assertion: %v", err)
	}
}
