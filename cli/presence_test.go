// MCP-M3-09's CLI half on fakes: a CTAP2 authenticator in memory behind presence_fido.go's provider, its keys
// registering and asserting in the bytes the root's per-use profile verifies, its refusals failing closed; a
// registration that carries nothing of the authenticator's attestation (owner decision 608); the CBOR codec's canonical
// form and its refusals; and ur keys add-presence, rm and ls, each signing only on a yes on the
// terminal through a Confirm method, with ur login's offer.

package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A CTAP2 authenticator in memory on CTAPHID: one ES256 credential it makes on demand, flags and a forced status a test
// sets, keepalives before each answer.
type testFidoDevice struct {
	t        testing.TB
	settings *urFidoSettings

	stateLock    sync.Mutex
	key          *ecdsa.PrivateKey
	credentialId []byte
	flags        byte
	// a CTAP2 status each CBOR answer carries instead of ok, 0 for none
	status byte
	// another program's reports come between its own, as the HID system hands every reader all of them
	isShared   bool
	keepalives int
	channelId  uint32
	signCount  uint32
	// the request coming in, and the reports going out
	command   byte
	channel   uint32
	length    int
	request   []byte
	sequence  byte
	responses [][]byte
	// what it saw: the client data hashes asked to sign, in order
	signedHashes [][]byte
	// what its makeCredential answers as its attestation, one of the testFidoStatement values, and the statement it
	// answered, as canonical CBOR, nil where it answered none
	statement        string
	createdStatement []byte
}

// What a test authenticator answers a makeCredential with.
const (
	// packed with its vendor's attestation certificate, as a security key answers: the default
	testFidoStatementPacked = ""
	// packed with no attStmt member at all
	testFidoStatementMissing = "missing"
	// fmt none, as an authenticator that attests nothing answers
	testFidoStatementNone = "none"
	// a format §16.6 does not name
	testFidoStatementU2f = "fido-u2f"
)

// The model the test authenticator reports, which no registration carries.
var testFidoAaguid = bytes.Repeat([]byte{0xa6}, 16)

// A packed statement with a synthetic vendor's attestation certificate over signedData (WebAuthn §8.2): the
// certificate's subject, its basic constraints and its aaguid extension as §8.2.1 has them, issued by a vendor CA no
// release pins, and the attestation key's ES256 signature.
func testFidoPackedStatement(t testing.TB, signedData []byte) urCborMap {
	newKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	notBefore := time.Now().Add(-time.Hour)
	notAfter := time.Now().Add(24 * time.Hour)
	vendorKey := newKey()
	vendor := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Synthetic Security Key Vendor Root", Organization: []string{"Synthetic Authenticators"}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	aaguidExtension, err := asn1.Marshal(testFidoAaguid)
	if err != nil {
		t.Fatal(err)
	}
	attestationKey := newKey()
	leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject: pkix.Name{
			Country:            []string{"US"},
			Organization:       []string{"Synthetic Authenticators"},
			OrganizationalUnit: []string{"Authenticator Attestation"},
			CommonName:         "Synthetic Security Key",
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		ExtraExtensions:       []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 45724, 1, 1, 4}, Value: aaguidExtension}},
	}, vendor, &attestationKey.PublicKey, vendorKey)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(signedData)
	signature, err := ecdsa.SignASN1(rand.Reader, attestationKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return urCborMap{{Key: "alg", Value: urFidoCoseEs256}, {Key: "sig", Value: signature}, {Key: "x5c", Value: []any{leaf}}}
}

func newTestFidoDevice(t testing.TB) *testFidoDevice {
	return &testFidoDevice{t: t, settings: defaultUrFidoSettings(), flags: urFidoFlagUserPresent | urFidoFlagUserVerified, keepalives: 2, channelId: 0x01020304}
}

func (self *testFidoDevice) Write(report []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(report) != self.settings.ReportByteCount {
		self.t.Fatalf("a report of %d bytes", len(report))
	}
	channel := binary.BigEndian.Uint32(report)
	if report[4]&0x80 != 0 {
		self.command = report[4]
		self.channel = channel
		self.length = int(binary.BigEndian.Uint16(report[5:]))
		self.request = append([]byte{}, report[7:min(len(report), 7+self.length)]...)
		self.sequence = 0
	} else {
		if channel != self.channel || report[4] != self.sequence {
			self.t.Fatalf("continuation %d on %#x", report[4], channel)
		}
		self.sequence += 1
		self.request = append(self.request, report[5:min(len(report), 5+self.length-len(self.request))]...)
	}
	if len(self.request) < self.length {
		return nil
	}
	self.answerWithLock()
	return nil
}

// Queues the answer to the request just completed.
func (self *testFidoDevice) answerWithLock() {
	switch self.command {
	case urFidoCommandInit:
		answer := append(append([]byte{}, self.request...), 0, 0, 0, 0, 2, 1, 0, 0, 0x04)
		binary.BigEndian.PutUint32(answer[len(self.request):], self.channelId)
		self.queueWithLock(self.channel, urFidoCommandInit, answer)
	case urFidoCommandCbor:
		for range self.keepalives {
			keepalive := make([]byte, self.settings.ReportByteCount)
			binary.BigEndian.PutUint32(keepalive, self.channel)
			keepalive[4] = urFidoCommandKeepalive
			binary.BigEndian.PutUint16(keepalive[5:], 1)
			keepalive[7] = 2
			self.responses = append(self.responses, keepalive)
		}
		self.queueWithLock(self.channel, urFidoCommandCbor, self.ctapWithLock(self.request[0], self.request[1:]))
	default:
		self.t.Fatalf("command %#x", self.command)
	}
}

// One CTAP2 command's answer: status and CBOR.
func (self *testFidoDevice) ctapWithLock(command byte, encoded []byte) []byte {
	if self.status != 0 {
		return []byte{self.status}
	}
	value, _, err := urCborRead(encoded, self.settings.CborDepthCount)
	if err != nil {
		self.t.Fatal(err)
	}
	request := value.(map[any]any)
	rpIdHash := sha256.Sum256([]byte(urPresenceRpId))
	switch command {
	case urFidoMakeCredential:
		if request[int64(2)].(map[any]any)["id"] != urPresenceRpId || request[int64(7)].(map[any]any)["uv"] != true {
			self.t.Fatalf("a makeCredential: %+v", request)
		}
		self.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			self.t.Fatal(err)
		}
		self.credentialId = make([]byte, 80)
		rand.Read(self.credentialId)
		point, err := self.key.PublicKey.Bytes()
		if err != nil {
			self.t.Fatal(err)
		}
		coseKey, err := urCborAppend(nil, urCborMap{
			{Key: int64(1), Value: urFidoCoseKeyTypeEc2}, {Key: int64(3), Value: urFidoCoseEs256}, {Key: int64(-1), Value: urFidoCoseCurveP256},
			{Key: int64(-2), Value: point[1:33]}, {Key: int64(-3), Value: point[33:]},
		})
		if err != nil {
			self.t.Fatal(err)
		}
		authenticatorData := append(append(rpIdHash[:], self.flags|urFidoFlagAttested), 0, 0, 0, 0)
		authenticatorData = append(authenticatorData, testFidoAaguid...)
		authenticatorData = binary.BigEndian.AppendUint16(authenticatorData, uint16(len(self.credentialId)))
		authenticatorData = append(append(authenticatorData, self.credentialId...), coseKey...)
		// a security key answers with its own statement over authData || the client data hash it was asked under
		signedData := append(bytes.Clone(authenticatorData), request[int64(1)].([]byte)...)
		format := "packed"
		var statement urCborMap
		switch self.statement {
		case testFidoStatementPacked:
			statement = testFidoPackedStatement(self.t, signedData)
		case testFidoStatementMissing:
		case testFidoStatementNone:
			format = testFidoStatementNone
			statement = urCborMap{}
		case testFidoStatementU2f:
			format = testFidoStatementU2f
			statement = urCborMap{{Key: "sig", Value: []byte("a statement no check here reads")}, {Key: "x5c", Value: []any{[]byte("a certificate")}}}
		default:
			self.t.Fatalf("statement %q", self.statement)
		}
		self.createdStatement = nil
		members := urCborMap{{Key: int64(1), Value: format}, {Key: int64(2), Value: authenticatorData}}
		if statement != nil {
			self.createdStatement, err = urCborAppend(nil, statement)
			if err != nil {
				self.t.Fatal(err)
			}
			members = append(members, urCborPair{Key: int64(3), Value: statement})
		}
		answer, err := urCborAppend([]byte{urFidoStatusOk}, members)
		if err != nil {
			self.t.Fatal(err)
		}
		return answer
	case urFidoGetAssertion:
		allowed := request[int64(3)].([]any)[0].(map[any]any)["id"].([]byte)
		if self.key == nil || !bytes.Equal(allowed, self.credentialId) {
			return []byte{urFidoStatusNoCredential}
		}
		clientDataHash := request[int64(2)].([]byte)
		self.signedHashes = append(self.signedHashes, append([]byte{}, clientDataHash...))
		self.signCount += 1
		authenticatorData := binary.BigEndian.AppendUint32(append(rpIdHash[:], self.flags), self.signCount)
		digest := sha256.Sum256(append(append([]byte{}, authenticatorData...), clientDataHash...))
		signature, err := ecdsa.SignASN1(rand.Reader, self.key, digest[:])
		if err != nil {
			self.t.Fatal(err)
		}
		answer, err := urCborAppend([]byte{urFidoStatusOk}, urCborMap{
			{Key: int64(1), Value: urCborMap{{Key: "id", Value: self.credentialId}, {Key: "type", Value: "public-key"}}},
			{Key: int64(2), Value: authenticatorData}, {Key: int64(3), Value: signature},
		})
		if err != nil {
			self.t.Fatal(err)
		}
		return answer
	}
	self.t.Fatalf("CTAP2 command %#x", command)
	return nil
}

// Splits an answer into an init packet and continuations.
func (self *testFidoDevice) queueWithLock(channel uint32, command byte, answer []byte) {
	if self.isShared {
		first := len(self.responses)
		defer func() {
			shared := []([]byte){}
			for _, report := range self.responses[first:] {
				other := bytes.Clone(report)
				binary.BigEndian.PutUint32(other, channel^0x01000000)
				shared = append(shared, other, report)
			}
			self.responses = append(self.responses[:first], shared...)
		}()
	}
	report := make([]byte, self.settings.ReportByteCount)
	binary.BigEndian.PutUint32(report, channel)
	report[4] = command
	binary.BigEndian.PutUint16(report[5:], uint16(len(answer)))
	sent := copy(report[7:], answer)
	self.responses = append(self.responses, report)
	for sequence := byte(0); sent < len(answer); sequence += 1 {
		report = make([]byte, self.settings.ReportByteCount)
		binary.BigEndian.PutUint32(report, channel)
		report[4] = sequence
		sent += copy(report[5:], answer[sent:])
		self.responses = append(self.responses, report)
	}
}

func (self *testFidoDevice) Read(ctx context.Context) ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.responses) == 0 {
		return nil, errors.New("the test device has nothing to answer")
	}
	report := self.responses[0]
	self.responses = self.responses[1:]
	return report, nil
}

func (self *testFidoDevice) Close() error {
	return nil
}

// A provider over device, its credentials in a test directory.
func newTestFidoProvider(t *testing.T, device *testFidoDevice) *urFidoProvider {
	return newUrFidoProvider(t.TempDir(), func() ([]urFidoDevice, error) {
		return []urFidoDevice{device}, nil
	}, defaultUrFidoSettings(), sidecar.NewNoopLogger())
}

// A security key registers and asserts in the bytes §16.6's countersign profile verifies: the key's SEC 1 point, and an
// assertion over a decision's act of one, beside the deciding device's double signature, passing VerifyPresenceSigned
// (D-MCP-43), its counter rising and never compared, over CTAPHID continuations and keepalives; and the provider holds
// the key by its id across a fresh provider on the same directory.
func TestFidoRegisterAndAssertVerify(t *testing.T) {
	testFidoRegisterAndAssertVerify(t, newTestFidoDevice(t))
}

// Another program uses the key at the same time: its reports stand between this channel's, in an answer's middle too.
func TestFidoPassesOverAnotherChannelsReports(t *testing.T) {
	device := newTestFidoDevice(t)
	device.isShared = true
	testFidoRegisterAndAssertVerify(t, device)
}

func testFidoRegisterAndAssertVerify(t *testing.T, device *testFidoDevice) {
	t.Helper()
	provider := newTestFidoProvider(t, device)
	handle, err := provider.Register(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if handle.Alg != bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256 || len(handle.PublicKey) != 65 || len(handle.KeyId) != 16 || !provider.Holds(handle.KeyId) {
		t.Fatalf("the handle: %+v", handle)
	}
	row := &bridge.KeyRow{KeyId: handle.KeyId, Alg: handle.Alg, PublicKey: handle.PublicKey, Purpose: bridge.KeyPurpose_KEY_PURPOSE_PRESENCE}
	identityKey := bridge.TestSigningKey("ur fido deciding device")
	signerId := sidecar.NewId().Bytes()
	body := []byte("a decision's body, as signed")
	decisionType := bridge.SignedType_SIGNED_APPROVAL_DECISION
	root, err := bridge.PresenceActRoot([][sha256.Size]byte{bridge.SignedBytesSha256(sidecar.ApprovalPurpose, decisionType, body)})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		evidence, err := provider.Assert(t.Context(), handle.KeyId, bridge.PresenceActBytes(signerId, 1, root))
		if err != nil {
			t.Fatal(err)
		}
		countersignature := &bridge.WebAuthnEvidence{
			AuthenticatorData: evidence.GetAuthenticatorData(), ClientDataJson: evidence.GetClientDataJson(),
			KeyId: evidence.GetKeyId(), Signature: evidence.GetSignature(), ActSize: 1,
		}
		signed := &bridge.Signed{
			Body: body, SignerId: signerId, Signature: identityKey.Sign(sidecar.ApprovalPurpose, decisionType, body),
			Type: uint32(decisionType), Webauthn: countersignature,
		}
		if err := sidecar.VerifyPresenceSigned(signed, sidecar.ApprovalPurpose, decisionType, identityKey.PublicKey(), row); err != nil {
			t.Fatalf("the assertion does not verify: %v", err)
		}
		// the key's assertion alone, as the decision's signature, decides nothing
		alone := &bridge.Signed{
			Body: body, KeyId: evidence.GetKeyId(), Signature: evidence.GetSignature(), Type: uint32(decisionType),
			Webauthn: &bridge.WebAuthnEvidence{AuthenticatorData: evidence.GetAuthenticatorData(), ClientDataJson: evidence.GetClientDataJson()},
		}
		err = sidecar.VerifyPresenceSigned(alone, sidecar.ApprovalPurpose, decisionType, identityKey.PublicKey(), row)
		if !errors.Is(err, bridge.ErrSignedKey) {
			t.Errorf("the assertion alone: %v", err)
		}
	}
	reopened := newUrFidoProvider(filepath.Dir(provider.credentials.path), provider.devices, defaultUrFidoSettings(), sidecar.NewNoopLogger())
	if !reopened.Holds(handle.KeyId) || reopened.Holds([]byte("another key")) {
		t.Error("the credentials file does not hold its key, or holds another")
	}
	if err := reopened.Remove(handle.KeyId); err != nil || reopened.Holds(handle.KeyId) {
		t.Errorf("removal: %v", err)
	}
	if _, err := reopened.Assert(t.Context(), handle.KeyId, body); !errors.Is(err, sidecar.ErrPresenceNoKey) {
		t.Errorf("an assertion of a removed key: %v", err)
	}
}

// A registration answers the key alone, whatever the authenticator said of itself (owner decision 608): a packed
// statement with its vendor's certificate, a format no browser names, none, or no statement at all. Neither the model's
// aaguid nor a byte of the statement is in what the client answers, which is all that a KeyRegister is made of.
func TestFidoRegistrationKeepsTheKeysModelToItself(t *testing.T) {
	for _, statement := range []string{testFidoStatementPacked, testFidoStatementU2f, testFidoStatementNone, testFidoStatementMissing} {
		device := newTestFidoDevice(t)
		device.statement = statement
		provider := newTestFidoProvider(t, device)
		handle, err := provider.Register(t.Context())
		if err != nil {
			t.Fatalf("statement %q: %v", statement, err)
		}
		if len(handle.KeyId) == 0 || len(handle.PublicKey) != 65 || handle.Alg != bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256 || !provider.Holds(handle.KeyId) {
			t.Errorf("statement %q: the key %+v", statement, handle)
		}
		answered := fmt.Sprintf("%x", *handle)
		if strings.Contains(answered, hex.EncodeToString(testFidoAaguid)) {
			t.Errorf("statement %q: the registration names the key's model", statement)
		}
		// an empty statement's one byte is in any key
		if 1 < len(device.createdStatement) && strings.Contains(answered, hex.EncodeToString(device.createdStatement)) {
			t.Errorf("statement %q: the registration carries the authenticator's statement", statement)
		}
	}
}

// A page says why a security key made or signed nothing: the provider names what a person can act on, and leaves any other
// error as it is.
func TestFidoNamesWhatRefused(t *testing.T) {
	refusedAs := func(err error) string {
		var refusal *urPresenceRefusal
		if errors.As(err, &refusal) {
			return refusal.id
		}
		return ""
	}
	device := newTestFidoDevice(t)
	provider := newTestFidoProvider(t, device)
	handle, err := provider.Register(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for status, id := range map[byte]string{
		urFidoStatusOperationDenied: "refused", urFidoStatusUserActionTimeout: "refused", urFidoStatusUvInvalid: "refused",
		urFidoStatusUvBlocked: "locked_out", urFidoStatusPinRequired: "unsupported", urFidoStatusUnsupportedOption: "unsupported",
		0x01: "",
	} {
		func() {
			device.stateLock.Lock()
			defer device.stateLock.Unlock()
			device.status = status
		}()
		if _, err := provider.Register(t.Context()); !errors.Is(err, errUrFido) || refusedAs(err) != id {
			t.Errorf("status %#x at registration: %q, want %q: %v", status, refusedAs(err), id, err)
		}
		if _, err := provider.Assert(t.Context(), handle.KeyId, []byte("m")); !errors.Is(err, errUrFido) || refusedAs(err) != id {
			t.Errorf("status %#x at assertion: %q, want %q: %v", status, refusedAs(err), id, err)
		}
	}
	// none is plugged in
	provider.devices = func() ([]urFidoDevice, error) { return nil, nil }
	if _, err := provider.Register(t.Context()); !errors.Is(err, sidecar.ErrPresenceUnavailable) || refusedAs(err) != "unsupported" {
		t.Errorf("no key at registration: %v", err)
	}
	if _, err := provider.Assert(t.Context(), handle.KeyId, []byte("m")); !errors.Is(err, sidecar.ErrPresenceUnavailable) || refusedAs(err) != "unsupported" {
		t.Errorf("no key at assertion: %v", err)
	}
}

// An authenticator that verifies no user, or verifies one only by a PIN, which CTAP2's clientPIN would need, registers
// and signs nothing; a device that holds no such credential is passed over.
func TestFidoRefusesWithoutUserVerification(t *testing.T) {
	device := newTestFidoDevice(t)
	device.flags = urFidoFlagUserPresent
	if _, err := newTestFidoProvider(t, device).Register(t.Context()); !errors.Is(err, errUrFidoUnverified) {
		t.Errorf("no UV at registration: %v", err)
	}
	pinOnly := newTestFidoDevice(t)
	pinOnly.status = 0x36
	if _, err := newTestFidoProvider(t, pinOnly).Register(t.Context()); !errors.Is(err, errUrFido) {
		t.Errorf("a PIN-only key: %v", err)
	}
	verifying := newTestFidoDevice(t)
	provider := newTestFidoProvider(t, verifying)
	handle, err := provider.Register(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	verifying.stateLock.Lock()
	verifying.flags = urFidoFlagUserPresent
	verifying.stateLock.Unlock()
	if _, err := provider.Assert(t.Context(), handle.KeyId, []byte("m")); !errors.Is(err, errUrFidoUnverified) {
		t.Errorf("no UV at assertion: %v", err)
	}
	other := newTestFidoDevice(t)
	provider.devices = func() ([]urFidoDevice, error) { return []urFidoDevice{other}, nil }
	if _, err := provider.Assert(t.Context(), handle.KeyId, []byte("m")); !errors.Is(err, sidecar.ErrPresenceNoKey) {
		t.Errorf("a device without the credential: %v", err)
	}
	none := newUrFidoProvider(t.TempDir(), func() ([]urFidoDevice, error) { return nil, nil }, defaultUrFidoSettings(), sidecar.NewNoopLogger())
	if _, err := none.Register(t.Context()); !errors.Is(err, sidecar.ErrPresenceUnavailable) {
		t.Errorf("no device: %v", err)
	}
}

// CTAP2's canonical CBOR: map keys ordered by major type, then length, then bytes; shortest heads; a round trip; and
// the reader refusing what CTAP2 has no form for.
func TestFidoCborCanonical(t *testing.T) {
	encoded, err := urCborAppend(nil, urCborMap{
		{Key: "type", Value: "public-key"}, {Key: int64(-1), Value: int64(1)}, {Key: int64(1000), Value: true},
		{Key: int64(1), Value: []byte{1, 2}}, {Key: "id", Value: []any{int64(-7), false}},
	})
	if err != nil {
		t.Fatal(err)
	}
	want, _ := hex.DecodeString("a5" + "0142" + "0102" + "1903e8" + "f5" + "20" + "01" + "626964" + "8226f4" + "6474797065" + "6a7075626c69632d6b6579")
	if !bytes.Equal(encoded, want) {
		t.Errorf("encoded %x, want %x", encoded, want)
	}
	value, rest, err := urCborRead(encoded, 4)
	if err != nil || len(rest) != 0 {
		t.Fatal(err)
	}
	decoded := value.(map[any]any)
	if decoded["type"] != "public-key" || decoded[int64(-1)] != int64(1) || decoded[int64(1000)] != true ||
		!bytes.Equal(decoded[int64(1)].([]byte), []byte{1, 2}) || decoded["id"].([]any)[0] != int64(-7) {
		t.Errorf("decoded %+v", decoded)
	}
	for name, bad := range map[string]string{
		"indefinite": "5f", "float": "f93c00", "duplicate key": "a201010102", "short": "43010203"[:6], "tag": "c101",
		"deep": "818181818101",
	} {
		data, _ := hex.DecodeString(bad)
		if _, _, err := urCborRead(data, 4); err == nil {
			t.Errorf("%s read", name)
		}
	}
	if _, err := urCborAppend(nil, urCborMap{{Key: int64(1), Value: 1}}); err == nil {
		t.Error("an int value encoded")
	}
}

// A HID report descriptor declares FIDO by Usage Page (long) 0xF1D0, and no other page reads as it.
func TestFidoReportDescriptor(t *testing.T) {
	fido := []byte{0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01}
	keyboard := []byte{0x05, 0x01, 0x09, 0x06, 0xa1, 0x01}
	if !urFidoReportDescriptor(fido) || urFidoReportDescriptor(keyboard) {
		t.Error("the FIDO usage page")
	}
}

// Of the nodes a kernel lists only FIDO's is a key's, and a kernel with no such list, as a container's, has none: adding
// a key there says that the host has no authenticator.
func TestFidoNodesOfAHostWithoutAList(t *testing.T) {
	directory := t.TempDir()
	for name, descriptor := range map[string][]byte{"hidraw0": {0x05, 0x01, 0x09, 0x06}, "hidraw1": {0x06, 0xd0, 0xf1, 0x09, 0x01}} {
		device := filepath.Join(directory, name, "device")
		if err := os.MkdirAll(device, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(device, "report_descriptor"), descriptor, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if names, err := urFidoNodeNames(directory); err != nil || !slices.Equal(names, []string{"hidraw1"}) {
		t.Errorf("a keyboard and a key: %q, %v", names, err)
	}
	absent := newUrFidoProvider(t.TempDir(), func() ([]urFidoDevice, error) {
		names, err := urFidoNodeNames(filepath.Join(directory, "absent"))
		if len(names) != 0 {
			t.Errorf("no list names %q", names)
		}
		return nil, err
	}, defaultUrFidoSettings(), sidecar.NewNoopLogger())
	if _, err := absent.Register(t.Context()); !errors.Is(err, sidecar.ErrPresenceUnavailable) {
		t.Errorf("a host with no list of nodes: %v", err)
	}
}

// A daemon target hosting presence keys, as a test sets them.
type testUrPresenceKeysTarget struct {
	testUrDaemonTarget
	stateLock     sync.Mutex
	keys          []*sidecar.SidecarPresenceKey
	authenticator bool
	added         int
	removed       [][]byte
	// what addPresenceKey answers, nil to add
	addErr error
	// what removeKey answers, nil to remove
	removeErr error
	reason    string
	adding    [][]byte
	removing  [][]byte
	// how long the person takes at the authenticator
	promptTime time.Duration
}

func (self *testUrPresenceKeysTarget) presenceKeys(network string) ([]*sidecar.SidecarPresenceKey, bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.keys, self.authenticator, nil
}

func (self *testUrPresenceKeysTarget) presenceReason() string {
	return self.reason
}

func (self *testUrPresenceKeysTarget) pendingPresenceKeyIds(network string) ([][]byte, [][]byte, error) {
	return self.adding, self.removing, nil
}

func (self *testUrPresenceKeysTarget) addPresenceKey(ctx context.Context, network string, call *sidecar.DaemonCall) (*sidecar.SidecarPresenceKey, error) {
	time.Sleep(self.promptTime)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.addErr != nil {
		return nil, self.addErr
	}
	self.added += 1
	key := &sidecar.SidecarPresenceKey{KeyId: []byte{0xaa, byte(self.added)}, Alg: bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256, Held: true, NotAfter: time.Now()}
	self.keys = append(self.keys, key)
	return key, nil
}

func (self *testUrPresenceKeysTarget) removeKey(ctx context.Context, network string, call *sidecar.DaemonCall, keyId []byte) error {
	time.Sleep(self.promptTime)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.removeErr != nil {
		return self.removeErr
	}
	self.removed = append(self.removed, keyId)
	return nil
}

// FS-124's CLI cases: ur keys add-presence and ur keys rm sign only on a yes on the terminal, nothing on a no, and refuse
// with no terminal, never reading stdin; ur keys ls lists the keys; a failed or refused registration exits failed.
func TestKeysAddPresenceAndRemoveOnTheTerminal(t *testing.T) {
	target := &testUrPresenceKeysTarget{authenticator: true}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.stdin = strings.NewReader("y\n")
	if code := cli.main(context.Background(), []string{"ur", "keys", "add-presence"}); code != urExitFailed || target.added != 0 {
		t.Fatalf("no terminal: exit %d, %d added", code, target.added)
	}
	if !strings.Contains(stderr.String(), "terminal") {
		t.Errorf("stderr %q", stderr.String())
	}
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"n"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "keys", "add-presence"}); code != urExitOk || target.added != 0 {
		t.Fatalf("a no: exit %d, %d added", code, target.added)
	}
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "keys", "add-presence"}); code != urExitOk || target.added != 1 {
		t.Fatalf("a yes: exit %d, %d added", code, target.added)
	}
	// every presence key shows under the one word, with no other label (owner decision 608)
	if !strings.Contains(stdout.String(), "presence key aa01 registered, KEY_ALG_ECDSA_P256_SHA256\n") {
		t.Errorf("the registration's line: %s", stdout.String())
	}
	if code := cli.main(context.Background(), []string{"ur", "keys", "ls"}); code != urExitOk || !strings.Contains(stdout.String(), "aa01  KEY_ALG_ECDSA_P256_SHA256") {
		t.Errorf("the list: exit %d: %s", code, stdout.String())
	}
	if code := cli.main(context.Background(), []string{"ur", "keys", "rm", "aa01"}); code != urExitOk || len(target.removed) != 1 || !bytes.Equal(target.removed[0], []byte{0xaa, 0x01}) {
		t.Errorf("a removal: exit %d, %x", code, target.removed)
	}
	if code := cli.main(context.Background(), []string{"ur", "keys", "rm", "not-hex"}); code != urExitFailed {
		t.Errorf("a removal of no key id: exit %d", code)
	}
	target.addErr = sidecar.ErrSidecarActPresence
	if code := cli.main(context.Background(), []string{"ur", "keys", "add-presence"}); code != urExitFailed {
		t.Errorf("a refused prompt: exit %d", code)
	}
}

// What an app's page reads of the keys methods: why no key can be made, what waits for the network's log, and why a change
// was refused, each as an id and never as an error; an error that is no refusal stays one. ur keys says the same on the
// terminal, a refusal exiting failed.
func TestKeysPresenceSaysWhatWaitsAndWhatWasRefused(t *testing.T) {
	target := &testUrPresenceKeysTarget{authenticator: true, reason: urPresenceNoPasscodeId, adding: [][]byte{{0xad}}, removing: [][]byte{{0x0e}}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	reply := &urPresenceKeysReply{}
	if err := cli.callDaemon(t.Context(), urMethodKeysList, nil, false, reply); err != nil {
		t.Fatal(err)
	}
	if reply.Reason != "no_passcode" || !slices.Equal(reply.Adding, []string{"ad"}) || !slices.Equal(reply.Removing, []string{"0e"}) {
		t.Errorf("the list: %+v", reply)
	}
	if code := cli.main(t.Context(), []string{"ur", "keys", "ls"}); code != urExitOk || !strings.Contains(stdout.String(), "ad  waits") || !strings.Contains(stdout.String(), "0e  waits") {
		t.Errorf("ur keys ls: exit %d: %s", code, stdout.String())
	}

	for _, test := range []struct {
		err     error
		refused string
		pending bool
		said    string
	}{
		{fmt.Errorf("%w: %w", sidecar.ErrSidecarActPresence, &urPresenceRefusal{id: urPresenceLockedOutId, err: errUrFido}), "locked_out", false, "the authenticator signed nothing"},
		{sidecar.ErrPresenceUnavailable, "unsupported", false, "no presence authenticator on this host"},
		{fmt.Errorf("%w: %w", sidecar.ErrSidecarActPresence, sidecar.ErrPresenceNoKey), "lost", false, "the authenticator signed nothing"},
		{fmt.Errorf("the post: %w", sidecar.ErrSidecarActPending), "", true, ""},
	} {
		target.addErr, target.removeErr = test.err, test.err
		for method, params := range map[string]any{urMethodKeysAddPresence: nil, urMethodKeysRemove: &urKeysRemoveParams{KeyId: "aa01"}} {
			change := &urPresenceKeyChange{}
			if err := cli.callDaemon(t.Context(), method, params, true, change); err != nil || change.Refused != test.refused || change.Pending != test.pending {
				t.Errorf("%s, %v: %+v, %v", method, test.err, change, err)
			}
		}
		exit := urExitFailed
		if test.pending {
			exit = urExitOk
		}
		for _, args := range [][]string{{"ur", "keys", "add-presence"}, {"ur", "keys", "rm", "aa01"}} {
			stderr.Reset()
			if code := cli.main(t.Context(), args); code != exit || !strings.Contains(stderr.String(), test.refused) || !strings.Contains(stderr.String(), test.said) {
				t.Errorf("%v, %v: exit %d, %q", args, test.err, code, stderr.String())
			}
		}
	}
	target.addErr = errors.New("the store failed")
	if err := cli.callDaemon(t.Context(), urMethodKeysAddPresence, nil, true, &urPresenceKeyChange{}); err == nil {
		t.Error("a failure that is no refusal was answered as a change")
	}
}

// The person may take longer at the authenticator than a call takes, and the key is still told as registered and removed.
func TestKeysPresenceWaitsForThePersonAtThePrompt(t *testing.T) {
	target := &testUrPresenceKeysTarget{authenticator: true, promptTime: 2 * time.Second}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.settings.CallTimeout = time.Second
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	for args, said := range map[string]string{"add-presence": "presence key aa01 registered", "rm aa01": "key aa01 removed"} {
		if code := cli.main(t.Context(), append([]string{"ur", "keys"}, strings.Fields(args)...)); code != urExitOk || !strings.Contains(stdout.String(), said) {
			t.Errorf("ur keys %s: exit %d, %q, %q", args, code, stdout.String(), stderr.String())
		}
	}
}

// An authenticator that keeps the context of each prompt and answers nothing.
type testUrPresenceContexts struct {
	sidecar.PresenceProvider
	contexts []context.Context
}

func (self *testUrPresenceContexts) Register(ctx context.Context) (*sidecar.PresenceKeyHandle, error) {
	self.contexts = append(self.contexts, ctx)
	return nil, sidecar.ErrPresenceUnavailable
}

func (self *testUrPresenceContexts) Assert(ctx context.Context, keyId []byte, message []byte) (*bridge.WebAuthnEvidence, error) {
	self.contexts = append(self.contexts, ctx)
	<-ctx.Done()
	return nil, ctx.Err()
}

// Each prompt of a call has an end of its own, and one that nobody waits for any more is taken back.
func TestAPresencePromptEndsWithItsCaller(t *testing.T) {
	authenticator := &testUrPresenceContexts{}
	session := make(chan struct{})
	provider := &urPresenceOfCall{PresenceProvider: authenticator, call: &sidecar.DaemonCall{SessionDone: session}}
	if _, err := provider.Register(t.Context()); !errors.Is(err, sidecar.ErrPresenceUnavailable) {
		t.Fatal(err)
	}
	close(session)
	if _, err := provider.Assert(t.Context(), []byte{1}, []byte{2}); !errors.Is(err, context.Canceled) {
		t.Errorf("a prompt whose caller is gone: %v", err)
	}
	if len(authenticator.contexts) != 2 {
		t.Fatalf("%d prompts", len(authenticator.contexts))
	}
	for _, ctx := range authenticator.contexts {
		if deadline, ok := ctx.Deadline(); !ok || urPresencePromptTimeout < time.Until(deadline) {
			t.Errorf("a prompt may stand until %v, %v", deadline, ok)
		}
	}
	if urPresenceCheckOfCall(t.Context(), provider.call, nil) != nil {
		t.Error("a check where the computer has none")
	}
}

// keys.add_presence and keys.remove are Confirm methods, so no mcp or hook session, nor an unconfirmed call, reaches
// them; keys.list is not.
func TestKeysPresenceMethodsAreConfirmOnly(t *testing.T) {
	methods := urKeysPresenceMethods(&testUrPresenceKeysTarget{})
	if len(methods) != 3 {
		t.Fatalf("%d methods", len(methods))
	}
	for _, method := range methods {
		if method.Confirm != (method.Name != urMethodKeysList) {
			t.Errorf("%s: Confirm %v", method.Name, method.Confirm)
		}
	}
}

// ur login's offer: asked only where the host has an authenticator and holds no key of the member, and a yes
// registers one; with no terminal nothing is asked and the login still succeeds.
func TestLoginOffersAPresenceKey(t *testing.T) {
	target := &testUrPresenceKeysTarget{authenticator: true}
	daemon := startTestControlDaemon(t, target, nil)
	cli, _, _ := newTestUrCli(daemon.socketPath)
	if err := urOfferPresenceKey(context.Background(), cli, ""); err != nil || target.added != 0 {
		t.Fatalf("no terminal: %v, %d added", err, target.added)
	}
	tty := &testTty{lines: []string{"y"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if err := urOfferPresenceKey(context.Background(), cli, ""); err != nil || target.added != 1 {
		t.Fatalf("a yes: %v, %d added", err, target.added)
	}
	tty = &testTty{lines: []string{"y"}}
	if err := urOfferPresenceKey(context.Background(), cli, ""); err != nil || target.added != 1 || tty.written.Len() != 0 {
		t.Errorf("offered again with a key held: %d added, %q", target.added, tty.written.String())
	}
	target.keys = nil
	for name, set := range map[string]func(){
		"no PIN set up":    func() { target.reason = urPresenceNoPasscodeId },
		"a key that waits": func() { target.reason, target.adding = "", [][]byte{{0xad}} },
	} {
		set()
		if err := urOfferPresenceKey(context.Background(), cli, ""); err != nil || target.added != 1 {
			t.Errorf("offered with %s: %v, %d added", name, err, target.added)
		}
	}
	target.reason, target.adding = "", nil
	target.authenticator = false
	if err := urOfferPresenceKey(context.Background(), cli, ""); err != nil || target.added != 1 {
		t.Errorf("offered with no authenticator: %v, %d added", err, target.added)
	}
}
