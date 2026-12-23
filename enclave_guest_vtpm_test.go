//go:build !ios_extension && !sidecar_http && !js

// The guest's vTPM quote (enclave_guest_vtpm.go; DESIGN-COMPUTE §11.7, QD-1667, QD-2043) on sidecartest/shieldedvtpm,
// which decodes the guest's wire commands itself (enclave_guest_vtpm_standin_test.go installs it), and through the device's own check of it (attest_gce_vtpm.go). The
// boot that binds and sends it is enclave_guest_cloud_test.go's.

package sidecar

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// ShieldedVtpmForTest is sidecartest/shieldedvtpm's Vtpm as these tests use it. The external test package installs it,
// since the root and its internal tests import no sidecartest (§4.4, DESIGN-COMPUTE §3.3).
type ShieldedVtpmForTest interface {
	transport.TPM
	// Extends PCR index by digest, as what boots before the guest does.
	Extend(index int, digest [sha256.Size]byte)
	// Every TPM2_PCR_Extend the guest sent, in order.
	GuestExtends() []ShieldedVtpmExtendForTest
	// How many commands the guest sent.
	CommandCount() int
	// Whether a key made for the guest is still loaded.
	Loaded() bool
	// Has fail answer for each command before it runs. An error breaks the connection there, and nil ends it.
	Fail(fail func(command uint32) error)
}

// ShieldedVtpmKeyForTest is an attestation key of the vTPM's: its private half and its certificate, DER.
type ShieldedVtpmKeyForTest struct {
	Key         crypto.Signer
	Certificate []byte
	// Its template makes a key that signs whatever it is handed, no attestation key at all.
	Unrestricted bool
}

// ShieldedVtpmExtendForTest is one TPM2_PCR_Extend.
type ShieldedVtpmExtendForTest struct {
	Pcr    int
	Digest [sha256.Size]byte
}

// NewShieldedVtpmForTest makes a vTPM holding keys, one of each kind at most, its PCRs at zero.
var NewShieldedVtpmForTest func(keys ...*ShieldedVtpmKeyForTest) (ShieldedVtpmForTest, error)

// A vTPM holding this stand-in's attestation key, the image's events already measured into its PCRs.
func (self *testGceVtpm) shielded(t *testing.T) ShieldedVtpmForTest {
	t.Helper()
	vtpm, err := NewShieldedVtpmForTest(&ShieldedVtpmKeyForTest{Key: self.ak.key, Certificate: self.ak.certificate.Raw})
	if err != nil {
		t.Fatal(err)
	}
	for index, events := range self.events {
		for _, event := range events {
			vtpm.Extend(int(index), [sha256.Size]byte(event))
		}
	}
	return vtpm
}

// quote as an answer carries it is one the device's check takes for nonce and H, the chain coming from the certificates
// the device holds, and for no other nonce or H.
func (self *testGceVtpm) requireQuote(t *testing.T, quote *protocol.EnclaveVtpmQuote, nonce []byte, keysSha256 [sha256.Size]byte) {
	t.Helper()
	evidence, err := attestGceVtpmEvidenceOf(quote)
	if err != nil {
		t.Fatal(err)
	}
	args := self.args(evidence, nonce, keysSha256)
	args.Roots = [][]byte{self.intermediate.certificate.Raw, self.root.certificate.Raw}
	if claims, err := attestVerifyGceVtpm(args); err != nil || len(claims.Pcrs) != 16 {
		t.Fatalf("the device's check of the guest's quote: %+v, %v", claims, err)
	}
	other := *args
	other.Nonce = slices.Concat(nonce[1:], nonce[:1])
	other.Nonce[0] ^= 1
	_, err = attestVerifyGceVtpm(&other)
	testGceWantCheck(t, "the quote for another nonce", err, AttestTeeCheckBinding)
	other = *args
	other.KeysSha256[0] ^= 1
	_, err = attestVerifyGceVtpm(&other)
	testGceWantCheck(t, "the quote for another H", err, AttestTeeCheckReplay)
}

// The quote under either of Google's keys, the ECDSA one where the vTPM holds both; and what gives none: no key, a
// certificate of another key, a template of a key that signs what it is handed, and PCRs that moved between the quote and
// their read.
func TestEnclaveGuestVtpmQuotes(t *testing.T) {
	nonce := bytes.Repeat([]byte{0x6e}, 32)
	keysSha256 := sha256.Sum256([]byte("a cloud enclave's public fields"))
	settings, formats := DefaultEnclaveGuestCloudSettings(), DefaultEnclaveFormatSettings()
	key := func(google *testGceVtpm) *ShieldedVtpmKeyForTest {
		return &ShieldedVtpmKeyForTest{Key: google.ak.key, Certificate: google.ak.certificate.Raw}
	}
	ecdsaKey, rsaKey := newTestGceVtpm(t, false), newTestGceVtpm(t, true)
	quoted := func(google *testGceVtpm, vtpm ShieldedVtpmForTest) *protocol.EnclaveVtpmQuote {
		t.Helper()
		vtpm.Extend(attestGceVtpmBindingPcr, sha256.Sum256(keysSha256[:]))
		quote, err := quoteEnclaveGceVtpm(vtpm, nonce, settings, formats)
		if err != nil {
			t.Fatal(err)
		}
		google.requireQuote(t, quote, nonce, keysSha256)
		return quote
	}
	quoted(ecdsaKey, ecdsaKey.shielded(t))
	quoted(rsaKey, rsaKey.shielded(t))
	both, err := NewShieldedVtpmForTest(key(rsaKey), key(ecdsaKey))
	if err != nil {
		t.Fatal(err)
	}
	quote, err := quoteEnclaveGceVtpm(both, nonce, settings, formats)
	if err != nil || !bytes.Equal(quote.GetAkCertificate(), ecdsaKey.ak.certificate.Raw) {
		t.Fatalf("a vTPM of both keys did not quote under the ECDSA one: %v", err)
	}

	refused := func(name string, vtpm transport.TPM, want string) {
		t.Helper()
		if quote, err := quoteEnclaveGceVtpm(vtpm, nonce, settings, formats); err == nil || quote != nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, %v", name, quote, err)
		}
	}
	none, err := NewShieldedVtpmForTest()
	if err != nil {
		t.Fatal(err)
	}
	refused("no attestation key", none, "certificate")
	other, err := NewShieldedVtpmForTest(&ShieldedVtpmKeyForTest{Key: ecdsaKey.ak.key, Certificate: newTestGceVtpm(t, false).ak.certificate.Raw})
	if err != nil {
		t.Fatal(err)
	}
	refused("another key's certificate", other, "names another key")
	refused("no vTPM", nil, "requires a Shielded VM vTPM")

	// what the kernel measures while the guest quotes reaches the PCRs' values and not the quote
	moving := ecdsaKey.shielded(t)
	refused("PCRs that move", &testEnclaveMovingVtpm{ShieldedVtpmForTest: moving}, "not the ones quoted")
	if moving.Loaded() {
		t.Error("the attestation key stays loaded after a refusal")
	}
	unrestrictedKey := key(ecdsaKey)
	unrestrictedKey.Unrestricted = true
	unrestricted, err := NewShieldedVtpmForTest(unrestrictedKey)
	if err != nil {
		t.Fatal(err)
	}
	refused("a key that signs what it is handed", unrestricted, "no restricted signing key")

	device := NewEnclaveGuestVtpmDevice(func() (transport.TPMCloser, error) { return nil, errors.New("no such device") })
	refused("no device", device, "no such device")
}

// A vTPM whose PCR 9 is extended once it quoted.
type testEnclaveMovingVtpm struct {
	ShieldedVtpmForTest
}

// See transport.TPM.
func (self *testEnclaveMovingVtpm) Send(command []byte) ([]byte, error) {
	response, err := self.ShieldedVtpmForTest.Send(command)
	if 10 <= len(command) && binary.BigEndian.Uint32(command[6:10]) == uint32(tpm2.TPMCCQuote) {
		self.ShieldedVtpmForTest.Extend(9, [sha256.Size]byte{0x09})
	}
	return response, err
}

// A vTPM's quote in an answer: the form the guest writes reads, and each piece missing, past its bound, repeated or out
// of order is refused before anything of it is parsed.
func TestEnclaveEvidenceAnswerVtpmQuoteForm(t *testing.T) {
	formats := DefaultEnclaveFormatSettings()
	google := newTestGceVtpm(t, false)
	quote, err := quoteEnclaveGceVtpm(google.shielded(t), bytes.Repeat([]byte{0x6e}, 32), DefaultEnclaveGuestCloudSettings(), formats)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := newEnclaveGuestKeys()
	if err != nil {
		t.Fatal(err)
	}
	defer keys.erase()
	answer := &protocol.EnclaveEvidenceAnswer{Evidence: []byte("synthetic report"), Keys: keys.public, VtpmQuote: quote}
	if err := CheckEnclaveEvidenceAnswer(answer, formats); err != nil {
		t.Fatalf("the guest's own answer: %v", err)
	}
	for name, edit := range map[string]func(quote *protocol.EnclaveVtpmQuote){
		"no certificate":           func(quote *protocol.EnclaveVtpmQuote) { quote.AkCertificate = nil },
		"no attest":                func(quote *protocol.EnclaveVtpmQuote) { quote.Attest = nil },
		"no signature":             func(quote *protocol.EnclaveVtpmQuote) { quote.Signature = nil },
		"no PCR":                   func(quote *protocol.EnclaveVtpmQuote) { quote.Pcrs = nil },
		"a piece past its bound":   func(quote *protocol.EnclaveVtpmQuote) { quote.Attest = make([]byte, formats.VtpmPieceMaxByteCount+1) },
		"an empty certificate":     func(quote *protocol.EnclaveVtpmQuote) { quote.AkChain = [][]byte{{}} },
		"a chain past its bound":   func(quote *protocol.EnclaveVtpmQuote) { quote.AkChain = make([][]byte, formats.VtpmChainMaxCount+1) },
		"a PCR twice":              func(quote *protocol.EnclaveVtpmQuote) { quote.Pcrs[1].Index = 0 },
		"PCRs out of order":        func(quote *protocol.EnclaveVtpmQuote) { quote.Pcrs[0], quote.Pcrs[1] = quote.Pcrs[1], quote.Pcrs[0] },
		"a PCR past the bank":      func(quote *protocol.EnclaveVtpmQuote) { quote.Pcrs[15].Index = 24 },
		"a PCR of another bank":    func(quote *protocol.EnclaveVtpmQuote) { quote.Pcrs[3].Value = make([]byte, 48) },
		"a PCR that is not there":  func(quote *protocol.EnclaveVtpmQuote) { quote.Pcrs[3] = &protocol.EnclaveVtpmPcr{} },
		"every PCR and once again": func(quote *protocol.EnclaveVtpmQuote) { quote.Pcrs = append(quote.Pcrs, quote.Pcrs...) },
	} {
		edited := proto.Clone(answer).(*protocol.EnclaveEvidenceAnswer)
		edit(edited.VtpmQuote)
		if err := CheckEnclaveEvidenceAnswer(edited, formats); !errors.Is(err, ErrEnclaveEvidenceInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
