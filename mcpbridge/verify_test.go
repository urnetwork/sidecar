package mcpbridge

// AGENT-14's Cathedral line and AGENT-26 (DESIGN-MCP.md §51.7, §51.9; CO-161): on Cathedral as offered the bridge
// checks the room's TLS key and SSH host key against URnetwork's provisioning record, says before carrying anything
// that the room has no attestation of its own and that URnetwork and Cathedral can run commands inside, and claims
// nothing more; a document that doesn't match, that claims an attestation, or from a provider this build has no check
// for ends the bridge.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/mcpenclave"
)

type testRecord struct {
	provisioned *ProvisionedEnclave
}

func (self *testRecord) ProvisionedEnclave(ctx context.Context, network string) (*ProvisionedEnclave, error) {
	if network != "testnet" {
		return nil, errors.New("no such network")
	}
	return self.provisioned, nil
}

// A Cathedral room's document and the record that matches it.
func testCathedralRoom(t *testing.T) (*mcpenclave.TlsKey, *mcpenclave.CathedralAttestation, *testRecord) {
	t.Helper()
	key, err := mcpenclave.NewTlsKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sshHostKey := bytes.Repeat([]byte{7}, 32)
	attestation := &mcpenclave.CathedralAttestation{
		NetworkId: "net-synthetic", EnclaveId: "enclave-synthetic", Incarnation: 1, TlsKey: key, SshHostKey: sshHostKey,
	}
	record := &testRecord{provisioned: &ProvisionedEnclave{
		EnclaveId: "enclave-synthetic", Incarnation: 1, TlsSpkiSha256: key.SpkiSha256(), SshHostKey: sshHostKey,
	}}
	return key, attestation, record
}

func TestCathedralCheckSaysWhatItCantVerify(t *testing.T) {
	key, attestation, record := testCathedralRoom(t)
	document, err := attestation.Evidence(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	verifier := &DocumentVerifier{Network: "testnet", Record: record}
	verified, err := verifier.VerifyEvidence(context.Background(), testInnerName, document)
	if err != nil {
		t.Fatal(err)
	}
	if verified.TlsKeySha256 != key.SpkiSha256() || !verified.NoAttestationOfItsOwn ||
		!strings.Contains(verified.Disclosure, "URnetwork and Cathedral can run commands inside") ||
		!strings.Contains(verified.Disclosure, "no attestation of its own") ||
		!strings.Contains(verified.Disclosure, "can't check what runs inside") {
		t.Fatalf("verified %+v", verified)
	}

	mismatches := []func(provisioned *ProvisionedEnclave){
		func(provisioned *ProvisionedEnclave) { provisioned.SshHostKey = bytes.Repeat([]byte{8}, 32) },
		func(provisioned *ProvisionedEnclave) {
			provisioned.TlsSpkiSha256 = sha256.Sum256([]byte("another key"))
		},
		func(provisioned *ProvisionedEnclave) { provisioned.Incarnation = 2 },
		func(provisioned *ProvisionedEnclave) { provisioned.SshHostKey = nil },
	}
	for i, mismatch := range mismatches {
		_, _, record := testCathedralRoom(t)
		*record.provisioned = ProvisionedEnclave{
			EnclaveId: "enclave-synthetic", Incarnation: 1, TlsSpkiSha256: key.SpkiSha256(), SshHostKey: bytes.Repeat([]byte{7}, 32),
		}
		mismatch(record.provisioned)
		if _, err := (&DocumentVerifier{Network: "testnet", Record: record}).VerifyEvidence(context.Background(), testInnerName, document); !errors.Is(err, ErrNotProvisioned) {
			t.Errorf("mismatch %d answered %v", i, err)
		}
	}
	claims := bytes.Replace(document, []byte(`"no_attestation_of_its_own":true`), []byte(`"no_attestation_of_its_own":false`), 1)
	if _, err := verifier.VerifyEvidence(context.Background(), testInnerName, claims); !errors.Is(err, ErrCathedralClaimsProof) {
		t.Errorf("a room claiming an attestation: %v", err)
	}
	attested := bytes.Replace(document, []byte(`"provider":"cathedral"`), []byte(`"provider":"gcp"`), 1)
	if _, err := verifier.VerifyEvidence(context.Background(), testInnerName, attested); !errors.Is(err, ErrAttestationNotYet) {
		t.Errorf("an attested provider's document: %v", err)
	}
}

// End to end: the enclave's certificate is its own TLS key's, the document states it, and the bridge says the
// disclosure on stderr before carrying the session.
func TestBridgeCarriesToACathedralRoomAfterSayingSo(t *testing.T) {
	enclave := newTestEnclave(t, true)
	key, attestation, record := testCathedralRoom(t)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: testInnerName},
		DNSNames: []string{testInnerName}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Signer().Public(), key.Signer())
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := key.Certificate([][]byte{der}, testInnerName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := key.Certificate([][]byte{enclave.certificate.Certificate[0]}, testInnerName); !errors.Is(err, mcpenclave.ErrTlsKeyMismatch) {
		t.Fatalf("another key's certificate: %v", err)
	}
	// the room's TLS front serves its own key's certificate
	enclave.server.TLS.Certificates = []tls.Certificate{*certificate}
	enclave.certificate = *certificate
	document, err := attestation.Evidence(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	enclave.document.Store(&document)

	bridge := enclave.bridge(false)
	bridge.Verifier = &DocumentVerifier{Network: "testnet", Record: record}
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	if err := bridge.Run(context.Background(), strings.NewReader(testSession), stdout, stderr); err != nil {
		t.Fatal(err)
	}
	if answers := answersById(t, stdout.String()); len(answers) != 3 {
		t.Fatalf("answers %s", stdout)
	}
	if !strings.Contains(stderr.String(), CathedralBridgeDisclosure) {
		t.Fatalf("said %q", stderr)
	}
}
