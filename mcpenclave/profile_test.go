package mcpenclave

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

type testProfileVerifier struct{}

func (testProfileVerifier) Verify(ctx context.Context, token string) (*TokenClaims, error) {
	return &TokenClaims{Subject: "agent", NetworkId: "net-synthetic", Audience: []string{token}, Expiry: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}, nil
}

// AGENT-27 step 3 and §51.9 on the profile: the enclave's TLS front serves its own key's certificate for
// mcp.<label>.<root>, refusing another's; its attestation document states that key; a token bound to the enclave's
// address reaches `ur mcp`, and one bound to another network's address does not.
func TestProfileServesItsOwnKeyAndAudience(t *testing.T) {
	served := 0
	profile, err := NewProfile(&ProfileArgs{
		NetworkId: "net-synthetic", EnclaveId: "enclave-synthetic", Incarnation: 1, Label: "otter", Root: "ur.example",
		AuthorizationServer: "https://auth.example", Verifier: testProfileVerifier{},
		Mcp:        http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { served++ }),
		SshHostKey: make([]byte, 32),
		Now:        func() time.Time { return time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	// certs takes a certificate request for a P-384 key alone
	if request, err := profile.TlsKey.CertificateRequest(profile.Name, nil); err != nil {
		t.Fatal(err)
	} else if parsed, err := x509.ParseCertificateRequest(request); err != nil || !sidecar.TlsKeyIsP384(parsed.PublicKey) {
		t.Fatalf("the request's key isn't P-384: %v", err)
	}
	if profile.Name != "mcp.otter.ur.example" || profile.Resource != "https://mcp.otter.ur.example" {
		t.Fatalf("profile %s, %s", profile.Name, profile.Resource)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: profile.Name},
		DNSNames: []string{profile.Name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, profile.TlsKey.Signer().Public(), profile.TlsKey.Signer())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := profile.TlsConfig([][]byte{der}); err != nil {
		t.Fatal(err)
	}
	if key, ok := profile.TlsKey.Signer().Public().(*ecdsa.PublicKey); !ok || key.Curve != elliptic.P384() {
		t.Fatalf("the front's key is a %T on another curve than P-384", profile.TlsKey.Signer().Public())
	}
	other, _ := NewTlsKey(nil)
	otherDer, _ := x509.CreateCertificate(rand.Reader, template, template, other.Signer().Public(), other.Signer())
	if _, err := profile.TlsConfig([][]byte{otherDer}); err == nil {
		t.Fatal("another key's certificate was taken")
	}
	if config, _ := profile.TlsConfig([][]byte{der}); config.MinVersion != tls.VersionTLS13 {
		t.Fatal("the front takes less than TLS 1.3")
	}

	server := httptest.NewServer(profile.Endpoint)
	defer server.Close()
	response, err := http.Get(server.URL + AttestationPath)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	document, err := ParseAttestationDocument(body)
	if err != nil {
		t.Fatal(err)
	}
	spki := profile.TlsKey.SpkiSha256()
	if document.TlsSpkiSha256 != hex.EncodeToString(spki[:]) || !document.NoAttestationOfItsOwn {
		t.Fatalf("the document %+v", document)
	}
	if spki != sha256.Sum256(func() []byte { leaf, _ := x509.ParseCertificate(der); return leaf.RawSubjectPublicKeyInfo }()) {
		t.Fatal("the document's key is not the certificate's")
	}
	for _, audience := range []string{profile.Resource, "https://mcp.other.ur.example"} {
		request, _ := http.NewRequest(http.MethodPost, server.URL+McpPath, nil)
		request.Header.Set("Authorization", "Bearer "+audience)
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if audience == profile.Resource && response.StatusCode != http.StatusOK {
			t.Fatalf("its own audience answered %d", response.StatusCode)
		}
		if audience != profile.Resource && response.StatusCode != http.StatusUnauthorized {
			t.Fatalf("another network's audience answered %d", response.StatusCode)
		}
	}
	if served != 1 {
		t.Fatalf("ur mcp served %d requests", served)
	}
}
