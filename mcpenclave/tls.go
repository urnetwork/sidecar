package mcpenclave

// The MCP endpoint's TLS key (DESIGN-MCP.md §51.7; D-AG-7; DESIGN-COMPUTE §11.4's keys as change item 10 amends them):
// made inside the enclave at boot, held in this process alone, never written out and never sent. Its certificate for
// mcp.<net>.<root> comes through the CSR proxy (DESIGN §13.8) for this key, and the SHA-256 of its
// SubjectPublicKeyInfo is what the attestation document states (attestation.go) and, on a provider whose
// incarnations attest one by one, what the evidence binds, so `ur mcp --enclave` can compare the certificate's key
// with it and pin it (mcpbridge). A certificate whose key is not this key is refused.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"slices"
)

var ErrTlsKeyMismatch = errors.New("the certificate's key is not the enclave's TLS key")

// The endpoint's key. Read-only once made, so safe for concurrent use.
type TlsKey struct {
	privateKey *ecdsa.PrivateKey
	spkiSha256 [sha256.Size]byte
}

// A new P-384 key from random (nil is crypto/rand's), made in this process, as every published name's key is: its certificate
// rests on no 256-bit curve (DESIGN.md §2.6's Algorithms, owner decision 821).
func NewTlsKey(random io.Reader) (*TlsKey, error) {
	if random == nil {
		random = cryptorand.Reader
	}
	privateKey, err := ecdsa.GenerateKey(elliptic.P384(), random)
	if err != nil {
		return nil, err
	}
	privateDer, err := x509.MarshalECPrivateKey(privateKey)
	if err != nil {
		return nil, err
	}
	testHookSecret("mcp_enclave_tls_key", privateDer)
	clear(privateDer)
	spkiDer, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		return nil, err
	}
	return &TlsKey{privateKey: privateKey, spkiSha256: sha256.Sum256(spkiDer)}, nil
}

// SHA-256 of the key's DER SubjectPublicKeyInfo: what the attestation states and the bridge pins.
func (self *TlsKey) SpkiSha256() [sha256.Size]byte {
	return self.spkiSha256
}

// The key's signer, for the TLS front alone.
func (self *TlsKey) Signer() crypto.Signer {
	return self.privateKey
}

// A certificate request for name, mcp.<net>.<root>, signed by this key, for the CSR proxy.
func (self *TlsKey) CertificateRequest(name string, random io.Reader) ([]byte, error) {
	if random == nil {
		random = cryptorand.Reader
	}
	return x509.CreateCertificateRequest(random, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: name},
		DNSNames: []string{name},
	}, self.privateKey)
}

// The TLS certificate for the front: chain as the issuer returned it, leaf first, which must name name and carry this
// key.
func (self *TlsKey) Certificate(chain [][]byte, name string) (*tls.Certificate, error) {
	if len(chain) == 0 {
		return nil, errors.New("no certificate")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, err
	}
	if sha256.Sum256(leaf.RawSubjectPublicKeyInfo) != self.spkiSha256 {
		return nil, ErrTlsKeyMismatch
	}
	if !slices.Contains(leaf.DNSNames, name) {
		return nil, errors.New("the certificate does not name the enclave's address")
	}
	return &tls.Certificate{Certificate: chain, PrivateKey: self.privateKey, Leaf: leaf}, nil
}
