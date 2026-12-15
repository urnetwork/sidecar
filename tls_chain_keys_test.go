//go:build !ios_extension

package sidecar

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

// A device chain is P-384, P-521 or RSA throughout (D-TLS-17): a P-256 leaf is refused, and so is a P-384 leaf under
// a P-256 issuer, whether the issuer is in the chain or only its signature is; an RSA, P-384 or P-521 issuer passes.
func TestTlsChainKeysAcceptedRefusesA256BitCurve(t *testing.T) {
	now := time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC)
	serial := int64(0)
	issue := func(subjectKey crypto.PublicKey, issuer *x509.Certificate, issuerKey crypto.Signer, isCa bool) *x509.Certificate {
		t.Helper()
		template := &x509.Certificate{SerialNumber: big.NewInt(serial + 1), Subject: pkix.Name{CommonName: "chain test"}, NotBefore: now, NotAfter: now.Add(time.Hour), IsCA: isCa, BasicConstraintsValid: true, DNSNames: []string{"a.root.example"}}
		serial += 1
		if issuer == nil {
			issuer = template
		}
		der, err := x509.CreateCertificate(cryptorand.Reader, template, issuer, subjectKey, issuerKey)
		if err != nil {
			t.Fatal(err)
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return certificate
	}
	p384Ca, _ := ecdsa.GenerateKey(elliptic.P384(), cryptorand.Reader)
	p521Ca, _ := ecdsa.GenerateKey(elliptic.P521(), cryptorand.Reader)
	p256Ca, _ := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	rsaCa, err := rsa.GenerateKey(cryptorand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p384Leaf, _ := ecdsa.GenerateKey(elliptic.P384(), cryptorand.Reader)
	p256Leaf, _ := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	p384Root := issue(&p384Ca.PublicKey, nil, p384Ca, true)
	p521Root := issue(&p521Ca.PublicKey, nil, p521Ca, true)
	p256Root := issue(&p256Ca.PublicKey, nil, p256Ca, true)
	rsaRoot := issue(&rsaCa.PublicKey, nil, rsaCa, true)

	for name, chain := range map[string][]*x509.Certificate{
		"a P-384 leaf under a P-384 issuer": {issue(&p384Leaf.PublicKey, p384Root, p384Ca, false), p384Root},
		"a P-384 leaf under a P-521 issuer": {issue(&p384Leaf.PublicKey, p521Root, p521Ca, false), p521Root},
		"a P-384 leaf under an RSA issuer":  {issue(&p384Leaf.PublicKey, rsaRoot, rsaCa, false), rsaRoot},
		"a P-384 leaf, its issuer left out": {issue(&p384Leaf.PublicKey, p384Root, p384Ca, false)},
	} {
		if !TlsChainKeysAccepted(chain) {
			t.Errorf("%s refused", name)
		}
	}
	for name, chain := range map[string][]*x509.Certificate{
		"a P-256 leaf":                         {issue(&p256Leaf.PublicKey, p384Root, p384Ca, false), p384Root},
		"a P-256 issuer":                       {issue(&p384Leaf.PublicKey, p256Root, p256Ca, false), p256Root},
		"a P-256 issuer's signature, left out": {issue(&p384Leaf.PublicKey, p256Root, p256Ca, false)},
		"an empty chain":                       {},
	} {
		if TlsChainKeysAccepted(chain) {
			t.Errorf("%s accepted", name)
		}
	}
	if !TlsKeyIsP384(&p384Leaf.PublicKey) || TlsKeyIsP384(&p256Leaf.PublicKey) || TlsKeyIsP384(&p521Ca.PublicKey) || TlsKeyIsP384(&rsaCa.PublicKey) {
		t.Error("TlsKeyIsP384")
	}
}
