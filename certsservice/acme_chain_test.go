// certs' choice among the chains a CA offers for an order (§13.8, D-TLS-17; owner decision 821's answer 5): the
// first that is P-384 or RSA throughout, wherever the CA lists it, else the first offered, which a device's own chain
// check then refuses.
package certsservice

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/mholt/acmez/v3/acme"

	"github.com/urnetwork/sidecar"
)

var testChainStart = time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC)

// A chain a CA offers for leafKey: the leaf under an intermediate under a root, both CAs on keys newCaKey makes, as
// PEM leaf first with the root left out, as an ACME server sends it.
func testOfferedChain(t *testing.T, leafKey crypto.PublicKey, newCaKey func() crypto.Signer) acme.Certificate {
	t.Helper()
	serial := int64(0)
	issue := func(template *x509.Certificate, issuer *x509.Certificate, subjectKey crypto.PublicKey, issuerKey crypto.Signer) *x509.Certificate {
		t.Helper()
		serial += 1
		template.SerialNumber = big.NewInt(serial)
		template.NotBefore = testChainStart
		template.NotAfter = testChainStart.Add(45 * 24 * time.Hour)
		if issuer == nil {
			issuer = template
		}
		der, err := x509.CreateCertificate(rand.Reader, template, issuer, subjectKey, issuerKey)
		if err != nil {
			t.Fatal(err)
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return certificate
	}
	rootKey := newCaKey()
	root := issue(&x509.Certificate{Subject: pkix.Name{CommonName: "root"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}, nil, rootKey.Public(), rootKey)
	intermediateKey := newCaKey()
	intermediate := issue(&x509.Certificate{Subject: pkix.Name{CommonName: "intermediate"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}, root, intermediateKey.Public(), rootKey)
	leaf := issue(&x509.Certificate{DNSNames: []string{"lbl0000001.root.example", "*.lbl0000001.root.example"}}, intermediate, leafKey, intermediateKey)
	chainPem := []byte{}
	for _, certificate := range []*x509.Certificate{leaf, intermediate} {
		chainPem = append(chainPem, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})...)
	}
	return acme.Certificate{ChainPEM: chainPem}
}

// Of the chains a CA offers, certs takes the first that is P-384 or RSA throughout, wherever it is listed, and passes
// over one that does not read; with none such it takes the first offered, which the device's chain check refuses.
func TestCertsPreferredChainIsTheFirstP384OrRsaOne(t *testing.T) {
	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	curveKey := func(curve elliptic.Curve) func() crypto.Signer {
		return func() crypto.Signer {
			key, err := ecdsa.GenerateKey(curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			return key
		}
	}
	rsaKey := func() crypto.Signer {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	p256Chain := testOfferedChain(t, &leafKey.PublicKey, curveKey(elliptic.P256()))
	p384Chain := testOfferedChain(t, &leafKey.PublicKey, curveKey(elliptic.P384()))
	rsaChain := testOfferedChain(t, &leafKey.PublicKey, rsaKey)
	unreadable := acme.Certificate{ChainPEM: []byte("not a chain")}
	for _, c := range []struct {
		name    string
		offered []acme.Certificate
		want    acme.Certificate
	}{
		{"an RSA alternate after a P-256 default", []acme.Certificate{p256Chain, rsaChain}, rsaChain},
		{"a P-384 alternate before an RSA one", []acme.Certificate{p256Chain, p384Chain, rsaChain}, p384Chain},
		{"a P-384 default", []acme.Certificate{p384Chain, p256Chain}, p384Chain},
		{"an RSA default before a P-384 alternate", []acme.Certificate{rsaChain, p384Chain}, rsaChain},
		{"an unreadable chain passed over", []acme.Certificate{unreadable, p256Chain, rsaChain}, rsaChain},
		{"P-256 alone", []acme.Certificate{p256Chain}, p256Chain},
	} {
		want, err := certsChainDer(c.want.ChainPEM)
		if err != nil {
			t.Fatal(err)
		}
		chain, err := certsPreferredChain(c.offered)
		if err != nil || !slices.EqualFunc(chain, want, bytes.Equal) {
			t.Errorf("%s: %d certificates, %v", c.name, len(chain), err)
		}
	}
	// the P-256 chain taken when nothing else is offered is one the device refuses
	p256Der, err := certsChainDer(p256Chain.ChainPEM)
	if err != nil {
		t.Fatal(err)
	}
	p256Certificates := []*x509.Certificate{}
	for _, der := range p256Der {
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		p256Certificates = append(p256Certificates, certificate)
	}
	if sidecar.TlsChainKeysAccepted(p256Certificates) {
		t.Error("a P-256 issuer's chain accepted")
	}
	if _, err := certsPreferredChain([]acme.Certificate{unreadable}); err == nil {
		t.Error("an unreadable chain alone was taken")
	}
}
