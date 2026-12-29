//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"slices"
	"testing"
	"time"
)

func testCloudCaSigner(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestCloudCaPerStack(t *testing.T) {
	now := time.Date(2030, time.January, 1, 0, 0, 0, 0, time.UTC)
	end := now.AddDate(2, 0, 0)
	first := &CloudCaIssuerArgs{StackId: Id{1}, Signer: testCloudCaSigner(t, elliptic.P256())}
	second := &CloudCaIssuerArgs{StackId: Id{2}, Signer: testCloudCaSigner(t, elliptic.P256())}
	var firstDer []byte
	for _, args := range []*CloudCaIssuerArgs{first, second} {
		issuer, err := NewCloudCaIssuer(args, now, end)
		if err != nil {
			t.Fatal(err)
		}
		der := issuer.CertificateDer()
		ca, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(ca.Subject.OrganizationalUnit, []string{args.StackId.String()}) ||
			!ca.IsCA || !ca.MaxPathLenZero || ca.KeyUsage != x509.KeyUsageCertSign ||
			!ca.NotBefore.Equal(now) || !ca.NotAfter.Equal(end) || ca.CheckSignatureFrom(ca) != nil {
			t.Fatal("the CA does not match the stack, validity window and signing constraints")
		}
		opened, err := OpenCloudCaIssuer(args, der)
		if err != nil {
			t.Fatal(err)
		}
		der[0] ^= 0xff
		if !bytes.Equal(issuer.CertificateDer(), opened.CertificateDer()) {
			t.Fatal("opening a CA retained the caller's DER slice")
		}
		if args == first {
			firstDer = issuer.CertificateDer()
		}
	}
	for _, args := range []*CloudCaIssuerArgs{second, {StackId: second.StackId, Signer: first.Signer},
		{StackId: first.StackId, Signer: second.Signer}} {
		if _, err := OpenCloudCaIssuer(args, firstDer); !errors.Is(err, ErrCloudCaRefused) {
			t.Errorf("opened a CA for another stack or device signer: %v", err)
		}
	}
}

func TestCloudLeafRenewal(t *testing.T) {
	now := time.Date(2030, time.January, 1, 0, 0, 0, 0, time.UTC)
	issuer, err := NewCloudCaIssuer(&CloudCaIssuerArgs{
		StackId: Id{1},
		Signer:  testCloudCaSigner(t, elliptic.P256()),
	}, now, now.AddDate(3, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	const lifetime = 390 * 24 * time.Hour
	lead := 14 * 24 * time.Hour
	end := now.Add(lifetime)
	subject := pkix.Name{CommonName: "synthetic device"}
	first, err := issuer.IssueLeaf(subject, now, end)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		now  time.Time
		want bool
	}{
		{now: end.Add(-lead - time.Second), want: false},
		{now: end.Add(-lead), want: true},
		{now: end, want: true},
	} {
		due, err := issuer.LeafRenewalDue(first, test.now, lead)
		if err != nil || due != test.want {
			t.Errorf("renewal at %v = %v, %v, want %v", test.now, due, err, test.want)
		}
	}
	ca, err := x509.ParseCertificate(issuer.CertificateDer())
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	renewedAt := end.Add(-lead)
	renewed, err := issuer.IssueLeaf(subject, renewedAt, renewedAt.Add(lifetime))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		der []byte
		at  time.Time
	}{{der: first, at: now}, {der: renewed, at: renewedAt}} {
		leaf, err := x509.ParseCertificate(test.der)
		if err != nil {
			t.Fatal(err)
		}
		if leaf.IsCA || leaf.Subject.CommonName != subject.CommonName ||
			!bytes.Equal(leaf.RawSubjectPublicKeyInfo, ca.RawSubjectPublicKeyInfo) ||
			!slices.Equal(leaf.Issuer.OrganizationalUnit, ca.Subject.OrganizationalUnit) ||
			!leaf.NotBefore.Equal(test.at) || leaf.NotAfter.Sub(leaf.NotBefore) != lifetime {
			t.Fatal("the client certificate does not preserve its issuer, device key, subject and lifetime")
		}
		if _, err := leaf.Verify(x509.VerifyOptions{
			Roots: roots, CurrentTime: test.at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}); err != nil {
			t.Fatalf("client certificate did not verify against the same CA: %v", err)
		}
	}
	if _, err := issuer.IssueLeaf(subject, now, end.Add(time.Second)); !errors.Is(err, ErrCloudCaRefused) {
		t.Errorf("issued a leaf past 390 days: %v", err)
	}
	if _, err := issuer.IssueLeaf(subject, ca.NotAfter.Add(-time.Hour), ca.NotAfter.Add(time.Hour)); !errors.Is(err, ErrCloudCaRefused) {
		t.Errorf("issued a leaf outside the CA validity window: %v", err)
	}
	if _, err := issuer.LeafRenewalDue(first, ca.NotAfter, lead); !errors.Is(err, ErrCloudCaRefused) {
		t.Errorf("renewal with an expired CA was accepted: %v", err)
	}
}

func TestCloudCaRejectsSignerAndCertificateBounds(t *testing.T) {
	now := time.Date(2030, time.January, 1, 0, 0, 0, 0, time.UTC)
	if _, err := NewCloudCaIssuer(&CloudCaIssuerArgs{
		StackId: Id{1}, Signer: testCloudCaSigner(t, elliptic.P384()),
	}, now, now.AddDate(1, 0, 0)); !errors.Is(err, ErrCloudCaRefused) {
		t.Errorf("a non-P-256 signer passed: %v", err)
	}
	args := &CloudCaIssuerArgs{StackId: Id{1}, Signer: testCloudCaSigner(t, elliptic.P256())}
	issuer, err := NewCloudCaIssuer(args, now, now.AddDate(1, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	var nilSigner *ecdsa.PrivateKey
	nilSignerArgs := &CloudCaIssuerArgs{StackId: args.StackId, Signer: nilSigner}
	if _, err := NewCloudCaIssuer(nilSignerArgs, now, now.AddDate(1, 0, 0)); !errors.Is(err, ErrCloudCaRefused) {
		t.Errorf("a typed-nil signer passed issuance: %v", err)
	}
	if _, err := OpenCloudCaIssuer(nilSignerArgs, issuer.CertificateDer()); !errors.Is(err, ErrCloudCaRefused) {
		t.Errorf("a typed-nil signer passed restore: %v", err)
	}
	args.Settings = DefaultCloudCaSettings()
	args.Settings.CertificateMaxByteCount = 1
	if _, err := OpenCloudCaIssuer(args, issuer.CertificateDer()); !errors.Is(err, ErrCloudCaRefused) {
		t.Errorf("a certificate past the DER bound passed: %v", err)
	}
	args.Settings = DefaultCloudCaSettings()
	args.Settings.LeafMaxLifetime += time.Second
	if _, err := OpenCloudCaIssuer(args, issuer.CertificateDer()); !errors.Is(err, ErrCloudCaRefused) {
		t.Errorf("settings extended the 390-day bound: %v", err)
	}
}

func TestCloudCaRejectsRestoredCaUsageRestriction(t *testing.T) {
	now := time.Date(2030, time.January, 1, 0, 0, 0, 0, time.UTC)
	key := testCloudCaSigner(t, elliptic.P256())
	args := &CloudCaIssuerArgs{StackId: Id{1}, Signer: key}
	issuer, err := NewCloudCaIssuer(args, now, now.AddDate(1, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenCloudCaIssuer(args, issuer.CertificateDer()); err != nil {
		t.Fatalf("the issued CA failed to restore: %v", err)
	}
	ca, err := x509.ParseCertificate(issuer.CertificateDer())
	if err != nil {
		t.Fatal(err)
	}
	ca.SerialNumber = nil
	ca.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	der, err := x509.CreateCertificate(cryptorand.Reader, ca, ca, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	restricted, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if restricted.CheckSignatureFrom(restricted) != nil || !slices.Equal(restricted.ExtKeyUsage, ca.ExtKeyUsage) {
		t.Fatal("the fixture must be a self-signed server-only CA")
	}
	if _, err := OpenCloudCaIssuer(args, der); !errors.Is(err, ErrCloudCaRefused) {
		t.Errorf("the server-only CA passed restore: %v", err)
	}
}

func TestCloudLeafRenewalRejectsUnsupportedSignedProfiles(t *testing.T) {
	now := time.Date(2030, time.January, 1, 0, 0, 0, 0, time.UTC)
	key := testCloudCaSigner(t, elliptic.P256())
	issuer, err := NewCloudCaIssuer(&CloudCaIssuerArgs{StackId: Id{1}, Signer: key}, now, now.AddDate(1, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(issuer.CertificateDer())
	if err != nil {
		t.Fatal(err)
	}
	controlDer, err := issuer.IssueLeaf(pkix.Name{CommonName: "synthetic device"}, now, now.AddDate(0, 0, 2))
	if err != nil {
		t.Fatal(err)
	}
	if due, err := issuer.LeafRenewalDue(controlDer, now, time.Hour); err != nil || due {
		t.Fatalf("the issued leaf must be valid and current: %v, %v", due, err)
	}
	control, err := x509.ParseCertificate(controlDer)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		change func(template *x509.Certificate)
	}{
		{name: "unknown extended key usage", change: func(template *x509.Certificate) {
			template.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 99999, 1}}
		}},
		{name: "empty subject", change: func(template *x509.Certificate) {
			template.Subject = pkix.Name{}
			template.RawSubject = nil
			template.DNSNames = []string{"fixture.test.example"}
		}},
	} {
		template := *control
		template.SerialNumber = nil
		test.change(&template)
		der, err := x509.CreateCertificate(cryptorand.Reader, &template, ca, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil || leaf.CheckSignatureFrom(ca) != nil {
			t.Fatalf("%s: the fixture must be signed by the stack CA", test.name)
		}
		if _, err := issuer.LeafRenewalDue(der, now, time.Hour); !errors.Is(err, ErrCloudCaRefused) {
			t.Errorf("%s: the leaf passed the renewal check: %v", test.name, err)
		}
	}
}
