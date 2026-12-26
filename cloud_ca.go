//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A device's CA for one stack (D-ENC-21; question storage-plan-cloud-kept-key): self-signed over the device's P-256
// key for the stack (cloud_key.go), OU the stack id, issuing client leaves of at most 390 days that the cloud's
// trust store (GCP's X.509 workload identity provider, AWS's Roles Anywhere trust anchor) accepts for that stack alone.

package sidecar

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"reflect"
	"time"
)

// A certificate or its inputs are refused: not this stack's, out of bounds, or not of the profile issued here.
var ErrCloudCaRefused = errors.New("cloud stack certificate refused")

// The bounds on a device's cloud stack certificates. A setting can shorten the leaf's lifetime.
type CloudCaSettings struct {
	// The most bytes one certificate may hold, CA or leaf.
	CertificateMaxByteCount int
	// A leaf's longest lifetime: 390 days, the cloud's bound (§11.3); a setting may shorten it, never lengthen it.
	LeafMaxLifetime time.Duration
}

// The bounds: 4 KiB certificates and 390-day leaves.
func DefaultCloudCaSettings() *CloudCaSettings {
	return &CloudCaSettings{
		CertificateMaxByteCount: 4096,
		LeafMaxLifetime:         390 * 24 * time.Hour,
	}
}

// The device's one P-256 signer for StackId. A nil Settings uses the default bounds.
type CloudCaIssuerArgs struct {
	StackId  Id
	Signer   crypto.Signer
	Settings *CloudCaSettings
}

// The stack trust anchor and the signer the device already holds. The same key serves each client leaf.
type CloudCaIssuer struct {
	signer      crypto.Signer
	certificate *x509.Certificate
	settings    CloudCaSettings
}

// Creates the self-signed CA for a stack. The caller chooses the CA's validity window.
func NewCloudCaIssuer(args *CloudCaIssuerArgs, notBefore time.Time, notAfter time.Time) (*CloudCaIssuer, error) {
	issuer, key, err := newCloudCaIssuer(args)
	if err != nil {
		return nil, err
	}
	notBefore = notBefore.UTC().Truncate(time.Second)
	notAfter = notAfter.UTC().Truncate(time.Second)
	if notBefore.IsZero() || !notBefore.Before(notAfter) {
		return nil, cloudCaRefusal("invalid CA validity window")
	}
	template := &x509.Certificate{
		Subject:               pkix.Name{OrganizationalUnit: []string{args.StackId.String()}},
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(cryptorand.Reader, template, template, key, issuer.signer)
	if err != nil {
		return nil, cloudCaRefusal("could not sign the stack CA")
	}
	if err := issuer.loadCa(args.StackId, key, der); err != nil {
		return nil, err
	}
	return issuer, nil
}

// Opens a previously issued stack CA from its DER and the matching signer.
func OpenCloudCaIssuer(args *CloudCaIssuerArgs, certificateDer []byte) (*CloudCaIssuer, error) {
	issuer, key, err := newCloudCaIssuer(args)
	if err != nil {
		return nil, err
	}
	if err := issuer.loadCa(args.StackId, key, certificateDer); err != nil {
		return nil, err
	}
	return issuer, nil
}

// ErrCloudCaRefused with reason.
func cloudCaRefusal(reason string) error {
	return fmt.Errorf("%w: %s", ErrCloudCaRefused, reason)
}

// An issuer with no CA yet, and the signer's public key, refusing a missing stack or signer, a key that is not P-256
// and bounds past the defaults.
func newCloudCaIssuer(args *CloudCaIssuerArgs) (*CloudCaIssuer, *ecdsa.PublicKey, error) {
	if args == nil || args.StackId == (Id{}) || args.Signer == nil {
		return nil, nil, cloudCaRefusal("a stack id and device signer are required")
	}
	switch signer := reflect.ValueOf(args.Signer); signer.Kind() {
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
		if signer.IsNil() {
			return nil, nil, cloudCaRefusal("a device signer is required")
		}
	}
	defaults := DefaultCloudCaSettings()
	settings := *defaults
	if args.Settings != nil {
		settings = *args.Settings
	}
	if settings.CertificateMaxByteCount <= 0 || settings.LeafMaxLifetime <= 0 ||
		defaults.LeafMaxLifetime < settings.LeafMaxLifetime {
		return nil, nil, cloudCaRefusal("invalid certificate bounds")
	}
	key, ok := args.Signer.Public().(*ecdsa.PublicKey)
	if !ok || key == nil || key.Curve != elliptic.P256() || key.X == nil || key.Y == nil ||
		!elliptic.P256().IsOnCurve(key.X, key.Y) {
		return nil, nil, cloudCaRefusal("the device signer must hold a P-256 key")
	}
	return &CloudCaIssuer{signer: args.Signer, settings: settings}, key, nil
}

// The certificate der holds, within the size bound.
func (self *CloudCaIssuer) parseCertificate(der []byte) (*x509.Certificate, error) {
	if len(der) == 0 || self.settings.CertificateMaxByteCount < len(der) {
		return nil, cloudCaRefusal("certificate size refused")
	}
	certificate, err := x509.ParseCertificate(bytes.Clone(der))
	if err != nil {
		return nil, cloudCaRefusal("invalid certificate encoding")
	}
	return certificate, nil
}

// Takes der as the CA, refusing one that is not this stack's self-signed CA over key in the profile issued here.
func (self *CloudCaIssuer) loadCa(stackId Id, key *ecdsa.PublicKey, der []byte) error {
	ca, err := self.parseCertificate(der)
	if err != nil {
		return err
	}
	// The issued CA carries KeyUsage, BasicConstraints and SubjectKeyIdentifier.
	if len(ca.Extensions) != 3 || len(ca.SubjectKeyId) == 0 {
		return cloudCaRefusal("unexpected stack CA extensions")
	}
	ou := ca.Subject.OrganizationalUnit
	if len(ca.Subject.Names) != 1 || len(ou) != 1 || ou[0] != stackId.String() || !key.Equal(ca.PublicKey) ||
		!ca.BasicConstraintsValid || !ca.IsCA || !ca.MaxPathLenZero || ca.KeyUsage != x509.KeyUsageCertSign ||
		len(ca.UnhandledCriticalExtensions) != 0 || ca.SignatureAlgorithm != x509.ECDSAWithSHA256 ||
		!ca.NotBefore.Before(ca.NotAfter) ||
		!bytes.Equal(ca.RawSubject, ca.RawIssuer) || ca.CheckSignatureFrom(ca) != nil {
		return cloudCaRefusal("the CA is not bound to this stack and device signer")
	}
	self.certificate = ca
	return nil
}

// A copy of the self-signed trust anchor's DER.
func (self *CloudCaIssuer) CertificateDer() []byte {
	if self == nil || self.certificate == nil {
		return nil
	}
	return bytes.Clone(self.certificate.Raw)
}

// Issues a client leaf with a caller-supplied subject and a validity interval inside the stack CA's.
func (self *CloudCaIssuer) IssueLeaf(subject pkix.Name, notBefore time.Time, notAfter time.Time) ([]byte, error) {
	if self == nil || self.certificate == nil {
		return nil, cloudCaRefusal("a stack CA is required")
	}
	notBefore = notBefore.UTC().Truncate(time.Second)
	notAfter = notAfter.UTC().Truncate(time.Second)
	if !self.leafWindowValid(notBefore, notAfter) {
		return nil, cloudCaRefusal("invalid client certificate validity window")
	}
	rdn := subject.ToRDNSequence()
	subjectDer, err := asn1.Marshal(rdn)
	if err != nil || len(rdn) == 0 || self.settings.CertificateMaxByteCount < len(subjectDer) ||
		bytes.Equal(subjectDer, self.certificate.RawSubject) {
		return nil, cloudCaRefusal("a distinct client certificate subject is required")
	}
	template := &x509.Certificate{
		RawSubject:            subjectDer,
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(cryptorand.Reader, template, self.certificate, self.certificate.PublicKey, self.signer)
	if err != nil {
		return nil, cloudCaRefusal("could not sign the client certificate")
	}
	if _, err := self.checkLeaf(der); err != nil {
		return nil, err
	}
	return der, nil
}

// Whether a leaf's window lies inside the CA's and within the leaf's longest lifetime.
func (self *CloudCaIssuer) leafWindowValid(notBefore time.Time, notAfter time.Time) bool {
	return !notBefore.IsZero() && notBefore.Before(notAfter) &&
		!notBefore.Before(self.certificate.NotBefore) && !self.certificate.NotAfter.Before(notAfter) &&
		notAfter.Sub(notBefore) <= self.settings.LeafMaxLifetime
}

// The leaf der holds, refused unless this CA issued it in the client profile.
func (self *CloudCaIssuer) checkLeaf(der []byte) (*x509.Certificate, error) {
	leaf, err := self.parseCertificate(der)
	if err != nil {
		return nil, err
	}
	key := self.certificate.PublicKey.(*ecdsa.PublicKey)
	if !leaf.BasicConstraintsValid || leaf.IsCA || len(leaf.Subject.Names) == 0 || !key.Equal(leaf.PublicKey) ||
		leaf.KeyUsage != x509.KeyUsageDigitalSignature || len(leaf.ExtKeyUsage) != 1 ||
		leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(leaf.UnknownExtKeyUsage) != 0 ||
		leaf.SignatureAlgorithm != x509.ECDSAWithSHA256 ||
		len(leaf.UnhandledCriticalExtensions) != 0 ||
		!bytes.Equal(leaf.RawIssuer, self.certificate.RawSubject) || bytes.Equal(leaf.RawSubject, leaf.RawIssuer) ||
		!self.leafWindowValid(leaf.NotBefore, leaf.NotAfter) || leaf.CheckSignatureFrom(self.certificate) != nil {
		return nil, cloudCaRefusal("the client certificate is not bound to this stack CA")
	}
	return leaf, nil
}

// Whether this CA's client leaf has reached the caller's positive renewal lead time. An expired CA requires replacement.
func (self *CloudCaIssuer) LeafRenewalDue(certificateDer []byte, now time.Time, renewBefore time.Duration) (bool, error) {
	if self == nil || self.certificate == nil || !now.Before(self.certificate.NotAfter) {
		return false, cloudCaRefusal("a current stack CA is required")
	}
	if renewBefore <= 0 || self.settings.LeafMaxLifetime <= renewBefore {
		return false, cloudCaRefusal("invalid client certificate renewal lead time")
	}
	leaf, err := self.checkLeaf(certificateDer)
	if err != nil {
		return false, err
	}
	if now.Before(leaf.NotBefore) {
		return false, cloudCaRefusal("the client certificate is not valid yet")
	}
	return !now.Before(leaf.NotAfter.Add(-renewBefore)), nil
}
