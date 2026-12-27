//go:build !ios_extension && !sidecar_http

// The certificates in Google's launch endorsement (attest_gce.go). Google's proto says that ca_bundle is "a sequence of
// PEM-encoded certificates", the root first; certificates in DER, one after the other, are read too, since cert beside
// it is DER. Nothing is read leniently: a bundle is all PEM or all DER, each PEM block is a certificate without headers,
// and only white space may stand between two blocks. A bundle that breaks a rule is refused whole.

package sidecar

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
)

const attestGcePemBegin = "-----BEGIN CERTIFICATE-----"

var errAttestGceCertificates = errors.New("not a sequence of certificates")

// The certificates of bundle in its order, none for an empty one.
func attestGceParseCertificates(bundle []byte) ([]*x509.Certificate, error) {
	rest := bytes.TrimSpace(bundle)
	if len(rest) == 0 {
		return []*x509.Certificate{}, nil
	}
	if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
		// DER, untrimmed: its last byte may be one that reads as white space
		certificates, err := x509.ParseCertificates(bundle)
		if err != nil {
			return nil, err
		}
		if len(certificates) == 0 {
			return nil, errAttestGceCertificates
		}
		return certificates, nil
	}
	certificates := []*x509.Certificate{}
	for 0 < len(rest) {
		// pem.Decode skips what it can't read: the block must begin right here
		if !bytes.HasPrefix(rest, []byte(attestGcePemBegin)) {
			return nil, errAttestGceCertificates
		}
		block, after := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
			bytes.Count(rest[:len(rest)-len(after)], []byte("-----BEGIN ")) != 1 {
			return nil, errAttestGceCertificates
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certificates = append(certificates, certificate)
		rest = bytes.TrimSpace(after)
	}
	return certificates, nil
}
