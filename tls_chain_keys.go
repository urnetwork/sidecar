//go:build !ios_extension

// The keys a device's TLS rests on (owner decision 821's answer 5; D-TLS-17, §13.8, §15.5): a device key, the mail
// host's, a CSR certs takes and an ACME account key are ECDSA P-384, and a device certificate's chain holds only the
// keys a service's chain may (D-PROTO-29), so a key on a 256-bit curve vouches for nothing. Pure, and on every leg but
// the ios_extension legs, as dns_reclaim.go, which reads TlsKeyIsP384 on the sidecar_http leg too, is.

package sidecar

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
)

// Whether publicKey is ECDSA on P-384: what a device key, the mail host's key, a CSR certs takes and an ACME account
// key are (§13.8, §15.5, D-TLS-17).
func TlsKeyIsP384(publicKey crypto.PublicKey) bool {
	ecdsaKey, ok := publicKey.(*ecdsa.PublicKey)
	return ok && ecdsaKey.Curve == elliptic.P384()
}

// Whether publicKey may sit anywhere in a device certificate's chain: the rule a service's chain is held to
// (checkServiceCertificateKey), ECDSA P-384 or P-521, or RSA of 2,048 bits or more, so a key on a 256-bit curve
// vouches for nothing (owner decision 821, D-TLS-17, D-PROTO-29).
func TlsChainKeyAccepted(publicKey crypto.PublicKey) bool {
	return checkServiceCertificateKey(publicKey) == nil
}

// Whether every certificate of chain, leaf first, is on a key TlsChainKeyAccepted takes and is signed by one: the
// certificate's own key, and the algorithm its issuer signed with, which for the last link names the key of an
// issuer the chain leaves out.
func TlsChainKeysAccepted(chain []*x509.Certificate) bool {
	for _, certificate := range chain {
		if !TlsChainKeyAccepted(certificate.PublicKey) {
			return false
		}
		switch certificate.SignatureAlgorithm {
		case x509.ECDSAWithSHA384, x509.ECDSAWithSHA512,
			x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
			x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS:
		default:
			return false
		}
	}
	return len(chain) != 0
}
