//go:build !android && !ios_extension && !sidecar_http

// The certificate authorities a provider key's calls trust off Android: the platform's. Neither Go nor the system tells
// one the person or a company added from the ones the system came with, on Linux, macOS, iOS and Windows alike, so the
// disclosure of an address says so (§56.9).

package sidecar

import "crypto/x509"

// Nil for the platform's own pool, and whether it surely holds none that was added.
func providerKeySystemRoots() (*x509.CertPool, bool) {
	return nil, false
}
