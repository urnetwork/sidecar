//go:build !android && !ios_extension && !sidecar_http

// The certificate authorities a provider key's calls trust off Android: the platform's. Neither Go nor the system tells
// one the person or a company added from the ones the system came with, on Linux, macOS, iOS and Windows alike, so every
// key's disclosure says so (§56.9). On ur.io they are the ones the page ships, and nobody adds one.

package sidecar

import "crypto/x509"

// Nil, for the platform's own pool.
func providerKeySystemRoots() *x509.CertPool {
	return nil
}
