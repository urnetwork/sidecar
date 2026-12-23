//go:build android && !ios_extension && !sidecar_http

// The certificate authorities a provider key's calls trust on Android: the ones the system came with, from its own two
// directories, and never one the person or a company added, which Go's system pool reads beside them
// (/data/misc/keychain/certs-added).

package sidecar

import (
	"crypto/x509"
	"os"
	"path/filepath"
)

// Android 14's updatable list first, then the system image's. Each holds one PEM file per authority.
var providerKeyRootDirectories = []string{"/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts"}

// The first directory that holds any authority, and true. Where neither does, nil for the platform's pool, and false,
// which the address's disclosure then says.
func providerKeySystemRoots() (*x509.CertPool, bool) {
	for _, directory := range providerKeyRootDirectories {
		paths, err := filepath.Glob(filepath.Join(directory, "*"))
		if err != nil {
			continue
		}
		pool, found := x509.NewCertPool(), false
		for _, path := range paths {
			content, err := os.ReadFile(path)
			if err == nil && pool.AppendCertsFromPEM(content) {
				found = true
			}
		}
		if found {
			return pool, true
		}
	}
	return nil, false
}
