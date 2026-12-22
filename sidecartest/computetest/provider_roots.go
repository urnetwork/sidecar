package computetest

import "crypto/x509"

// One pool that trusts each provider's own test authority, for a device that calls more than one.
func FakeProviderRoots(providers ...*FakeInferenceProvider) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, provider := range providers {
		pool.AddCert(provider.https.authority.root)
	}
	return pool
}
