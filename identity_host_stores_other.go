//go:build js || ios || android || sdk_mobile_bind

// D-TRUST-3's host check on a host with no ur: a phone or a page, whose app is the host and holds its own state, and the
// Mac's apps, which seal theirs. Their sandbox keeps them from reading a browser's profile, so somebody who sets up in
// the Mac's app beside an extension that keeps a readable credential isn't told; ur says it (identity_host_stores.go).

package sidecar

// None: this host runs no ur.
func HostCredentialStores() []SidecarHostCredentialStore {
	return nil
}

// No store on this system.
func hostCredentialStoresAsking(bool) []SidecarHostCredentialStore {
	return nil
}
