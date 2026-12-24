//go:build ios_extension

package sidecar

// The VPN's extension does not build §16.6's spend check: it takes what an approval came to from the next base
// (ConfigLogSettings.AclSpendCheck).
func defaultAclSpendCheck() AclSpendCheck {
	return nil
}
