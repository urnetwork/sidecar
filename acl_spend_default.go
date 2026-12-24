//go:build !ios_extension

package sidecar

// The spend check every log's verifier starts with (DefaultConfigLogSettings).
func defaultAclSpendCheck() AclSpendCheck {
	return NewSpendCheck(nil)
}
