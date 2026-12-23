//go:build ios_extension

package sidecar

// One in the network extension, which shares the device's cores with the app under a hard memory limit: each entry's
// signature is checked as the sync takes it, with nothing held ahead.
func defaultSignatureCheckCount() int {
	return 1
}
