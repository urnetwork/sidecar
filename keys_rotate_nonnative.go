//go:build !ios_extension && (sidecar_http || js || ios || android || sdk_mobile_bind)

package sidecar

// Builds without the native Git tier have no plaintext mounts.
func isNativeGitMountFile(string) bool {
	return false
}
