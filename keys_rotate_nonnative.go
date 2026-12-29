//go:build !ios_extension && (sidecar_http || js || (ios && !macos) || android || (sdk_mobile_bind && !macos && (!darwin || ios)))

package sidecar

// Builds without the native Git tier have no plaintext mounts.
func isNativeGitMountFile(string) bool {
	return false
}
