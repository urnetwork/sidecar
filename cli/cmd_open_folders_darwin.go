//go:build darwin && !ios && !sdk_mobile_bind && !ios_extension && !sidecar_http

package cli

import "github.com/urnetwork/sidecar/macfolders"

// Register the file-level stream only on a desktop macOS build.
func init() {
	urFileFolderNative = macfolders.Events
}
