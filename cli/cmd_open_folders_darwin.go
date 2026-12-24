//go:build darwin && !ios && !sdk_mobile_bind && !ios_extension && !sidecar_http

package main

import "github.com/urnetwork/sidecar"

// Register the file-level stream only on a desktop macOS build.
func init() {
	urFileFolderNative = sidecar.MacFolderEvents
}
