//go:build darwin && (!ios || macos) && !ios_extension && !sidecar_http && !sidecar_page

package goappengine

import "errors"

// No Mac runs a program of this kind: the apps have the system's web engine, and ur starts a native compiler.
func freeMemory() (int64, error) {
	return 0, errors.New("not asked on a Mac")
}
