//go:build !js

package sidecar

// Never, outside a browser: there a dial says so itself.
func browserOffline() bool {
	return false
}
