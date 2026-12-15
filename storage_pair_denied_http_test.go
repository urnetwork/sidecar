//go:build sidecar_http && !ios_extension

package sidecar

import "syscall"

// The HTTP leg omits sockets. Use the errno beneath ErrSocketDenied (§9.9, D-SOCK-8) for a denied OPEN.
func islandPairTestDeniedStream() error {
	return syscall.EACCES
}
