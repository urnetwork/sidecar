//go:build !sidecar_http && !ios_extension

package sidecar

// The store denies the revoked peer's OPEN before the pairing route can answer.
func islandPairTestDeniedStream() error {
	return &SocketCodeError{Err: ErrSocketDenied}
}
