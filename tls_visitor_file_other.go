//go:build !sidecar_http && !ios_extension && ((!linux && !darwin) || ios || android || sdk_mobile_bind)

package sidecar

// Only in-process delivery is available without the private desktop boundary.
func (self *TlsVisitorService) publish(key *tlsVisitorTokenKey) (func(), error) {
	return nil, ErrTlsVisitorToken
}

// No alternative source of key material is accepted.
func (self *TlsVisitorService) read() (*tlsVisitorTokenKey, error) {
	return nil, ErrTlsVisitorToken
}
