//go:build sidecar_http && !ios_extension

package sidecar

// The http build runs no evs component, so it has no client of one: nil, as before a store is open.
func (self *Sidecar) EvsClient() *EvsClient {
	return nil
}
