//go:build ios_extension

package sidecar

// The forwarding extension pushes to no repo and holds no core answer, so a plan made here asks for format 1
// (evs_format_client.go on every other leg).
func (self *EvsClient) Format2Admitted() bool {
	return false
}
