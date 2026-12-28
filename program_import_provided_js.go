//go:build !ios_extension && !sidecar_http && js && !sidecar_page

package sidecar

// The website's small core starts no enclave, so it imports nothing.
func (self *Sidecar) ImportsProvided() bool { return false }
