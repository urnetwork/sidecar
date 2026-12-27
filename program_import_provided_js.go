//go:build !ios_extension && !sidecar_http && js

package sidecar

// A page starts no enclave of its own, so it imports nothing.
func (self *Sidecar) ImportsProvided() bool { return false }
