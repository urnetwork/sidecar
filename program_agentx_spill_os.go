//go:build !js && !ios_extension && !sidecar_http

package sidecar

// Marks a sealed scratch medium outside process memory.
func (self *osStoreBackend) agentxDiskScratch() {}
