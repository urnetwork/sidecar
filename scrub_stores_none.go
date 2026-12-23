//go:build ios_extension || sidecar_http || js || ios || android || sdk_mobile_bind

// A build no harness attaches to keeps nothing of a harness's files (scrub_stores.go).

package sidecar

// Nothing is kept here.
type redactionStores struct{}

// Nothing waits here.
func (self *Sidecar) resumeHarnessStores() {}
