//go:build ios_extension || sidecar_http

// The legs with no Harness and no daemon (scrub_sidecar.go's opposite): the spool's redactor keeps no list, so every
// match is redacted, as §16.7 had it.

package sidecar

// Leaves the spool's redactor without a list.
func (self *Sidecar) attachRedactionsWithLock() {}

// The person's list, which these legs do not hold.
func (self *Sidecar) activeRedactions() *RedactionList {
	return nil
}
