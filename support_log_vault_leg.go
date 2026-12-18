//go:build ios_extension || sidecar_http

// The forwarding and http legs omit the support ring.
package sidecar

// Shared client code has no writer on these legs.
type vaultSupport struct {
	log SupportLogWriter
}

// No event on this leg.
func (self vaultSupport) evsStarted() {}

// No event on this leg.
func (self vaultSupport) evsResult(err error, behind bool) {}

// No event on this leg.
func (self vaultSupport) evsRetried() {}

// No event on this leg.
func (self vaultSupport) groupJoined() {}

// No event on this leg.
func (self vaultSupport) rekeyed() {}

// No event on this leg.
func (self vaultSupport) welcomeLate() {}

// No event on this leg.
func (self vaultSupport) deliveryRefused() {}

// No event on this leg.
func (self vaultSupport) configBase() {}

// No event on this leg.
func (self vaultSupport) configWithheld() {}

// No event on this leg.
func (self vaultSupport) configStopped(fork *ConfigForkError) {}

// No event on this leg.
func (self vaultSupport) journalAppended() {}

// No event on this leg.
func (self vaultSupport) recordGap(code string) {}

// No event on this leg.
func (self vaultSupport) directoryRefresh(err error) {}
