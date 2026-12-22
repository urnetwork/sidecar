//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The sidecar_testhooks seam for a new release's rules (DESIGN-COMPUTE §37.5, QD-2051; SCRUB-13): the list as an
// earlier release left it, which a build with one rules version cannot make. The rescan that brings it up to date is
// the product's own. Only the sidecar_testhooks build has it (§22.4).

package sidecar

import (
	"fmt"
)

// Leaves this device's list as a release with rules version left it: its entries, questions and keys stay.
func (self *RedactionList) SetRulesVersionForTest(version int) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if version < 0 || ScrubRulesVersion <= version {
		return fmt.Errorf("an earlier release's rules are under version %d, not %d", ScrubRulesVersion, version)
	}
	if err := self.loadWithLock(); err != nil {
		return err
	}
	self.file.RulesVersion, self.dirty = version, true
	return self.flushWithLock()
}
