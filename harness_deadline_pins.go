//go:build !ios_extension && !sidecar_http

// What a run is held to is what stood as its prompt began: the tests by digest, and in an enclave the tree of the whole
// checkout (§35.7). The daemon can restart while the run is open, and the agent may have changed a test by then, so
// nothing read after the restart can stand for the original. The pins are kept in the run's own journal, sealed with the
// rest of it, on the clock the prompt started, and a reopened run reads them back from there.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
)

// One prompt's pins, as the journal holds them. The names and digests are bounded by
// HarnessDeadlineSettings.PinnedTestByteCount.
type harnessRecordedPins struct {
	Tests map[string][]byte `json:"tests,omitempty"`
	// The pinned tests took more room than the journal gives them, so none is here.
	Over bool `json:"over,omitempty"`
	// The run works on the enclave's repository, whose own test command is Test, empty for none.
	Repository bool   `json:"repository,omitempty"`
	Test       string `json:"test,omitempty"`
	// The checkout's tree and the commit that holds it, both empty where the run may not read it.
	Original string `json:"original,omitempty"`
	Parent   string `json:"parent,omitempty"`
}

// Puts what the prompt pinned on its clock, before the agent's first call and before the clock is journaled.
func (self *harnessAgent) keepPins() {
	d := &self.delivery
	pins := &harnessRecordedPins{Tests: map[string][]byte{}, Repository: self.enclaveDir == harnessAttemptSource, Test: self.repositoryTest}
	for name, digest := range d.protected {
		pins.Tests[name] = digest[:]
	}
	if data, err := json.Marshal(pins.Tests); err != nil || self.harness.settings.Deadline.PinnedTestByteCount < len(data) {
		pins.Tests, pins.Over = nil, true
	}
	if c := d.checkout; c != nil {
		pins.Original, pins.Parent = c.original, c.parent
	}
	state := &self.deadline
	// a change of the clock that is being written now is not the one to add them to
	state.writeLock.Lock()
	defer state.writeLock.Unlock()
	state.lock.Lock()
	defer state.lock.Unlock()
	if len(state.pending) == 0 {
		self.setDeadlineWithLock(state.current, self.harness.clock.Now())
	}
	state.pending[len(state.pending)-1].Pins = pins
}

// Holds a reopened run to what its prompt pinned. A record that holds no pins, or not all of them, leaves the run
// without its originals, and nothing read now can stand for them.
func (self *harnessAgent) restorePins(pins *harnessRecordedPins) {
	d := &self.delivery
	if pins == nil || pins.Over {
		d.unread = true
		return
	}
	d.protected = map[string][sha256.Size]byte{}
	for name, digest := range pins.Tests {
		if len(digest) != sha256.Size {
			d.protected, d.unread = nil, true
			return
		}
		d.protected[name] = [sha256.Size]byte(digest)
	}
	if !pins.Repository || self.profile != HarnessProfileEnclave {
		return
	}
	// the inventory the prompt read is in the context already, and the test command it found is the run's: read again
	// now, both would follow what the agent did to the repository since
	self.enterFolder(harnessAttemptSource)
	self.environmentRead, self.repositoryTest = true, pins.Test
	if pins.Original == "" && pins.Parent == "" {
		return
	}
	original, originalErr := harnessCheckoutOid(pins.Original)
	parent, parentErr := harnessCheckoutOid(pins.Parent)
	if originalErr != nil || parentErr != nil {
		d.unread = true
		return
	}
	d.checkout = &harnessDeadlineCheckout{original: original, parent: parent}
}

// What the checks of a run whose originals are lost come to: a pass is none, since the tests that ran may be the agent's
// own. It is no failure either, as the agent can repair none of it. A private run that never used the enclave changed
// nothing there, so its pass stands.
func (self *harnessAgent) withoutPins(ctx context.Context, checks harnessOutcome) harnessOutcome {
	if !self.delivery.unread || checks.status != "passed" || self.profile == HarnessProfileEnclave && self.checkoutUntouched(ctx) {
		return checks
	}
	checks.status, checks.detail = "none", harnessPinsUnread
	return checks
}

const harnessPinsUnread = "The tests this run started with could not be read after a restart, so its checks don't count as passed."
