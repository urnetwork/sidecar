//go:build !ios_extension && !sidecar_http

// What a run is held to is what stood as its prompt began: the tests by digest, and in an enclave the tree of the whole
// checkout (§35.7). The daemon can restart while the run is open, and the agent may have changed a test by then, so
// nothing read after the restart can stand for the original. The pins are kept in the run's own journal, sealed with the
// rest of it, on the clock the prompt started, and a reopened run reads them back from there. The journal keeps an item
// past SessionItemByteCount only by setting its largest strings apart, so the tests are one string of it, however many
// they are: as a string each, a few hundred tests would have the journal refuse the clock, and the prompt with it.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// One prompt's pins, as the journal holds them. The names and digests are bounded by
// HarnessDeadlineSettings.PinnedTestByteCount.
type harnessRecordedPins struct {
	// The tests' digests by name (harnessRecordedTests). Raw, since a string the journal kept by its hash alone is another
	// value here, which loses the run its pins and nothing more.
	Tests json.RawMessage `json:"tests,omitempty"`
	// The pinned tests took more room than the journal gives them, or it could not take them then, so none is here.
	Over bool `json:"over,omitempty"`
	// The run works on the enclave's repository, whose own test command is Test, empty for none.
	Repository bool   `json:"repository,omitempty"`
	Test       string `json:"test,omitempty"`
	// The checkout's tree and the commit that holds it, both empty where the run may not read it.
	Original string `json:"original,omitempty"`
	Parent   string `json:"parent,omitempty"`
}

// The pinned tests as harnessRecordedPins.Tests holds them. The journal's secret rules read every string, and mark a digest
// that stands beside a name such as auth_test.go, so names and digests are a string each.
type harnessRecordedTests struct {
	// Sorted, a line each.
	Names string `json:"names"`
	// Each name's digest, in order.
	Digests []byte `json:"digests"`
	// The digest of Names, which the journal's rules may still have marked in part.
	Sum []byte `json:"sum"`
}

// The journal's form of the protected tests, or an error where it holds a name no line can carry or passes byteCount.
func harnessPinsEncode(protected map[string][sha256.Size]byte, byteCount int) (json.RawMessage, error) {
	names := slices.Sorted(maps.Keys(protected))
	tests := &harnessRecordedTests{Names: strings.Join(names, "\n")}
	for _, name := range names {
		if name == "" || strings.Contains(name, "\n") {
			return nil, fmt.Errorf("a test named %q", name)
		}
		digest := protected[name]
		tests.Digests = append(tests.Digests, digest[:]...)
	}
	sum := sha256.Sum256([]byte(tests.Names))
	tests.Sum = sum[:]
	data, err := json.Marshal(tests)
	if err != nil {
		return nil, err
	}
	if byteCount < len(data) {
		return nil, fmt.Errorf("%d bytes of tests, past %d", len(data), byteCount)
	}
	return data, nil
}

// harnessPinsEncode's tests, an error where encoded is anything else.
func harnessPinsDecode(encoded json.RawMessage) (map[string][sha256.Size]byte, error) {
	tests := &harnessRecordedTests{}
	if err := json.Unmarshal(encoded, tests); err != nil {
		return nil, err
	}
	names := []string{}
	if tests.Names != "" {
		names = strings.Split(tests.Names, "\n")
	}
	if sum := sha256.Sum256([]byte(tests.Names)); !bytes.Equal(tests.Sum, sum[:]) || len(tests.Digests) != len(names)*sha256.Size {
		return nil, fmt.Errorf("%d tests with %d bytes of digests, or a name that isn't as it was", len(names), len(tests.Digests))
	}
	protected := map[string][sha256.Size]byte{}
	for i, name := range names {
		protected[name] = [sha256.Size]byte(tests.Digests[i*sha256.Size:])
	}
	return protected, nil
}

// Puts what the prompt pinned on its clock, before the agent's first call and before the clock is journaled.
func (self *harnessAgent) keepPins() {
	d := &self.delivery
	pins := &harnessRecordedPins{Repository: self.enclaveDir == harnessAttemptSource, Test: self.repositoryTest}
	tests, err := harnessPinsEncode(d.protected, self.harness.settings.Deadline.PinnedTestByteCount)
	pins.Tests, pins.Over = tests, err != nil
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
	protected, err := harnessPinsDecode(pins.Tests)
	if err != nil {
		d.unread = true
		return
	}
	d.protected = protected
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
