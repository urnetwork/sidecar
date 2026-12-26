//go:build !ios_extension && !sidecar_http && !js

// A page that an import moved under, on a device where one read of it takes longer than the time such a page is read
// again in (§43.13).
package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A clock that moves only as its test's looks take time. Its waits end at once and are written down.
type importLookClock struct {
	importPauseClock
	took time.Duration
}

// The time the looks took so far.
func (self *importLookClock) Now() time.Time {
	return self.importPauseClock.Now().Add(self.took)
}

// An import whose Get is at its last step while its page is read: from one look on this device answers its enclave, which
// says so under a revision of its own.
type importLinkingFixture struct {
	*importLiveFixture
	clock *importLookClock
	// How long each look takes, and how many were made.
	look  time.Duration
	looks int
	// Whether this device answers the enclave at that look, counted from 1.
	linked   func(look int) bool
	unlinked Id
}

// The clock the looks move.
func (self *importLinkingFixture) importClock() Clock {
	return self.clock
}

// One look, in the words of the enclave's own observation.
func (self *importLinkingFixture) importState(ctx context.Context, entry Id) (*programImportState, error) {
	self.looks++
	self.clock.took += self.look
	state, err := self.importLiveFixture.importState(ctx, entry)
	observed := &programImportObservation{bound: self.linked(self.looks)}
	state.report, state.unlinked = observed.report(), !observed.bound
	if !observed.bound {
		state.binding.Revision = self.unlinked
	}
	return state, err
}

// IMP-1. The page a phone reads beside its Get's last step finds, at its second look, that the device answers the enclave
// now. One read took longer than the whole time a page is read again in, so it was never read again and its person got
// the refusal, though the import stood still from then on. It is read again whole, and one that never stands still is
// still refused, after a bounded number of reads.
func TestProgramPackReadAgainAfterASlowRead(t *testing.T) {
	const changed = "The import changed while its page was read (this device answers its enclave: false, then this device answers its enclave: true). Read it again."
	defaults := DefaultProgramSettings()
	after := func(first int) func(int) bool { return func(look int) bool { return first <= look } }
	for name, test := range map[string]struct {
		look   time.Duration
		linked func(int) bool
		looks  int
		reads  bool
	}{
		"linked before the read":    {look: defaults.ImportReadRetryWindow, linked: after(1), looks: 2, reads: true},
		"linked under a quick read": {look: time.Millisecond, linked: after(2), looks: 4, reads: true},
		"linked under a slow read":  {look: defaults.ImportReadRetryWindow, linked: after(2), looks: 4, reads: true},
		"linked under a later read": {look: defaults.ImportReadRetryWindow / 4, linked: func(look int) bool { return look == 2 || 4 <= look }, looks: 6, reads: true},
		"never still, quick reads":  {look: time.Millisecond, linked: func(look int) bool { return look%2 == 0 }, looks: 2 * defaults.ImportReadTryMaxCount},
		"never still, slow reads":   {look: defaults.ImportReadRetryWindow, linked: func(look int) bool { return look%2 == 0 }, looks: 4},
		"never still, longer reads": {look: defaults.ImportReadRetryWindow / 4, linked: func(look int) bool { return look%2 == 0 }, looks: 6},
	} {
		settings, live := testImportLive(t, nil)
		host := &importLinkingFixture{importLiveFixture: live, clock: &importLookClock{}, look: test.look, linked: test.linked, unlinked: NewId()}
		settings.ImportHost = host
		rows, err := settings.InstalledPacks(t.Context(), live.saved[0].Reference.Name)
		if host.looks != test.looks || len(host.clock.pauses) != test.looks/2-1 {
			t.Errorf("%s: %d looks and the pauses %v", name, host.looks, host.clock.pauses)
		}
		if test.reads && (err != nil || len(rows) != 1 || rows[0].Phase != "ready" || !rows[0].Live.Talk) {
			t.Errorf("%s: %+v, %v", name, rows, err)
		}
		if !test.reads && (!errors.Is(err, ErrProgramImportChanged) || err.Error() != changed || rows != nil) {
			t.Errorf("%s: %+v, %v", name, rows, err)
		}
	}
}
