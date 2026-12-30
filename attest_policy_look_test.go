//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A person's look at Connected services, Calendars or `ur connect` beside the fetcher's schedule (DESIGN-COMPUTE §5.4's
// Distribution): which look brings the next pass on, and that nothing else does.

import (
	"errors"
	"testing"
	"time"
)

// Has a person look now.
func (self *testDisclosureWantWorld) look() {
	self.sidecar.wantConnectionServices()
}

// Fails unless a look now asks for no policy: the schedule goes on waiting for the rest of its interval, passed since its
// last pass.
func (self *testDisclosureWantWorld) looksInVain(which string, passed time.Duration) {
	self.t.Helper()
	askedCount := self.source.askedCount.Load()
	self.look()
	self.awaitPass(which, DefaultAttestSettings().FetchInterval-passed)
	if asked := self.source.askedCount.Load(); asked != askedCount {
		self.t.Fatalf("%s asked for %d policies more", which, asked-askedCount)
	}
}

// Fails unless a look now makes one pass, after which the device holds the policy at version and the schedule waits for its
// whole interval.
func (self *testDisclosureWantWorld) looksAndFetches(which string, version uint64) {
	self.t.Helper()
	askedCount := self.source.askedCount.Load()
	self.look()
	self.awaitPass(which, DefaultAttestSettings().FetchInterval)
	if self.source.askedCount.Load() == askedCount {
		self.t.Fatalf("%s asked for no policy", which)
	}
	if held := self.gate.store.Newest().Version; held != version {
		self.t.Fatalf("%s: the device then holds policy %d, want %d", which, held, version)
	}
}

// A phone that is offline as its person opens the page fetches nothing more by itself. The page opened again within the
// minute asks for nothing, then or later, and once the minute is over it brings the newer policy.
func TestALookAfterAFailedFetchFetchesAgain(t *testing.T) {
	settings := DefaultAttestSettings()
	world := newTestDisclosureWantWorld(t, "inference:local")
	world.publish(2, "inference:local")
	world.source.failure = errors.New("unreachable")
	if world.wanted() || world.source.askedCount.Load() != 0 {
		t.Fatal("the policy is asked for with nobody looking")
	}
	world.looksAndFetches("the first look, offline", 1)

	world.source.failure = nil
	world.schedule.advance(settings.FetchLookMinInterval - time.Second)
	world.looksInVain("a look within the minute", settings.FetchLookMinInterval-time.Second)
	world.schedule.advance(time.Second)
	if len(world.schedule.waits) != 0 || world.changeCount() != 0 {
		t.Fatalf("with nobody looking, the readers were told %d times of a newer policy", world.changeCount())
	}
	world.looksAndFetches("the look a minute later, online", 2)
	if world.changeCount() != 1 {
		t.Fatalf("the readers were told %d times of the newer policy", world.changeCount())
	}
}

// A device that fetches for something else already keeps its interval while the last fetch is less than an hour old. Later
// a look brings the next one on, and where that one fails, another a minute after it.
func TestALookBringsAnOldFetchForward(t *testing.T) {
	settings := DefaultAttestSettings()
	world := newTestDisclosureWantWorld(t, "inference:local")
	world.gate.Want()
	world.awaitPass("the fetch for something else", settings.FetchInterval)
	world.publish(2, "inference:local")
	world.schedule.advance(settings.FetchLookMaxAge - time.Second)
	world.looksInVain("a look within the hour", settings.FetchLookMaxAge-time.Second)
	world.schedule.advance(time.Second)
	world.looksAndFetches("a look an hour after the last fetch", 2)

	world.publish(3, "inference:local")
	world.schedule.advance(settings.FetchLookMinInterval)
	world.looksInVain("a look a minute after a fetch that succeeded", settings.FetchLookMinInterval)
	world.schedule.advance(settings.FetchLookMaxAge)
	world.source.failure = errors.New("unreachable")
	world.looksAndFetches("a look offline", 2)
	world.source.failure = nil
	world.looksInVain("a look at once after it", 0)
	world.schedule.advance(settings.FetchLookMinInterval)
	world.looksAndFetches("a look a minute after it", 3)
}

// A look while a pass still goes on, a minute or more after it began, counts once that pass has failed: one more comes at
// once. An earlier one doesn't.
func TestALookDuringASlowFetch(t *testing.T) {
	settings := DefaultAttestSettings()
	for name, test := range map[string]struct {
		after      time.Duration
		askedCount int64
	}{
		"within the minute": {after: settings.FetchLookMinInterval - time.Second, askedCount: 1},
		"after a minute":    {after: settings.FetchLookMinInterval, askedCount: 2},
	} {
		t.Run(name, func(t *testing.T) {
			world := newTestDisclosureWantWorld(t, "inference:local")
			world.source.failure = errors.New("unreachable")
			world.source.onAsked = func() {
				world.source.onAsked = nil
				world.schedule.advance(test.after)
				world.look()
			}
			world.look()
			world.awaitPass("the last pass", settings.FetchInterval)
			if asked := world.source.askedCount.Load(); asked != test.askedCount {
				t.Fatalf("%d policies were asked for, want %d", asked, test.askedCount)
			}
		})
	}
}
