//go:build !js && !ios && !android && !sdk_mobile_bind

// The daemon's idle minute for an update (DESIGN-COMPUTE §45.8, D-UPD-9; DESIGN §5.8): once `ur update` has put another
// release at ur's stable path, each daemon restarts through its unit at its next idle minute, with no run, harness
// session or transfer open. This is the daemon's half of that reading; the host adds what only it knows (a Harness's
// open run, a model pull), and decides the restart itself (cli's daemon_update.go).
//
// Unlike the idle exit (daemon_idle.go), a component that only serves, mail, the bridge or an indexer's designation, never
// holds the restart off: it serves again as soon as the daemon is back, and the release before must not run for good.

package sidecar

import (
	"slices"
	"time"
)

// Whether ending the daemon now would cut work: an agent on a turn, a storage job or a cloud create. An open run that waits
// for its person is none, and goes on at the next start.
func (self *Daemon) Working() bool {
	creating := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return 0 < self.cloudCreateCount
	}()
	return creating || self.storageJobsActive() ||
		slices.ContainsFunc(self.Sidecars(), func(hosted DaemonNetwork) bool { return hosted.Sidecar.Working() })
}

// Whether the daemon has been quiet for quiet: no session open, so no harness session, git transfer or socket stream;
// none opened or closed and no request made for that long; no socket forward or live share held; no storage job the
// person started or cloud create in progress; and no enclave the restart would lose, for UnfinishedEnclaveHold. A unit-run daemon answers too, since an update restarts every daemon.
func (self *Daemon) Quiet(quiet time.Duration) bool {
	quietAt, open := func() (time.Time, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.lastActivity.Add(quiet), 0 < len(self.sessions) || 0 < self.cloudCreateCount
	}()
	now := self.clock.Now()
	if open || now.Before(quietAt) {
		return false
	}
	if hold := self.settings.Local.UnfinishedEnclaveHold; 0 < hold && self.unfinishedEnclaves(now.Add(-hold)) {
		return false
	}
	return !self.socketsActive() && !self.storageJobsActive()
}
