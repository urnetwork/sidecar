//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The bridge's own checks of a Go app's storage calls switched off, for WASM-17: what is left then between a file and what
// it wasn't given is the run's own sidecar, which holds no key for it, and the network's policy. The switch is the
// sidecar_testhooks build's alone, which no release leg is (§22.4).

package sidecar

import (
	"context"
	"errors"
	"sync/atomic"
)

var goAppChecksOff atomic.Bool

// Switches the bridge's checks off for every run of this process, or on again.
func GoAppTestSwitchOffChecks(off bool) {
	goAppChecksOff.Store(off)
}

// Whether a test switched the checks off.
func goAppChecksSwitchedOff() bool {
	return goAppChecksOff.Load()
}

// Asks for a repo's key as the storage client of a Go app's run does, and answers why it gets none.
func (self *GoApps) TestRunRepoKey(ctx context.Context, key string, repoId Id) error {
	self.stateLock.Lock()
	live := self.keyRuns[key]
	self.stateLock.Unlock()
	if live == nil {
		return errors.New("the Go app doesn't run")
	}
	joined, err := live.run.join(ctx)
	if err != nil {
		return err
	}
	_, err = (&goAppKeys{gkmRefusingClient: gkmRefusingClient{}, member: joined.(*goAppSidecarMember)}).CurrentRepoKey(ctx, repoId)
	return err
}
