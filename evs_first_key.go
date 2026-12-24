//go:build !ios_extension

// The first key of a repo on a device that was given the repo a moment ago (§10's KF2, §11.11's first key row): another
// device delivers it seconds after the log names this one, so what a person starts in those seconds, a mount, a git
// session or a chat (harness_instructions.go), waits for the key rather than fail.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"time"
)

// A mount, a git session or a run's start on a repo whose first key no other device has given this one yet
// (awaitFirstKey).
var ErrEvsFirstKeyWaits = errors.New("evs: this device has no key of the repo yet, and waits for another of the network's devices to give it one; the repo syncs by itself once one does")

// Waits for the first key of the repo on a device that was given it a moment ago, until timeout by clock, so that what
// needs it finishes by itself. The device that admitted this one, or that gave it the repo, delivers the key seconds
// after the log says so, and its taking ends the wait; nothing polls. It answers true where the bound passed and no key
// came. A device that holds a key, or that policy does not let read the repo, waits for nothing, and the read that
// follows answers for whatever else is wrong. The only error is ctx's.
func (self *EvsClient) awaitFirstKey(ctx context.Context, repoId Id, clock Clock, timeout time.Duration) (bool, error) {
	if timeout <= 0 {
		return false, nil
	}
	var ended <-chan time.Time
	for {
		// armed before the look, so a key taken between them wakes the wait
		taken := self.firstKeyTaken(repoId)
		if taken == nil || !self.readsRepo(repoId, clock.Now()) {
			return false, nil
		}
		// a delivery that came since this device last looked is opened here
		if _, err := self.args.Gkm.CurrentRepoKey(ctx, repoId); !gkmKeyOnItsWay(err) {
			return false, ctx.Err()
		}
		if ended == nil {
			ended = clock.After(timeout)
		}
		select {
		case <-taken:
		case <-ended:
			return true, nil
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
}

// A channel closed once the key client may hold its first key of the repo, nil where it holds one already or cannot say.
func (self *EvsClient) firstKeyTaken(repoId Id) <-chan struct{} {
	keys, ok := self.args.Gkm.(gkmRepoKeyHolder)
	if !ok {
		return nil
	}
	held, taken := keys.RepoKeyHeld(repoId)
	if held {
		return nil
	}
	return taken
}

// Whether this device's verified state lets it read the repo at now, so that a key it lacks is one on its way.
func (self *EvsClient) readsRepo(repoId Id, now time.Time) bool {
	state, identity := self.args.Config(), self.args.Identity()
	return state != nil && identity != nil && slices.Contains(state.RepoReadersAt(repoId, now), identity.SidecarId)
}
