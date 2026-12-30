//go:build !ios_extension

// The first key of a repo on a device that was given the repo a moment ago (§10's KF2, §11.11's first key row): another
// device delivers it seconds after the log names this one, so what a person starts in those seconds, a mount, a git
// session, a chat (harness_instructions.go) or a file they open or save in an app, waits for the key rather than fail.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

// A mount, a git session, a run's start or a person's call on a repo whose first key no other device has given this one
// yet (awaitFirstKey).
var ErrEvsFirstKeyWaits = errors.New("evs: this device has no key of the repo yet, and waits for another of the network's devices to give it one; the repo syncs by itself once one does")

// Whether err says that this device has no key yet for what was asked of a repo: another of the network's devices gives
// it one, or the log entry or the repo's row it waits for is still on its way. The same call works once it has synced.
func EvsKeyWaits(err error) bool {
	return errors.Is(err, ErrEvsFirstKeyWaits) || gkmKeyOnItsWay(err)
}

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
	// what a look itself waits, for the log entry a delivery was made at (gkm_pin_wait.go), counts within the bound
	began := clock.Now()
	looks, endLooks := context.WithTimeout(ctx, timeout)
	defer endLooks()
	for {
		// armed before the look, so a key taken between them wakes the wait
		taken := self.firstKeyTaken(repoId)
		if taken == nil || !self.readsRepo(repoId, clock.Now()) {
			return false, nil
		}
		// a delivery that came since this device last looked is opened here
		if _, err := self.args.Gkm.CurrentRepoKey(looks, repoId); !gkmKeyOnItsWay(err) {
			return false, ctx.Err()
		}
		if ended == nil {
			ended = clock.After(timeout - clock.Now().Sub(began))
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

// Makes call, which a person at this device asked for on one repo and waits for. Where it fails because this device holds
// no key of the repo yet, it is made again once the first key came, and past EvsSettings.FirstKeyTimeout the answer is
// ErrEvsFirstKeyWaits. Only a call made with no key held is made twice: it can have written nothing, since what it writes
// is sealed under that key. Any other failure is call's own, a store that is away among them: no key can come from it, and
// the person is told of the store at once (D-SDK-37).
func (self *EvsClient) CallWithFirstKey(ctx context.Context, repoId Id, call func() error) error {
	keyless := self.firstKeyTaken(repoId) != nil
	err := call()
	if !keyless || !evsFirstKeyOnItsWay(err) {
		return err
	}
	waits, waitErr := self.awaitFirstKey(ctx, repoId, self.clock, self.settings.FirstKeyTimeout)
	switch {
	case waitErr != nil:
		return waitErr
	case waits:
		return fmt.Errorf("%w: %w", ErrEvsFirstKeyWaits, err)
	}
	return call()
}

// Waits for this device's first key of the repo before a person's call that is to be made once, within CallWithFirstKey's
// bound and with its answers. True where this device held no key as it was asked: seconds may have passed, so what the
// caller read before is to be read again.
func (self *EvsRepo) awaitRepoKey(ctx context.Context) (bool, error) {
	client := self.client
	if client.firstKeyTaken(self.repoId) == nil {
		return false, nil
	}
	return true, client.CallWithFirstKey(ctx, self.repoId, func() error {
		_, err := client.args.Gkm.CurrentRepoKey(ctx, self.repoId)
		return err
	})
}

// Whether this device holds no key of the repo, asked before a read that goes on without the repo where only that key is
// missing (evsFirstKeyOnItsWay): one that comes during the read leaves its failure explained.
func (self *EvsRepo) lacksRepoKey() bool {
	return self.client.firstKeyTaken(self.repoId) != nil
}

// Whether a call on a repo of which this device held no key failed for that key alone. A store that is away is no such
// failure.
func evsFirstKeyOnItsWay(err error) bool {
	_, away := EvsHolderOfflineOf(err)
	return !away && gkmKeyOnItsWay(err)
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
