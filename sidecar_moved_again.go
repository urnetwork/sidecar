//go:build !sidecar_http && !ios_extension

// When a device signs a merged repo's EvsMoved again (§11.13.1's vouch row): evs_moved_again.go says what it signs and on
// what proof, this file who does it and when.
//
//	removal  before the MemberRevoke of a person is signed, this device signs for what their devices moved in; what it
//	         can't sign for holds the removal, unless the person read that and goes on (config_inbox_keys.go's rows)
//	lost     the revocation of a lost or stolen device is signed at once, and this device signs right after it landed,
//	         before the base that its bridge block takes
//	keep     every device looks at each move of the log for repos an admin of which stands no more, and signs where it may
//	         (ConfigState.movedSigners): in turn by id, MovedAgainTurnWait apart, and again after a failure until it stands
//	base     a config writer asks before each base (movedAgainBeforeBase). One that would pass an end whose EvsMoved is
//	         owed is held: up to MovedAgainHold where the writer's own loop makes it, up to MovedAgainSaveHold where a
//	         person's change or a removal waits for it. A repo this device does not read holds the loop's alone. A base
//	         goes on where nobody may sign or the store is an older one, which no wait would change

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Signs again what is owed in the repo, or will be once leavingIds are gone, within timeout. Nil when nothing is owed any
// more; else what every ref still owed waits for.
func (self *EvsClient) signRepoMovedAgain(ctx context.Context, repoId Id, leavingIds []Id, timeout time.Duration) error {
	if sign := self.movedAgain.sign; sign != nil {
		return sign(ctx, repoId)
	}
	signCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	unlock, err := self.movedAgain.lockSigning(signCtx)
	if err != nil {
		return err
	}
	defer unlock()
	repo := self.Repo(repoId)
	owed, err := repo.MovedOwed(signCtx, leavingIds)
	if err != nil {
		return err
	}
	if err := repo.SignMovedAgain(signCtx, owed); err != nil {
		return err
	}
	errs := []error{}
	for _, ref := range owed {
		if ref.Err != nil {
			errs = append(errs, fmt.Errorf("ref %s: %w", ref.RefId, ref.Err))
		}
	}
	return errors.Join(errs...)
}

// One look at every repo of state an admin of which ended: what this device may sign for now it signs. Answers how long
// until a turn of its own comes, zero for none, and the failures.
func (self *EvsClient) signMovedAgainPass(ctx context.Context, state *ConfigState, ownId Id, now time.Time, atOnce bool) (time.Duration, error) {
	var wait time.Duration
	errs := []error{}
	for _, ended := range state.endedRepoAdmins(nil) {
		if self.movedAgain.isSettled(ended) || !state.movedReads(ended.repoId, ownId) {
			continue
		}
		turn := slices.Index(state.movedSigners(ended.repoId, nil), ownId)
		if turn < 0 {
			continue
		}
		dueTime := self.movedAgain.seenTime(ended, now).Add(time.Duration(turn) * self.settings.MovedAgainTurnWait)
		if left := dueTime.Sub(now); !atOnce && 0 < left {
			if wait == 0 || left < wait {
				wait = left
			}
			continue
		}
		if err := self.signRepoMovedAgain(ctx, ended.repoId, nil, self.settings.MovedAgainWait); err != nil {
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			errs = append(errs, fmt.Errorf("repo %s: %w", ended.repoId, err))
			continue
		}
		self.movedAgain.settle(ended)
	}
	return wait, errors.Join(errs...)
}

// EvsClientArgs.runMovedAgain: a pass at each move of the log and of the installed authority, at this device's turn, and
// after a failure again, until ctx ends.
func (self *Sidecar) runMovedAgain(ctx context.Context, client *EvsClient) {
	var retryWait time.Duration
	var retryTime time.Time
	for {
		followed, authorityChanged, standingChanged := self.watchStandingConfig()
		var positionChanged <-chan struct{}
		var again <-chan time.Time
		if followed != nil {
			_, positionChanged = followed.position.Get()
			state, identity, now := followed.State(), self.currentIdentity(), self.clock.Now()
			if left := retryTime.Sub(now); 0 < left {
				again = self.clock.After(left)
			} else if state != nil && identity != nil {
				wait, err := client.signMovedAgainPass(ctx, state, identity.SidecarId, now, false)
				if err != nil && ctx.Err() == nil {
					retryWait = min(max(client.settings.MovedAgainRetryWait, 2*retryWait), client.settings.MovedAgainMaxRetryWait)
					retryTime = self.clock.Now().Add(retryWait)
					self.log.Warningf("[evs]signing for what a removed device moved in goes again in %s: %v", retryWait, err)
					wait = retryWait
				} else if err == nil {
					retryWait, retryTime = 0, time.Time{}
					if wait == 0 && client.movedAgain.swapHeld(false) {
						self.saveHeldBase(ctx, followed)
					}
				}
				if 0 < wait {
					again = self.clock.After(wait)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-authorityChanged:
		case <-standingChanged:
		case <-positionChanged:
		case <-again:
		}
	}
}

// Saves what a held base was for and nobody else asks again: the bridge block of a removal, which every other base of
// this writer takes along.
func (self *Sidecar) saveHeldBase(ctx context.Context, client *ConfigClient) {
	writer := client.ConfirmedWriter()
	if writer == nil {
		return
	}
	if _, err := writer.SaveBridgeBlock(ctx); err != nil && ctx.Err() == nil {
		self.log.Warningf("[evs]the base held for what a removed device moved in did not land: %v", err)
	}
}

// Signs for what the devices a removal at entry ended moved in, right after it landed: the revocation of a lost or stolen
// device waits for nothing. What fails here runMovedAgain goes on with.
func (self *Sidecar) signMovedAgainAfter(ctx context.Context, client *ConfigClient, entry *bridge.AuthPin) {
	evs, identity := self.EvsClient(), self.currentIdentity()
	if evs == nil || identity == nil {
		return
	}
	waitCtx, cancel := context.WithTimeout(ctx, evs.settings.MovedAgainWait)
	defer cancel()
	state, err := client.WaitFor(waitCtx, entry.GetVersion())
	if err == nil {
		_, err = evs.signMovedAgainPass(ctx, state, identity.SidecarId, self.clock.Now(), true)
	}
	if err != nil {
		self.log.Warningf("[evs]what the devices removed at %d moved in is still to be signed for: %v", entry.GetVersion(), err)
	}
}

// ConfigWriterArgs.BeforeBase (the file header's base row): only an end above the newest base counts, since a base that
// passed it already leaves nothing to hold.
func (self *Sidecar) movedAgainBeforeBase(ctx context.Context, state *ConfigState, own bool) error {
	client, identity := self.EvsClient(), self.currentIdentity()
	if client == nil || identity == nil || state.Base() == nil {
		return nil
	}
	return client.holdBaseMovedOwed(ctx, state, identity.SidecarId, own, self.clock.Now())
}

// movedAgainBeforeBase as the device ownId at now.
func (self *EvsClient) holdBaseMovedOwed(ctx context.Context, state *ConfigState, ownId Id, own bool, now time.Time) error {
	for _, ended := range state.endedRepoAdmins(nil) {
		if ended.endedAt <= state.Base().GetVersion() || self.movedAgain.isSettled(ended) {
			continue
		}
		signers := state.movedSigners(ended.repoId, nil)
		hold := self.settings.MovedAgainSaveHold
		if own {
			hold = self.settings.MovedAgainHold
		}
		if len(signers) == 0 || hold <= now.Sub(self.movedAgain.seenTime(ended, now)) {
			continue
		}
		if !state.movedReads(ended.repoId, ownId) {
			if own {
				return fmt.Errorf("%w: repo %s, which this device does not read", ErrConfigBaseMovedOwed, ended.repoId)
			}
			continue
		}
		var err error
		if slices.Contains(signers, ownId) {
			err = self.signRepoMovedAgain(ctx, ended.repoId, nil, self.settings.MovedAgainWait)
		} else {
			err = self.repoMovedOwed(ctx, ended.repoId)
		}
		switch {
		case err == nil:
			self.movedAgain.settle(ended)
		case ctx.Err() != nil:
			return ctx.Err()
		case !errors.Is(err, ErrEvsMovedAgainUnsupported):
			self.movedAgain.swapHeld(true)
			return fmt.Errorf("%w: repo %s: %w", ErrConfigBaseMovedOwed, ended.repoId, err)
		}
	}
	return nil
}

// Nil when nothing in the repo is owed now, looked at once; this device may not sign there.
func (self *EvsClient) repoMovedOwed(ctx context.Context, repoId Id) error {
	owedCtx, cancel := context.WithTimeout(ctx, self.settings.MovedAgainWait)
	defer cancel()
	owed, err := self.Repo(repoId).MovedOwed(owedCtx, nil)
	if err != nil {
		return err
	}
	if 0 < len(owed) {
		return ErrEvsMovedNotAdmin
	}
	return nil
}

// Signs for what leavingIds moved in, before a removal of them is signed. The rows that hold it are its review's
// (movedReposAfter); this answers what kept a signing this device was to make from standing.
func (self *Sidecar) signMovedAgainBefore(ctx context.Context, state *ConfigState, leavingIds []Id) error {
	client, identity := self.EvsClient(), self.currentIdentity()
	if client == nil || identity == nil {
		return nil
	}
	held := []*InboxKeys{}
	for _, ended := range state.endedRepoAdmins(leavingIds) {
		if !ended.leaving || !state.movedReads(ended.repoId, identity.SidecarId) ||
			!slices.Contains(state.movedSigners(ended.repoId, leavingIds), identity.SidecarId) {
			continue
		}
		err := client.signRepoMovedAgain(ctx, ended.repoId, leavingIds, client.settings.MovedAgainWait)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			self.log.Warningf("[evs]repo %s: what the devices to be removed moved in is not signed for: %v", ended.repoId, err)
			held = append(held, &InboxKeys{RepoId: ended.repoId, Moved: true, Keys: InboxKeysWaiting})
		}
	}
	return inboxKeysHold(held)
}

// The repos leavingIds moved something into that nobody has signed for again, as this device sees them (InboxKeys.Moved),
// with leavingMemberId's own repos left out where a removal ends that member, nil for a device alone. In id order.
func (self *Sidecar) movedReposAfter(ctx context.Context, state *ConfigState, leavingIds []Id, leavingMemberId *Id) ([]*InboxKeys, error) {
	client, identity := self.EvsClient(), self.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	names, _ := self.RepoNames()
	rows := []*InboxKeys{}
	for _, ended := range state.endedRepoAdmins(leavingIds) {
		if !ended.leaving || !state.movedReadersStay(ended.repoId, leavingIds, leavingMemberId) {
			continue
		}
		signers := state.movedSigners(ended.repoId, leavingIds)
		row := &InboxKeys{RepoId: ended.repoId, Moved: true, Name: names[ended.repoId]}
		if client == nil || !state.movedReads(ended.repoId, identity.SidecarId) {
			// whoever may sign does so once it sees the removal; where nobody may, the person asks a reader first
			if len(signers) == 0 {
				row.Keys = InboxKeysUnread
				rows = append(rows, row)
			}
			continue
		}
		owed, err := func() ([]*EvsMovedOwed, error) {
			owedCtx, cancel := context.WithTimeout(ctx, client.settings.MovedAgainWait)
			defer cancel()
			return client.Repo(ended.repoId).MovedOwed(owedCtx, leavingIds)
		}()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err == nil && len(owed) == 0 {
			continue
		}
		proven := err == nil && !slices.ContainsFunc(owed, func(ref *EvsMovedOwed) bool { return ref.Err != nil })
		switch mine := slices.Contains(signers, identity.SidecarId); {
		case len(signers) == 0:
			row.Keys = InboxKeysNobody
		case mine && proven:
			continue
		case mine && len(signers) == 1:
			row.Keys = InboxKeysWaiting
		default:
			row.Keys = InboxKeysOthers
		}
		rows = append(rows, row)
	}
	return rows, nil
}
