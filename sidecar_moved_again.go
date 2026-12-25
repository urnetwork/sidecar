//go:build !sidecar_http && !ios_extension

// When a device signs a merged repo's EvsMoved again (§11.13.1's vouch row): evs_moved_again.go says what it signs and on
// what proof, this file who does it and when.
//
//	removal  before the MemberRevoke of a person is signed, this device signs for what their devices moved in; what it
//	         can't sign for holds the removal, unless the person read that and goes on (config_inbox_keys.go's rows)
//	lost     the revocation of a lost or stolen device is signed at once, and this device signs right after it landed,
//	         before the base that its bridge block takes
//	keep     every device looks once at each repo it may sign in, remembers who signed there, and looks again as a move of
//	         the log ends one of them or any device. What is owed it signs (ConfigState.movedSigners): in turn by id,
//	         MovedAgainTurnWait apart, and again after a failure until it stands
//	keys     who vouches for the keys a merge carried in is asked beside that, and they are vouched for in turns of their
//	         own (gkm_moved_vouch.go), whatever became of the history. No base waits for them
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

// One look at the repo within MovedAgainWait: what is owed there, or will be once leavingIds are gone. None for a repo the
// store refuses to show or that is on its way into it, which a later look finds.
func (self *EvsClient) lookMovedAgain(ctx context.Context, state *ConfigState, repoId Id, leavingIds []Id) ([]*EvsMovedOwed, error) {
	lookCtx, cancel := context.WithTimeout(ctx, self.settings.MovedAgainWait)
	defer cancel()
	lookMoved := self.movedAgain.look
	if lookMoved == nil {
		lookMoved = func(ctx context.Context, repoId Id, leavingIds []Id) (*evsMovedLook, error) {
			return self.Repo(repoId).lookMoved(ctx, leavingIds)
		}
	}
	look, err := lookMoved(lookCtx, repoId, leavingIds)
	var transient interface{ RefusesNothing() bool }
	var refusal *EvsError
	switch {
	case err == nil:
	case errors.Is(err, ErrEvsMovedNotActive), errors.As(err, &refusal) && !(errors.As(err, &transient) && transient.RefusesNothing()):
		return nil, nil
	default:
		return nil, err
	}
	self.movedAgain.keep(repoId, look, state.Pin().GetVersion())
	return look.owed, nil
}

// Signs owed again within MovedAgainWait. Nil once every ref's stands; else what each still owed waits for.
func (self *EvsClient) signMovedAgainOwed(ctx context.Context, repoId Id, owed []*EvsMovedOwed) error {
	signCtx, cancel := context.WithTimeout(ctx, self.settings.MovedAgainWait)
	defer cancel()
	unlock, err := self.movedAgain.lockSigning(signCtx)
	if err != nil {
		return err
	}
	defer unlock()
	// what stands now is the store's to say
	defer self.movedAgain.forget(repoId)
	if sign := self.movedAgain.sign; sign != nil {
		return sign(signCtx, repoId, owed)
	}
	if err := self.Repo(repoId).SignMovedAgain(signCtx, owed); err != nil {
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

// The key client's part for the keys a merge carried in (gkm_moved_vouch.go).
type evsMovedKeys interface {
	MovedFormOwed(ctx context.Context, state GkmAuthView, repoId Id) (voucherId Id, owed bool, err error)
	VouchMovedForm(ctx context.Context, repoId Id) error
}

// Whether the keys a merge carried into the repo wait for somebody to vouch for them at state, asked within
// MovedAgainWait. A base waits for none of it: a reader judges who vouches by its newest state alone.
func (self *EvsClient) movedKeysOwed(ctx context.Context, state *ConfigState, repoId Id) (bool, error) {
	if self.args == nil {
		return false, nil
	}
	keys, ok := self.args.Gkm.(evsMovedKeys)
	if !ok {
		return false, nil
	}
	lookCtx, cancel := context.WithTimeout(ctx, self.settings.MovedAgainWait)
	defer cancel()
	voucherId, owed, err := keys.MovedFormOwed(lookCtx, state, repoId)
	if err == nil && !owed {
		self.movedAgain.keepKeys(repoId, voucherId, state.Pin().GetVersion())
	}
	return owed, err
}

// Vouches for them within MovedAgainWait. Whether that stands is the store's to say, which the next pass asks.
func (self *EvsClient) vouchMovedKeys(ctx context.Context, repoId Id) error {
	vouchCtx, cancel := context.WithTimeout(ctx, self.settings.MovedAgainWait)
	defer cancel()
	return self.args.Gkm.(evsMovedKeys).VouchMovedForm(vouchCtx, repoId)
}

// One look at the repos of state this device may sign in, each once and again as whoever signed there may be gone, and a
// signing where something is owed and it is this device's turn, or atOnce. The keys a merge carried in go beside the
// history, each at its own turn and whatever became of the other: a history that nobody here can prove, or that an older
// store takes no signature for, keeps no device from the keys. Answers how long until its next turn, zero for none, and
// the failures. A store that does not answer ends the pass; the next goes on after that repo.
func (self *EvsClient) signMovedAgainPass(ctx context.Context, state *ConfigState, ownId Id, now time.Time, atOnce bool) (time.Duration, error) {
	var wait time.Duration
	errs := []error{}
	owing := false
	defer func() { self.movedAgain.setOwing(owing) }()
	for _, repoId := range self.movedAgain.passOrder(state.movedRepoIds()) {
		_, due := self.movedAgain.due(state, repoId)
		if !due && !self.movedAgain.keysDue(state, repoId, ownId) || !state.movedReads(repoId, ownId) || !state.movedMaySign(repoId, ownId) {
			continue
		}
		fail := func(err error) { errs = append(errs, fmt.Errorf("repo %s: %w", repoId, err)) }
		owed := []*EvsMovedOwed{}
		if due {
			var err error
			if owed, err = self.lookMovedAgain(ctx, state, repoId, nil); err != nil {
				self.movedAgain.passed(repoId)
				owing = true
				fail(err)
				break
			}
		}
		if len(owed) == 0 {
			self.movedAgain.clearSeen(repoId)
		}
		keysOwed := false
		if self.movedAgain.keysDue(state, repoId, ownId) {
			var err error
			if keysOwed, err = self.movedKeysOwed(ctx, state, repoId); err != nil {
				// asked again with the next pass, this device's turn as it was
				fail(err)
			} else if !keysOwed {
				self.movedAgain.clearSeenKeys(repoId)
			}
		}
		if len(owed) == 0 && !keysOwed {
			continue
		}
		turn := slices.Index(state.movedSigners(repoId, nil), ownId)
		if turn < 0 {
			continue
		}
		// whether it is this device's turn at what it saw first at seenTime, else the wait until then
		atTurn := func(seenTime time.Time) bool {
			left := seenTime.Add(time.Duration(turn) * self.settings.MovedAgainTurnWait).Sub(now)
			if atOnce || left <= 0 {
				return true
			}
			if wait == 0 || left < wait {
				wait = left
			}
			return false
		}
		if len(owed) != 0 {
			if !atTurn(self.movedAgain.seenTime(repoId, now)) {
				owing = true
			} else if err := self.signMovedAgainOwed(ctx, repoId, owed); err != nil {
				owing = true
				fail(err)
			} else {
				self.movedAgain.clearSeen(repoId)
			}
		}
		if keysOwed && atTurn(self.movedAgain.seenKeysTime(repoId, now)) {
			if err := self.vouchMovedKeys(ctx, repoId); err != nil {
				fail(err)
			} else {
				self.movedAgain.clearSeenKeys(repoId)
			}
		}
	}
	if ctx.Err() != nil {
		owing = true
		return 0, ctx.Err()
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
				}
				// keys that still wait hold no base
				if ctx.Err() == nil && !client.movedAgain.isOwing() && client.movedAgain.swapHeld(false) {
					self.saveHeldBase(ctx, followed)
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

// ConfigWriterArgs.BeforeBase (the file header's base row): an end below the newest base counts no more, since a base
// that passed it already leaves nothing to hold.
func (self *Sidecar) movedAgainBeforeBase(ctx context.Context, state *ConfigState, own bool) error {
	client, identity := self.EvsClient(), self.currentIdentity()
	if client == nil || identity == nil || state.Base() == nil {
		return nil
	}
	return client.holdBaseMovedOwed(ctx, state, identity.SidecarId, own, self.clock.Now())
}

// movedAgainBeforeBase as the device ownId at now.
func (self *EvsClient) holdBaseMovedOwed(ctx context.Context, state *ConfigState, ownId Id, own bool, now time.Time) error {
	passed := state.Base().GetVersion()
	hold := self.settings.MovedAgainSaveHold
	if own {
		hold = self.settings.MovedAgainHold
	}
	for _, repoId := range state.movedRepoIds() {
		_, rowEnd := state.movedRowAdminsGone(repoId, nil)
		rowGone := passed < rowEnd
		if !state.movedReads(repoId, ownId) {
			switch {
			case !rowGone:
				self.movedAgain.clearSeen(repoId)
			case own && len(state.movedSigners(repoId, nil)) != 0 && now.Sub(self.movedAgain.seenTime(repoId, now)) < hold:
				return fmt.Errorf("%w: repo %s, which this device does not read", ErrConfigBaseMovedOwed, repoId)
			}
			continue
		}
		if looked, due := self.movedAgain.due(state, repoId); !due || !looked && !rowGone {
			continue
		}
		owed, err := self.lookMovedAgain(ctx, state, repoId, nil)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil {
			// a base that passed the end already leaves nothing to hold
			owed = slices.DeleteFunc(owed, func(ref *EvsMovedOwed) bool {
				end := state.movedAdminEnd(repoId, ref.SignerId)
				return end != 0 && end <= passed
			})
			if len(owed) == 0 {
				continue
			}
		}
		signers := state.movedSigners(repoId, nil)
		if len(signers) == 0 || hold <= now.Sub(self.movedAgain.seenTime(repoId, now)) {
			continue
		}
		if err == nil {
			err = ErrEvsMovedNotAdmin
			if slices.Contains(signers, ownId) {
				err = self.signMovedAgainOwed(ctx, repoId, owed)
			}
		}
		switch {
		case err == nil:
			self.movedAgain.clearSeen(repoId)
		case ctx.Err() != nil:
			return ctx.Err()
		case !errors.Is(err, ErrEvsMovedAgainUnsupported):
			self.movedAgain.swapHeld(true)
			return fmt.Errorf("%w: repo %s: %w", ErrConfigBaseMovedOwed, repoId, err)
		}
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
	held, err := client.signMovedAgainLeaving(ctx, state, identity.SidecarId, leavingIds)
	if err != nil {
		return err
	}
	return inboxKeysHold(held)
}

// signMovedAgainBefore as the device ownId: the repos where its signing did not come to stand.
func (self *EvsClient) signMovedAgainLeaving(ctx context.Context, state *ConfigState, ownId Id, leavingIds []Id) ([]*InboxKeys, error) {
	held := []*InboxKeys{}
	for _, repoId := range self.movedReposOf(state, leavingIds) {
		if !state.movedReads(repoId, ownId) || !slices.Contains(state.movedSigners(repoId, leavingIds), ownId) {
			continue
		}
		owed, err := self.lookMovedAgain(ctx, state, repoId, leavingIds)
		if err == nil && len(owed) != 0 {
			err = self.signMovedAgainOwed(ctx, repoId, owed)
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			self.log.Warningf("[evs]repo %s: what the devices to be removed moved in is not signed for: %v", repoId, err)
		}
		if err != nil && (len(owed) != 0 || state.movedRowAdminLeaves(repoId, leavingIds)) {
			held = append(held, &InboxKeys{RepoId: repoId, Moved: true, Keys: InboxKeysWaiting})
		}
	}
	return held, nil
}

// The repos leavingIds administer now that a merge may have made, as far as this device knows.
func (self *EvsClient) movedReposOf(state *ConfigState, leavingIds []Id) []Id {
	return slices.DeleteFunc(state.movedRepoIds(), func(repoId Id) bool {
		if !state.movedAdminLeaves(repoId, leavingIds) {
			return true
		}
		self.movedAgain.stateLock.Lock()
		defer self.movedAgain.stateLock.Unlock()
		known := self.movedAgain.known[repoId]
		return known != nil && !known.merged
	})
}

// The repos leavingIds moved something into that nobody has signed for again, as this device sees them (InboxKeys.Moved),
// with leavingMemberId's own repos left out where a removal ends that member, nil for a device alone. In id order.
func (self *Sidecar) movedReposAfter(ctx context.Context, state *ConfigState, leavingIds []Id, leavingMemberId *Id) ([]*InboxKeys, error) {
	identity := self.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	rows, err := self.EvsClient().movedRowsAfter(ctx, state, identity.SidecarId, leavingIds, leavingMemberId)
	names, _ := self.RepoNames()
	for _, row := range rows {
		row.Name = names[row.RepoId]
	}
	return rows, err
}

// movedReposAfter's rows as the device ownId sees them. A nil client reads no repo. Where ctx ends first, its error comes
// with the rows, a repo not looked at by then among them as one whose store is away.
func (self *EvsClient) movedRowsAfter(ctx context.Context, state *ConfigState, ownId Id, leavingIds []Id, leavingMemberId *Id) ([]*InboxKeys, error) {
	rows := []*InboxKeys{}
	repoIds := state.movedRepoIds()
	if self != nil {
		repoIds = self.movedReposOf(state, leavingIds)
	}
	lookCtx := ctx
	if self != nil {
		// all the looks together: a lost device's revocation waits for its plan, and a store that is away tells nothing
		var cancel context.CancelFunc
		lookCtx, cancel = context.WithTimeout(ctx, self.settings.MovedAgainWait)
		defer cancel()
	}
	for _, repoId := range repoIds {
		if !state.movedAdminLeaves(repoId, leavingIds) || !state.movedReadersStay(repoId, leavingIds, leavingMemberId) {
			continue
		}
		signers := state.movedSigners(repoId, leavingIds)
		row := &InboxKeys{RepoId: repoId, Moved: true}
		if self == nil || !state.movedReads(repoId, ownId) {
			// whoever may sign does so once it sees the removal; where nobody may, the person asks a reader first
			if gone, _ := state.movedRowAdminsGone(repoId, leavingIds); len(signers) == 0 && len(gone) != 0 {
				row.Keys = InboxKeysUnread
				rows = append(rows, row)
			}
			continue
		}
		owed, err := self.lookMovedAgain(lookCtx, state, repoId, leavingIds)
		if err == nil && len(owed) == 0 || err != nil && !state.movedRowAdminLeaves(repoId, leavingIds) {
			continue
		}
		proven := err == nil && !slices.ContainsFunc(owed, func(ref *EvsMovedOwed) bool { return ref.Err != nil })
		switch mine := slices.Contains(signers, ownId); {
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
	return rows, ctx.Err()
}
