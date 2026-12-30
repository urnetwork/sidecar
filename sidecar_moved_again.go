//go:build !sidecar_http && !ios_extension

// When a device signs a merged repo's EvsMoved again (§11.13.1's vouch row): evs_moved_again.go says what it signs and on
// what proof, this file who does it and when.
//
//	removal  before the MemberRevoke of a person is signed, this device signs for what their devices moved in; what it
//	         can't sign for holds the removal, unless the person read that and goes on (config_inbox_keys.go's rows)
//	role     so it does before a change of roles, for the repos the member's devices administer by the old role alone, by
//	         a row that ends with it too, as the one the Team record's or directory's maker filed does (aclTeamOwnRow)
//	lost     the revocation of a lost or stolen device is signed at once, and this device signs right after it landed,
//	         before the base that its bridge block takes, which waits for the repos whose signer the log or this device's
//	         last look tells is gone, and for MovedAgainSaveHold at most; the keeper looks at the others
//	keep     every device looks once at each repo it may sign in, remembers who signed there, and looks again as a move of
//	         the log ends one of them or any device. What is owed it signs (ConfigState.movedSigners): in turn by id,
//	         MovedAgainTurnWait apart, and again after a failure until it stands, which delays no turn in another repo
//	         and no device that ends meanwhile. A repo that its store has yet to open, as one a merge is still bringing,
//	         is looked at again until it opens (unopenedWait): nothing in the log says when it does, and once whoever
//	         moved it in is gone a device that never looked can prove nothing of it
//	keys     who vouches for the keys a merge carried in is asked beside that, and they are vouched for in turns of their
//	         own (gkm_moved_vouch.go), whatever became of the history. No base waits for them: a pass signs for every
//	         history first, and the lost row's signing, which a bridge block waits for, leaves them to the keeper
//	base     a config writer asks before each base (movedAgainBeforeBase). One that would pass an end whose EvsMoved is
//	         owed is held: up to MovedAgainHold where the writer's own loop makes it, up to MovedAgainSaveHold where a
//	         person's change or a removal waits for it. A repo this device does not read holds the loop's alone. A base
//	         goes on where nobody may sign or the store is an older one, which no wait would change, and where a store
//	         that is away hides only what nothing tells of. What a held base was for is saved again MovedAgainRetryWait
//	         after it was held (runHeldBase). A vault's merge streams hold none: the keep row signs for them
//	time     the repos an act or a base concerns are looked at together within MovedAgainWait, those that lose the most
//	         likely first; what is owed is then signed for as long as the store answers

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One look at the repo: what is owed there, or will be once leavingIds are gone. None for a repo the store refuses to show,
// and none for one that it has yet to open, which unopened says and a later look finds. Each step of it takes
// MovedAgainWait at most.
func (self *EvsClient) lookMovedAgain(ctx context.Context, state *ConfigState, repoId Id, leavingIds []Id) (owed []*EvsMovedOwed, unopened bool, err error) {
	lookMoved := self.movedAgain.look
	if lookMoved == nil {
		lookMoved = func(ctx context.Context, repoId Id, leavingIds []Id) (*evsMovedLook, error) {
			return self.Repo(repoId).lookMoved(ctx, leavingIds)
		}
	}
	look, err := lookMoved(ctx, repoId, leavingIds)
	var transient interface{ RefusesNothing() bool }
	var refusal *EvsError
	switch {
	case err == nil:
	case evsMovedUnopened(err):
		return nil, true, nil
	case errors.As(err, &refusal) && !(errors.As(err, &transient) && transient.RefusesNothing()):
		return nil, false, nil
	default:
		return nil, false, err
	}
	self.movedAgain.keep(repoId, look, state.Pin().GetVersion())
	return look.owed, false, nil
}

// Whether err says that the store has yet to open the repo to its readers: it is keying, on its way in, at a cut-over, or
// named by the log and not placed yet.
func evsMovedUnopened(err error) bool {
	if errors.Is(err, ErrEvsMovedNotActive) {
		return true
	}
	refusal, refused := EvsErrorOf(err)
	return refused && (refusal.Code == protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING || refusal.Code == protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
}

// Whether a base waits for any of owed: not for a vault's merge streams.
func evsMovedHoldsBase(owed []*EvsMovedOwed) bool {
	return slices.ContainsFunc(owed, func(ref *EvsMovedOwed) bool { return ref.vouch == nil })
}

// A look at one repo of several, and what it answered.
type evsMovedAsk struct {
	repoId     Id
	leavingIds []Id
	// the rows name an admin who is gone, with no position, and this device looked at the repo never yet
	roleGone bool
	// a history was owed there as this device saw it last, for an end that no base passed
	seen bool
	// whether it was looked at, none after a store that did not answer where the looks end there
	looked bool
	owed   []*EvsMovedOwed
	// the store has yet to open the repo, so the look found nothing
	unopened bool
	err      error
	// whether only the keys a merge carried in are asked about, for a pass alone, and what the key client said of them
	// (movedKeysOwed), where a pass asked
	keysAlone bool
	keysAsked bool
	keysOwed  bool
	keysErr   error
}

// The look ask names, at state.
func (self *EvsClient) lookMovedAsk(ctx context.Context, state *ConfigState, ask *evsMovedAsk) {
	ask.looked = true
	ask.owed, ask.unopened, ask.err = self.lookMovedAgain(ctx, state, ask.repoId, ask.leavingIds)
}

// The looks an act or a base waits for: every repo of asks within MovedAgainWait together, those first that likely loses
// something.
func (self *EvsClient) lookMovedTogether(ctx context.Context, state *ConfigState, asks []*evsMovedAsk, likely func(ask *evsMovedAsk) bool) {
	lookCtx, cancel := context.WithTimeout(ctx, self.settings.MovedAgainWait)
	defer cancel()
	first, rest := []*evsMovedAsk{}, []*evsMovedAsk{}
	for _, ask := range asks {
		if likely(ask) {
			first = append(first, ask)
		} else {
			rest = append(rest, ask)
		}
	}
	ordered := append(first, rest...)
	evsMovedEach(len(ordered), self.settings.MovedAgainParallelCount, func(i int) bool {
		self.lookMovedAsk(lookCtx, state, ordered[i])
		return true
	})
}

// The looks a pass of ownId makes, those of the keys too where withKeys: none is begun after one that failed, and no more
// keys are asked about after a key server that did not answer.
func (self *EvsClient) lookMovedPass(ctx context.Context, state *ConfigState, ownId Id, asks []*evsMovedAsk, withKeys bool) {
	var keysAway atomic.Bool
	evsMovedEach(len(asks), self.settings.MovedAgainParallelCount, func(i int) bool {
		ask := asks[i]
		if ask.keysAlone {
			ask.looked = true
		} else if self.lookMovedAsk(ctx, state, ask); ask.err != nil {
			return false
		}
		// asked now, since the look says whether a merge made the repo
		if ask.keysAsked = withKeys && self.movedAgain.keysDue(state, ask.repoId, ownId); !ask.keysAsked {
			return true
		}
		if keysAway.Load() {
			ask.keysErr = errEvsMovedAway
		} else if ask.keysOwed, ask.keysErr = self.movedKeysOwed(ctx, state, ask.repoId); errors.Is(ask.keysErr, context.DeadlineExceeded) {
			keysAway.Store(true)
		}
		return true
	})
}

// Whether the repo is said to lose something where its store can't be asked: one of leavingIds signed there, as this
// device's last look found, or is an admin the repo's rows name.
func (self *EvsClient) movedMayLose(state *ConfigState, repoId Id, leavingIds []Id) bool {
	return self.movedAgain.signedBy(repoId, leavingIds) || state.movedRowAdminLeaves(repoId, leavingIds)
}

// Signs owed again, once no other signing goes on, which it waits MovedAgainWait for. Nil once every ref's stands; else
// what each still owed waits for.
func (self *EvsClient) signMovedAgainOwed(ctx context.Context, repoId Id, owed []*EvsMovedOwed) error {
	unlock, err := func() (func(), error) {
		lockCtx, cancel := context.WithTimeout(ctx, self.settings.MovedAgainWait)
		defer cancel()
		return self.movedAgain.lockSigning(lockCtx)
	}()
	if err != nil {
		return err
	}
	defer unlock()
	// what stands now is the store's to say
	defer self.movedAgain.forget(repoId)
	if sign := self.movedAgain.sign; sign != nil {
		return sign(ctx, repoId, owed)
	}
	if err := self.Repo(repoId).SignMovedAgain(ctx, owed); err != nil {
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
// store takes no signature for, keeps no device from the keys. Answers how long until its next turn, or until its next
// look at a repo that the store has yet to open, zero for none, and the failures. A store that does not answer ends the pass; the next goes on after that repo. atOnce, for which a base
// waits, leaves the repos out that nothing tells an admin of is gone, and every repo's keys, for a pass that nobody waits
// for.
func (self *EvsClient) signMovedAgainPass(ctx context.Context, state *ConfigState, ownId Id, now time.Time, atOnce bool) (time.Duration, error) {
	var wait time.Duration
	errs := []error{}
	owing := false
	defer func() { self.movedAgain.setOwing(owing) }()
	asks := []*evsMovedAsk{}
	for _, repoId := range self.movedAgain.passOrder(state.movedRepoIds()) {
		_, due := self.movedAgain.due(state, repoId)
		wanted := due || self.movedAgain.keysDue(state, repoId, ownId)
		if atOnce {
			wanted = due && self.movedAgain.adminGone(state, repoId, 0)
		}
		if wanted && state.movedReads(repoId, ownId) && state.movedMaySign(repoId, ownId) {
			asks = append(asks, &evsMovedAsk{repoId: repoId, keysAlone: !due})
		}
	}
	self.lookMovedPass(ctx, state, ownId, asks, !atOnce)
	if ctx.Err() != nil {
		owing = true
		return 0, ctx.Err()
	}
	if failed := slices.IndexFunc(asks, func(ask *evsMovedAsk) bool { return ask.err != nil || errors.Is(ask.keysErr, context.DeadlineExceeded) }); 0 <= failed {
		self.movedAgain.passed(asks[failed].repoId)
	}
	fail := func(ask *evsMovedAsk, err error) { errs = append(errs, fmt.Errorf("repo %s: %w", ask.repoId, err)) }
	// the next pass comes in left at the latest
	comeIn := func(left time.Duration) {
		if wait == 0 || left < wait {
			wait = left
		}
	}
	// whether it is this device's turn in the repo at what it saw first at seenTime, else the wait until then
	atTurn := func(turn int, seenTime time.Time) bool {
		left := seenTime.Add(time.Duration(turn) * self.settings.MovedAgainTurnWait).Sub(now)
		if atOnce || left <= 0 {
			return true
		}
		comeIn(left)
		return false
	}
	for _, ask := range asks {
		repoId, owed := ask.repoId, ask.owed
		if !ask.looked {
			continue
		}
		if ask.err != nil {
			owing = owing || !self.movedAgain.streamsAlone(repoId)
			fail(ask, ask.err)
			continue
		}
		if ask.unopened {
			comeIn(self.movedAgain.unopenedWait(self.settings, repoId, now))
		}
		if len(owed) == 0 {
			self.movedAgain.clearSeen(repoId)
			continue
		}
		turn := slices.Index(state.movedSigners(repoId, nil), ownId)
		signerIds, end := state.movedOwedEnd(repoId, owed)
		if 0 <= turn && atTurn(turn, self.movedAgain.seenTime(state, repoId, signerIds, end, evsMovedHoldsBase(owed), now)) {
			err := self.signMovedAgainOwed(ctx, repoId, owed)
			if err == nil {
				self.movedAgain.clearSeen(repoId)
				continue
			}
			fail(ask, err)
		}
		owing = owing || evsMovedHoldsBase(owed)
	}
	// after every history, since bases wait for those and for no keys
	for _, ask := range asks {
		repoId := ask.repoId
		if !ask.keysAsked {
			continue
		}
		if ask.keysErr != nil {
			// asked again with the next pass, this device's turn as it was
			fail(ask, ask.keysErr)
			continue
		}
		if !ask.keysOwed {
			self.movedAgain.clearSeenKeys(repoId)
			continue
		}
		turn := slices.Index(state.movedSigners(repoId, nil), ownId)
		if turn < 0 || !atTurn(turn, self.movedAgain.seenKeysTime(repoId, now)) {
			continue
		}
		if err := self.vouchMovedKeys(ctx, repoId); err != nil {
			fail(ask, err)
		} else {
			self.movedAgain.clearSeenKeys(repoId)
		}
	}
	if ctx.Err() != nil {
		owing = true
		return 0, ctx.Err()
	}
	return wait, errors.Join(errs...)
}

// When runMovedAgain makes its next pass after one that failed.
type evsMovedAgainRetry struct {
	wait time.Duration
	at   time.Time
	// the newest end of any device as the failed pass saw it
	end uint64
}

// How long a pass waits at now, zero for none. A device that ended since the failed pass waits for none of its failures.
func (self *evsMovedAgainRetry) left(now time.Time, newestEnd uint64) time.Duration {
	if self.end < newestEnd {
		*self = evsMovedAgainRetry{}
	}
	return max(self.at.Sub(now), 0)
}

// Takes what a pass answered at now, and answers how long until the next, zero for none: turnWait until this device's
// turn, and after a failure MovedAgainRetryWait, doubled each time to at most MovedAgainMaxRetryWait, or that turn where
// it comes first, since one repo that fails keeps no other waiting.
func (self *evsMovedAgainRetry) passed(settings *EvsSettings, now time.Time, newestEnd uint64, turnWait time.Duration, failed bool) time.Duration {
	if !failed {
		*self = evsMovedAgainRetry{}
		return turnWait
	}
	self.wait = min(max(settings.MovedAgainRetryWait, 2*self.wait), settings.MovedAgainMaxRetryWait)
	next := self.wait
	if 0 < turnWait {
		next = min(next, turnWait)
	}
	self.at, self.end = now.Add(next), newestEnd
	return next
}

// EvsClientArgs.runMovedAgain: a pass at each move of the log and of the installed authority, at this device's turn, and
// after a failure again, until ctx ends.
func (self *Sidecar) runMovedAgain(ctx context.Context, client *EvsClient) {
	go self.runHeldBase(ctx, client)
	retry := evsMovedAgainRetry{}
	for {
		followed, authorityChanged, standingChanged := self.watchStandingConfig()
		var positionChanged <-chan struct{}
		var again <-chan time.Time
		if followed != nil {
			_, positionChanged = followed.position.Get()
			if state, identity := followed.State(), self.currentIdentity(); state != nil && identity != nil {
				now, newestEnd := self.clock.Now(), state.newestDeviceEnd()
				wait := retry.left(now, newestEnd)
				if wait == 0 {
					var err error
					wait, err = client.signMovedAgainPass(ctx, state, identity.SidecarId, now, false)
					wait = retry.passed(client.settings, self.clock.Now(), newestEnd, wait, err != nil)
					if err != nil && ctx.Err() == nil {
						self.log.Warningf("[evs]signing for what a removed device moved in goes again in %s: %v", wait, err)
					}
					// keys that still wait hold no base
					if ctx.Err() == nil && !client.movedAgain.isOwing() && client.movedAgain.swapHeld(false) {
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

// Saves again what a held base was for MovedAgainRetryWait after it was held, and after that each time it is held still,
// until ctx ends. Nothing in the log says that another device signed for what was owed or that the hold is over, and a repo
// that nobody can sign for keeps no base from another's.
func (self *Sidecar) runHeldBase(ctx context.Context, client *EvsClient) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-client.movedAgain.heldBase():
		}
		select {
		case <-ctx.Done():
			return
		case <-self.clock.After(client.settings.MovedAgainRetryWait):
		}
		self.saveHeld(ctx, client)
	}
}

// Saves what a base was held for, where one is held still, once this device's config follower stands: until it does the
// base stays held, since nobody else asks again for what it was to save.
func (self *Sidecar) saveHeld(ctx context.Context, client *EvsClient) {
	save := client.movedAgain.save
	for save == nil {
		followed, authorityChanged, standingChanged := self.watchStandingConfig()
		if followed != nil {
			save = func(ctx context.Context) { self.saveHeldBase(ctx, followed) }
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-authorityChanged:
		case <-standingChanged:
		}
	}
	if client.movedAgain.swapHeld(false) {
		save(ctx)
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
// device waits for nothing. Its bridge block and K_sock wait for this for MovedAgainSaveHold at most. What fails here
// runMovedAgain goes on with.
func (self *Sidecar) signMovedAgainAfter(ctx context.Context, client *ConfigClient, entry *bridge.AuthPin) {
	evs, identity := self.EvsClient(), self.currentIdentity()
	if evs == nil || identity == nil {
		return
	}
	state, err := func() (*ConfigState, error) {
		waitCtx, cancel := context.WithTimeout(ctx, evs.settings.MovedAgainWait)
		defer cancel()
		return client.WaitFor(waitCtx, entry.GetVersion())
	}()
	if err == nil {
		signCtx, cancel := context.WithTimeout(ctx, evs.settings.MovedAgainSaveHold)
		defer cancel()
		_, err = evs.signMovedAgainPass(signCtx, state, identity.SidecarId, self.clock.Now(), true)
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
	asks := []*evsMovedAsk{}
	for _, repoId := range state.movedRepoIds() {
		goneIds, rowEnd := state.movedRowAdminsGone(repoId, nil)
		rowGone := passed < rowEnd
		if !state.movedReads(repoId, ownId) {
			switch {
			case !rowGone:
				self.movedAgain.clearSeen(repoId)
			case own && len(state.movedSigners(repoId, nil)) != 0 && now.Sub(self.movedAgain.seenTime(state, repoId, nil, rowEnd, true, now)) < hold:
				return fmt.Errorf("%w: repo %s, which this device does not read", ErrConfigBaseMovedOwed, repoId)
			}
			continue
		}
		// A row that counted only while its device's member had a role, as the Team record's maker's does, says of no position
		// that it ended there: the store is asked once a start, and one that is away may hide what that device signed, but
		// for one that the newest base passed.
		looked, due := self.movedAgain.due(state, repoId)
		roleGone := !looked && slices.ContainsFunc(goneIds, func(goneId Id) bool {
			return state.movedAdminEnd(repoId, goneId) == 0 && !state.movedEndPassed(repoId, goneId)
		})
		// a signing that failed has the look before it forgotten, which may be all that told of a signer gone with a role
		seen, seenPassed := self.movedAgain.owedSeen(state, repoId)
		if due && (looked || rowGone || roleGone || seen) && !self.movedAgain.streamsAlone(repoId) {
			asks = append(asks, &evsMovedAsk{repoId: repoId, roleGone: roleGone, seen: seen && !seenPassed})
		}
	}
	// any device's end has every merged repo looked at once more
	adminGone := func(ask *evsMovedAsk) bool {
		return ask.roleGone || ask.seen || self.movedAgain.adminGone(state, ask.repoId, passed)
	}
	self.lookMovedTogether(ctx, state, asks, adminGone)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	for _, ask := range asks {
		repoId, owed, err := ask.repoId, ask.owed, ask.err
		if err != nil && !adminGone(ask) {
			// some device ended, and nothing tells that it signed here
			continue
		}
		goneIds, end := state.movedRowAdminsGone(repoId, nil)
		if err == nil {
			// a base that passed the end already leaves nothing to hold
			owed = slices.DeleteFunc(owed, func(ref *EvsMovedOwed) bool {
				return ref.vouch != nil || state.movedEndPassed(repoId, ref.SignerId)
			})
			if len(owed) == 0 {
				continue
			}
			goneIds, end = state.movedOwedEnd(repoId, owed)
		}
		signers := state.movedSigners(repoId, nil)
		if len(signers) == 0 || hold <= now.Sub(self.movedAgain.seenTime(state, repoId, goneIds, end, true, now)) {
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

// Signs for what the admins whom the act of end takes away moved in, before that act is signed. The rows that hold it are
// its review's (movedReposAfter); this answers what kept a signing this device was to make from standing. It goes on for as
// long as the stores answer, outside the bound of the request that asks (pauseRequest).
func (self *Sidecar) signMovedAgainBefore(ctx context.Context, state *ConfigState, end *configMovedEnd) error {
	client, identity := self.EvsClient(), self.currentIdentity()
	if client == nil || identity == nil {
		return nil
	}
	defer pauseRequest(ctx)()
	held, err := client.signMovedAgainLeaving(ctx, state, identity.SidecarId, end)
	if err != nil {
		return err
	}
	return inboxKeysHold(held)
}

// signMovedAgainBefore as the device ownId: the repos where its signing did not come to stand. After a signing whose store
// does not answer no other is begun, so that such a store keeps the person for a few MovedAgainWaits, however many repos
// the leaving admins administer.
func (self *EvsClient) signMovedAgainLeaving(ctx context.Context, state *ConfigState, ownId Id, end *configMovedEnd) ([]*InboxKeys, error) {
	asks := []*evsMovedAsk{}
	for _, repoId := range self.notUnmerged(state.movedRepoIds()) {
		leavingIds := end.leavingIds(state, repoId)
		if len(leavingIds) != 0 && state.movedReads(repoId, ownId) && slices.Contains(end.signers(repoId), ownId) {
			asks = append(asks, &evsMovedAsk{repoId: repoId, leavingIds: leavingIds})
		}
	}
	self.lookMovedTogether(ctx, state, asks, func(ask *evsMovedAsk) bool { return self.movedMayLose(state, ask.repoId, ask.leavingIds) })
	held := []*InboxKeys{}
	away := false
	for _, ask := range asks {
		repoId, owed, err := ask.repoId, ask.owed, ask.err
		switch {
		case err != nil || len(owed) == 0:
		case away:
			err = errEvsMovedAway
		default:
			err = self.signMovedAgainOwed(ctx, repoId, owed)
			away = errors.Is(err, context.DeadlineExceeded)
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			self.log.Warningf("[evs]repo %s: what its leaving admins moved in is not signed for: %v", repoId, err)
		}
		if err != nil && (len(owed) != 0 || self.movedMayLose(state, repoId, ask.leavingIds)) {
			held = append(held, &InboxKeys{RepoId: repoId, Moved: true, Keys: InboxKeysWaiting})
		}
	}
	return held, nil
}

// Those of repoIds that a merge may have made, as far as this device knows.
func (self *EvsClient) notUnmerged(repoIds []Id) []Id {
	return slices.DeleteFunc(repoIds, func(repoId Id) bool {
		self.movedAgain.stateLock.Lock()
		defer self.movedAgain.stateLock.Unlock()
		known := self.movedAgain.known[repoId]
		return known != nil && !known.merged && !known.vault
	})
}

// The repos that the admins whom the act of end takes away moved something into and nobody has signed for again, as this
// device sees them (InboxKeys.Moved), a removed member's own left out. In id order.
func (self *Sidecar) movedReposAfter(ctx context.Context, state *ConfigState, end *configMovedEnd) ([]*InboxKeys, error) {
	identity := self.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	rows, err := self.EvsClient().movedRowsAfter(ctx, state, identity.SidecarId, end)
	names, _ := self.RepoNames()
	for _, row := range rows {
		row.Name = names[row.RepoId]
	}
	return rows, err
}

// movedReposAfter's rows as the device ownId sees them. A nil client reads no repo. Where ctx ends first, its error comes
// with the rows, a repo not looked at by then among them as one whose store is away.
func (self *EvsClient) movedRowsAfter(ctx context.Context, state *ConfigState, ownId Id, end *configMovedEnd) ([]*InboxKeys, error) {
	rows, asks := []*InboxKeys{}, []*evsMovedAsk{}
	repoIds := state.movedRepoIds()
	if self != nil {
		repoIds = self.notUnmerged(repoIds)
	}
	for _, repoId := range repoIds {
		leavingIds := end.leavingIds(state, repoId)
		if len(leavingIds) == 0 || !end.readersStay(repoId) {
			continue
		}
		if self != nil && state.movedReads(repoId, ownId) {
			asks = append(asks, &evsMovedAsk{repoId: repoId, leavingIds: leavingIds})
			continue
		}
		// whoever may sign does so once it sees the removal; where nobody may, the person asks a reader first
		if gone, _ := state.movedRowAdminsGone(repoId, leavingIds); len(end.signers(repoId)) == 0 && len(gone) != 0 {
			rows = append(rows, &InboxKeys{RepoId: repoId, Moved: true, Keys: InboxKeysUnread})
		}
	}
	if len(asks) != 0 {
		// all the looks together: a lost device's revocation waits for its plan, and a store that is away tells nothing
		self.lookMovedTogether(ctx, state, asks, func(ask *evsMovedAsk) bool { return self.movedMayLose(state, ask.repoId, ask.leavingIds) })
	}
	for _, ask := range asks {
		repoId, owed, err := ask.repoId, ask.owed, ask.err
		if err == nil && len(owed) == 0 || err != nil && !self.movedMayLose(state, repoId, ask.leavingIds) {
			continue
		}
		signers, row := end.signers(repoId), &InboxKeys{RepoId: repoId, Moved: true}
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
	slices.SortFunc(rows, func(a *InboxKeys, b *InboxKeys) int { return a.RepoId.Cmp(b.RepoId) })
	return rows, ctx.Err()
}
