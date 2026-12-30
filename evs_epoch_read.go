// A client's path epochs (§11.6's read row; D-EVS-12; DESIGN-DETAILS 9.2.1 to 9.2.5): what a request may name of a
// path while a ref's entries live in two to four epochs, how a path is looked up without naming it, and what a push
// does when the epoch moves under it.
//
//	floor     the lowest epoch in which this device holds evidence evs was shown the path's token (9.2.3): E1 a
//	          verified version or removal whose statement names the path's own token path in its epoch; E2 a verified
//	          row of the path in its parent's table, its token the reader's own for the row's epoch; E3 a request of
//	          this device naming the path in an epoch that evs answered, any status, a transport failure not; E4 the
//	          push a verified version names as its predecessor, its statement declaring an epoch. A floor only falls,
//	          and only on evidence: a lost record loses it, which only sends less. The root has no token and no floor
//	rules     a path with floor f, on a ref whose verified state is (cur, S), is named in cur, in each s of S at or
//	          above f, in its record's PinEpoch when that is at or above f, and in any other epoch at or above f whose
//	          statements the verifier needs proofs under; never below f. A path with no floor is a new name: named in
//	          cur alone, only on a state verified within EpochFresh; a read of one needs S empty besides. Otherwise it
//	          is looked up. No due holds a new name, every due being batched (QD-1046)
//	lookup    a path P/name with no floor is found through P's verified listing at the head, which names no token of
//	          it: no row, it is absent; a row, its epoch is the floor (E2). A lookup recurses to the first directory
//	          with a floor, at the latest to the root, each level one round at most and cached for the head version
//	          (ListingCacheCount listings, in memory)
//	read      (9.2.4) a round names each path by the rules, verifies the head, and starts again on a head of another
//	          epoch state once it has pinned it; it verifies each path in each statement's own epoch, asks once more
//	          for an epoch a rooted statement needs a proof in, takes a miss as absent only when every listed source
//	          was asked or the parent's table has no row for the name, holds each recorded path to its record (a gap
//	          head that passed the record's pin drops it for a path served absent or its removal, QD-1041, QD-1055;
//	          finishRead), and then pins and writes the records' floors
//	due       the generation a ref's coming epoch is due for: a due its head records above cur, else the newest
//	          generation this device holds above max(the head's generation, cur) whose GenRotate cause is REMOVE,
//	          noted with when this device first held it for the overdue alarm. Every due is batched (QD-1046): it
//	          holds no new name and no creation, and only the status, the alarm and the mapper read it. A ref with no
//	          head is read as holding nothing and as due for nothing, and no token of it is sent (DESIGN-DETAILS
//	          9.2.3); its first push names the epoch firstEpoch gives, so on a ref that is no overlay no REMOVE lies
//	          above it
//	first     a ref with no head starts in the epoch its first push names (QD-632): the newest generation at or below
//	          the one the push seals to whose cause is REMOVE, 1 when none; an overlay's base ref's current epoch, from
//	          its head verified within EpochFreshFor; 1 on a deposit or erasure ref
//	exempt    deposit and erasure refs name entries by random ids under no path key, stay at path epoch 1 for life,
//	          and take neither floors nor rules: every push on them declares epoch 1 and can meet neither 412
//	          PATH_EPOCH nor PATH_EPOCH_DUE (plan-EVS1-epoch-kinds #2)
//	retoken   a push refused 412 PATH_EPOCH never commits, since the epoch only rises; the sender lowers the floor of
//	          every path it named to its epoch (E3), reads the new head, and sends it again with every sealed byte
//	          kept and every token made again in the new epoch (evs_push.go, EvsWritePlan.Retoken)
//
// What the rules leave is one window, published in §11.5: a new name's token sent on a head at most EpochFreshFor
// old can reach evs after a cut-over committed in between, under the epoch just left.
//
// The ref epoch held for a ref is the epoch state of the last head this client verified, with the time it verified
// it, in memory only, as is the listing cache.
//
// On every leg. Package-level functions are safe for concurrent use; the client's epoch state is under its stateLock.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A test's hook that makes a read name every path in every listed source, whatever its floor, as the landed tokenize
// did before the floor rule (DESIGN-DETAILS 9.1 A): the twin the capture must catch (9.6). false outside tests.
var evsTokenizeEverySourceHook bool

// Whether a ref of refKind is a deposit or the erasure ref: see the file header.
func evsEpochExempt(refKind protocol.EvsRefKind) bool {
	return refKind == protocol.EvsRefKind_EVS_REF_DEPOSIT || refKind == protocol.EvsRefKind_EVS_REF_ERASURE
}

// floor lowered by evidence of epoch, 0 meaning none.
func evsLowerFloor(floor uint64, epoch uint64) uint64 {
	if epoch == 0 {
		return floor
	}
	if floor == 0 || epoch < floor {
		return epoch
	}
	return floor
}

// A head's current path epoch: 1 before a ref's first PATH_EPOCH.
func evsCurrentEpoch(epoch *protocol.EvsPathEpoch) uint64 {
	return max(1, epoch.GetCurrent())
}

// The epochs a head lists as sources, newest first.
func evsSourceEpochs(epoch *protocol.EvsPathEpoch) []uint64 {
	sources := make([]uint64, 0, len(epoch.GetSources()))
	for _, source := range epoch.GetSources() {
		sources = append(sources, source.GetEpoch())
	}
	return sources
}

// Whether two path epochs name the same current epoch and sources.
func evsSamePathEpoch(a *protocol.EvsPathEpoch, b *protocol.EvsPathEpoch) bool {
	if evsCurrentEpoch(a) != evsCurrentEpoch(b) || len(a.GetSources()) != len(b.GetSources()) {
		return false
	}
	for i, source := range a.GetSources() {
		if source.GetEpoch() != b.GetSources()[i].GetEpoch() {
			return false
		}
	}
	return true
}

// What the rules let one request name of a path with floor (0 none), on a ref whose verified epoch state is epoch:
// epochs, cur first; else lookup, when the path has no floor and the head lists sources; else needFresh, when the
// new-name rule would hold on a state verified within EpochFreshFor (see the file header). pinEpoch is the path's
// record's, 0 for none, and more the epochs the verifier asked for. Never an epoch below the floor.
func evsEpochTokens(epoch *protocol.EvsPathEpoch, floor uint64, pinEpoch uint64, more []uint64, fresh bool) (epochs []uint64, lookup bool, needFresh bool) {
	current := evsCurrentEpoch(epoch)
	sources := evsSourceEpochs(epoch)
	if floor == 0 {
		switch {
		case len(sources) != 0:
			return nil, true, false
		case !fresh:
			return nil, false, true
		}
		return []uint64{current}, false, false
	}
	epochs = []uint64{current}
	add := func(e uint64) {
		if floor <= e && e <= current && !slices.Contains(epochs, e) {
			epochs = append(epochs, e)
		}
	}
	for _, source := range sources {
		add(source)
	}
	add(pinEpoch)
	for _, e := range more {
		add(e)
	}
	return epochs, false, false
}

// The epoch state of the last head this client verified for a ref, and when it verified it.
type evsRefEpoch struct {
	refId      Id
	epoch      *protocol.EvsPathEpoch
	verifiedAt time.Time
	// the head's version, generation pin and ref kind
	version    uint64
	generation uint64
	refKind    protocol.EvsRefKind
	main       bool
	signedMode *evsHeldRefMode
}

// A mode from the signed statement at the head on this chain.
type evsHeldRefMode struct {
	chain [sha256.Size]byte
	mode  protocol.EvsRefMode
}

// The ref's epoch state as the last verified head gave it, nil when this client has verified none.
func (self *EvsClient) refEpochState(repoId Id, refId Id) *evsRefEpoch {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.refEpochs[evsRefKey{repoId: repoId, refId: refId}]
}

// Keeps a verified head's epoch state, verified now, unless a newer head's is held, and drops the listings cached
// below it once it moves the epoch state; then raises the overdue alarm it calls for (evs_epoch.go).
func (self *EvsClient) noteVerifiedHead(repoId Id, refId Id, head *protocol.EvsHeadSummary) {
	self.noteRefEpoch(repoId, refId, head, false, nil)
}

// Captures a mode only from a signed shared-ref statement that reached the pinned head. Path reads can also prove
// the ref is main when a key they already opened can derive K_ref.
func (self *EvsClient) noteVerifiedReadHead(head *EvsVerifiedHead, keys *evsReadKeys) {
	if follow := self.dropFollower(); follow != nil {
		follow.read()
	}
	var mode *evsHeldRefMode
	statement, ok := head.StatementAt(head.Version)
	if head.pinned && !head.Gap && ok && statement != nil && statement.Statement != nil && statement.Chain == head.Chain {
		push := statement.Statement.Push
		if protocol.EvsRefKind(push.GetRefKind()) == protocol.EvsRefKind_EVS_REF_SHARED &&
			push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_DELETE) == 0 {
			switch signedMode := protocol.EvsRefMode(push.GetRefMode()); signedMode {
			case protocol.EvsRefMode_EVS_REF_GIT, protocol.EvsRefMode_EVS_REF_FILE:
				mode = &evsHeldRefMode{chain: head.Chain, mode: signedMode}
			}
		}
	}
	main := false
	if keys != nil && len(keys.generations) != 0 {
		held := self.refEpochState(head.RepoId, head.RefId)
		if held == nil || !held.main {
			for _, key := range keys.generations {
				if key.RepoId() != head.RepoId || !key.HoldsFirst() {
					continue
				}
				refKey, err := NewEvsRefKey(key)
				if err != nil {
					continue
				}
				mainId, err := EvsRefId(refKey, EvsMainRefName)
				if err == nil {
					main = mainId == head.RefId
					break
				}
			}
		}
	}
	self.noteRefEpoch(head.RepoId, head.RefId, head.Head, main, mode)
}

// Updates the epoch and keeps any signed mode that still describes this same head.
func (self *EvsClient) noteRefEpoch(repoId Id, refId Id, head *protocol.EvsHeadSummary, main bool, mode *evsHeldRefMode) {
	noted := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		key := evsRefKey{repoId: repoId, refId: refId}
		held := self.refEpochs[key]
		if held != nil && head.GetVersion() < held.version {
			return false
		}
		if held != nil {
			main = main || held.main
			// An unchanged head read from the pin carries no new statements.
			if mode == nil && head.GetVersion() == held.version && held.signedMode != nil &&
				bytes.Equal(head.GetChain(), held.signedMode.chain[:]) {
				mode = held.signedMode
			}
		}
		self.refEpochs[key] = &evsRefEpoch{
			refId:      refId,
			epoch:      head.GetPathEpoch(),
			verifiedAt: self.clock.Now(),
			version:    head.GetVersion(),
			generation: head.GetGeneration(),
			refKind:    head.GetRefKind(),
			main:       main,
			signedMode: mode,
		}
		return true
	}()
	if noted {
		self.epochs.noteHead(self, repoId, refId, head)
	}
}

// The signed mode of a shared ref at version, which a read of that head left; unspecified where none did.
func (self *EvsClient) heldRefMode(repoId Id, refId Id, version uint64) protocol.EvsRefMode {
	held := self.refEpochState(repoId, refId)
	if held == nil || held.version != version || held.signedMode == nil {
		return protocol.EvsRefMode_EVS_REF_MODE_UNSPECIFIED
	}
	return held.signedMode.mode
}

// The signed modes that ordinary reads have already observed at the held main pins of the requested repos.
// Reads no keys or remote heads. Callers also apply their own access and exposure rules to the repo listing.
func (self *EvsClient) HeldMainRefModes(repoIds []Id) map[Id]protocol.EvsRefMode {
	modes := map[Id]protocol.EvsRefMode{}
	if len(repoIds) == 0 || self.args.Config == nil {
		return modes
	}
	networkId := self.args.NetworkId
	state, identity := self.args.Config(), self.args.Identity()
	if state == nil || identity == nil || identity.NetworkId != networkId {
		return modes
	}
	authPin := state.Pin()
	if len(authPin.GetChain()) != sha256.Size {
		return modes
	}
	sidecarId, clientId, generation := identity.SidecarId, identity.ClientId, identity.Generation
	candidates := map[Id]*evsRefEpoch{}
	for _, repoId := range repoIds {
		candidates[repoId] = nil
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for key, held := range self.refEpochs {
			if _, wanted := candidates[key.repoId]; wanted && held.main && held.signedMode != nil &&
				self.hintedVersions[key] <= held.version {
				candidates[key.repoId] = held
			}
		}
	}()
	observations := map[Id]evsHeldMainRefState{}
	for repoId, held := range candidates {
		if held == nil {
			continue
		}
		key := evsRefKey{repoId: repoId, refId: held.refId}
		snapshot := self.heldMainRefState(key, held)
		if snapshot.pin == nil {
			continue
		}
		// This opens the immutable state's ACL before the final authorization check.
		repo := state.Repo(repoId)
		if repo != nil && repo.GetKind() != protocol.RepoKind_REPO_KIND_CONFIG && repo.GetKind() != protocol.RepoKind_REPO_KIND_SECRET {
			observations[repoId] = snapshot
		}
	}
	if len(observations) == 0 {
		return modes
	}
	current, currentIdentity := self.args.Config(), self.args.Identity()
	if current == nil || !proto.Equal(authPin, current.Pin()) || currentIdentity == nil ||
		currentIdentity.NetworkId != networkId || currentIdentity.SidecarId != sidecarId ||
		currentIdentity.ClientId != clientId || currentIdentity.Generation != generation {
		return modes
	}
	if network, ok := current.(interface{ NetworkId() Id }); ok && network.NetworkId() != networkId {
		return modes
	}
	now := self.clock.Now()
	for repoId, snapshot := range observations {
		// The unchanged authorization pin binds the open ACL. A grant can expire without moving that pin.
		if !slices.Contains(state.RepoReadersAt(repoId, now), sidecarId) {
			continue
		}
		held := candidates[repoId]
		key := evsRefKey{repoId: repoId, refId: held.refId}
		if self.heldMainRefState(key, held) == snapshot {
			modes[repoId] = held.signedMode.mode
		}
	}
	return modes
}

// The local state that must stand on both sides of a fresh read authorization check.
type evsHeldMainRefState struct {
	// The store installs a new record for each pin write, and it counts only once it is durable.
	pin           *EvsPin
	ownFloor      uint64
	hintedVersion uint64
}

// A nonwaiting snapshot of one ref. The pin writer excludes the interval between a durable pin change and the
// in-memory swap. This reads only in-memory values and returns no evidence if any of the locks is busy.
func (self *EvsClient) heldMainRefState(key evsRefKey, held *evsRefEpoch) evsHeldMainRefState {
	if !self.pins.writeLock.TryLock() {
		return evsHeldMainRefState{}
	}
	defer self.pins.writeLock.Unlock()
	if !self.pins.stateLock.TryLock() {
		return evsHeldMainRefState{}
	}
	defer self.pins.stateLock.Unlock()
	repo := self.pins.repoIdRepos[key.repoId]
	if !self.pins.loaded || repo == nil {
		return evsHeldMainRefState{}
	}
	pin := repo.refIdPins[key.refId]
	if pin == nil || pin.appended != nil || pin.Version != held.version || pin.Chain != held.signedMode.chain {
		return evsHeldMainRefState{}
	}
	if !self.epochs.stateLock.TryLock() {
		return evsHeldMainRefState{}
	}
	defer self.epochs.stateLock.Unlock()
	floor := self.epochs.ownFloorWithLock(key)
	if held.version < floor || !self.stateLock.TryLock() {
		return evsHeldMainRefState{}
	}
	defer self.stateLock.Unlock()
	hint := self.hintedVersions[key]
	if self.refEpochs[key] != held || held.version < hint {
		return evsHeldMainRefState{}
	}
	return evsHeldMainRefState{pin: pin, ownFloor: floor, hintedVersion: hint}
}

// Drops what memory holds of a ref's head above headVersion: its epoch state, its hinted version, the listings cached
// at heads above it, and the version a push of this device committed at above it. Called after a verified EvsReseed
// lowered the ref's pin to a re-seeded head there (§11.13), so that head, below them, is noted as the next read
// verifies it, no row of the history the incident lost floors a path (9.2.3's E2), and no listing cached at a lost
// version answers for the version the re-seeded ref commits there next.
func (self *EvsClient) forgetRefHead(repoId Id, refId Id, headVersion uint64) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		key := evsRefKey{repoId: repoId, refId: refId}
		delete(self.refEpochs, key)
		delete(self.hintedVersions, key)
		self.searchNotes[key] = slices.DeleteFunc(self.searchNotes[key], func(note *evsSearchNote) bool { return headVersion < note.version })
	}()
	self.epochs.forgetAbove(repoId, refId, headVersion)
}

// Whether a state was verified within EpochFreshFor.
func (self *EvsClient) epochFresh(state *evsRefEpoch) bool {
	return state != nil && self.clock.Now().Sub(state.verifiedAt) <= self.settings.EpochFreshFor
}

// One round for the ref's head alone (§11.9's read with no path), verified from the pin and pinned, its epoch state
// kept: what a read does first when it holds no epoch state for the ref or a new name needs a fresh one, and what a
// retoken waits on. A head another read of this client passed while this one was in flight, which the pin store
// cannot place, is read again, fresh, at most ReadStaleRetryCount times before the read answers ErrEvsReadStale; one
// it places on the pinned history is returned as read, below the pin (evs_pin_store.go's header). A head evs's cache
// served below this device's own last push is asked for again, fresh (evs_read.go's own pushes row).
func (self *EvsRepo) readHeadAlone(ctx context.Context, refId Id, fresh bool) (*EvsVerifiedHead, error) {
	return self.readHeadWith(ctx, refId, fresh, evsKeepEnvelopes)
}

// Read and pin the head for a caller that needs only its metadata. The pin and any subscription
// see every checked version before the last private reference to the walk is released.
func (self *EvsRepo) readHeadSummary(ctx context.Context, refId Id, fresh bool) (*EvsVerifiedHead, error) {
	head, err := self.readHeadWith(ctx, refId, fresh, evsKeepChanges)
	if err != nil {
		return nil, err
	}
	head.Statements = nil
	return head, nil
}

// Both forms have the same in-flight pin, stale-read retries and reseed handling.
func (self *EvsRepo) readHeadWith(ctx context.Context, refId Id, fresh bool, retain evsWalkRetention) (*EvsVerifiedHead, error) {
	support := vaultSupport{log: self.client.args.SupportLog}
	support.evsStarted()
	done := self.client.pins.beginRead(self.repoId, refId)
	defer done()
	for staleCount := 0; ; staleCount += 1 {
		head, err := self.readHeadAloneFromPin(ctx, refId, fresh, true, retain)
		if !errors.Is(err, ErrEvsReadStale) || self.client.settings.ReadStaleRetryCount <= staleCount {
			support.evsResult(err, head != nil && head.Version < self.client.hintedVersion(self.repoId, refId))
			return head, err
		}
		fresh = true
	}
}

// readHeadAlone's one read, taking a head below the pin under the ref's EvsReseed at most once (reseed), judged against
// the pin it asks at.
func (self *EvsRepo) readHeadAloneFromPin(ctx context.Context, refId Id, fresh bool, reseed bool, retain evsWalkRetention) (*EvsVerifiedHead, error) {
	fromVersion := uint64(0)
	fromChain := EvsChainStart(self.repoId, refId)
	ask, err := self.client.pins.ask(self.repoId, refId)
	if err != nil {
		return nil, err
	}
	pin, pinned, noticed := ask.pin, ask.pin != nil, false
	if pinned {
		fromVersion, fromChain = pin.Version, pin.Chain
		noticed = pin.Version < self.client.hintedVersion(self.repoId, refId)
	}
	// held to this device's own pushes, as a round's request is (evs_read.go's own pushes row)
	reply, objects, err := self.postReadSeeingOwnPushes(ctx, refId, ask, &protocol.EvsReadRequest{RefId: refId.Bytes(), PinVersion: fromVersion, Fresh: fresh}, noticed, nil)
	if err != nil {
		return nil, err
	}
	objects.close()
	if reseed && pinned && reply.head.GetVersion() < pin.Version {
		// the shorter history a site loss left, taken only under the ref's Signed EvsReseed (evs_read.go)
		again, err := self.acceptReseedBelowPin(ctx, refId, pin, reply, fromVersion)
		if err != nil {
			return nil, err
		}
		if again {
			return self.readHeadAloneFromPin(ctx, refId, true, false, retain)
		}
	}
	// verified, and only then what it shows of this device's own pushes noted (evs_read.go's own pushes row)
	head, err := self.verifyReplyHead(ctx, refId, reply, fromVersion, fromChain, ask, retain)
	if err != nil {
		return nil, err
	}
	if err := self.client.verifier.Pin(head); err != nil {
		return nil, err
	}
	self.client.noteVerifiedReadHead(head, nil)
	return head, nil
}

// The ref's head read fresh until its current epoch is above epoch: what a push refused 412 PATH_EPOCH waits for
// before it is re-tokenized (DESIGN-DETAILS 9.2.5). evs refuses a push's epoch only when its head's current epoch
// differs, and the current epoch only rises, so a head that still shows epoch is a cache or a lagging read, asked
// again after ReadRetryWait at most ReadRetryCount times.
func (self *EvsRepo) readHeadPast(ctx context.Context, refId Id, epoch uint64) (*EvsVerifiedHead, error) {
	for attempt := 0; ; attempt += 1 {
		head, err := self.readHeadAlone(ctx, refId, true)
		if err != nil {
			return nil, err
		}
		if epoch < evsCurrentEpoch(head.Head.GetPathEpoch()) {
			return head, nil
		}
		if self.client.settings.ReadRetryCount <= attempt {
			return nil, fmt.Errorf("%w: a head still in path epoch %d after 412 PATH_EPOCH", ErrEvsReplyInvalid, epoch)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-self.client.clock.After(self.client.settings.ReadRetryWait):
		}
	}
}

// The generation the ref whose verified state is state is due for, from its head's due, else from the REMOVE
// generations this device holds above it; 0 for none (see the file header's due row). A generation gkm does not
// answer for is taken as due, whose cause this device cannot rule out: the status shows it, and a mapper waits for its
// key.
func (self *EvsRepo) dueGeneration(ctx context.Context, state *evsRefEpoch) (uint64, error) {
	epoch := state.epoch
	current := evsCurrentEpoch(epoch)
	if current < epoch.GetDueGeneration() {
		return epoch.GetDueGeneration(), nil
	}
	if state.version == 0 && self.client.epochs.committedVersion(self.repoId, state.refId) == 0 {
		// a ref with no head, which no push of this device has given one either (DESIGN-DETAILS 9.2.3): its first push
		// names firstEpoch, the newest removal held, so none lies above it
		return 0, nil
	}
	newest, err := self.client.args.Gkm.CurrentRepoKey(ctx, self.repoId)
	if err != nil {
		return 0, err
	}
	from := max(state.generation, current)
	removal := uint64(0)
	for generation := from + 1; generation <= newest.Generation(); generation += 1 {
		key, err := self.client.args.Gkm.RepoKey(ctx, self.repoId, generation)
		if err != nil {
			return generation, nil
		}
		if key.Cause() == GkmCauseRemove {
			removal = generation
		}
	}
	if removal != 0 {
		self.client.epochs.noteHeldRemoval(self.repoId, removal, self.client.clock.Now())
	}
	return removal, nil
}

// The epoch a ref with no head starts in (DESIGN-DETAILS 9.2.3's first push, QD-632; the file header's first row):
// 1 on a deposit or erasure ref; on an overlay, its base ref's current epoch from a head verified within
// EpochFreshFor, read again when the one held is older; on any other ref the newest generation at or below
// generation, the one the push seals to, whose GenRotate cause is REMOVE, walked down as dueGeneration walks up, 1 when
// there is none. Naming it, a creator sends no name under an epoch a holder dropped at or below generation can test,
// and crosses no removal, so its first push records no due. A generation gkm does not answer ends it with that error,
// sending nothing.
func (self *EvsRepo) firstEpoch(ctx context.Context, refKind protocol.EvsRefKind, base *protocol.EvsOverlay, generation uint64) (uint64, error) {
	if evsEpochExempt(refKind) {
		return 1, nil
	}
	if base != nil {
		baseRefId, err := IdFromBytes(base.GetRefId())
		if err != nil {
			return 0, fmt.Errorf("%w: an overlay base's ref id", ErrEvsWriteInvalid)
		}
		state, err := self.freshEpochState(ctx, baseRefId)
		if err != nil {
			return 0, err
		}
		if state.version == 0 {
			return 0, fmt.Errorf("%w: an overlay whose base ref has no head", ErrEvsWriteInvalid)
		}
		return evsCurrentEpoch(state.epoch), nil
	}
	if evsFirstEpochHook != nil {
		return evsFirstEpochHook(generation), nil
	}
	for candidate := generation; 1 < candidate; candidate -= 1 {
		key, err := self.client.args.Gkm.RepoKey(ctx, self.repoId, candidate)
		if err != nil {
			return 0, err
		}
		if key.Cause() == GkmCauseRemove {
			return candidate, nil
		}
	}
	return 1, nil
}

// A test's hook on the epoch a ref that is no overlay starts in, nil outside tests: DESIGN-DETAILS 9.6's
// PathEpochTwin-NewRefAtOne answers 1 whatever the creator holds, the twin the capture must catch.
var evsFirstEpochHook func(generation uint64) uint64

// The ref's epoch state as a head verified within EpochFreshFor gives it, the head read again when the one held is
// older, below what this device's own pushes hold its reads of the ref to (evsClientEpochs.ownFloor), or none is. The
// floor, not the version this device's newest push committed at: while evs's cluster stands behind that push, as a
// site loss leaves it until its reseed, a verified fresh read lowered the floor to what the cluster holds, and a state
// held at it is read again only once it is older than EpochFreshFor, where every call read it again.
func (self *EvsRepo) freshEpochState(ctx context.Context, refId Id) (*evsRefEpoch, error) {
	if state := self.client.refEpochState(self.repoId, refId); self.client.epochFresh(state) &&
		self.client.epochs.ownFloor(self.repoId, refId) <= state.version {
		return state, nil
	}
	if _, err := self.readHeadAlone(ctx, refId, true); err != nil {
		return nil, err
	}
	state := self.client.refEpochState(self.repoId, refId)
	if state == nil {
		return nil, fmt.Errorf("%w: a head read that left no epoch state", ErrEvsReplyInvalid)
	}
	return state, nil
}

// One row of a directory's verified listing: its child's kind and the epoch it opened under, which is that child's
// E2 floor.
type evsListedRow struct {
	kind  protocol.EvsEntryKind
	epoch uint64
	token EvsToken
	// evs's entry_epoch where the row was carried from an older epoch (EvsListEntry.CarriedEpoch)
	carried uint64
}

// A directory's verified listing at a head version: its rows by raw name, nil for a directory that does not stand.
// Nothing changes one once it is cached.
type evsListedDirectory struct {
	headVersion uint64
	headChain   [sha256.Size]byte
	rows        map[string]*evsListedRow
	// the versioning of each file whose setting is not 0, by raw name, nil until a List read every file's at this head
	versionings map[string]uint32
}

// A listing's rows as opened at head, for the cache.
func newEvsListedDirectory(head *EvsVerifiedHead, opened map[EvsToken]*evsOpenedRow) *evsListedDirectory {
	listing := &evsListedDirectory{headVersion: head.Version, headChain: head.Chain, rows: map[string]*evsListedRow{}}
	for token, row := range opened {
		listing.rows[string(row.name)] = &evsListedRow{kind: row.kind, epoch: row.epoch, token: token, carried: row.carried}
	}
	return listing
}

// The client's path-epoch state beside its ref epochs: the listing cache, the overdue alarm's and the mapper's
// bookkeeping (evs_epoch.go), and what this device's own pushes hold its reads to (evs_read.go's own pushes row).
// Under its own lock, never held across I/O.
type evsClientEpochs struct {
	stateLock sync.Mutex
	// (repo, ref, directory) to its newest cached listings by head version, oldest first in order
	listings map[evsListingKey]*evsListedDirectory
	order    []evsListingKey
	// each REMOVE generation of a repo this device held, and the first time it did, which the overdue alarm and a
	// due no head records count from
	heldRemovals map[evsHeldRemovalKey]time.Time
	// per ref: when it first showed fewer than two sources after showing two, and the last alarm per due generation
	refAlarms map[evsRefKey]*evsRefAlarm
	// per ref, closed at its next verified head (evs_epoch.go's moved)
	waiters map[evsRefKey]chan struct{}
	// what a mapper on this device says of a ref's job, and how a verified head asks it a tick, nil until one
	// registers (evs_epoch_map.go)
	mapperStatus evsMapperStatusFunction
	mapperWake   func(repoId Id, refId Id, headVersion uint64)
	// the client's *evsMapper, made on first use: untyped here, since the mapper's files stay off the ios_extension
	// leg, which links this one
	mapper any
	// per ref, the newest version a push of this device committed at: a ref with a head though no verified one shows it
	committed map[evsRefKey]uint64
	// per ref, set once a fresh read sent since committed's version was noted found a head that verified: the newest
	// version such a head, or the ref's pin as it then stood, showed, raised by this device's pushes the cluster
	// committed below committed's since. Below committed, evs's cluster stands behind this device's push, as a site loss
	// leaves it until its reseed, and reads are held to it in committed's place (ownFloor). It only rises, so no
	// verified head lowers the floor below what another showed
	shown map[evsRefKey]uint64
	// per ref, the paths this device's own committed pushes wrote and removed, which a listing cached before them is
	// brought up by while the store's holder is away (evs_list_offline.go)
	ownChanges map[evsRefKey]*evsOwnChanges
	// per repo, the newest generation this device's own EnsureWritable returned, which a mapper starts at once for
	writable map[Id]uint64
	// what this device wrote last at a path (evs_read_along.go)
	along map[evsAlongKey]*evsAlong
}

// A cached listing's key.
type evsListingKey struct {
	repoId      Id
	refId       Id
	headVersion uint64
	directory   string
}

// One path a committed push of this device wrote or removed, at the ref version it committed at: a file, or a directory
// whose names it changed, with the entry version it gave the directory, 0 where it removed it.
type evsOwnChange struct {
	version      uint64
	path         string
	remove       bool
	directory    bool
	entryVersion uint64
}

// What this device's own pushes changed on a ref, as far as it is remembered.
type evsOwnChanges struct {
	// a listing made at a head below it may lack a change of this device's that is not in changes: one past the count
	// kept, or a push whose paths were not told
	floor uint64
	// in the order of their versions
	changes []*evsOwnChange
}

// A held REMOVE generation's key.
type evsHeldRemovalKey struct {
	repoId     Id
	generation uint64
}

// A new client's epoch state.
func newEvsClientEpochs() *evsClientEpochs {
	return &evsClientEpochs{
		listings:     map[evsListingKey]*evsListedDirectory{},
		heldRemovals: map[evsHeldRemovalKey]time.Time{},
		refAlarms:    map[evsRefKey]*evsRefAlarm{},
		waiters:      map[evsRefKey]chan struct{}{},
		committed:    map[evsRefKey]uint64{},
		shown:        map[evsRefKey]uint64{},
		ownChanges:   map[evsRefKey]*evsOwnChanges{},
		writable:     map[Id]uint64{},
		along:        map[evsAlongKey]*evsAlong{},
	}
}

// Notes the generation this device's own EnsureWritable returned for a repo: true when it rose, the device having
// rotated or been given a newer one.
func (self *evsClientEpochs) noteWritable(repoId Id, generation uint64) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if generation <= self.writable[repoId] {
		return false
	}
	self.writable[repoId] = generation
	return true
}

// Whether this device's own EnsureWritable returned generation, so it rotated to it and maps at once.
func (self *evsClientEpochs) rotatedTo(repoId Id, generation uint64) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.writable[repoId] == generation
}

// Notes a push of this device committed on a ref at version. At or past the newest one noted, evs's cluster holds
// that newest, so what fresh reads found of the push before it (shown) says nothing of it; below it, a late answer or
// a push planned on a cluster behind, it raises what they found to the version the cluster committed, and lowers
// nothing. No listing cached before it is brought up by it, since its paths are not told (noteCommittedPlan).
func (self *evsClientEpochs) noteCommitted(repoId Id, refId Id, version uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := evsRefKey{repoId: repoId, refId: refId}
	self.noteCommittedWithLock(key, version)
	own := self.ownChangesWithLock(key)
	own.floor = max(own.floor, version)
}

// Notes a push of this device committed on its plan's ref at version, and the files and directories it changed, of
// which the newest count of the ref stay remembered. A plan that names no file is noted as one whose paths are not told.
func (self *evsClientEpochs) noteCommittedPlan(repoId Id, plan *EvsWritePlan, version uint64, count int) {
	changes := []*evsOwnChange{}
	fileCount := 0
	for _, planned := range plan.Paths {
		change := &evsOwnChange{version: version, path: planned.Path, remove: planned.Remove, entryVersion: planned.Version}
		change.directory = planned.Kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY
		if !change.directory {
			fileCount += 1
		}
		changes = append(changes, change)
	}
	if fileCount == 0 {
		self.noteCommitted(repoId, plan.RefId, version)
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := evsRefKey{repoId: repoId, refId: plan.RefId}
	self.noteCommittedWithLock(key, version)
	own := self.ownChangesWithLock(key)
	own.changes = append(own.changes, changes...)
	// a late answer's version may be below another's noted already
	slices.SortStableFunc(own.changes, func(a *evsOwnChange, b *evsOwnChange) int { return cmp.Compare(a.version, b.version) })
	if excess := len(own.changes) - max(0, count); 0 < excess {
		own.floor = max(own.floor, own.changes[excess-1].version)
		own.changes = slices.Clone(own.changes[excess:])
	}
}

// What is remembered of this device's pushes on a ref, made at its first. Under stateLock.
func (self *evsClientEpochs) ownChangesWithLock(key evsRefKey) *evsOwnChanges {
	own := self.ownChanges[key]
	if own == nil {
		own = &evsOwnChanges{}
		self.ownChanges[key] = own
	}
	return own
}

// The changes of this device's own pushes to a ref past headVersion, in the order of their versions; false where one
// of them may not be remembered.
func (self *evsClientEpochs) ownChangesAfter(repoId Id, refId Id, headVersion uint64) ([]*evsOwnChange, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	own := self.ownChanges[evsRefKey{repoId: repoId, refId: refId}]
	if own == nil {
		return nil, true
	}
	if headVersion < own.floor {
		return nil, false
	}
	first, _ := slices.BinarySearchFunc(own.changes, headVersion+1, func(change *evsOwnChange, version uint64) int {
		return cmp.Compare(change.version, version)
	})
	return slices.Clone(own.changes[first:]), true
}

// noteCommitted's versions, under stateLock.
func (self *evsClientEpochs) noteCommittedWithLock(key evsRefKey, version uint64) {
	if self.committed[key] <= version {
		self.committed[key] = version
		delete(self.shown, key)
	} else if shown, ok := self.shown[key]; ok && shown < version {
		self.shown[key] = version
	}
}

// The newest version a push of this device committed at on a ref, 0 for none.
func (self *evsClientEpochs) committedVersion(repoId Id, refId Id) uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.committed[evsRefKey{repoId: repoId, refId: refId}]
}

// The version this device's reads of a ref are held to (evs_read.go's own pushes row): the newest a push of this
// device committed at, or, where a verified fresh read found evs's cluster behind that, what the cluster holds; 0 for
// none.
func (self *evsClientEpochs) ownFloor(repoId Id, refId Id) uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.ownFloorWithLock(evsRefKey{repoId: repoId, refId: refId})
}

// The push floor under stateLock.
func (self *evsClientEpochs) ownFloorWithLock(key evsRefKey) uint64 {
	committed := self.committed[key]
	if shown, ok := self.shown[key]; ok && shown < committed {
		return shown
	}
	return committed
}

// Notes what a fresh read of a ref found once its head verified, its walk and VerifyHead passed: version is the
// head's own, or the ref's pin where that stood higher, and asked the newest version a push of this device had
// committed at when the read was sent. Below asked, evs's cluster has lost that push, as a site loss leaves it until
// its reseed, and reads are held to what the cluster holds from then on, so none is sent fresh again for it; at or
// past asked, the cluster holds the push. What is noted only rises until the next push or reseed, so the floor falls
// once, to the first such head, and never below what a verified head showed. A read sent before the newest commit was
// noted, or before a reseed lowered it, says nothing of it and changes nothing, as on a ref this device never pushed.
// Nothing unverified reaches here (EvsRepo.noteOwnPushesShown), so a reply evs forged lowers no floor.
func (self *evsClientEpochs) noteFreshHead(repoId Id, refId Id, asked uint64, version uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := evsRefKey{repoId: repoId, refId: refId}
	committed := self.committed[key]
	if committed != asked || committed == 0 {
		return
	}
	self.shown[key] = max(self.shown[key], version)
}

// Drops a ref's listings cached at heads above headVersion, and lowers the version its pushes committed at to it:
// what a ref re-seeded at headVersion no longer holds (EvsClient.forgetRefHead). What fresh reads found of the history
// before the reseed (shown) goes with it.
func (self *evsClientEpochs) forgetAbove(repoId Id, refId Id, headVersion uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	order := []evsListingKey{}
	for _, key := range self.order {
		if key.repoId == repoId && key.refId == refId && headVersion < key.headVersion {
			delete(self.listings, key)
			continue
		}
		order = append(order, key)
	}
	self.order = order
	key := evsRefKey{repoId: repoId, refId: refId}
	if headVersion < self.committed[key] {
		self.committed[key] = headVersion
	}
	if own := self.ownChanges[key]; own != nil {
		own.floor = min(own.floor, headVersion)
		own.changes = slices.DeleteFunc(own.changes, func(change *evsOwnChange) bool { return headVersion < change.version })
	}
	delete(self.shown, key)
}

// The listing cached for a directory at headVersion, nil when none is.
func (self *evsClientEpochs) cachedListing(repoId Id, refId Id, headVersion uint64, directory string) *evsListedDirectory {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.listings[evsListingKey{repoId: repoId, refId: refId, headVersion: headVersion, directory: directory}]
}

// Caches a directory's listing at its head version, the oldest out past count. One that lacks the files' settings does
// not replace one of the same head that has them.
func (self *evsClientEpochs) cacheListing(repoId Id, refId Id, directory string, listing *evsListedDirectory, count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := evsListingKey{repoId: repoId, refId: refId, headVersion: listing.headVersion, directory: directory}
	if held, ok := self.listings[key]; !ok {
		self.order = append(self.order, key)
	} else if held.headChain == listing.headChain && held.versionings != nil && listing.versionings == nil {
		return
	}
	self.listings[key] = listing
	for count < len(self.order) {
		delete(self.listings, self.order[0])
		self.order = self.order[1:]
	}
}

// The lowest epoch any cached listing's row for path shows, 0 for none: E2 does not lapse with the head version.
func (self *evsClientEpochs) cachedRowFloor(repoId Id, refId Id, path string) uint64 {
	if path == "" {
		return 0
	}
	parent, name := evsSplitParent(path)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	floor := uint64(0)
	for key, listing := range self.listings {
		if key.repoId != repoId || key.refId != refId || key.directory != parent || listing.rows == nil {
			continue
		}
		if row := listing.rows[string(name)]; row != nil {
			floor = evsLowerFloor(floor, row.epoch)
		}
	}
	return floor
}

// Notes that this device holds a REMOVE generation of a repo, from now the first time it does.
func (self *evsClientEpochs) noteHeldRemoval(repoId Id, generation uint64, now time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := evsHeldRemovalKey{repoId: repoId, generation: generation}
	if _, found := self.heldRemovals[key]; !found {
		self.heldRemovals[key] = now
	}
}

// When this device first held a REMOVE generation of a repo, zero when it never noted one.
func (self *evsClientEpochs) heldRemovalSince(repoId Id, generation uint64) time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.heldRemovals[evsHeldRemovalKey{repoId: repoId, generation: generation}]
}

// The listing of directory at the ref's head: cached for the head version this client verified last, else read and
// opened, then cached. nil rows when the directory does not stand.
func (self *EvsRepo) listingAt(ctx context.Context, refId Id, directory string) (*evsListedDirectory, error) {
	if state := self.client.refEpochState(self.repoId, refId); state != nil {
		if listing := self.client.epochs.cachedListing(self.repoId, refId, state.version, directory); listing != nil {
			return listing, nil
		}
	}
	result, err := self.readPaths(ctx, refId, []*evsReadPath{{path: directory}}, false)
	if err != nil {
		return nil, err
	}
	defer result.objects.close()
	return self.listingRead(ctx, refId, result, 0)
}

// The listing of the directory that result reads at index, opened and cached: listingAt's, once it is read.
func (self *EvsRepo) listingRead(ctx context.Context, refId Id, result *evsReadResult, index int) (*evsListedDirectory, error) {
	listing := &evsListedDirectory{headVersion: result.head.Version, headChain: result.head.Chain}
	verified := result.replies[index]
	switch {
	case verified.Base != nil:
		return nil, ErrEvsOverlayBase
	case verified.Removal != nil || verified.Absent || verified.Entry == nil:
	case verified.Entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY):
	default:
		opened, err := self.openListing(ctx, result, index)
		if err != nil {
			return nil, err
		}
		listing = newEvsListedDirectory(result.head, opened)
	}
	self.client.epochs.cacheListing(self.repoId, refId, result.paths[index].path, listing, self.client.settings.ListingCacheCount)
	return listing, nil
}

// Has the cache hold the listings of directories, ReadMaxPathCount of them at most, at the ref's head: those it lacks
// are read together, for a caller that asks listingAt for each of them next.
func (self *EvsRepo) listingsAhead(ctx context.Context, refId Id, directories []string) error {
	state := self.client.refEpochState(self.repoId, refId)
	paths := []*evsReadPath{}
	for _, directory := range directories {
		if state == nil || self.client.epochs.cachedListing(self.repoId, refId, state.version, directory) == nil {
			paths = append(paths, &evsReadPath{path: directory})
		}
	}
	if len(paths) < 2 || self.client.settings.ListingCacheCount < len(directories) {
		// listingAt's own read does as well, and a cache this small would not hold them
		return nil
	}
	result, err := self.readPaths(ctx, refId, paths, false)
	if err != nil {
		return err
	}
	defer result.objects.close()
	for index := range paths {
		if _, err := self.listingRead(ctx, refId, result, index); err != nil {
			return err
		}
	}
	return nil
}

// A path's row and the head version of its parent's verified listing. A nil row proves absence at that version.
func (self *EvsRepo) lookup(ctx context.Context, refId Id, path string) (*evsListedRow, uint64, error) {
	parent, name := evsSplitParent(path)
	listing, err := self.listingAt(ctx, refId, parent)
	if err != nil {
		return nil, 0, err
	}
	return listing.rows[string(name)], listing.headVersion, nil
}

// One opened row of a listing: the child's raw name, kind, the epoch it opened under, the source epoch a carried
// row keeps, else 0, and the ref version of the delta that gave it, or the version the folded table stands through.
type evsOpenedRow struct {
	name    []byte
	kind    protocol.EvsEntryKind
	epoch   uint64
	carried uint64
	addedAt uint64
}

// The rows of the directory result reads at index, opened and checked, by token: the folded table, whose untagged rows
// open under entry_epoch (0: the head's current one) and carried rows under their own epoch, then each delta after it
// in version order, a walked delta's rows under its statement's epoch and one below the walk under the current epoch
// (DESIGN-DETAILS 9.3's W1), each delta adding or replacing rows and removing the tokens it lists. Every row opens
// under its own epoch's path key, its own generation's manifest key and their AAD, and is checked against its token,
// recomputed from the directory's token in that epoch, since evs folds the table itself and only the token ties a row to
// a path. A row above the generation of its push, or of the head for the fold, is refused. Any failure refuses the whole
// listing, one that no missing key explains alarmed as tamper. This is the table as evs holds it, which a lookup and a floor read (9.2.3's E2).
func (self *EvsRepo) openListing(ctx context.Context, result *evsReadResult, index int) (map[EvsToken]*evsOpenedRow, error) {
	rows, _, err := self.openListingRuled(ctx, result, index, nil)
	return rows, err
}

// openListing, and with a prefix reader the table as this device follows it (DESIGN-DETAILS 16.2.5's List row): the
// folded table is evs's word, as it always is for a head reader, and each walked delta after it is judged, an ignored
// one applied to evs's table alone. The second table is nil with no reader.
func (self *EvsRepo) openListingRuled(ctx context.Context, result *evsReadResult, index int, ruled evsPrefixReader) (map[EvsToken]*evsOpenedRow, map[EvsToken]*evsOpenedRow, error) {
	verified := result.replies[index]
	names := result.paths[index].names
	epochKeys := func(epoch uint64, generation uint64) (*EvsManifestKey, *EvsPathKey, EvsToken, error) {
		manifest, err := result.keys.manifest(ctx, generation)
		if err != nil {
			return nil, nil, EvsToken{}, err
		}
		pathKey, err := result.keys.path(ctx, epoch)
		if err != nil {
			return nil, nil, EvsToken{}, err
		}
		tokenPath, err := EvsPathTokens(pathKey, names)
		if err != nil {
			return nil, nil, EvsToken{}, err
		}
		return manifest, pathKey, tokenPath.Last(), nil
	}
	children := map[EvsToken]*evsOpenedRow{}
	var followed map[EvsToken]*evsOpenedRow
	if ruled != nil {
		followed = map[EvsToken]*evsOpenedRow{}
	}
	// delta is the walked delta the table is, nil for the folded table and a delta below the walk, which nobody
	// can judge
	apply := func(table *protocol.EvsNameTable, tableEpoch uint64, delta *EvsVerifiedPath, addedAt uint64) error {
		if table == nil {
			return nil
		}
		most := result.head.Head.GetGeneration()
		if delta != nil && delta.Statement != nil {
			most = delta.Statement.Push.GetGeneration()
		}
		opened, err := EvsOpenNameTable(table, tableEpoch, most, epochKeys)
		if err != nil {
			if evsNameTampered(err) {
				self.client.alarm(self.repoId, result.refId, SidecarEvsAlarmTamper, result.paths[index].path, nil)
			}
			return err
		}
		ignored := false
		if ruled != nil && delta != nil && delta.Statement != nil {
			// the row a token of this delta names in the table followed so far, found by its name, since a row
			// keeps the token of the epoch it was written in
			var kinds map[string]protocol.EvsEntryKind
			held := func(token EvsToken) (protocol.EvsEntryKind, bool) {
				if kinds == nil {
					kinds = map[string]protocol.EvsEntryKind{}
					for _, row := range followed {
						kinds[string(row.name)] = row.kind
					}
				}
				for _, name := range opened {
					if name.Token == token {
						kind, ok := kinds[string(name.Name)]
						return kind, ok
					}
				}
				return 0, false
			}
			if ignored, err = ruled.deltaIgnored(ctx, self, result, index, delta, held); err != nil {
				return err
			}
		}
		applyTo := func(rows map[EvsToken]*evsOpenedRow) {
			for _, removed := range table.GetRemovedTokens() {
				delete(rows, EvsToken(removed))
			}
			for _, name := range opened {
				epoch := tableEpoch
				if name.Epoch != 0 {
					epoch = name.Epoch
				}
				rows[name.Token] = &evsOpenedRow{name: name.Name, kind: name.Kind, epoch: epoch, carried: name.Epoch, addedAt: addedAt}
			}
		}
		applyTo(children)
		if followed != nil && !ignored {
			applyTo(followed)
		}
		return nil
	}
	headEpoch := evsCurrentEpoch(result.head.Head.GetPathEpoch())
	if verified.Names != nil {
		tableEpoch := headEpoch
		if verified.EntryEpoch != 0 {
			tableEpoch = verified.EntryEpoch
		}
		if err := apply(verified.Names, tableEpoch, nil, verified.NamesThrough); err != nil {
			return nil, nil, err
		}
	} else if err := apply(verified.Entry.GetNames(), max(1, verified.Statement.Push.GetPathEpoch()), verified, verified.CommitVersion); err != nil {
		return nil, nil, err
	}
	for _, delta := range verified.Deltas {
		deltaEpoch := headEpoch
		if delta.Statement != nil {
			deltaEpoch = max(1, delta.Statement.Push.GetPathEpoch())
		}
		if err := apply(delta.Entry.GetNames(), deltaEpoch, delta, delta.CommitVersion); err != nil {
			return nil, nil, err
		}
	}
	return children, followed, nil
}

// A read that took more rounds than ReadEpochRoundCount: evs moving the epoch state or the walk's needs each round.
var errEvsReadRounds = errors.New("evs: a read past its rounds")

// Whether err ended a read that the ref's other writers overtook each time it was made again. evs answered and nothing
// it answered was refused, so a caller that can't go on without the read makes it once more.
func evsReadOvertaken(err error) bool {
	return errors.Is(err, ErrEvsReadStale) || errors.Is(err, errEvsReadRounds)
}

// Makes read, one its caller ends without, again where the ref's other writers overtook it (evsReadOvertaken):
// attemptCount times in all, since a store that fell behind the device's own pin overtakes every one. Any other failure
// stands, and the last try's.
func evsReadAgain[T any](ctx context.Context, attemptCount int, read func() (T, error)) (T, error) {
	for attempt := 1; ; attempt += 1 {
		result, err := read()
		if !evsReadOvertaken(err) || ctx.Err() != nil || attemptCount <= attempt {
			return result, err
		}
	}
}

// Reads paths of a ref by DESIGN-DETAILS 9.2.4's loop (see the file header's read row): each path's request named by
// the rules, a path with no floor looked up first where they need it, the head verified, the round started again on a
// head of another epoch state once it is pinned, each path verified in its statements' own epochs and asked once more
// for an epoch the walk needs, a miss settled by its sources or its parent's table, then the read records' rule, the
// pin, and the records raised with their floors. A path's own failure fails the read: the caller asked for it.
//
// A verified EvsReseed that lowers the ref's pin while the call runs, taken by a round of its own, a lookup's or
// another read's, drops or lowers the ref's records (QD-816): the call loads them again, drops what it gathered of
// the history the incident lost, and starts its round again on the re-seeded head.
//
// Other reads of the client may run beside it: each round is judged against the pin and records this call held when
// it asked, and a head another read raised the pin past while this one was in flight stands as read where the pin
// store places it on the pinned history; where it cannot, the whole call is read again, fresh, from the records as
// they then stand, at most ReadStaleRetryCount times before it answers ErrEvsReadStale (evs_pin_store.go's header). So
// is one whose epoch state moved at each of its rounds, which answers errEvsReadRounds past them.
func (self *EvsRepo) readPaths(ctx context.Context, refId Id, paths []*evsReadPath, fresh bool) (*evsReadResult, error) {
	return self.readPathsWithin(ctx, refId, paths, fresh, nil)
}

// readPaths, the result's blobs in budget, a write's one (owner decision 815), nil for one of the read's own.
func (self *EvsRepo) readPathsWithin(ctx context.Context, refId Id, paths []*evsReadPath, fresh bool, budget *BlobBudget) (*evsReadResult, error) {
	done := self.client.pins.beginRead(self.repoId, refId)
	defer done()
	for staleCount := 0; ; staleCount += 1 {
		result, err := self.readPathsOnce(ctx, refId, paths, fresh, budget)
		if !evsReadOvertaken(err) || self.client.settings.ReadStaleRetryCount <= staleCount {
			return result, err
		}
		fresh = true
	}
}

// readPaths' one pass, from the records as they stand when it starts, its rounds' blobs in budget.
func (self *EvsRepo) readPathsOnce(ctx context.Context, refId Id, paths []*evsReadPath, fresh bool, budget *BlobBudget) (*evsReadResult, error) {
	keys := newEvsReadKeys(self)
	for _, path := range paths {
		if path.token != nil {
			continue
		}
		names, err := evsReadPathNames(path.path)
		if err != nil {
			return nil, err
		}
		path.names = names
	}
	reseedCount := self.client.pins.reseedCount(self.repoId, refId)
	// each path's record, and the floor it, the cached listings and the walk's earlier reads give, as the store holds
	// them now
	loadRecords := func() error {
		for _, path := range paths {
			if path.token != nil {
				continue
			}
			path.record, path.floor, path.more, path.moreAsked = nil, path.walkFloor, nil, false
			record, ok, err := self.client.pins.ReadRecord(self.repoId, refId, path.path)
			if err != nil {
				return err
			}
			if ok {
				path.record = record
				path.floor = evsLowerFloor(path.floor, record.Floor)
			}
			path.floor = evsLowerFloor(path.floor, self.client.epochs.cachedRowFloor(self.repoId, refId, path.path))
		}
		return nil
	}
	if err := loadRecords(); err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		// the head alone, verified and pinned as any round's
		round, err := self.readRound(ctx, refId, keys, nil, fresh, budget)
		if err != nil {
			return nil, err
		}
		return self.finishRead(ctx, refId, keys, round, nil)
	}
	// The caller's fresh goes with every request this call sends. evs's cache takes a head only as its version rises, so for
	// minutes it may answer with the newest version as it stood before its last names moved to their new tokens, and a
	// round asked of the cache would take back the state that the fresh one before it read.
	for roundCount := 0; ; roundCount += 1 {
		if self.client.settings.ReadEpochRoundCount <= roundCount {
			return nil, errEvsReadRounds
		}
		if count := self.client.pins.reseedCount(self.repoId, refId); count != reseedCount {
			reseedCount = count
			if err := loadRecords(); err != nil {
				return nil, err
			}
		}
		state := self.client.refEpochState(self.repoId, refId)
		if state == nil {
			if _, err := self.readHeadSummary(ctx, refId, fresh); err != nil {
				return nil, err
			}
			continue
		}
		asked, needFresh, err := self.choose(ctx, refId, keys, state, paths)
		if err != nil {
			return nil, err
		}
		if needFresh {
			if _, err := self.readHeadSummary(ctx, refId, fresh); err != nil {
				return nil, err
			}
			continue
		}
		if moved := self.client.refEpochState(self.repoId, refId); moved != state && !evsSamePathEpoch(moved.epoch, state.epoch) {
			// a lookup's read pinned a head of another epoch state: choose again on it
			continue
		}
		round, err := self.readRound(ctx, refId, keys, asked, fresh, budget)
		if err != nil {
			return nil, err
		}
		if self.client.pins.reseedCount(self.repoId, refId) != reseedCount {
			// the pin fell to a re-seeded head while the round ran: again from the records as the reseed left them
			round.objects.close()
			continue
		}
		if evsSamePathEpoch(round.head.Head.GetPathEpoch(), state.epoch) {
			again, err := self.verifyRound(ctx, refId, state, round, asked)
			if err != nil {
				round.objects.close()
				return nil, err
			}
			if again {
				round.objects.close()
				continue
			}
			// A missing row proves absence only at its listing's head. This also covers a ref that had no head
			// when the paths were chosen and whose first push has since committed.
			lookupMoved := slices.ContainsFunc(paths, func(path *evsReadPath) bool {
				usedListing := path.settled != nil || path.verified.Absent && path.lookupVersion != 0
				return usedListing && path.lookupVersion != round.head.Version
			})
			if !lookupMoved {
				return self.finishRead(ctx, refId, keys, round, paths)
			}
		}
		// Choose again on the newer head. A lookup during verification may already have pinned it.
		round.objects.close()
		if held := self.client.refEpochState(self.repoId, refId); held != nil && round.head.Version < held.version {
			continue
		}
		if err := self.client.verifier.Pin(round.head); err != nil {
			return nil, err
		}
		self.client.noteVerifiedReadHead(round.head, keys)
	}
}

// Chooses each path's epochs for one round on state, looking up a path with no floor where the rules need it: the
// paths to ask, or needFresh when a new name waits on a state verified within EpochFreshFor. A path a lookup finds no
// row for is settled absent with no token of it sent.
func (self *EvsRepo) choose(ctx context.Context, refId Id, keys *evsReadKeys, state *evsRefEpoch, paths []*evsReadPath) ([]*evsReadPath, bool, error) {
	current := evsCurrentEpoch(state.epoch)
	if state.version == 0 && self.client.epochs.committedVersion(self.repoId, refId) == 0 {
		// a ref with no head holds no entry: every path is absent, and no token of it is sent, so a request on a ref
		// with no head sets no floor (DESIGN-DETAILS 9.2.3; E3 does not count it)
		for _, path := range paths {
			path.epochs, path.verified, path.lookupVersion = nil, nil, 0
			path.settled = &EvsVerifiedPath{Absent: true}
			// its token path in the epoch an absent head reads as, made here and sent nowhere, which a first push's
			// plan moves to the epoch its ref starts in (evs_plan.go)
			path.current = path.token
			if path.token == nil {
				tokenPath, err := keys.tokenPathIn(ctx, path.names, current)
				if err != nil {
					return nil, false, err
				}
				path.current = tokenPath
			}
		}
		return nil, false, nil
	}
	fresh := self.client.epochFresh(state)
	asked := []*evsReadPath{}
	for _, path := range paths {
		// each round chooses afresh on its state, a lookup hitting the listing cache while the head stands
		path.epochs, path.settled, path.verified, path.lookupVersion = nil, nil, nil, 0
		if path.token != nil {
			// an id in epoch 1, which deposit and erasure refs never leave
			if current != 1 {
				return nil, false, fmt.Errorf("%w: an exempt ref in path epoch %d", ErrEvsReplyInvalid, current)
			}
			path.epochs, path.current, path.named = []uint64{1}, path.token, map[uint64]bool{1: true}
			path.epochPaths = []*protocol.EvsSourcePath{{Epoch: 1, TokenPath: path.token.Components()}}
			asked = append(asked, path)
			continue
		}
		if path.path == "" {
			path.epochs = []uint64{current}
		} else {
			pinEpoch := uint64(0)
			if path.record != nil {
				pinEpoch = path.record.PinEpoch
			}
			epochs, lookup, needFresh := evsEpochTokens(state.epoch, path.floor, pinEpoch, path.more, fresh)
			if evsTokenizeEverySourceHook {
				// the twin: every listed source for every path, floor or none, as tokenize did (9.1 A)
				epochs, lookup, needFresh = append([]uint64{current}, evsSourceEpochs(state.epoch)...), false, false
			}
			if needFresh {
				return nil, true, nil
			}
			if lookup {
				row, version, err := self.lookup(ctx, refId, path.path)
				if err != nil {
					return nil, false, err
				}
				path.lookupVersion = version
				if row == nil {
					path.settled = &EvsVerifiedPath{Absent: true}
					continue
				}
				path.floor = evsLowerFloor(path.floor, row.epoch)
				epochs, _, _ = evsEpochTokens(state.epoch, path.floor, pinEpoch, path.more, true)
			}
			path.epochs = epochs
		}
		if min(self.client.settings.ReadEpochCount, self.client.settings.ReadPathMaxEpochCount) < len(path.epochs) {
			return nil, false, fmt.Errorf("%w: a path named in %d epochs", ErrEvsReplyInvalid, len(path.epochs))
		}
		path.epochPaths = nil
		path.named = map[uint64]bool{}
		for _, epoch := range path.epochs {
			tokenPath, err := keys.tokenPathIn(ctx, path.names, epoch)
			if err != nil {
				return nil, false, err
			}
			if epoch == current {
				path.current = tokenPath
			}
			path.epochPaths = append(path.epochPaths, &protocol.EvsSourcePath{Epoch: epoch, TokenPath: tokenPath.Components()})
			path.named[epoch] = true
		}
		asked = append(asked, path)
	}
	return asked, false, nil
}

// Verifies one round's asked paths on its head, whose epoch state is state's: E3 for each epoch asked, each path's
// reply in its statements' own epochs, E1 from what verifies; again when a path needs another round: an epoch the
// walk needs a proof in, a statement alone whose epoch the path may be named in, or a miss whose sources were not
// all asked, which the parent's table settles.
func (self *EvsRepo) verifyRound(ctx context.Context, refId Id, state *evsRefEpoch, round *evsReadRound, asked []*evsReadPath) (bool, error) {
	if len(round.reply.paths) != len(asked) {
		return false, fmt.Errorf("%w: %d path replies for %d paths", ErrEvsReplyInvalid, len(round.reply.paths), len(asked))
	}
	sources := evsSourceEpochs(state.epoch)
	again := false
	reserved := EvsReservedRefNone
	if reader := self.client.format2Reader(); reader != nil && 0 < len(asked) {
		// which of ur/index and ur/lfs the ref is, if either: format 2's ignored rows turn on it
		var err error
		if reserved, err = reader.reservedRef(ctx, self, refId); err != nil {
			return false, err
		}
	}
	for i, path := range asked {
		// evs answered a request naming the path in each of these epochs (E3)
		for _, epoch := range path.epochs {
			path.floor = evsLowerFloor(path.floor, epoch)
		}
		since := round.refPinVersion
		if path.record != nil {
			since = path.record.PinVersion
		}
		tokenPathIn := func(epoch uint64) (EvsTokenPath, error) { return round.keys.tokenPathIn(ctx, path.names, epoch) }
		if path.token != nil {
			tokenPathIn = func(epoch uint64) (EvsTokenPath, error) {
				if epoch != 1 {
					return nil, fmt.Errorf("%w: an exempt ref's statement of path epoch %d", ErrEvsEntryRefused, epoch)
				}
				return path.token, nil
			}
		}
		epochs := &EvsPathEpochs{
			TokenPathIn: tokenPathIn,
			Named:       path.named,
			History:     path.version != 0,
			Version:     path.version,
			Since:       since,
			Reserved:    reserved,
		}
		if path.token == nil {
			epochs.Names = path.names
			if epochs.Names == nil {
				// the root, which a read names by no name
				epochs.Names = [][]byte{}
			}
		}
		verified, more, err := self.client.verifier.VerifyPath(ctx, round.head, epochs, round.reply.paths[i])
		if errors.Is(err, errEvsDropBodyMissing) && path.dropReads < self.client.settings.DropBodyReadCount {
			// a drop's body the reply left out past its byte bound: the path read again, that body first
			path.dropReads += 1
			again = true
			continue
		}
		if err != nil {
			return false, err
		}
		path.floor = evsLowerFloor(path.floor, verified.Floor)
		if alone := verified.StatementAlone; alone != nil {
			epoch := max(1, alone.Push.GetPathEpoch())
			named, err := self.statementNames(ctx, round.keys, alone, path)
			if err != nil {
				return false, err
			}
			if path.named[epoch] || !named {
				return false, fmt.Errorf("%w: a statement alone that names nothing of the path", ErrEvsEntryRefused)
			}
			path.floor = evsLowerFloor(path.floor, epoch)
			path.more = append(path.more, epoch)
			again = true
			continue
		}
		if 0 < len(more) {
			if path.moreAsked {
				return false, fmt.Errorf("%w: a later statement's change list with no proof the path is absent", ErrEvsEntryRefused)
			}
			path.moreAsked = true
			path.more = append(path.more, more...)
			again = true
			continue
		}
		if verified.Absent && path.version == 0 && path.path != "" && path.token == nil {
			allAsked := true
			for _, source := range sources {
				allAsked = allAsked && path.named[source]
			}
			if allAsked {
				path.lookupVersion = 0
			} else if path.lookupVersion != round.head.Version {
				row, version, err := self.lookup(ctx, refId, path.path)
				if err != nil {
					return false, err
				}
				path.lookupVersion = version
				if row != nil && row.epoch < path.floor {
					path.floor = row.epoch
					again = true
					continue
				}
			}
		}
		path.verified = verified
	}
	return again, nil
}

// Whether a statement evs sent alone names the path: its inline list holds the path's own token path in the
// statement's epoch (E1), or its push is the one the newer version names as its predecessor (E4).
func (self *EvsRepo) statementNames(ctx context.Context, keys *evsReadKeys, statement *EvsStatement, path *evsReadPath) (bool, error) {
	if 0 < len(path.prevPushId) && string(statement.Push.GetPushId()) == string(path.prevPushId) {
		return true, nil
	}
	tokenPath, err := keys.tokenPathIn(ctx, path.names, max(1, statement.Push.GetPathEpoch()))
	if err != nil {
		return false, err
	}
	for _, change := range statement.Changes {
		if change.TokenPath.Equal(tokenPath) {
			return true, nil
		}
	}
	return false, nil
}

// Whether the version a read verified of a path lies below the one its read record holds. A file's versions only rise
// (§11.7's 5g), and so does the ref version a directory's newest delta committed at, while a directory's own versions
// do not: its deltas merge without a path-level CAS, each at the version its writer read plus one (§11.7's directory
// row), so a writer that read an older table commits a lower version after a higher one, as a client's own creations
// running at once do. A directory is held to where its newest delta committed; a record stored before the commit
// version was kept, to its version, as before.
func evsBelowReadRecord(verified *EvsVerifiedPath, record *EvsReadRecord) bool {
	if verified.Entry.GetKind() == uint32(protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY) && record.CommitVersion != 0 {
		return verified.CommitVersion < record.CommitVersion
	}
	return verified.Entry.GetVersion() < record.EntryVersion
}

// Ends a read: the records' rule over each path, the pin, each record a gap head passed of a path served absent or
// its removal dropped, and each record raised with the ref version its entry committed at, its floor and the epoch it
// is pinned in. A path a lookup settled absent was never asked, so its record, which a lookup never consults, keeps.
// A head another read raised the pin past stands with nothing raised, its records merged under the newer ones
// (EvsPinStore.RaiseReadRecords), or the read answers ErrEvsReadStale for readPaths to read again.
//
// The records' rule, for a path read at its newest (an older version asked for by number is history, not a rollback):
// a path this device read a version of is never served a version below it, gap or not (evsBelowReadRecord), and never
// absent, removed at most, which a path served absent is where the walk from the record's pin ends on its removal
// (QD-979). Each path is held to the record this call loaded when it asked, never to one another read raised since,
// whose newer version this call's older head may well not hold. On a gap head whose re-pin passed the record's pin,
// the walk holds nothing from before the re-pin, which is evs's word: such a path served absent is taken as evs serves
// it, with no alarm, and its record dropped, so it reads as a never-read path does (QD-1041; Q-EVS-6). The record of a
// path served its removal, its own or a prefix's, is dropped there too: kept at its old pin, it would send every later
// read of the path through the same gap (QD-1055). A record pinned at or past where the gap's walk starts has its
// whole walk, and keeps the rule. A version format 2 ignores is no absence evs served, and keeps it too.
func (self *EvsRepo) finishRead(ctx context.Context, refId Id, keys *evsReadKeys, round *evsReadRound, paths []*evsReadPath) (*evsReadResult, error) {
	head := round.head
	current := evsCurrentEpoch(head.Head.GetPathEpoch())
	verifiedPaths := []*EvsVerifiedPath{}
	dropped := []*EvsReadRecord{}
	for _, path := range paths {
		verified := path.verified
		if verified == nil {
			verified = path.settled
			tokenPath, err := keys.tokenPathIn(ctx, path.names, current)
			if err != nil {
				round.objects.close()
				return nil, err
			}
			verified.TokenPath = tokenPath
			path.current = tokenPath
		} else if path.version == 0 && path.record != nil {
			refuse := func(reason string) (*evsReadResult, error) {
				round.objects.close()
				self.client.alarm(self.repoId, refId, SidecarEvsAlarmTamper, path.path, nil)
				return nil, fmt.Errorf("%w: %s", ErrEvsEntryRefused, reason)
			}
			absent := verified.Absent && !verified.Ignored
			// the gap's walk starts after FromVersion, so a record pinned below it lost the statements between
			gapPassed := head.Gap && path.record.PinVersion < head.FromVersion
			switch {
			case verified.Entry != nil && evsBelowReadRecord(verified, path.record):
				return refuse("a version below the one this device read")
			case (absent || verified.Removal != nil) && gapPassed:
				dropped = append(dropped, path.record)
			case verified.Absent && verified.WalkedRemoval == nil:
				return refuse("absent where this device read a version, with no removal of it walked")
			}
		}
		verifiedPaths = append(verifiedPaths, verified)
	}
	if err := self.client.verifier.Pin(head); err != nil {
		round.objects.close()
		return nil, err
	}
	if evsObserveReadDrop != nil {
		for i, path := range paths {
			verified := verifiedPaths[i]
			if path.token == nil && verified.Drop != nil {
				if err := evsObserveReadDrop(self, round.reply.endpoint, head, path.path, verified); err != nil {
					round.objects.close()
					return nil, err
				}
			}
		}
	}
	self.client.noteVerifiedReadHead(head, keys)
	if err := self.client.pins.DropReadRecords(self.repoId, dropped); err != nil {
		round.objects.close()
		return nil, err
	}
	records := []*EvsReadRecord{}
	for i, path := range paths {
		if path.version != 0 || verifiedPaths[i].Entry == nil || path.token != nil {
			continue
		}
		chain := head.Chain
		records = append(records, &EvsReadRecord{
			RefId:         refId,
			Path:          path.path,
			EntryVersion:  verifiedPaths[i].Entry.GetVersion(),
			CommitVersion: verifiedPaths[i].CommitVersion,
			PinVersion:    head.Version,
			PinChain:      &chain,
			UsedAt:        self.client.clock.Now(),
			Floor:         path.floor,
			PinEpoch:      current,
		})
	}
	if err := self.client.pins.RaiseReadRecords(self.repoId, records); err != nil {
		round.objects.close()
		return nil, err
	}
	return &evsReadResult{
		refId: refId, head: head, keys: keys, paths: paths, replies: verifiedPaths, objects: round.objects, takesWritesMs: round.reply.takesWritesMs,
	}, nil
}
