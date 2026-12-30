//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// The join pass owns this state until the selected store's follower stands.
type storageJoinTransition struct {
	candidate *StorageJoinCandidate
	follower  *SidecarConfigFollower
	start     func() error
	source    StorageStoreRef
	// The island's merge, whose repos are named once its clients are retired, or the island alone where nothing merges it
	// (storage_join_keep.go); nil where none is due or it is recorded.
	merge    *StorageMigrationProposal
	selected bool
	started  bool
	resuming *StorageStoreRef
}

// Keeps the verified anchor and pauses sealing before replacing the current store clients.
// merge is the island's own that waits for that (proposeIslandMerge), nil for none.
func (self *Sidecar) startStorageJoinTransition(ctx context.Context, candidate *StorageJoinCandidate, follower *SidecarConfigFollower, merge *StorageMigrationProposal) bool {
	replica := self.registeredMemberReplica()
	if (replica == nil || replica.follower != follower) && (follower.args == nil || follower.args.PrepareStoreJoin == nil) {
		self.log.Warningf("[storage]the host cannot rebuild its clients for the joined store")
		return false
	}
	tracker := self.storeTracker()
	tracker.stateLock.Lock()
	moving, source := tracker.moving, tracker.inUse.clone()
	tracker.stateLock.Unlock()
	if moving {
		return false
	}
	join := self.storageJoin()
	join.stateLock.Lock()
	if join.declined[[sha256.Size]byte(candidate.GenesisSha256)] {
		join.stateLock.Unlock()
		return false
	}
	join.beginSwitchingWithLock(self)
	join.stateLock.Unlock()
	join.switchingChanged()
	if err := self.keepStorageJoinAnchor(candidate); err != nil {
		join.endSwitching()
		self.log.Warningf("[storage]the join anchor was not kept: %s", err)
		return false
	}
	// No listing keys are needed once the verified anchor is kept, even
	// if preparing or starting its follower stalls before the next pass.
	join.listIdentities.close()
	self.pauseStoreJoinSealing()
	join.transition = &storageJoinTransition{candidate: candidate.clone(), follower: follower, source: source, merge: merge}
	return self.advanceStorageJoin(ctx)
}

// Resumes client replacement and records completion once the follower confirms the selected holder.
func (self *Sidecar) advanceStorageJoin(ctx context.Context) bool {
	join := self.storageJoin()
	transition := join.transition
	if !self.storageJoinIdentityMatches(transition.candidate) {
		self.finishStorageJoinTransition(true)
		return false
	}
	if transition.start == nil {
		start, err := self.prepareStorageJoinFollower(ctx, transition.follower)
		if err != nil {
			self.log.Warningf("[storage]the joined store's clients could not be prepared: %v", err)
			return false
		}
		transition.start = start
	}
	candidate := transition.candidate
	if !transition.selected {
		if transition.merge != nil {
			// the retired clients' writes are over and none can follow, so what the island holds now is all it will
			err := self.proposeClosedIslandMerge(ctx, transition.merge)
			if errors.Is(err, errStorageJoinKeepsOwn) {
				// something was saved while the device joined: its clients go back to the store that holds it
				self.log.Infof("[storage]this device keeps its own store: %s", err)
				if ref, err := self.refreshCurrentStore(); err == nil {
					self.resumeStorageJoinSelection(ctx, transition, ref)
				}
				return false
			}
			if err != nil {
				self.log.Warningf("[storage]the island's move into the joined store was not recorded: %s", err)
				return false
			}
			transition.merge = nil
		}
		if !self.moveToVerifiedStorageJoin(candidate) {
			// A competing migration keeps control of its source. Rebuild on the selection it kept.
			if ref, err := self.refreshCurrentStore(); err == nil {
				self.resumeStorageJoinSelection(ctx, transition, ref)
			}
			return false
		}
		transition.selected = true
		self.storageTakenOverSelected(candidate)
	}
	if !transition.started {
		self.pauseStoreJoinSealing()
		if err := transition.start(); err != nil {
			self.log.Warningf("[storage]the joined store's clients could not start: %s", err)
			return false
		}
		transition.started = true
	}
	follower := self.ConfigFollower()
	if follower == nil {
		return false
	}
	client := follower.Client()
	if client == nil {
		return false
	}
	marked := func() bool {
		tracker := self.storeTracker()
		tracker.notifyLock.Lock()
		defer tracker.notifyLock.Unlock()
		anchor := &SidecarAnchor{GenesisSha256: candidate.GenesisSha256, Head: candidate.head}
		state, selection := client.State(), follower.storeJoinSelection()
		check := checkStorageJoinFollower
		if candidate.Hosted {
			check = checkHostedJoinFollower
		}
		ref, err := check(self, anchor, state, selection)
		if err != nil || storageMigrateHolder(ref) != storageMigrateHolder(candidate.storeRef()) {
			return false
		}
		kept, err := self.storageLogAnchor(ref)
		if err != nil || kept == nil || kept.Head.GetVersion() != anchor.Head.GetVersion() ||
			!bytes.Equal(kept.Head.GetChain(), anchor.Head.GetChain()) {
			return false
		}
		follower.seedJoinedStoreSelection(client, state, kept, ref, selection)
		self.markStorageJoinComplete(candidate)
		return true
	}()
	if !marked {
		return false
	}
	self.keepCompletedStorageJoin(candidate)
	self.finishStorageJoinTransition(false)
	if candidate.HolderId == candidate.joiningSidecarId {
		// a copy here took over: no other device finds the network's storage before a pass lists it. This one ends here, and
		// the next by itself is ListenersListInterval away
		join.signal(false)
	}
	return true
}

// Ends the store switch, updates sealing and wakes replica observers.
func (self *Sidecar) finishStorageJoinTransition(cancelled bool) {
	join := self.storageJoin()
	join.transition = nil
	self.finishStoreJoinSealing(cancelled)
	join.endSwitching()
	self.memberReplicaChanged()
}

// A change of stores is under way: nobody opens clients of their own until it is over. Under stateLock, and
// switchingChanged follows without it.
func (self *storageJoin) beginSwitchingWithLock(sidecar *Sidecar) {
	self.rebinding.Store(true)
	self.switchingSince = sidecar.clock.Now()
	self.stopSwitching = sidecar.clock.AfterFunc(sidecar.storageSwitchingWaitsAfter(), self.switchingChanged)
}

// The change of stores is over, or was given up.
func (self *storageJoin) endSwitching() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.rebinding.Store(false)
		if self.stopSwitching != nil {
			self.stopSwitching()
			self.stopSwitching = nil
		}
	}()
	self.switchingChanged()
}

// Tells the join's callers and raises the storage event, which carries the change of stores to every app. Called with
// no lock held but the pass's own.
func (self *storageJoin) switchingChanged() {
	self.changed()
	if sidecar := self.sidecar.Value(); sidecar != nil {
		sidecar.StorageChanged()
		// an enclave that has the storage opens for this device alone, perhaps
		sidecar.tellOnlyDevice()
	}
}

// How long a change of storage goes unanswered before its status says it waits, by the settings or the default.
func (self *Sidecar) storageSwitchingWaitsAfter() time.Duration {
	if device := self.storageSettings().Device; device != nil && 0 < device.SwitchingWaitsAfter {
		return device.SwitchingWaitsAfter
	}
	return DefaultSidecarStorageSettings().Device.SwitchingWaitsAfter
}

// See fillStorageSwitching.
func (self *Sidecar) fillStorageSwitchingOf(state *SidecarStorageState) {
	join := self.storageJoin()
	var since time.Time
	func() {
		join.stateLock.Lock()
		defer join.stateLock.Unlock()
		since, state.Switching = join.switchingSince, join.rebinding.Load()
		state.FinishingWrites = state.Switching && join.finishingWrites
	}()
	if other := self.storageOtherHolderKept(); other != nil {
		state.OtherHolderId, state.OtherHolderName, state.OtherHolderSinceMs = other.HolderId, other.Name, other.SinceMs
	}
	state.SwitchingWaits = state.Switching && state.HolderId != nil && !state.HolderThis && !state.HolderReachable &&
		self.storageSwitchingWaitsAfter() <= self.clock.Now().Sub(since)
	if !state.Switching {
		if apart := self.storageApart(); apart != "" {
			// it comes before what couldn't be brought (tellNotBrought)
			state.Apart, state.ApartRepos, state.ApartMoreCount = apart, "", 0
		}
	}
}

// The change of stores under way as a failure and the join's status tell it, nil for none (storageJoinSwitching).
func (self *Sidecar) storageSwitching() *StorageSwitchingError {
	if !self.storageJoin().rebinding.Load() {
		return nil
	}
	state := self.StorageStatus()
	switch {
	case !state.Switching:
		return nil
	case state.SwitchingWaits:
		return &StorageSwitchingError{Waits: true, HolderId: state.HolderId}
	}
	return &StorageSwitchingError{}
}

// Retires the old follower and obtains a function to start the replacement clients.
func (self *Sidecar) prepareStorageJoinFollower(ctx context.Context, follower *SidecarConfigFollower) (func() error, error) {
	if err := follower.retireForStoreJoin(ctx); err != nil {
		return nil, err
	}
	if self.authority() != nil {
		self.InstallAuthority(nil)
	}
	if replica := self.registeredMemberReplica(); replica != nil && replica.follower == follower {
		return self.retireMemberReplicaForJoin(replica), nil
	}
	if follower.args != nil && follower.args.PrepareStoreJoin != nil {
		start, err := follower.args.PrepareStoreJoin()
		if err != nil || start != nil {
			return start, err
		}
	}
	return nil, ErrStorageStoreUnreachable
}

// Tier changes update Current. InUse stays on the verified store until its own movement protocol completes.
func (self *Sidecar) reconcileStorageJoin(ctx context.Context, tier string) bool {
	transition := self.storageJoin().transition
	if !self.storageJoinIdentityMatches(transition.candidate) {
		self.finishStorageJoinTransition(true)
		return true
	}
	ref, err := self.refreshCurrentStore()
	if err != nil {
		return false
	}
	if transition.resuming == nil {
		if transition.selected {
			if storageMoveSameRef(ref, transition.candidate.storeRef()) {
				return self.advanceStorageJoin(ctx)
			}
		} else if ref.Equal(transition.source) {
			switch {
			case tier == "":
				return false
			case (tier != storageTierCommunity) == transition.candidate.Hosted:
				return self.advanceStorageJoin(ctx)
			}
		}
	}
	return self.resumeStorageJoinSelection(ctx, transition, ref)
}

// Rebuilds only for the store independently selected by the tracker. A tier change can cancel an
// unselected join, but cannot complete a move on the holder's behalf or install policy for an unverified store.
func (self *Sidecar) resumeStorageJoinSelection(ctx context.Context, transition *storageJoinTransition, ref StorageStoreRef) bool {
	record, err := self.storageStateRecord()
	if err != nil || record.StoreInUse == nil || len(ref.GenesisSha256) != sha256.Size || !ref.Equal(StorageStoreRef(*record.StoreInUse)) {
		return false
	}
	if transition.resuming == nil || !transition.resuming.Equal(ref) {
		if transition.started || transition.start == nil {
			follower := self.ConfigFollower()
			if follower == nil {
				follower = transition.follower
			}
			start, err := self.prepareStorageJoinFollower(ctx, follower)
			if err != nil {
				return false
			}
			transition.start = start
		}
		transition.started = false
		transition.resuming = &ref
	}
	if !transition.started {
		self.pauseStoreJoinSealing()
		if err := transition.start(); err != nil {
			return false
		}
		transition.started = true
	}
	follower := self.ConfigFollower()
	if follower == nil {
		return false
	}
	client := follower.Client()
	if client == nil {
		return false
	}
	tracker := self.storeTracker()
	tracker.notifyLock.Lock()
	active, selected := tracker.activeSelection(follower.storeJoinSelection(), false)
	state := client.State()
	tracker.notifyLock.Unlock()
	identity := self.currentIdentity()
	if !selected || !active.Equal(ref) || state == nil || !bytes.Equal(active.GenesisSha256, state.genesisChain[:]) ||
		identity == nil || !storageJoinAdmits(state, identity, self.clock.Now()) {
		return false
	}
	self.finishStorageJoinTransition(false)
	return true
}

// Checks the joined pin, holder designation and device admission against the active and saved selection.
func checkStorageJoinFollower(sidecar *Sidecar, anchor *SidecarAnchor, state *ConfigState, selection uint64) (StorageStoreRef, error) {
	return checkStorageFollower(sidecar, anchor, state, selection, func(inUse StorageStoreRef, identity *SidecarIdentity) bool {
		indexer, designated := state.StoreIndexer()
		switch {
		case inUse.HolderId == nil:
			return false
		case *inUse.HolderId == identity.SidecarId:
			// this device's own store, whatever its log designates
			return true
		case designated && inUse.Mode == StorageModeNetwork:
			// a holder keeps the store until its move's handoff, though the log names the device that takes it over by then
			_, standing := state.standingSidecar(*inUse.HolderId, max(state.timeMs, sidecar.clock.Now().UnixMilli()))
			return indexer.SidecarId == *inUse.HolderId || standing && !state.Suspended(*inUse.HolderId)
		}
		return false
	})
}

// Checks the joined pin and device admission against the active and saved selection, whose store held judges.
func checkStorageFollower(
	sidecar *Sidecar,
	anchor *SidecarAnchor,
	state *ConfigState,
	selection uint64,
	held func(inUse StorageStoreRef, identity *SidecarIdentity) bool,
) (StorageStoreRef, error) {
	if state == nil || !state.OnChain(anchor.Head) || !bytes.Equal(state.genesisChain[:], anchor.GenesisSha256) {
		return StorageStoreRef{}, fmt.Errorf("%w: the joined store does not reach the verified join pin", ErrSidecarAnchorMismatch)
	}
	inUse, active := sidecar.storeTracker().activeSelection(selection, false)
	identity := sidecar.currentIdentity()
	if !active || identity == nil || !held(inUse, identity) || !bytes.Equal(inUse.GenesisSha256, anchor.GenesisSha256) ||
		!storageJoinAdmits(state, identity, sidecar.clock.Now()) {
		return StorageStoreRef{}, fmt.Errorf("%w: the joined store's selection, designation or admission no longer holds", ErrSidecarAnchorMismatch)
	}
	record, err := sidecar.storageStateRecord()
	if err != nil {
		return StorageStoreRef{}, err
	}
	if record.StoreInUse == nil || !inUse.Equal(StorageStoreRef(*record.StoreInUse)) {
		return StorageStoreRef{}, ErrStorageStoreUnreachable
	}
	return inUse, nil
}

// Closes the old replica and returns a restart function that preserves its presence check and attachment.
func (self *Sidecar) retireMemberReplicaForJoin(replica *MemberReplica) func() error {
	replica.presenceLock.Lock()
	presence := replica.presence
	replica.presenceLock.Unlock()
	options := &memberReplicaStoreJoin{presence: presence, trustFirstUse: replica.trustFirstUse}
	replica.storeLock.Lock()
	writes := RetireStorageClientEndpoints(replica.storeEvs, replica.storeGkm)
	replica.storeEvs, replica.storeGkm = nil, nil
	replica.storeLock.Unlock()
	self.AwaitRetiredStorageWrites(writes)
	if self.detachMemberEvsForJoin(replica.evs) {
		options.attach = (*MemberReplica).attachEvs
	}
	replica.Close()
	return func() error {
		// a native app trusts the first genesis too, and is no browser's sign-in, which hosts no approval gate
		_, err := self.openMemberReplicaWith(replica.hostCtx, replica.browserSignIn, replica.pageConfigWrites, options)
		return err
	}
}

// Removes the member replica's evs component if this leg still holds it.
func (self *Sidecar) detachMemberEvsForJoin(client *EvsClient) bool {
	leg, ok := self.leg.(*sidecarConnectLeg)
	if !ok {
		return false
	}
	for _, component := range leg.componentList() {
		if evs, ok := component.(*EvsComponent); ok && evs.client == client {
			return self.removeComponent(evs)
		}
	}
	return false
}

// A transport for clients that outlive their store selection.
type retiredStorageEndpoint struct{}

// Closes the request body and reports the retired store as unreachable.
func (retiredStorageEndpoint) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Body != nil {
		request.Body.Close()
	}
	return nil, ErrStorageStoreUnreachable
}

// Prevents retained clients from contacting the store after the host retires it. What evs was sent before may still
// write: the answer names it, and is nil where none is under way (AwaitRetiredStorageWrites).
func RetireStorageClientEndpoints(evs *EvsClient, gkm *GkmApi) *RetiredStorageWrites {
	endpoint := StorageEndpoint{Url: StorageServiceUrl, Transport: retiredStorageEndpoint{}, PeerAuthenticated: true}
	if gkm != nil {
		_ = gkm.SetStoreEndpoint(endpoint)
	}
	if evs == nil {
		return nil
	}
	_ = evs.SetStoreEndpoint(endpoint)
	return evs.http.writesUnderWay()
}

// Waits until the writes a retired client had under way are over (RetireStorageClientEndpoints), with the join's status
// saying so (StorageJoinStatus.FinishingWrites). Each is one request, a part of a large file and not the file, and ends
// within EvsSettings.RequestTimeout. The log says how long it was, since a person waits for it. Called with no lock held.
func (self *Sidecar) AwaitRetiredStorageWrites(writes *RetiredStorageWrites) {
	if writes == nil {
		return
	}
	join := self.storageJoin()
	finishing := func(finishing bool) {
		func() {
			join.stateLock.Lock()
			defer join.stateLock.Unlock()
			join.finishingWrites = finishing
		}()
		join.switchingChanged()
	}
	finishing(true)
	defer finishing(false)
	since := self.clock.Now()
	<-writes.ended
	self.log.Infof("[storage]the change of stores waited %s for what this device still sent: %s",
		self.clock.Now().Sub(since).Round(time.Millisecond), strings.Join(writes.routes, ", "))
}
