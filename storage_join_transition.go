//go:build !sidecar_http && !sidecar_page && !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The join pass owns this state until the selected store's follower stands.
type storageJoinTransition struct {
	candidate *StorageJoinCandidate
	follower  *SidecarConfigFollower
	start     func() error
	selected  bool
	started   bool
}

func (self *Sidecar) startStorageJoinTransition(ctx context.Context, candidate *StorageJoinCandidate, follower *SidecarConfigFollower) bool {
	replica := self.registeredMemberReplica()
	if (replica == nil || replica.follower != follower) && (follower.args == nil || follower.args.PrepareStoreJoin == nil) {
		self.log.Warningf("[storage]the host cannot rebuild its clients for the joined store")
		return false
	}
	tracker := self.storeTracker()
	tracker.stateLock.Lock()
	moving := tracker.moving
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
	join.rebinding.Store(true)
	join.stateLock.Unlock()
	if err := self.keepStorageJoinAnchor(candidate); err != nil {
		join.rebinding.Store(false)
		self.log.Warningf("[storage]the join anchor was not kept: %s", err)
		return false
	}
	join.transition = &storageJoinTransition{candidate: candidate.clone(), follower: follower}
	return self.advanceStorageJoin(ctx)
}

func (self *Sidecar) advanceStorageJoin(ctx context.Context) bool {
	join := self.storageJoin()
	transition := join.transition
	if !self.storageJoinIdentityMatches(transition.candidate) {
		join.transition = nil
		join.rebinding.Store(false)
		self.memberReplicaChanged()
		return false
	}
	if transition.start == nil {
		if err := transition.follower.retireForStoreJoin(ctx); err != nil {
			return false
		}
		if self.authority() != nil {
			self.InstallAuthority(nil)
		}
		var err error
		if replica := self.registeredMemberReplica(); replica != nil && replica.follower == transition.follower {
			transition.start = self.retireMemberReplicaForJoin(replica)
		} else if prepare := transition.follower.args.PrepareStoreJoin; prepare != nil {
			transition.start, err = prepare()
		}
		if err != nil || transition.start == nil {
			self.log.Warningf("[storage]the joined store's clients could not be prepared: %v", err)
			return false
		}
	}
	candidate := transition.candidate
	if !transition.selected {
		if !self.moveToVerifiedStorageJoin(candidate) {
			return false
		}
		transition.selected = true
	}
	if !transition.started {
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
	anchor := &SidecarAnchor{GenesisSha256: candidate.GenesisSha256, Head: candidate.head}
	ref, err := checkStorageJoinFollower(self, anchor, client.State(), follower.storeJoinSelection())
	if err != nil || *ref.HolderId != candidate.HolderId {
		return false
	}
	kept, err := self.joinedStorageAnchor(ref)
	if err != nil || kept == nil || kept.Head.GetVersion() != anchor.Head.GetVersion() ||
		!bytes.Equal(kept.Head.GetChain(), anchor.Head.GetChain()) {
		return false
	}
	self.markStorageJoinComplete(candidate)
	self.keepCompletedStorageJoin(candidate)
	join.transition = nil
	join.rebinding.Store(false)
	self.memberReplicaChanged()
	return true
}

func checkStorageJoinFollower(sidecar *Sidecar, anchor *SidecarAnchor, state *ConfigState, selection uint64) (StorageStoreRef, error) {
	if state == nil || !state.OnChain(anchor.Head) || !bytes.Equal(state.genesisChain[:], anchor.GenesisSha256) {
		return StorageStoreRef{}, fmt.Errorf("%w: the joined store does not reach the verified join pin", ErrSidecarAnchorMismatch)
	}
	inUse, active := sidecar.storeTracker().activeSelection(selection, false)
	identity := sidecar.currentIdentity()
	indexer, designated := state.StoreIndexer()
	if !active || inUse.Mode != StorageModeNetwork || inUse.HolderId == nil ||
		!bytes.Equal(inUse.GenesisSha256, anchor.GenesisSha256) || !designated || indexer.SidecarId != *inUse.HolderId ||
		identity == nil || !storageJoinAdmits(state, identity, sidecar.clock.Now()) {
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

func (self *Sidecar) retireMemberReplicaForJoin(replica *MemberReplica) func() error {
	replica.presenceLock.Lock()
	presence := replica.presence
	replica.presenceLock.Unlock()
	options := &memberReplicaStoreJoin{presence: presence}
	replica.storeLock.Lock()
	RetireStorageClientEndpoints(replica.storeEvs, replica.storeGkm)
	replica.storeEvs, replica.storeGkm = nil, nil
	replica.storeLock.Unlock()
	if self.detachMemberEvsForJoin(replica.evs) {
		options.attach = func(replacement *MemberReplica) error {
			remove, err := self.AddComponent(replacement.EvsComponent())
			replacement.removeEvs = remove
			return err
		}
	}
	replica.Close()
	return func() error {
		_, err := self.openMemberReplicaWith(replica.hostCtx, replica.trustFirstUse, options)
		return err
	}
}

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

type retiredStorageEndpoint struct{}

func (retiredStorageEndpoint) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Body != nil {
		request.Body.Close()
	}
	return nil, ErrStorageStoreUnreachable
}

// RetireStorageClientEndpoints prevents retained clients from making later attempts after the host retires a store.
func RetireStorageClientEndpoints(evs *EvsClient, gkm *GkmApi) {
	endpoint := StorageEndpoint{Url: StorageServiceUrl, Transport: retiredStorageEndpoint{}, PeerAuthenticated: true}
	if evs != nil {
		_ = evs.SetStoreEndpoint(endpoint)
	}
	if gkm != nil {
		_ = gkm.SetStoreEndpoint(endpoint)
	}
}
