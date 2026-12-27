//go:build !sidecar_http && !ios_extension

// A device's part once a full copy took the lost holder's place (storage_take_over.go): it goes over to the storage there, and
// brings what it holds past the copy.
//
//	over     a device that finds its store's holder silent looks at what the network's devices list. Where one serves the same log
//	         and that log names it, holds everything this device read, and admits this device, this device goes over to it as at a
//	         join. The one whose person said yes goes over whether or not the lost one came back
//	groups   a repo whose keys changed after the copy was taken has its group formed again from a device that holds them all
//	bring    each repo this device administers is sent as its mirror holds it, the config repo first: the store takes what it
//	         lacks, and answers what it has. What a person erased goes ahead of all else, so nothing erased comes back
//	merges   a storage that this device was still bringing into the lost holder's goes on into the new one's, from its start
//	told     the new holder hears that this device brought its part, and which repos end there before what this device read

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"time"
)

// What this device still does after another device's copy, or its own, took the holder's place.
type storageTakePart struct {
	GenesisSha256 []byte `json:"genesis_sha256"`
	HolderId      Id     `json:"holder_id"`
	AtMs          int64  `json:"at_ms"`
	// the repos that are done
	DoneRepoIds []Id `json:"done_repo_ids,omitempty"`
}

func (self *storageTakePart) valid() bool {
	return len(self.GenesisSha256) == sha256.Size && self.HolderId != (Id{})
}

func (self *storageTakePart) clone() *storageTakePart {
	if self == nil {
		return nil
	}
	copied := *self
	copied.DoneRepoIds = slices.Clone(self.DoneRepoIds)
	return &copied
}

// Goes over to the device whose copy took the holder's place, this one's own among them, where there is one. Whether it began.
// The join pass's, with nothing else under way.
func (self *Sidecar) followStoreTakenOver(ctx context.Context, settings *SidecarStorageSettings, device *SidecarStorageDeviceSettings) bool {
	identity, networkId := self.currentIdentity(), self.enrolledNetworkId()
	inUse, network := self.storageCopiesOf()
	record, err := self.storageCopiesRecord()
	follower := self.ConfigFollower()
	if err != nil || identity == nil || networkId == nil || follower == nil || !network || *inUse.HolderId == identity.SidecarId {
		return false
	}
	candidate := &StorageJoinCandidate{
		GenesisSha256: bytes.Clone(inUse.GenesisSha256), Confirmed: true, ConfirmedBy: StorageJoinConfirmedOwn, takesOver: true,
	}
	if take := record.Take; take != nil && take.Stage == storageTakeSwitch && take.Placed && bytes.Equal(take.Ask.GenesisSha256, inUse.GenesisSha256) {
		candidate.HolderId, candidate.head, candidate.networkId = identity.SidecarId, take.Head.pin(), *networkId
		candidate.Verified, candidate.Admitted = true, true
		candidate.joiningSidecarId, candidate.joiningKeySha256 = identity.SidecarId, sha256.Sum256(identity.IdentityPublicKey)
		return self.startStorageJoinTransition(ctx, candidate, follower, nil)
	}
	asked := (*Id)(nil)
	if record.Drive != nil && record.Drive.Stage == storageDriveAsked && bytes.Equal(record.Drive.Ask.GenesisSha256, inUse.GenesisSha256) {
		asked = &record.Drive.CopyId
	}
	if _, silentFor := self.silentNetworkStore(); silentFor == nil && asked == nil {
		return false
	}
	own, err := self.verifiedConfigState()
	if err != nil || !storageJoinStateOf(own, inUse) {
		return false
	}
	readCtx, cancel := context.WithTimeout(ctx, device.JoinReadTimeout)
	defer cancel()
	listing, err := self.storageJoinListed(readCtx, *networkId, identity.SidecarId)
	if err != nil || listing == nil {
		return false
	}
	for holderId, listed := range listing.entries {
		if holderId == *inUse.HolderId || holderId == identity.SidecarId || !bytes.Equal(listed.genesis[:], inUse.GenesisSha256) {
			continue
		}
		entry, err := listed.listener()
		if err != nil || entry.AppMode != SocketStoreAppModeNetwork {
			continue
		}
		verified, err := self.storageJoinRead(readCtx, *networkId, entry, settings, device)
		if err != nil {
			if ctx.Err() == nil {
				self.log.Infof("[storage]a device that serves the network's storage in a silent one's place was not read: %s", err)
			}
			continue
		}
		if indexer, named := verified.state.StoreIndexer(); !named || indexer.SidecarId != holderId {
			continue
		}
		if !verified.state.OnChain(own.Pin()) {
			self.log.Warningf("[storage]the network's storage goes on at another device, whose log ends before what this device read: this device stays where it is")
			continue
		}
		candidate.HolderId = holderId
		if !self.storageJoinJudge(candidate, verified, identity, *networkId, self.clock.Now()) || !candidate.Admitted {
			continue
		}
		if err := self.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
			record.Part = &storageTakePart{GenesisSha256: bytes.Clone(inUse.GenesisSha256), HolderId: holderId, AtMs: self.clock.Now().UnixMilli()}
			return nil
		}); err != nil {
			self.log.Warningf("[storage]going over to the network's storage at another device was not recorded: %s", err)
			return false
		}
		self.log.Infof("[storage]the network's storage goes on at another device, which has this device's log")
		self.storageCopies().signal()
		return self.startStorageJoinTransition(ctx, candidate, follower, nil)
	}
	return false
}

// The holder that the store in use goes over to while its switch completes, nil for none.
func (self *storageJoin) completingTakeOver() *Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.completing == nil || !self.completing.takesOver {
		return nil
	}
	holderId := self.completing.HolderId
	return &holderId
}

// After the store in use became the one a copy took over: the copy opens at once on its own device, since what that device's
// clients read next is that store.
func (self *Sidecar) storageTakenOverSelected(candidate *StorageJoinCandidate) {
	identity, component := self.currentIdentity(), self.storageComponent()
	if candidate.takesOver && identity != nil && candidate.HolderId == identity.SidecarId && component != nil {
		component.reconcile()
	}
}

// The next step of this device's part.
func (self *Sidecar) stepStoragePart(ctx context.Context, part *storageTakePart) (time.Duration, error) {
	settings := self.storageCopies().settings
	inUse, network := self.storageCopiesOf()
	state, err := self.verifiedConfigState()
	evs := self.EvsClient()
	if !network || err != nil || evs == nil || !storageJoinStateOf(state, inUse) || self.StorageJoinRebinding() {
		return settings.TakeInterval, nil
	}
	switch over := settings.BringTime <= self.clock.Now().Sub(time.UnixMilli(part.AtMs)); {
	case !bytes.Equal(inUse.GenesisSha256, part.GenesisSha256) || *inUse.HolderId != part.HolderId && over:
		// the network's storage is another one by now
		return 0, self.endStoragePart(part)
	case *inUse.HolderId != part.HolderId:
		// not over there yet
		return settings.TakeInterval, nil
	}
	if engine := self.StorageMigrations(); engine != nil {
		if err := engine.carryMerges(part.GenesisSha256, inUse); err != nil {
			return 0, err
		}
	}
	answer, err := self.askStorageCopy(ctx, part.HolderId, &storageCopyAsk{Ask: storageCopyAskPart})
	switch {
	case err != nil:
		return 0, err
	case answer.TakeOverId == nil:
		// every other device brought its part long ago, and the store takes nothing more
		return 0, self.endStoragePart(part)
	case !answer.TakeOverOpen:
		return settings.TakeInterval, nil
	}
	return 0, self.bringStoragePart(ctx, part, state, evs, *answer.TakeOverId)
}

func (self *Sidecar) endStoragePart(part *storageTakePart) error {
	return self.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
		if record.Part != nil && record.Part.HolderId == part.HolderId && record.Part.AtMs == part.AtMs {
			record.Part = nil
		}
		return nil
	})
}

// Sends what this device holds past the copy, and says so. A repo that failed for want of an answer is tried again at the next
// step, for as long as SignTime; what the store refused is not.
func (self *Sidecar) bringStoragePart(ctx context.Context, part *storageTakePart, state *ConfigState, evs *EvsClient, takeOverId Id) error {
	settings, identity := self.storageCopies().settings, self.currentIdentity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	repoIds, err := reseedNetworkRepos(state, identity.SidecarId, evs, self.clock)
	if err != nil {
		return err
	}
	configRepoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
	if err != nil {
		return err
	}
	repos, failed := NewStorageRecoverDeviceRepos(evs, nil), []error{}
	for _, repoId := range storageRecoverRepoOrder(repoIds, &configRepoId) {
		if slices.Contains(part.DoneRepoIds, repoId) {
			continue
		}
		err := func() error {
			if _, err := repos.Place(ctx, repoId); err != nil {
				return err
			}
			if err := storageFormGroupAgain(ctx, evs, repoId); err != nil {
				return err
			}
			_, err := repos.Reseed(ctx, repoId, &EvsReseedArgs{IncidentId: takeOverId.Bytes()})
			return err
		}()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			failed = append(failed, err)
			continue
		}
		if err := self.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
			if record.Part != nil && record.Part.AtMs == part.AtMs {
				record.Part.DoneRepoIds = append(record.Part.DoneRepoIds, repoId)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	if len(failed) != 0 && self.clock.Now().Sub(time.UnixMilli(part.AtMs)) < settings.SignTime {
		return errors.Join(failed...)
	}
	lower, err := storageLowerRepos(ctx, evs, state)
	if err != nil {
		return err
	}
	if _, err := self.askStorageCopy(ctx, part.HolderId, &storageCopyAsk{Ask: storageCopyAskBrought, TakeOverId: &takeOverId, LowerRepoIds: lower}); err != nil {
		return err
	}
	return self.endStoragePart(part)
}

// What a key client does for a repo whose group the store has as it was before the copy.
type storageGroupFormer interface {
	StoreBehind(ctx context.Context, repoId Id) (bool, error)
	ReformGroup(ctx context.Context, args *GkmReformArgs) (Id, error)
}

// Forms repoId's group again where the store's ends before the one this device is in. One that this device may not form, or whose
// keys it doesn't hold whole, is another device's to form.
func storageFormGroupAgain(ctx context.Context, evs *EvsClient, repoId Id) error {
	former, ok := evs.args.Gkm.(storageGroupFormer)
	if !ok {
		return nil
	}
	behind, err := former.StoreBehind(ctx, repoId)
	if err != nil || !behind {
		return err
	}
	_, err = former.ReformGroup(ctx, &GkmReformArgs{RepoId: repoId})
	if errors.Is(err, ErrGkmNotWriter) || errors.Is(err, ErrGkmKeyMissing) || errors.Is(err, ErrGkmWait) {
		return nil
	}
	return err
}

// Whether gkm's newest generation or epoch of the group this device is in ends before the one this device read there: gkm's store
// is one from before. False for a repo this device is in no group of, and for a group that gkm no longer names, which a sync
// follows.
func (self *GkmGroupClient) StoreBehind(ctx context.Context, repoId Id) (bool, error) {
	pins, err := self.repoPins(repoId)
	if errors.Is(err, ErrGkmKeyMissing) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if 0 < pins.generation {
		reply, err := self.args.Api.Generations(ctx, repoId, pins.groupId, pins.generation-1)
		if err != nil {
			return false, err
		}
		if len(reply.GetGenerations()) == 0 {
			return true, nil
		}
	}
	if 0 < pins.epoch {
		reply, err := self.args.Api.Epochs(ctx, repoId, pins.groupId, pins.epoch-1)
		if err != nil {
			return false, err
		}
		return len(reply.GetEpochs()) == 0, nil
	}
	return false, nil
}

// The repos, 16 bytes each, whose history in the store ends before what this device read of it, or goes another way from there.
func storageLowerRepos(ctx context.Context, evs *EvsClient, state *ConfigState) ([]byte, error) {
	lower := []byte{}
	for _, repo := range evsMirrorProjectedRepos(state) {
		repoId, err := IdFromBytes(repo.GetRepoId())
		if err != nil {
			return nil, err
		}
		if !aclRepoRowStands(repo) || storageCopyNamedRepoMaxCount*len(Id{}) <= len(lower) {
			continue
		}
		read := map[Id]*EvsPin{}
		pins, err := evs.Pins().Pins(&repoId)
		if err != nil {
			return nil, err
		}
		for _, pin := range pins {
			read[pin.RefId] = pin
		}
		if len(read) == 0 {
			continue
		}
		listing, err := evs.Repo(repoId).ListRefs(ctx, nil)
		if err != nil {
			if _, answered := EvsErrorOf(err); ctx.Err() != nil || !answered {
				return nil, err
			}
			// a repo this device may no longer read, or that is gone there: it reads nothing of it
			continue
		}
		for _, head := range listing.Refs {
			refId, err := IdFromBytes(head.GetRefId())
			if err != nil {
				return nil, err
			}
			pin := read[refId]
			if pin == nil {
				continue
			}
			chain, err := EvsChainFromBytes(head.GetChain())
			if err != nil {
				return nil, err
			}
			if head.GetVersion() < pin.Version || head.GetVersion() == pin.Version && chain != pin.Chain {
				lower = append(lower, repoId[:]...)
				break
			}
		}
	}
	return lower, nil
}
