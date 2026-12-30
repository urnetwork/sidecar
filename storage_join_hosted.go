//go:build !sidecar_http && !ios_extension

// An island's join to the network's hosted log (§7.9's join, merge and upgrade rows; §11.13.1's upgrade row; D-EVS-80:
// after the first store moved up, "every later store merges"; HOME-7). The first of a network's stores moves up whole
// and api adopts its log (storage_migrate_upgrade.go). A device that still holds an island of its own then finds
// another log at api, and joins it as it would a network store, before anything of its own moves:
//
//	list      while the tier names the hosted store and this device uses its own island, api's log is read where a
//	          network store's would be listed: at a start, a foreground and a tier change, and every
//	          Storage.Device.ListenersListInterval. The island's own log there is nothing to join, and neither is none
//	first     while api holds no log, the listeners list says whether the network has a network store. That one moves up
//	          first, since merges move islands alone. A list that fails says nothing, and holds nothing back
//	read      the whole log is verified as a listed store's is (storage_join_verify.go), under the Genesis api served,
//	          which names this network. api's word for it is no more than a listing's: the candidate waits for the
//	          person
//	compare   the safety number over that Genesis and this device's identity key, compared with the one a device of the
//	          hosted log shows for this device; none where this island admits the Genesis's owner device paired. The
//	          candidate is named by that owner device, which founded the log. A pre-approved key's bundle admits this
//	          device to no hosted log here
//	admission a device of the hosted log admits this one by an ordinary SidecarAdmit (`ur approve device`)
//	named     an island that the hosted log names as a storage still to come, by the yes of the network's first device, is
//	          brought in by its own page (storage_upgrade_second.go), which says what that changes and asks for a yes.
//	          The join leaves it alone, so the two never record one island twice. Once that naming ended it joins here
//	complete  the island's repos are recorded as a merge into the hosted store (proposeIslandMerge), then InUse moves to
//	          the hosted store under the Genesis compared, whose verified pin the device keeps as the anchor of that log
//	          (movedStorageAnchor). The island stands as the merge's source until the person moves it
//
// Incomplete: a network store with devices of its own whose network's hosted log is another's, which happens where an
// island moved up while no list named that store. §7.9's merge row moves islands alone, so such a store stays where it
// is and is offered no move up (storage_upgrade.go's Look).

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The mark of the hosted log's entry as the join's reader takes it: a log with no holder of its own to check.
const storageJoinAppModeHosted = "hosted"

// Whether this device's island is to join the hosted store, as far as is known without asking api.
func (self *Sidecar) storageJoinHostedDue() bool {
	return self.sidecarApi != nil && self.storageModeKnown() && storageRefHosted(self.currentStoreRef()) && self.storageJoinHoldsIsland()
}

// The list's twin for the hosted log (the file header): answers the wait before the next. Under passLock.
func (self *Sidecar) storageJoinHostedList(ctx context.Context, settings *SidecarStorageSettings, device *SidecarStorageDeviceSettings) time.Duration {
	join := self.storageJoin()
	identity, networkId := self.currentIdentity(), self.NetworkId()
	if identity == nil || networkId == nil {
		return device.ListenersListInterval
	}
	own, ownState := self.storageJoinOwnStore()
	if ownState == nil {
		// which log is this device's own is not read yet
		return join.nextRetry(settings, device.ListenersListInterval)
	}
	readCtx, cancel := context.WithTimeout(ctx, device.JoinReadTimeout)
	verified, none, err := self.storageJoinReadHosted(readCtx, *networkId, own, device)
	networkEntries, islandEntries := 0, 0
	if none {
		if listing, err := self.storageJoinListed(readCtx, *networkId, identity.SidecarId); err == nil && listing != nil {
			networkEntries, islandEntries = listing.networkEntries, listing.islandEntries
		}
	}
	cancel()
	now := self.clock.Now()
	if err != nil {
		return self.storageJoinListFailed(ctx, now, "the hosted store's log was not read: "+storageJoinRefusal(err), err, settings, device)
	}
	kept := map[Id]*StorageJoinCandidate{}
	if verified != nil && hostedStorageComesFrom(verified.state, identity.SidecarId) {
		// the network's first device named this one's storage as still to come
		verified = nil
		self.wakeStorageMoves()
	}
	if verified != nil {
		founderId, err := IdFromBytes(verified.genesis.GetOwnerSidecarId())
		if err != nil {
			return self.storageJoinListFailed(ctx, now, "the hosted store's log names no device that founded it", err, settings, device)
		}
		candidate := &StorageJoinCandidate{HolderId: founderId, GenesisSha256: bytes.Clone(verified.genesisSha256[:]), Hosted: true, ListedAt: now}
		join.stateLock.Lock()
		candidate.Declined = join.declined[verified.genesisSha256]
		candidate.Confirmed = !candidate.Declined && join.confirmed[verified.genesisSha256]
		join.stateLock.Unlock()
		if !candidate.Declined && self.storageJoinJudge(candidate, verified, identity, *networkId, now) {
			candidate.KeepsOwn = self.storageJoinKeepsOwn(ctx)(verified.genesisSha256[:])
			if !candidate.Confirmed && storageJoinPairedWith(ownState, verified.genesis, now) {
				candidate.Confirmed, candidate.ConfirmedBy = true, StorageJoinConfirmedPaired
			}
		}
		kept[founderId] = candidate
	}
	return self.storageJoinDecide(ctx, kept, false, networkEntries, islandEntries, now, settings, device)
}

// Whether the last list named a network store of another device's, live or not. That one moves up before this device's
// island, which then merges into it, and until then the island's page offers no move of its own (storage_upgrade.go).
func (self *Sidecar) storageJoinIslandWaits() bool {
	join := self.storageJoin()
	join.stateLock.Lock()
	defer join.stateLock.Unlock()
	return join.networkEntries != 0
}

// The hosted log as api serves it, verified. Nil where it is the log of own, and nil and true where api holds none.
func (self *Sidecar) storageJoinReadHosted(ctx context.Context, networkId Id, own []byte, device *SidecarStorageDeviceSettings) (verified *storageJoinVerified, none bool, err error) {
	first, err := self.sidecarApi.ReadConfigProjection(ctx, 0)
	var refused *SidecarApiError
	if errors.As(err, &refused) && refused.localStore() {
		// no store of this network's moved up
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	if len(first.SignedGenesis) == 0 || first.Tip == nil {
		return nil, true, nil
	}
	genesis := bridge.GenesisChain(first.SignedGenesis)
	if bytes.Equal(genesis[:], own) {
		return nil, false, nil
	}
	store, storeNetworkId, err := self.storageStateStore()
	if err != nil {
		return nil, false, err
	}
	if storeNetworkId != networkId {
		return nil, false, ErrSidecarAnchorMismatch
	}
	entry := &SocketListenerInfo{AppMode: storageJoinAppModeHosted, StoreGenesis: genesis[:]}
	verified, err = storageJoinVerify(ctx, self.storageJoinLogSettings(), networkId, entry, store, func(ctx context.Context, after uint64) (*ConfigProjectionBlobPage, error) {
		projection := first
		if after != 0 {
			var err error
			if projection, err = self.sidecarApi.ReadConfigProjection(ctx, after); err != nil {
				return nil, err
			}
		}
		return sealConfigProjection(projection, store, device.JoinReadPageByteCount)
	}, nil, device, self.storageJoinPins(entry))
	return verified, false, err
}

// Moves projection, a page api answered, to sealed scratch as the join's reader takes it, each value within limit.
func sealConfigProjection(projection *ConfigProjection, store SidecarStore, limit int64) (*ConfigProjectionBlobPage, error) {
	page := &ConfigProjectionBlobPage{Tip: projection.Tip, More: projection.More}
	budget := NewBlobBudget(0)
	content, index := NewBlobWriter(store, budget), NewBlobWriter(store, budget)
	defer content.Abort()
	defer index.Abort()
	var contentOffset, indexOffset int64
	write := func(span *configProjectionIndexSpan, values [][]byte) error {
		span.start = indexOffset
		for _, value := range values {
			size, err := appendConfigProjectionValue(content, index, contentOffset, bytes.NewReader(value), limit)
			if err != nil {
				return err
			}
			span.count += 1
			indexOffset += configProjectionIndexByteCount
			contentOffset += size
		}
		return nil
	}
	var genesis [][]byte
	if len(projection.SignedGenesis) != 0 {
		genesis = [][]byte{projection.SignedGenesis}
	}
	if err := errors.Join(write(&page.genesis, genesis), write(&page.entries, projection.Entries), write(&page.rows, projection.Rows)); err != nil {
		return nil, err
	}
	var err error
	if page.content, err = content.Blob(); err != nil {
		return nil, err
	}
	if page.index, err = index.Blob(); err != nil {
		return nil, errors.Join(err, page.content.Close())
	}
	return page, nil
}

// Checks the joined pin and this device's admission against the hosted store's active and saved selection, as
// checkStorageJoinFollower does for a store a device holds. api holds the hosted log, so no designation is judged.
func checkHostedJoinFollower(sidecar *Sidecar, anchor *SidecarAnchor, state *ConfigState, selection uint64) (StorageStoreRef, error) {
	return checkStorageFollower(sidecar, anchor, state, selection, func(inUse StorageStoreRef, _ *SidecarIdentity) bool {
		return storageRefHosted(inUse) && len(inUse.GenesisSha256) == sha256.Size
	})
}
