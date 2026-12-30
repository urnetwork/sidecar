//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The head verified during a join is kept beside the enrollment anchor in the device's sealed network store.
// The selected store's Genesis chooses this record, so staging it cannot change an island's next startup.
type storageJoinAnchorRecord struct {
	Version        int    `json:"version"`
	HolderId       Id     `json:"holder_id"`
	SidecarId      Id     `json:"sidecar_id"`
	IdentitySha256 []byte `json:"identity_sha256"`
	GenesisSha256  []byte `json:"genesis_sha256"`
	HeadVersion    uint64 `json:"head_version"`
	HeadChain      []byte `json:"head_chain"`
}

const storageJoinAnchorRecordVersion = 1

// The sealed record name for one joining device and Genesis.
func storageJoinAnchorName(sidecarId Id, genesisSha256 []byte) string {
	return "join-anchor-" + sidecarId.String() + "-" + hex.EncodeToString(genesisSha256)
}

// Checks that the current network, sidecar and identity key still match the candidate.
func (self *Sidecar) storageJoinIdentityMatches(candidate *StorageJoinCandidate) bool {
	identity, networkId := self.currentIdentity(), self.enrolledNetworkId()
	return identity != nil && networkId != nil && *networkId == candidate.networkId &&
		identity.SidecarId == candidate.joiningSidecarId && sha256.Sum256(identity.IdentityPublicKey) == candidate.joiningKeySha256
}

// Saves the candidate's verified head while the enrollment still matches the joining device.
func (self *Sidecar) keepStorageJoinAnchor(candidate *StorageJoinCandidate) error {
	if !self.enrollLock.TryLock() {
		return ErrSidecarNoIdentity
	}
	defer self.enrollLock.Unlock()
	identity := self.currentIdentity()
	if identity == nil || candidate.joiningSidecarId != identity.SidecarId ||
		candidate.joiningKeySha256 != sha256.Sum256(identity.IdentityPublicKey) ||
		candidate.HolderId == (Id{}) || len(candidate.GenesisSha256) != sha256.Size ||
		candidate.head.GetVersion() == 0 || len(candidate.head.GetChain()) != sha256.Size {
		return ErrSidecarAnchorMalformed
	}
	store, networkId, err := self.storageStateStore()
	if err != nil {
		return err
	}
	if networkId != candidate.networkId {
		return ErrSidecarAnchorMismatch
	}
	record := storageJoinAnchorRecord{
		Version: storageJoinAnchorRecordVersion, HolderId: candidate.HolderId, SidecarId: identity.SidecarId,
		IdentitySha256: candidate.joiningKeySha256[:], GenesisSha256: candidate.GenesisSha256,
		HeadVersion: candidate.head.GetVersion(), HeadChain: candidate.head.GetChain(),
	}
	return writeStorageJoinAnchor(store, &record)
}

// Encodes and commits the join record in the device's sealed store.
func writeStorageJoinAnchor(store SidecarStore, record *storageJoinAnchorRecord) error {
	body, err := json.Marshal(record)
	if err != nil {
		return err
	}
	writer, err := store.Create(storageJoinAnchorName(record.SidecarId, record.GenesisSha256))
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(body); err != nil {
		return err
	}
	return writer.Commit()
}

// Reads the saved join pin for this device and the selected network store's Genesis, if present.
func (self *Sidecar) joinedStorageAnchor(ref StorageStoreRef) (*SidecarAnchor, error) {
	identity := self.currentIdentity()
	if storageRefHosted(ref) || ref.HolderId == nil || identity == nil || len(ref.GenesisSha256) != sha256.Size {
		return nil, nil
	}
	own := *ref.HolderId == identity.SidecarId
	if !own && ref.Mode != StorageModeNetwork {
		return nil, nil
	}
	record, err := self.readStorageJoinAnchor(identity, ref.GenesisSha256)
	if err != nil || record == nil {
		return nil, err
	}
	if own && record.HolderId != identity.SidecarId && ref.Mode != StorageModeNetwork {
		// a store this device joined at another holder and holds as its island by now: where it founded that log its
		// enrollment's anchor is the one it follows
		if enrollment, err := self.Anchor(); err != nil || bytes.Equal(enrollment.GenesisSha256, ref.GenesisSha256) {
			return nil, err
		}
	}
	return &SidecarAnchor{
		GenesisSha256: record.GenesisSha256, Source: SidecarAnchorStoreJoin,
		Head: &bridge.AuthPin{Version: record.HeadVersion, Chain: record.HeadChain}, joinedHolderId: record.HolderId,
	}, nil
}

// The anchor of the hosted store in use where it goes on with a log this device joined at another device: that join's,
// since the enrollment's names the island this device had before. Nil where the enrollment's is the log's own, and
// where this device joined no store of that Genesis.
func (self *Sidecar) movedStorageAnchor(ref StorageStoreRef) (*SidecarAnchor, error) {
	identity := self.currentIdentity()
	if !storageRefHosted(ref) || identity == nil || len(ref.GenesisSha256) != sha256.Size {
		return nil, nil
	}
	enrollment, err := self.Anchor()
	if err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, err
	}
	if err == nil && bytes.Equal(enrollment.GenesisSha256, ref.GenesisSha256) {
		return nil, nil
	}
	record, err := self.readStorageJoinAnchor(identity, ref.GenesisSha256)
	if err != nil || record == nil {
		return nil, err
	}
	return &SidecarAnchor{
		GenesisSha256: record.GenesisSha256, Source: SidecarAnchorStoreMoved,
		Head: &bridge.AuthPin{Version: record.HeadVersion, Chain: record.HeadChain},
	}, nil
}

// The anchor of the log ref's store holds: its join's, or that join's once the store moved up, or the hosted store's that
// this device gave its own over to. Nil for the enrollment's.
func (self *Sidecar) storageLogAnchor(ref StorageStoreRef) (*SidecarAnchor, error) {
	if anchor, err := self.joinedStorageAnchor(ref); anchor != nil || err != nil {
		return anchor, err
	}
	if anchor, err := self.movedStorageAnchor(ref); anchor != nil || err != nil {
		return anchor, err
	}
	return self.mergedStorageAnchor(ref)
}

// This device's sealed record of its join of the store of genesisSha256, nil for none.
func (self *Sidecar) readStorageJoinAnchor(identity *SidecarIdentity, genesisSha256 []byte) (*storageJoinAnchorRecord, error) {
	store, _, err := self.storageStateStore()
	if errors.Is(err, errStorageStateNoNetwork) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	reader, err := store.Open(storageJoinAnchorName(identity.SidecarId, genesisSha256))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	body, err := io.ReadAll(io.LimitReader(reader, storageJoinRecordMaxByteCount+1))
	if err != nil || storageJoinRecordMaxByteCount < len(body) {
		return nil, fmt.Errorf("%w: the store's join anchor does not read", ErrSidecarStoreFailed)
	}
	record := &storageJoinAnchorRecord{}
	identitySha256 := sha256.Sum256(identity.IdentityPublicKey)
	if err := json.Unmarshal(body, record); err != nil || record.Version != storageJoinAnchorRecordVersion ||
		record.HolderId == (Id{}) || record.SidecarId != identity.SidecarId ||
		!bytes.Equal(record.IdentitySha256, identitySha256[:]) ||
		!bytes.Equal(record.GenesisSha256, genesisSha256) || record.HeadVersion == 0 || len(record.HeadChain) != sha256.Size {
		return nil, fmt.Errorf("%w: the store's join anchor does not match this device and Genesis", ErrSidecarStoreFailed)
	}
	return record, nil
}

// A legacy join recorded the compared holder and Genesis. It provides confirmation, while the
// live authenticated store must supply the exact current pin and admission before the follower starts.
func (follower *SidecarConfigFollower) joinedStoreStartupAnchor(ref StorageStoreRef) (*SidecarAnchor, error) {
	sidecar := follower.sidecar
	if sidecar.beginsOwnIsland(ref) {
		if err := follower.beginOwnIsland(); err != nil {
			return nil, err
		}
		begun, err := sidecar.refreshCurrentStore()
		if err != nil {
			return nil, err
		}
		if ref = begun; len(ref.GenesisSha256) != sha256.Size {
			return nil, ErrStorageStoreUnreachable
		}
	}
	anchor, err := sidecar.storageLogAnchor(ref)
	if anchor != nil || err != nil {
		return anchor, err
	}
	identity, networkId := sidecar.currentIdentity(), sidecar.enrolledNetworkId()
	if ref.Mode != StorageModeNetwork || ref.HolderId == nil || identity == nil || networkId == nil ||
		*ref.HolderId == identity.SidecarId || len(ref.GenesisSha256) != sha256.Size {
		return nil, nil
	}
	legacy, err := sidecar.readStorageJoinRecord()
	if err != nil {
		return nil, err
	}
	if legacy == nil || legacy.HolderId != *ref.HolderId || !bytes.Equal(legacy.GenesisSha256, ref.GenesisSha256) {
		return nil, nil
	}
	enrollment, err := sidecar.Anchor()
	if err != nil || !bytes.Equal(enrollment.GenesisSha256, ref.GenesisSha256) || follower.ctx == nil {
		return nil, fmt.Errorf("%w: the legacy join needs the selected store's verified pin", ErrSidecarAnchorMismatch)
	}
	handle := sidecar.CurrentStore()
	if handle.selection == 0 || !handle.Ref().Equal(ref) {
		return nil, ErrStorageStoreUnreachable
	}
	settings, device := sidecar.storageJoinSettings()
	ctx, cancel := context.WithTimeout(follower.ctx, device.JoinReadTimeout)
	defer cancel()
	entry := &SocketListenerInfo{SidecarId: legacy.HolderId, StoreGenesis: legacy.GenesisSha256}
	verified, err := sidecar.storageJoinRead(ctx, *networkId, entry, settings, device, enrollment.Head)
	if err != nil {
		return nil, err
	}
	if enrollment.Head != nil && !verified.holds(enrollment.Head) {
		return nil, ErrSidecarAnchorMismatch
	}
	tracker := sidecar.storeTracker()
	tracker.notifyLock.Lock()
	defer tracker.notifyLock.Unlock()
	pin := verified.state.Pin()
	anchor = &SidecarAnchor{GenesisSha256: legacy.GenesisSha256, Source: SidecarAnchorStoreJoin, Head: pin, joinedHolderId: legacy.HolderId}
	if active, err := checkStorageJoinFollower(sidecar, anchor, verified.state, handle.selection); err != nil || !active.Equal(ref) {
		return nil, fmt.Errorf("%w: the legacy join's holder or admission did not verify", ErrSidecarAnchorMismatch)
	}
	if err := sidecar.keepStorageJoinAnchor(&StorageJoinCandidate{
		HolderId: legacy.HolderId, GenesisSha256: legacy.GenesisSha256, head: pin,
		networkId: *networkId, joiningSidecarId: identity.SidecarId, joiningKeySha256: sha256.Sum256(identity.IdentityPublicKey),
	}); err != nil {
		return nil, err
	}
	return anchor, nil
}

// A qualified projection can supply source evidence during catch-up, before
// the joined floor keeper starts running on the standing follower.
func (follower *SidecarConfigFollower) noteJoinedStoreState(client *ConfigClient, state *ConfigState, selection uint64) {
	if state == nil || selection == 0 || client.Fork() != nil {
		return
	}
	sidecar := follower.sidecar
	tracker := sidecar.storeTracker()
	tracker.notifyLock.Lock()
	defer tracker.notifyLock.Unlock()
	ref, active := tracker.activeSelection(selection, false)
	if !active || !bytes.Equal(ref.GenesisSha256, state.genesisChain[:]) {
		return
	}
	anchor, err := sidecar.joinedStorageAnchor(ref)
	if err != nil || anchor == nil {
		return
	}
	if _, err := checkStorageJoinFollower(sidecar, anchor, state, selection); err != nil {
		return
	}
	if follower.setVerifiedStoreSelection(client, state, selection) {
		sidecar.storageJoin().signal(false)
	}
}

// Called under the live ConfigClient's follow lock. A failed write leaves the durable pin intact
// and keeps the proven pair in memory for the retry, while authlog/ keeps its previous document.
func newStorageJoinFloorKeeper(follower *SidecarConfigFollower, initial *SidecarAnchor) func(*ConfigState, *ConfigState, uint64) error {
	floor, proved := initial.Head, initial.Head
	var provedSelection uint64
	var provedState *ConfigState
	return func(before, state *ConfigState, sourceSelection uint64) error {
		sidecar := follower.sidecar
		join := sidecar.storageJoin()
		join.stateLock.Lock()
		joined := join.joined != nil
		join.stateLock.Unlock()
		client := follower.Client()
		if !joined || sidecar.ConfigFollower() != follower || client == nil {
			return nil
		}
		tracker := sidecar.storeTracker()
		tracker.notifyLock.Lock()
		defer tracker.notifyLock.Unlock()
		if sourceSelection == 0 {
			sourceSelection = provedSelection
			if sourceSelection != 0 && state != provedState && before != provedState {
				return ErrStorageStoreUnreachable
			}
		}
		if sourceSelection == 0 {
			return nil
		}
		ref, active := tracker.activeSelection(sourceSelection, false)
		if !active || !bytes.Equal(ref.GenesisSha256, initial.GenesisSha256) {
			return ErrStorageStoreUnreachable
		}
		if ref.Mode != StorageModeNetwork {
			return nil
		}
		if !state.OnChain(proved) && !(before != nil && before.OnChain(proved) && before.NetworkId() == state.NetworkId() &&
			before.genesisChain == state.genesisChain) {
			return fmt.Errorf("%w: the current log cannot extend the verified join pin", ErrSidecarAnchorMismatch)
		}
		pin := state.Pin()
		if pin.GetVersion() < proved.GetVersion() || !bytes.Equal(state.genesisChain[:], initial.GenesisSha256) {
			return ErrSidecarAnchorMismatch
		}
		// The active source and the full verifier's contiguous apply witness this pin even when
		// enrollment or the first durable read is temporarily unavailable after compaction.
		proved, provedSelection, provedState = pin, sourceSelection, state
		advanced := &SidecarAnchor{GenesisSha256: initial.GenesisSha256, Head: pin}
		if _, err := checkStorageJoinFollower(sidecar, advanced, state, sourceSelection); err != nil {
			return err
		}
		bind := func() {
			if follower.setVerifiedStoreSelection(client, state, sourceSelection) {
				join.signal(false)
			}
		}
		if state.Base().GetVersion() <= floor.GetVersion() && state.OnChain(floor) {
			bind()
			return nil
		}
		if !sidecar.enrollLock.TryLock() {
			return ErrSidecarNoIdentity
		}
		defer sidecar.enrollLock.Unlock()
		anchor, err := sidecar.joinedStorageAnchor(ref)
		if err != nil {
			return err
		}
		if anchor == nil || !bytes.Equal(anchor.Head.GetChain(), floor.GetChain()) || anchor.Head.GetVersion() != floor.GetVersion() {
			return ErrSidecarAnchorMismatch
		}
		identity := sidecar.currentIdentity()
		if identity == nil {
			return ErrSidecarNoIdentity
		}
		identityHash := sha256.Sum256(identity.IdentityPublicKey)
		store, _, err := sidecar.storageStateStore()
		if err != nil {
			return err
		}
		err = writeStorageJoinAnchor(store, &storageJoinAnchorRecord{
			Version: storageJoinAnchorRecordVersion, HolderId: *ref.HolderId, SidecarId: identity.SidecarId,
			IdentitySha256: identityHash[:], GenesisSha256: anchor.GenesisSha256, HeadVersion: pin.GetVersion(), HeadChain: pin.GetChain(),
		})
		if err == nil {
			floor = pin
			bind()
		}
		return err
	}
}

// Recovers the public join state from the durable selected store, even if power failed before status was saved.
func (self *Sidecar) restoreSelectedStorageJoin() {
	ref, err := self.refreshCurrentStore()
	if err != nil {
		return
	}
	if identity := self.currentIdentity(); identity == nil || ref.HolderId != nil && *ref.HolderId == identity.SidecarId {
		// a store of its own, an export's among them, is no join
		return
	}
	candidate := func() *StorageJoinCandidate {
		tracker := self.storeTracker()
		tracker.notifyLock.Lock()
		defer tracker.notifyLock.Unlock()
		anchor, err := self.joinedStorageAnchor(ref)
		if err != nil || anchor == nil {
			return nil
		}
		follower := self.ConfigFollower()
		if follower == nil {
			return nil
		}
		client := follower.Client()
		if client == nil {
			return nil
		}
		state, selection := client.State(), follower.storeJoinSelection()
		active, err := checkStorageJoinFollower(self, anchor, state, selection)
		if err != nil || !active.Equal(ref) {
			return nil
		}
		testHookBarrier("storage_join.restore.before_publish", state.NetworkId().String())
		if self.ConfigFollower() != follower || follower.Client() != client {
			return nil
		}
		candidate := &StorageJoinCandidate{
			HolderId: *ref.HolderId, GenesisSha256: anchor.GenesisSha256, head: anchor.Head,
			Verified: true, Confirmed: true, Admitted: true,
		}
		follower.seedJoinedStoreSelection(client, state, anchor, active, selection)
		self.markStorageJoinComplete(candidate)
		return candidate
	}()
	if candidate != nil {
		self.keepCompletedStorageJoin(candidate)
	}
}
