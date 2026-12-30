//go:build !sidecar_http && !ios_extension

// The enclave's side of a storage that moves into it (owner decision 1620; storage_push_enclave.go has the device's that
// gives it). The enclave administers no folder, so it fetches nothing but the network's log, and everything else is
// brought to it:
//
//	named     the log that this enclave follows at the old holder names it the network's store: its one disk opens, empty
//	arriving  it reads that log whole, verifies it from its Genesis, writes it as arriving, and asks the old holder to
//	          stop, at every pass until that one may. Nobody finds this store meanwhile: it lists nothing
//	restarts  the old holder holds the log for it. The log here takes nothing but the reopening after this enclave's one
//	          restart (enclave_store_reopen_home.go)
//	left      a log that names another device again leaves the disk as it is, closed. What it holds of the log is an older
//	          one from then on, which no reopening goes on with
//
// A restarted enclave has forgotten all but its disk, which says by itself where it stands (enclaveStoreStandingOf).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Where the network's log stands on an enclave's disk, beside the two that a reopening goes with.
const (
	// the disk holds no log
	enclaveStoreStandingEmpty = "empty"
	// the old holder hasn't stopped
	enclaveStoreStandingArriving = "arriving"
	// the storage goes to another holder, or went there
	enclaveStoreStandingLeaving = "leaving"
)

// Gives the store the enclave's two acts for a storage that is moving into it: saying where it stands and finishing its restart.
func init() {
	enclaveStoreStandingOf = enclaveStoreStanding
	enclaveStoreFinishRestart = func(ctx context.Context, log *ConfigSequencer, networkId Id) error {
		return log.FinishRestart(ctx, networkId)
	}
}

// Where the enclave stands with the network's storage by the log's newest checkpoint: leaving, arriving, holding it and the like.
func enclaveStoreStanding(ctx context.Context, log *ConfigSequencer, networkId Id) (string, error) {
	checkpoint, err := log.checkpointNow(ctx, networkId)
	if err != nil {
		return "", err
	}
	switch {
	case checkpoint.Moved != nil:
		return enclaveStoreStandingLeaving, nil
	case checkpoint.Arriving != nil && checkpoint.Restarts:
		return enclaveStoreStandingRestarts, nil
	case checkpoint.Arriving != nil:
		return enclaveStoreStandingArriving, nil
	}
	state, err := log.State(ctx, networkId)
	if err != nil {
		return "", err
	}
	if state == nil {
		return enclaveStoreStandingEmpty, nil
	}
	return enclaveStoreStandingHolds, nil
}

// Whether state's log names a later start of the enclave of enclaveTagId than firstId as the network's store: the one
// thing that a restart leaves there, since only a reopening files it (enclave_store_reopen.go).
func EnclaveStoreRestartProven(state *ConfigState, enclaveTagId Id, firstId Id) (holderId Id, proven bool) {
	if state == nil || enclaveTagId == (Id{}) || firstId == (Id{}) {
		return Id{}, false
	}
	indexer, named := state.StoreIndexer()
	if !named || indexer.SidecarId == firstId {
		return Id{}, false
	}
	tagId, enclave := enclaveStoreTagOf(state, indexer.SidecarId)
	return indexer.SidecarId, enclave && tagId == enclaveTagId
}

// The tag that sidecarId's admission has as an enclave which can hold the network's storage: one with a disk that lasts,
// and no enclave of agents. False for any other device.
func enclaveStoreTagOf(state *ConfigState, sidecarId Id) (Id, bool) {
	row := state.SidecarRow(sidecarId)
	admission, enclave := ConfigRowEnclaveAdmission(row)
	if !enclave || admission.Agents || row.GetCapabilities()&configCapabilityPersistentDisk == 0 {
		return Id{}, false
	}
	return admission.EnclaveTagId, true
}

// Takes the next step of the storage's arrival on this enclave, and answers the wait before the one after it. False where
// this Sidecar is no enclave that the network's log names while its storage is in use elsewhere. Under the join's passLock.
func (self *Sidecar) arriveEnclaveStore(ctx context.Context, device *SidecarStorageDeviceSettings) (wait time.Duration, arrives bool) {
	component, identity, networkId := self.storageComponent(), self.currentIdentity(), self.enrolledNetworkId()
	if component == nil || identity == nil || networkId == nil {
		return 0, false
	}
	volume, confined := component.fs.(storageIndexerVolume)
	if !confined {
		return 0, false
	}
	inUse, initialized := self.storageJoinInUse()
	record, err := self.storageStateRecord()
	if err != nil || !initialized {
		return 0, false
	}
	elsewhere := inUse.Mode == StorageModeNetwork && inUse.HolderId != nil && *inUse.HolderId != identity.SidecarId
	if !elsewhere || !self.logNamesStore(identity.SidecarId) || !volume.indexerHolds(*networkId) {
		if record.StoreHome != nil {
			// it was named no longer, or its own store is the one in use by now
			if err := self.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreHome = nil }); err != nil {
				self.log.Warningf("[storage]the end of the storage's arrival here was not recorded: %s", err)
			}
			component.reconcile()
		}
		return 0, false
	}
	if err := self.takeEnclaveLog(ctx, component, *networkId, inUse); err != nil && ctx.Err() == nil {
		self.log.Infof("[storage]the network's storage did not arrive here yet: %s", err)
	}
	return device.ListenRetryInterval, true
}

// Whether the log that this device verified names sidecarId the network's store.
func (self *Sidecar) logNamesStore(sidecarId Id) bool {
	state, err := self.verifiedConfigState()
	if err != nil {
		return false
	}
	indexer, named := state.StoreIndexer()
	return named && indexer.SidecarId == sidecarId
}

// Opens the empty store on this enclave's disk and brings the network's log into it, up to the old holder's stop.
func (self *Sidecar) takeEnclaveLog(ctx context.Context, component *storageComponent, networkId Id, inUse StorageStoreRef) error {
	follower := self.ConfigFollower()
	if follower == nil || follower.Client() == nil {
		return ErrStorageRefused
	}
	if err := follower.Client().CatchUp(ctx); err != nil {
		return err
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return err
	}
	identity := self.currentIdentity()
	if identity == nil || !storageJoinStateOf(state, inUse) {
		return ErrStorageRefused
	}
	destination := storageHomeRef(state, identity.SidecarId)
	kept := storageStateStoreRef(destination.clone())
	if record, err := self.storageStateRecord(); err != nil {
		return err
	} else if record.StoreHome == nil || !storageSameStore(StorageStoreRef(*record.StoreHome), destination) {
		// the disk has room for one store, so this one has no directory of its own beside another
		if err := self.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreHome = &kept }); err != nil {
			return err
		}
	}
	component.reconcile()
	service := component.Service()
	if service == nil || service.networkId != networkId {
		return ErrStorageStoreUnreachable
	}
	handle := self.StoreHandle(inUse)
	if err := handle.Err(); err != nil {
		return err
	}
	source, ok := handle.logClient.(ConfigLogHandoffSource)
	if !ok {
		return ErrStorageStoreUnreachable
	}
	sequencer := service.ConfigSequencer()
	_, err = sequencer.TakeOverLog(ctx, networkId, &ConfigLogTakeOverArgs{
		Source: source, GenesisSha256: bytes.Clone(state.genesisChain[:]), Floor: state.Pin(), Restarts: true,
		ConfigPushes: func(_ context.Context, base *bridge.ProjectionHeader) ([][]byte, error) {
			pushes, err := self.storageConfigPushes(state)
			if err != nil {
				return nil, err
			}
			if uint64(len(pushes)) < base.GetConfigVersion() {
				// this enclave's own copy of the settings is behind the log: the next pass has it
				return nil, errors.Join(ErrStorageMoveAway, errors.New("the settings have not arrived here"))
			}
			return pushes[:base.GetConfigVersion()], nil
		},
	})
	if errors.Is(err, ErrConfigHandoffNotStarted) {
		// not held for this enclave, or no more: a restart now would prove nothing
		return errors.Join(err, sequencer.dropRestart(ctx, networkId))
	}
	return err
}

// Whether the store that this device has open only has the network's log on its way in, so that nobody may find it. The copy
// of a log that went to our servers is marked as arriving too, from the first entry that this store reads on there, and that
// store still holds what the other devices read here until each repo has moved: it is hidden only while it comes home.
func (self *Sidecar) storeLogArrives(ctx context.Context, component *storageComponent) bool {
	service := component.Service()
	if service == nil {
		return false
	}
	checkpoint, err := service.ConfigSequencer().checkpointNow(ctx, service.networkId)
	if err != nil {
		return true
	}
	if checkpoint.Arriving == nil || !checkpoint.atHosted() {
		return checkpoint.Arriving != nil
	}
	record, err := self.storageStateRecord()
	return err != nil || record.arrivingAt(self.currentIdentity()) != nil
}
