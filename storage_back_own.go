//go:build !sidecar_http && !ios_extension

// An export of the very storage that is in use (storage_bring_back.go). Its log is the one this device follows, at an earlier
// place, so nothing of it can be merged by id: what is there by the same id went on since. It is opened apart instead, only
// read, and what is missing here is copied out of it:
//
//	copy     the checked export whole, in a store of its own on this device's disk, at a directory that its own id names.
//	         No other device reaches it, no move names it, and storage.state doesn't know it
//	log      it takes no entry and no write: the recovery its restore recorded is never finished, so its gate stays shut
//	clients  a device that the copy's log lets in reads it with its own keys, those of repos that were deleted since from
//	         the wraps the copy holds for it. A device that was let in later reads it as the store's own host, and opens what
//	         its keys of today open. What neither opens is shown as closed
//	alarms   none: that this log ends before the one in use is what an old export is, and no fork
//	end      the copy, its clients' state and their keys are deleted, when all came in or the person lets go of it
//
// An export whose log isn't a part of the one this device follows is refused as damaged, whoever signed it.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
)

// Names the copy's directory: no Genesis has it.
func storageBackCopyMark(exportId Id) []byte {
	sum := sha256.Sum256(append([]byte("ur storage back copy/"), exportId.Bytes()...))
	return sum[:]
}

// The scope of the clients of a copy.
func storageBackCopyScope(exportId Id) [sha256.Size]byte {
	return sha256.Sum256(append([]byte("ur storage back clients/"), exportId.Bytes()...))
}

// Whether the export's log is a part of the log this device follows, as far as this device can say.
func storageBackOwnChain(own *ConfigState, offer *StorageImportOffer) error {
	if _, err := own.At(offer.Reader.Manifest().GetTip()); errors.Is(err, ErrGkmAuthOffChain) {
		return fmt.Errorf("%w: its log is not a part of this storage's", ErrStorageExportInvalid)
	}
	// one ahead of what this device has read was made a moment ago by another; one before what it retains can't be told
	return nil
}

// No room for the copy on this device's disk.
var errStorageBackRoom = errors.New("storage: this device's disk has no room for the export")

// Whether the disk has room for byteCount more beside the reserve every store leaves.
func (self *storageComponent) checkBackRoom(storageFs StorageFs, directory string, byteCount int64) error {
	root, err := storageFs.OpenStorageRoot(directory)
	if err != nil {
		return err
	}
	defer root.Close()
	space, err := root.DiskSpace()
	if err != nil || space == nil {
		// a disk that doesn't say, as a browser's: the copy itself finds out
		return nil
	}
	if space.FreeByteCount-self.sidecar.storageSettings().ReserveByteCount < byteCount {
		return errStorageBackRoom
	}
	return nil
}

// Copies the checked export onto this device's disk: see the file header. A repeat after a kill goes on.
func (self *Sidecar) copyStorageBack(ctx context.Context, offer *StorageImportOffer, recoveryId Id, byteCount int64) error {
	component := self.storageComponent()
	if component == nil || !component.holdsStores() {
		return errStorageNoEngines
	}
	exportId, err := IdFromBytes(offer.Reader.Manifest().GetExportId())
	if err != nil {
		return fmt.Errorf("%w: the export names no id", ErrStorageExportInvalid)
	}
	storageFs, err := component.storesFs()
	if err != nil {
		return err
	}
	directory := StorageStoreDirectoryName(offer.Reader.NetworkId(), storageBackCopyMark(exportId))
	if err := component.checkBackRoom(storageFs, directory, byteCount); err != nil {
		return err
	}
	backend, err := OpenStorageBackend(storageFs, directory, self.clock, nil)
	if err != nil {
		return err
	}
	_, err = RestoreStorageRecovery(ctx, &StorageRecoverRestoreArgs{
		Backend: backend, Offer: offer, RecoveryId: recoveryId, Origin: SidecarActConfirmed,
		Barrier: func(barrier StorageRecoverBarrier, recoveryId Id) error {
			testHookBarrier("storage_back.copy", string(barrier))
			return nil
		},
	})
	return errors.Join(err, backend.Close())
}

// A picked export, open to be read.
type storageBackSource struct {
	evs *EvsClient
	// its log's state, and the names its settings give its repos
	state *ConfigState
	names map[Id]string
	close func()
}

// The repo's files and refs there.
func (self *storageBackSource) repo(repoId Id) *EvsRepo {
	return self.evs.Repo(repoId)
}

// Opens the copy: see the file header.
func (self *Sidecar) openStorageBackCopy(ctx context.Context, record *storageBackRecord) (_ *storageBackSource, err error) {
	component, identity := self.storageComponent(), self.storageMigrationIdentity(nil)
	if component == nil || !component.holdsStores() || identity == nil || self.instance == nil {
		return nil, errStorageBackAway
	}
	storageFs, err := component.storesFs()
	if err != nil {
		return nil, err
	}
	mark := storageBackCopyMark(record.SourceId)
	// the log as the copy has it, before anything serves it
	backend, err := OpenStorageBackend(storageFs, StorageStoreDirectoryName(identity.NetworkId, mark), self.clock, nil)
	if err != nil {
		return nil, err
	}
	state, err := func() (*ConfigState, error) {
		cluster, err := backend.BlobStore().FirstCluster()
		if err != nil {
			return nil, err
		}
		_, state, err := storageExportLog(ctx, identity.NetworkId, cluster)
		return state, err
	}()
	if err := errors.Join(err, backend.Close()); err != nil {
		return nil, err
	}
	var recovery *StorageRecovery
	service, err := OpenStorageService(&StorageServiceArgs{
		NetworkId: identity.NetworkId, GenesisSha256: mark, Fs: storageFs, Engines: component.engines, Settings: self.storageSettings(),
		AppHost: component.appHost, Clock: self.clock, Limits: self, ResumeMigrations: resumeStorageRecoveryInto(&recovery), Log: self.log,
	})
	if err != nil {
		return nil, err
	}
	closes := []func(){func() {
		if err := closeRestoredService(service, recovery); err != nil {
			self.log.Warningf("[storage]an export's copy closed with an error: %s", err)
		}
	}}
	source := &storageBackSource{state: state, close: func() {
		for _, close := range slices.Backward(closes) {
			close()
		}
	}}
	defer func() {
		if err != nil {
			source.close()
		}
	}()
	service.SetAppOpen(true)
	if storageJoinAdmits(state, identity, self.clock.Now()) {
		clients, err := self.openStorageBackClients(ctx, record.SourceId, service, identity, state)
		if err != nil {
			return nil, err
		}
		closes = append(closes, clients.Close)
		source.evs = clients.Evs
		if source.names, err = clients.repoNames(ctx, state); err != nil {
			return nil, err
		}
		return source, nil
	}
	return source, self.openStorageBackAsHost(ctx, record, service, identity, source)
}

// The copy's clients for a device its log lets in.
func (self *Sidecar) openStorageBackClients(ctx context.Context, exportId Id, service *StorageService, identity *SidecarIdentity, state *ConfigState) (*StorageMigrationStoreClients, error) {
	genesis := state.genesisChain
	ref := StorageStoreRef{Mode: StorageModeIsland, HolderId: &identity.SidecarId, GenesisSha256: slices.Clone(genesis[:])}
	handle := NewStorageInProcessStoreHandle(ref, service, &StoragePeer{
		NetworkId: identity.NetworkId, ClientId: identity.ClientId, SidecarId: identity.SidecarId, InProcess: true,
	})
	log, err := handle.LogClient()
	if err != nil {
		return nil, err
	}
	initial, configRepoId, err := storageMigrationCheckGenesis(ctx, log, identity.NetworkId, genesis)
	if err != nil {
		return nil, err
	}
	clientCtx, cancel := context.WithCancel(ctx)
	opened, err := self.openStorageMigrationClients(
		clientCtx, ref, true, handle, log, initial, identity, genesis, configRepoId, storageBackCopyScope(exportId),
		nil, &storageImportRecovery{sidecar: self, identity: identity, copied: true},
	)
	if err != nil {
		cancel()
		return nil, err
	}
	opened.cancel, opened.release = cancel, func() {}
	return opened, nil
}

// Reads the copy as a device that its log lets in, with the keys and the log that this device has of the storage today. The
// copy is this device's own disk, so nobody is asked and nobody learns of it.
func (self *Sidecar) openStorageBackAsHost(ctx context.Context, record *storageBackRecord, service *StorageService, identity *SidecarIdentity, source *storageBackSource) error {
	client := self.EvsClient()
	if client == nil {
		return errStorageBackAway
	}
	state := source.state
	hostId, found := record.SignerId, false
	if _, found = state.standingSidecar(hostId, state.TimeMs()); !found {
		for _, sidecarId := range state.SidecarIds() {
			if row, standing := state.standingSidecar(sidecarId, state.TimeMs()); standing && !configRowPaired(row) {
				hostId, found = sidecarId, true
				break
			}
		}
	}
	if !found {
		return fmt.Errorf("%w: its log lets no device in", ErrStorageExportInvalid)
	}
	ref := StorageStoreRef{Mode: StorageModeIsland, HolderId: &hostId, GenesisSha256: slices.Clone(state.genesisChain[:])}
	endpoint := NewStorageInProcessStoreHandle(ref, service, &StoragePeer{
		NetworkId: identity.NetworkId, ClientId: identity.ClientId, SidecarId: hostId, InProcess: true,
	}).Evs()
	store, err := self.instance.Store(&identity.NetworkId).Directory(storageMigrationClientsDirectoryName(storageBackCopyScope(record.SourceId)), storageMigrationClientsClass)
	if err != nil {
		return err
	}
	evsStore, err := store.Directory("evs", evsComponentName)
	if err != nil {
		return err
	}
	if source.evs, err = NewEvsClient(&EvsClientArgs{
		NetworkId: identity.NetworkId, EvsUrl: endpoint.Url, Transport: endpoint.Transport, PeerAuthenticated: endpoint.PeerAuthenticated,
		ServiceToken: endpoint.Token, ForgetServiceToken: endpoint.ForgetToken, Sign: client.args.Sign, Identity: client.args.Identity,
		Gkm: client.args.Gkm, Config: client.args.Config, Store: evsStore, Settings: self.settings.Evs, Clock: self.clock, Log: self.log,
	}); err != nil {
		return err
	}
	closeStore := source.close
	source.close = func() {
		source.evs.Close()
		closeStore()
	}
	source.names = map[Id]string{}
	base := state.Base()
	acl, err := state.Acl()
	if err != nil || base == nil {
		return err
	}
	configRepoId, ok := acl.ConfigRepoId()
	if !ok {
		return nil
	}
	heads, err := NewEvsConfigHeadReader(&EvsConfigHeadReaderArgs{Repo: source.evs.Repo(configRepoId)})
	if err != nil {
		return err
	}
	head, err := heads.ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
	if err != nil {
		// the settings then don't open with today's keys: the names of today stand for the repos that still are
		self.log.Infof("[storage]the names in an export did not open: %s", err)
		if names, ok := self.RepoNames(); ok {
			source.names = names
		}
		return ctx.Err()
	}
	source.names, err = head.RepoNames()
	return err
}

// Deletes the copy of an export, its clients' state and their keys. Nothing of it left is done.
func (self *Sidecar) removeStorageBackCopy(ctx context.Context, exportId Id) error {
	component, identity := self.storageComponent(), self.currentIdentity()
	if component == nil || !component.holdsStores() || identity == nil {
		return errStorageBackAway
	}
	storageFs, err := component.storesFs()
	if err != nil {
		return err
	}
	if err := removeStorageStore(ctx, storageFs, StorageStoreDirectoryName(identity.NetworkId, storageBackCopyMark(exportId))); err != nil {
		return err
	}
	return self.forgetStorageClients(identity.NetworkId, storageBackCopyScope(exportId))
}
