//go:build !sidecar_http && !ios_extension

// What the storage of a device that started over holds, before the person takes the start over back (owner decision 1245;
// identity_start_over_back.go). Until the new device's keys are kept too, going back would leave what was stored since with
// nobody who could open it, so it is refused while there is anything.
//
//	nothing    no store at the device's place, one that never began, or a log this device started itself in which only
//	           what a device makes by itself stands: the network's config and its listeners
//	stored     any other repo, a deleted one too, since its files can come back for a while: files, mail and its
//	           settings, saved logins, sessions, notes, an agent's register. Whoever put it there
//	an error   a store that doesn't read, and a log that another device started, where nothing says what is older than the
//	           start over. Never "nothing"
//
// It reads the store's log alone, through the service while that is open and by an opening of its own after, and takes no
// lock of the instance's: the act asks while the new device runs, inside its own write, and once the generation has stopped.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// The log at the device's place was started by another device, so what was stored there since the start over can't be told.
var ErrSidecarStorageSinceUnknown = errors.New("this device went on in a storage that another device started, so what was stored since the start over can't be told")

// Runs visit with the state of the store's log at placeId's place, nil for a store that isn't there or never began.
func (self *storageComponent) readLogAt(ctx context.Context, networkId Id, placeId Id, visit func(state *ConfigState, service *StorageService) error) (err error) {
	name := storePlaceName(networkId, placeId)
	service := self.Service()
	if service == nil || service.Directory() != name {
		if _, listed := self.fs.(StorageFsStores); self.fs != nil && !listed {
			return ErrStorageStoreUnreachable
		}
		names, err := self.heldStoreNames(networkId)
		if err != nil {
			return err
		}
		if !slices.Contains(names, name) {
			return visit(nil, nil)
		}
		if service, err = self.openStoreToRead(networkId, placeId); err != nil {
			return err
		}
		defer func() {
			err = errors.Join(err, service.Close())
		}()
	}
	state, err := service.ConfigSequencer().State(ctx, networkId)
	if err != nil {
		return err
	}
	return visit(state, service)
}

// Whether anything was stored at record's place since its device started over. See the file header.
func (self *storageComponent) startOverStored(ctx context.Context, record SidecarNetworkRecord) (bool, error) {
	stored := true
	err := self.readLogAt(ctx, record.NetworkId, record.StorePlaceId, func(state *ConfigState, _ *StorageService) (err error) {
		stored, err = storedSinceStart(state, record.SidecarId)
		return err
	})
	if err != nil {
		return false, err
	}
	return stored, nil
}

// Whether the log at state, which sidecarId started, names a repo that a device doesn't make by itself.
func storedSinceStart(state *ConfigState, sidecarId Id) (bool, error) {
	if state == nil {
		return false, nil
	}
	if !bytes.Equal(state.Genesis().GetOwnerSidecarId(), sidecarId.Bytes()) {
		return false, ErrSidecarStorageSinceUnknown
	}
	acl, err := state.Acl()
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(acl.RepoIds(), func(repoId Id) bool {
		switch acl.Repo(repoId).GetKind() {
		case protocol.RepoKind_REPO_KIND_CONFIG, protocol.RepoKind_REPO_KIND_LISTENERS:
			return false
		}
		return true
	}), nil
}
