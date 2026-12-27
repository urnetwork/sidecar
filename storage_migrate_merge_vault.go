//go:build !ios_extension && !sidecar_http

// A member's vault merged between two stores of their own logs (§11.12's vault row, §11.13.1's clash and boundary
// rows): the record's vault merge (record_merge.go) bound to the clients a move opened, its source and its destination
// each through this device's own client and judged at its own log's verified state. The merge asks what its header says
// of this device there: a reader of the source's vault, and a consented writer and repo admin of the destination's,
// which another of the member's devices may have made: this device then files its own admin row there first, as an
// erasure in a vault has it do (record_erase.go), and a device that is no consented writer of it files none and is
// refused. A source whose entries another device wrote that the destination's log does not name refuses before it
// writes, and the vault then offers skip alone in that move.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The merge's journals and merge refs under the mover's store, kept from run to run, so a rerun after a kill finds
// what the last one deposited.
const (
	storageMigrationVaultSourceDirectory      = "vault-merge-source"
	storageMigrationVaultDestinationDirectory = "vault-merge-destination"
)

// The vault merge from source, whose Genesis's SHA-256 its EvsMoved names, into destination. A store that does not
// answer is the run's to try again; only what the merge or the destination's log refuses takes merge out of the clash.
func (self *Sidecar) storageMigrationVaultMerge(source *StorageMigrationStoreClients, destination *StorageMigrationStoreClients, sourceGenesis [sha256.Size]byte) StorageMergeFunc {
	bind := func(ctx context.Context, store SidecarStore, clients *StorageMigrationStoreClients, name string) (*RecordEvsStreams, func() RecordAuthView, error) {
		state, err := clients.Refresh(ctx)
		if err != nil {
			return nil, nil, err
		}
		directory, err := store.Directory(name, "")
		if err != nil {
			return nil, nil, err
		}
		streams, err := NewRecordEvsStreams(&RecordEvsStreamsArgs{Client: clients.Evs, Store: directory})
		if err != nil {
			return nil, nil, err
		}
		return streams, func() RecordAuthView { return newConfigRecordAuth(state, self.clock.Now()) }, nil
	}
	sidecarId := destination.driver.expected.SidecarId
	return func(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
		if args == nil || args.Destination == nil || args.Store == nil {
			return nil, recordMergeRefused("no destination or store")
		}
		if err := self.storageMigrationVaultAdmin(ctx, destination, args.Destination.RepoId(), sidecarId); err != nil {
			return nil, err
		}
		from, fromAuth, err := bind(ctx, args.Store, source, storageMigrationVaultSourceDirectory)
		if err != nil {
			return nil, err
		}
		to, toAuth, err := bind(ctx, args.Store, destination, storageMigrationVaultDestinationDirectory)
		if err != nil {
			return nil, err
		}
		merge := NewRecordVaultMerge(&RecordVaultMergeSeam{
			SidecarId: sidecarId,
			Bind: func(ctx context.Context, args *StorageMergeArgs) (*RecordVaultMergeBinding, error) {
				return &RecordVaultMergeBinding{
					Source: from, SourceAuth: fromAuth, Destination: to, DestinationAuth: toAuth, SourceGenesisSha256: sourceGenesis[:],
				}, nil
			},
			Sign:     self.Sign,
			Settings: self.settings.Record,
			Clock:    self.clock,
			Log:      self.log,
		})
		return merge(ctx, args)
	}
}

// Has this device administer the vault it merges into: its own admin row filed in the destination's log, where it has
// none and that log takes one from it.
func (self *Sidecar) storageMigrationVaultAdmin(ctx context.Context, destination *StorageMigrationStoreClients, vaultId Id, sidecarId Id) error {
	state, err := destination.Refresh(ctx)
	if err != nil {
		return err
	}
	admin := storageMergeVaultAdmin(state, vaultId, sidecarId, self.clock.Now())
	if admin == nil {
		return nil
	}
	err = destination.file(ctx, bridge.SignedType_SIGNED_REPO_ADMIN, admin)
	if errors.Is(err, ErrConfigRefused) || errors.Is(err, errStorageMergePresence) {
		return recordMergeRefused("this device administers no vault there: %v", err)
	}
	return err
}

// The admin row sidecarId files of itself before it merges into vaultId, nil where it administers the vault already and
// where it is no consented writer of it, which the merge then refuses.
func storageMergeVaultAdmin(state *ConfigState, vaultId Id, sidecarId Id, at time.Time) *protocol.RepoAdmin {
	auth := newConfigRecordAuth(state, at)
	if !recordLogIsAVault(auth, vaultId) || !recordIngests(auth, sidecarId, vaultId) || auth.Admins(vaultId, sidecarId) {
		return nil
	}
	return &protocol.RepoAdmin{RepoId: vaultId.Bytes(), SidecarId: sidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD}
}
