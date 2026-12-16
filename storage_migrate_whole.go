//go:build !ios_extension && !sidecar_http

// Whole moves (§11.13.1's moves row; D-TEST-20; §20's upgrade and downgrade): a store's every repo with its log and its
// config, in §19.10's order, into a destination with no log of its own, which verifies the log from its Genesis and
// continues it (§7.9's handoff row): the designating device's island into the store indexer, a store move, a store
// indexer's removal into one device's island, the first local store into an upgraded network's hosted store, a
// downgrade and an import into a new holder.
//
//	propose  ProposeWhole records the move pending with its repos in §19.10's order, so the bar shows it (§11.13.1's
//	         bar row) and the wizard can name it: the source's Genesis must be known, and the destination's, where
//	         given, must be the same, since the destination continues the source's log; a destination that names none
//	         (the hosted store before an upgrade's first move) takes the source's
//	run      refused (errStorageMigrateWholeIncomplete, an ErrStorageMigrationIncomplete) before anything moves or is
//	         recorded, at Start and at any later run, until the handover below is wired
//
// Incomplete: the log handed over first, the source's holder sequencing until the destination holds every entry and then
// stopping at its tip, the destination verifying it from its Genesis (VerifyConfigHandoff) and writing it
// (ConfigSequencer.WriteRun) before it sequences on, which no route on a held store takes yet (a held store's log
// routes are delta, projection and reseed alone; api's adopt is the hosted store's); the config next; then each repo
// through the pieces already built for it, PlaceWholeMigration, BindWholeMigrationSource and NewStorageWholeGkmGroups
// over a frozen source (OpenStorageWholeGkmSource, FreezeStorageWholeGkmWrites, OpenStorageWholeGkmDestination); the
// fresh destination's own store, which an indexer holding an island of its own opens beside it at
// StorageStoreDirectoryName(networkId, genesis) (storage_component.go's second store); the adopt at the end of an
// upgrade's first move, and a downgrade's destination holder pulling.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
)

// A whole move's run, refused before anything moves: see the file header.
var errStorageMigrateWholeIncomplete = fmt.Errorf("%w: a whole move's log handover, config and repo copy are not wired", ErrStorageMigrationIncomplete)

// Records a whole move of proposal's source pending: every repo, in §19.10's order, after the log and the config. Its
// run fails closed (the file header). A proposal of an id already held answers the held migration, unchanged.
func (self *StorageMigrationEngine) ProposeWhole(ctx context.Context, proposal *StorageMigrationProposal) (*SidecarMigration, error) {
	if proposal == nil || len(proposal.Source.GenesisSha256) != sha256.Size {
		return nil, fmt.Errorf("%w: a whole move needs its source's Genesis", errInvalidSettings)
	}
	whole := *proposal
	whole.Destinations = storageMigrateCloneStores(proposal.Destinations)
	for i, destination := range whole.Destinations {
		switch {
		case len(destination.GenesisSha256) == 0:
			whole.Destinations[i].GenesisSha256 = bytes.Clone(proposal.Source.GenesisSha256)
		case !bytes.Equal(destination.GenesisSha256, proposal.Source.GenesisSha256):
			return nil, fmt.Errorf("%w: a whole move's destination continues its source's Genesis", errInvalidSettings)
		}
		if storageSameStore(proposal.Source, destination) {
			return nil, fmt.Errorf("%w: a whole move needs two distinct store holders", errInvalidSettings)
		}
	}
	return self.propose(ctx, &whole, true)
}

// §19.10's order of a whole move's repos: on a downgrade the mail repos first, so the person's mail is never the part
// a stopped move leaves behind; otherwise as listed. Stable.
func storageMigrateWholeOrder(reason SidecarMigrationReason, repos []*SidecarMigrationRepo) []*SidecarMigrationRepo {
	ordered := slices.Clone(repos)
	if reason == SidecarMigrationDowngrade {
		slices.SortStableFunc(ordered, func(a *SidecarMigrationRepo, b *SidecarMigrationRepo) int {
			switch {
			case a.Mail == b.Mail:
				return 0
			case a.Mail:
				return -1
			}
			return 1
		})
	}
	return ordered
}
