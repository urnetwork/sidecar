//go:build !ios_extension && !sidecar_http

// Whole moves (§11.13.1's moves row; D-TEST-20; §20's upgrade and downgrade): a store's every repo with its log and its
// config, in §19.10's order. What is built here is the order a whole move's repos take; the log's handover and the
// config's, gkm's objects byte for byte, api's adopt at the end of an upgrade's first move, and the renewal twin's way
// back are not, and a whole move fails closed with ErrStorageMigrationIncomplete before anything moves (the brief's
// draft-phase rule: a check not built fails closed).
//
// Incomplete: the log handed over first through the log core's Moved hook (storage-log-sequencer's holder sequencing
// until the destination holds every entry), the config next, gkm's repos (storage-migrate-routes' POST
// /gkm/repos/<id>/migrate), the adopt (FakeApi until storage-log-adopt-server), and a downgrade's destination holder
// pulling.

package sidecar

import (
	"context"
	"slices"
)

// A whole move: every repo of proposal's source, in §19.10's order, after the log and the config.
func (self *StorageMigrationEngine) ProposeWhole(ctx context.Context, proposal *StorageMigrationProposal) (*SidecarMigration, error) {
	return nil, ErrStorageMigrationIncomplete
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
