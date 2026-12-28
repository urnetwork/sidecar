//go:build !sidecar_http && !ios_extension

// What a second device does once its store was given over and it uses the hosted one (storage_upgrade_second.go):
//
//	moved     each repo that is open there goes here, once the store there proved that it is, and its keys go to whom the
//	          network's log admits
//	together  the sessions, agents, mailbox, address list and listeners, each into the network's own, read from the closed
//	          store here. Every pass can be repeated. Then a pass that only compares, until it finds nothing missing
//	kept      nothing that was brought together is freed here, nor what stayed: this device counts it, and the storage page
//	          offers to delete it. The sessions and the mailbox may not go before the servers' repairs of findings 112 and
//	          113, and the others are small
//	ended     the designation, by a retirement that names the merge entry. The store here is set aside then: closed, never
//	          used, never merged, and with everything in it that wasn't freed
//
// A thing that can't be brought together keeps the move going, and the others with it.

package sidecar

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Something of this device's is not all with the hosted store yet.
var errStorageSecondMissing = fmt.Errorf("%w: not everything of this device was brought together yet", ErrStorageMoveAway)

// Where each repo of this device ends.
func (self *storageSecondRun) targets() map[Id]Id {
	targets := map[Id]Id{}
	for _, repo := range self.migration.Repos {
		if repo.Step != SidecarMigrationStepSkipped {
			targets[repo.RepoId] = repo.RepoId
		}
	}
	for _, pair := range self.migration.Second.Pairs {
		targets[pair.RepoId] = pair.WithRepoId
	}
	return targets
}

// What the merge of a pair is given. open has made both sides.
func (self *storageSecondRun) mergeArgs(pair *SidecarMigrationPair) *StorageMergeArgs {
	args := self.engine.args
	return &StorageMergeArgs{
		MigrationId: self.migration.MigrationId, Kind: pair.Kind,
		Source: self.move.source.Repo(pair.RepoId), Destination: self.move.destination.Repo(pair.WithRepoId), Targets: self.targets(),
		SourceLabel: storageMigrateSourceLabel(self.migration), Store: args.Store, Config: args.Config,
		ScratchDir: args.ScratchDir, GitPath: args.GitPath, LeaveBehind: true, Settings: self.engine.mergeSettings,
	}
}

// The sessions' merge, over evs on both sides, and with the text that this device itself held back.
func (self *storageSecondRun) vaultSeam() (*RecordVaultMergeSeam, error) {
	sidecar := self.mover.sidecar
	record, err := sidecar.Record()
	if err != nil {
		return nil, err
	}
	_, head, _ := sidecar.computeConfigHead()
	if held := self.home.Config.localHead.Load(); held != nil {
		// this device may follow the network's log by now, whose names are others
		head = held.head
	}
	return &RecordVaultMergeSeam{
		SourceRecord: record.writer.store, WriterName: storageMergeClientNames(self.home.Config.State(), head),
		Settings: sidecar.settings.Record, Clock: sidecar.clock, Random: rand.Reader, Log: sidecar.log,
	}, nil
}

// Brings this device's things together with the network's, frees what moved, and ends the designation.
func (self *storageSecondRun) bringTogether(ctx context.Context) error {
	if !self.migration.Second.Given {
		return ErrStorageMigrationState
	}
	home, err := self.component.judgeMerge(ctx, self.service, self.network)
	if err != nil {
		return storageSecondPending(err)
	}
	switch home {
	case storageMergeHomeGiven:
	case storageMergeHomeSetAside:
		// the retirement stands, and the record is older than that
		return self.finish()
	default:
		return storageSecondPending(ErrStorageMergeNotDesignated)
	}
	if err := self.open(ctx); err != nil {
		return storageSecondPending(err)
	}
	var failed error
	for _, pair := range self.pairs() {
		if err := self.bringPair(ctx, pair); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			failed = errors.Join(failed, fmt.Errorf("%s: %w", pair.Kind, err))
		}
	}
	for _, repo := range self.migration.Repos {
		if err := self.freeRepo(ctx, repo); err != nil {
			if ctx.Err() == nil && self.deletedThere(repo.RepoId) {
				// deleted there since it opened. The move ends without it
				err = self.endDeleted(repo)
			}
			if err == nil {
				continue
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			failed = errors.Join(failed, fmt.Errorf("repo %s: %w", repo.RepoId, err))
		}
	}
	if failed != nil {
		return storageSecondPending(failed)
	}
	if err := self.retire(ctx); err != nil {
		return storageSecondPending(err)
	}
	return self.finish()
}

// The pairs in the order they're brought together: the address list after the mailbox that it names.
func (self *storageSecondRun) pairs() []*SidecarMigrationPair {
	order := []protocol.RepoKind{
		protocol.RepoKind_REPO_KIND_VAULT, protocol.RepoKind_REPO_KIND_AGENTS, protocol.RepoKind_REPO_KIND_MAILBOX,
		protocol.RepoKind_REPO_KIND_MAILCFG, protocol.RepoKind_REPO_KIND_LISTENERS,
	}
	pairs := slices.Clone(self.migration.Second.Pairs)
	slices.SortStableFunc(pairs, func(a *SidecarMigrationPair, b *SidecarMigrationPair) int {
		return slices.Index(order, a.Kind) - slices.Index(order, b.Kind)
	})
	return pairs
}

// What makes this device an admin of the network's vault, nothing where it is one. Another device of the person's made
// that vault, and only an admin of it closes a merge stream there; a consented device of its owner may add itself (§8.8).
func storageSecondVaultAdmin(there *protocol.AclRepo, ownId Id) []storageSecondStatement {
	if storageRepoAdminIs(there, ownId) {
		return nil
	}
	return []storageSecondStatement{{
		signedType: bridge.SignedType_SIGNED_REPO_ADMIN,
		body: &protocol.RepoAdmin{
			RepoId: there.GetRepoId(), SidecarId: ownId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD,
		},
	}}
}

// Merges a pair and compares, until nothing is missing. What can't be carried is counted, and stays here.
func (self *storageSecondRun) bringPair(ctx context.Context, pair *SidecarMigrationPair) error {
	if pair.Compared {
		return nil
	}
	hosted, err := self.hosted.Refresh(ctx)
	if err != nil {
		return err
	}
	hostedAcl, err := hosted.Acl()
	if err != nil {
		return err
	}
	if there := hostedAcl.Repo(pair.WithRepoId); there == nil || storageSecondDeleted(there) {
		// it isn't made anew by itself: somebody deleted it
		return fmt.Errorf("%w: the network's own was deleted", ErrStorageMergeDeletedThere)
	}
	merge := StorageMerges().Lookup(pair.Kind)
	if pair.Kind == protocol.RepoKind_REPO_KIND_VAULT {
		if admins := storageSecondVaultAdmin(hostedAcl.Repo(pair.WithRepoId), self.identity.SidecarId); len(admins) != 0 {
			if err := self.mover.fileAt(ctx, self.hosted, admins...); err != nil {
				return err
			}
		}
		seam, err := self.vaultSeam()
		if err != nil {
			return err
		}
		merge = NewRecordVaultMerge(seam)
	}
	if merge == nil {
		return fmt.Errorf("%w: no merge of a %s repo", ErrStorageMergeRefused, pair.Kind)
	}
	return self.mergePair(ctx, pair, merge)
}

// bringPair with the kind's merge. The pair is through only once a pass that wrote nothing found nothing missing.
func (self *storageSecondRun) mergePair(ctx context.Context, pair *SidecarMigrationPair, merge StorageMergeFunc) error {
	if _, err := merge(ctx, self.mergeArgs(pair)); err != nil {
		return err
	}
	compare := self.mergeArgs(pair)
	compare.Compare = true
	result, err := merge(ctx, compare)
	if err != nil {
		return err
	}
	if 0 < result.Missing {
		// a mail that was handed over is missing until the network's mailbox took it in
		return errStorageSecondMissing
	}
	pair.Compared, pair.BehindCount = true, result.Behind
	return self.save()
}

// Frees a moved repo here and hands on its keys, each step proving that the hosted store has it open.
func (self *storageSecondRun) freeRepo(ctx context.Context, repo *SidecarMigrationRepo) error {
	for !repo.Finished() {
		next := repo.Step
		switch repo.Step {
		case SidecarMigrationStepFreeing:
			step, err := self.moveOf(repo).finishMergeSource(ctx, repo)
			if err != nil {
				return err
			}
			next = step
		case SidecarMigrationStepDelivering:
			result, err := self.moveOf(repo).deliverMergeKeys(ctx, repo)
			if err != nil {
				return err
			}
			if result.Waiting != 0 {
				return ErrStorageMigrateKeysWaits
			}
			next = SidecarMigrationStepFreed
		default:
			return fmt.Errorf("%w: step %q", ErrStorageMigrationState, repo.Step)
		}
		if next == repo.Step {
			return errStorageSecondMissing
		}
		repo.Step = next
		if err := self.save(); err != nil {
			return err
		}
	}
	return nil
}

// Ends a repo that the network deleted before this device was through with it: nobody is handed its keys any more, and what
// wasn't freed here stays.
func (self *storageSecondRun) endDeleted(repo *SidecarMigrationRepo) error {
	if repo.Step == SidecarMigrationStepDelivering {
		repo.Step = SidecarMigrationStepFreed
		return self.save()
	}
	return self.leaveHere(repo)
}

// Ends this device's designation by the move of its merge entry, once the network's log holds that entry as this
// device's own.
func (self *storageSecondRun) retire(ctx context.Context) error {
	hosted, err := self.hosted.Refresh(ctx)
	if err != nil {
		return err
	}
	ownId := self.identity.SidecarId
	if !hostedStorageComesFrom(hosted, ownId) {
		return nil
	}
	entry, given := hosted.HostedStoreMerge(ownId)
	if !given || entry.SourceGenesisSha256 != [sha256.Size]byte(self.migration.Source.GenesisSha256) {
		return fmt.Errorf("%w: the network's log doesn't hold this device's merge entry", ErrStorageMigrationState)
	}
	if err := self.mover.fileAt(ctx, self.hosted, storageSecondStatement{
		signedType: bridge.SignedType_SIGNED_INDEXER_SET,
		body: &protocol.IndexerSet{
			SidecarId: ownId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_HOSTED, Retire: true,
			// a record from a backup can be of an earlier move
			Merge: &protocol.HostedMerge{MigrationId: entry.MigrationId.Bytes()},
		},
	}); err != nil {
		return err
	}
	if hostedStorageComesFrom(self.hosted.Config.State(), ownId) {
		return fmt.Errorf("%w: the network's log doesn't show the end yet", ErrStorageMoveAway)
	}
	return nil
}

// The record says done, and what this device keeps is counted. The next judgement sets the store here aside.
func (self *storageSecondRun) finish() error {
	for _, pair := range self.migration.Second.Pairs {
		self.migration.KeptCount += 1
		self.migration.KeptByteCount += pair.ByteCount
	}
	self.migration.State = SidecarMigrationDone
	if err := self.save(); err != nil {
		return err
	}
	self.component.merge.wakeUp()
	self.mover.sidecar.StorageChanged()
	return nil
}
