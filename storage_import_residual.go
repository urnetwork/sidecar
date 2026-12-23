//go:build !sidecar_http && !sidecar_page && !ios_extension

// An import's residual (§11.12's residual row; D-EVS-79): an export keeps the keys every erasure after it destroyed,
// so once an export is restored each device re-applies each ERASE it holds that the export predates, and the storage
// screen says an export is a copy outside erasure's reach.
//
//	predates  the manifest names the version of every ref the export copied up to, each repo's erasure ref among them
//	          (EvsErasureRefId). An ERASE committed on that ref past that version is one the export predates; a repo
//	          the export holds no erasure ref of predates every ERASE of it
//	again     the device sends each such ERASE again, oldest first, with the erasure id, keys, complete flag and note
//	          it committed with. An ERASE whose keys are gone already answers NOTHING_TO_ERASE, which counts done, so
//	          two devices, or one device twice after a kill, send the same ones harmlessly
//	complete  a completion ERASE names its key anew from what the restored ref then holds (evs_erase_completion.go's
//	          evsCompletionKeyAgain), after the ERASEs before it went again; where the ref gives none, there is
//	          nothing to complete and it is skipped
//
// This file holds no key and no ledger. Incomplete: the ERASEs a device holds are the ones it read of a repo's erasure
// ref before the restore (EvsRepo.ReadErasures), which each eraser keeps by its own rule (record_erase.go,
// mail_erase.go); no component yet keeps them across a restore or calls Reapply at an import's end on every device.

package sidecar

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// What an import leaves every device to do. Immutable.
type StorageImportResidual struct {
	ExportId Id
	// The export's snapshot instant.
	Time time.Time
	// repo, ref: the version the export copied up to
	heads map[[2]Id]uint64
}

// The residual of an export, from its manifest.
func NewStorageImportResidual(manifest *protocol.EvsStoreManifest) *StorageImportResidual {
	residual := &StorageImportResidual{Time: time.UnixMilli(manifest.GetTimeMs()).UTC(), heads: map[[2]Id]uint64{}}
	if exportId, err := IdFromBytes(manifest.GetExportId()); err == nil {
		residual.ExportId = exportId
	}
	for _, repo := range manifest.GetRepos() {
		repoId, err := IdFromBytes(repo.GetRepoId())
		if err != nil {
			continue
		}
		for _, ref := range repo.GetRefs() {
			refId, err := IdFromBytes(ref.GetRefId())
			if err != nil {
				continue
			}
			residual.heads[[2]Id{repoId, refId}] = ref.GetVersion()
		}
	}
	return residual
}

// The version of repoId's erasure ref the export copied up to, 0 where it holds none.
func (self *StorageImportResidual) ErasureVersion(repoId Id) uint64 {
	return self.heads[[2]Id{repoId, EvsErasureRefId(repoId)}]
}

// Whether the export predates a committed ERASE of repoId, so a device holding it sends it again.
func (self *StorageImportResidual) Predates(repoId Id, erasure *EvsErasure) bool {
	return erasure != nil && self.ErasureVersion(repoId) < erasure.Version
}

// The ERASEs of repoId among held, the ones a device holds, that the export predates, oldest first: what the device
// sends again, under its own signature, so none that it can't vouch for (evs_erase_judged.go).
func (self *StorageImportResidual) Due(repoId Id, held []*EvsErasure) []*EvsErasure {
	due := []*EvsErasure{}
	for _, erasure := range held {
		if self.Predates(repoId, erasure) && !erasure.Unchecked {
			due = append(due, erasure)
		}
	}
	slices.SortStableFunc(due, func(a *EvsErasure, b *EvsErasure) int { return cmp.Compare(a.Version, b.Version) })
	return due
}

// A repo as a residual sends its ERASEs again: *EvsRepo, on the restored store.
type StorageResidualRepo interface {
	// The repo's id.
	RepoId() Id
	// The committed ERASEs of the repo's erasure ref after afterVersion, oldest first.
	ReadErasures(ctx context.Context, afterVersion uint64) ([]*EvsErasure, error)
	// Commits an ERASE; one whose keys are gone already is no error.
	Erase(ctx context.Context, args *EvsEraseArgs) (*EvsEraseResult, error)
}

// Sends again, on the restored repo, each ERASE among held that the export predates: see the file header. The count
// is of the ERASEs that committed; the rest found their keys gone, or nothing to complete. An error stops it, and a
// rerun sends them all again.
func (self *StorageImportResidual) Reapply(ctx context.Context, repo StorageResidualRepo, held []*EvsErasure) (int, error) {
	committed := 0
	for _, erasure := range self.Due(repo.RepoId(), held) {
		if err := ctx.Err(); err != nil {
			return committed, err
		}
		args := &EvsEraseArgs{
			ErasureId:  erasure.ErasureId,
			Keys:       slices.Clone(erasure.Keys),
			Complete:   erasure.Complete,
			Note:       slices.Clone(erasure.Note),
			Completion: erasure.Completion,
		}
		if erasure.Completion {
			standing, err := repo.ReadErasures(ctx, 0)
			if err != nil {
				return committed, err
			}
			key, ok := evsCompletionKeyAgain(standing, erasure.ErasureId)
			if !ok {
				continue
			}
			args.Keys, args.Complete = []*EvsErasedKey{key}, true
		}
		result, err := repo.Erase(ctx, args)
		if err != nil {
			return committed, err
		}
		if result != nil && result.Version != 0 {
			committed += 1
		}
	}
	return committed, nil
}
