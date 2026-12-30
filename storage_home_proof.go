//go:build !sidecar_http && !ios_extension

// This device's proof to the source that it holds a repo whole (evs_move_proof.go; the source's side is
// evsservice/move_proof.go). The comparison (storage_migrate_verify.go) walks both stores' lists, where the store here
// reads each of its objects from its disk and hashes it, and only a key whose SHA-256 is the source's becomes a row. The
// refs' rows are the mirror's, whose statements this device has checked one by one and whose every statement the
// comparison finds here.
//
// Three kinds of keys are no rows but named beside a run, and the source leaves them out of its own fold whether it lists them
// or not:
//
//	of no version   what a push that the source refused left there, which this device doesn't hold
//	replaced        a versionless version's segment, or a versionless path's slot, that no version names any more
//	                (migrationReplaced). Each store lets go of it by itself, at a time of its own, so it may be gone at one
//	                of the two, or go at the source before that has folded the run. Small content that neither lists is
//	                named too: the source may evacuate it from its push's record before it has folded the run
//	staged          small content that this device holds as an object with the right bytes, and that its source hasn't
//	                evacuated from its push's record yet. It may, before it has folded the run
//
// The rows go to the source in runs, read back from disk a run at a time (storage_home_rows.go). A run that was answered
// needs no second time: after a stop the source says how far it is, and the rows up to there are left out.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// One repo's proof on its way.
type storageHomeProver struct {
	post        func(ctx context.Context, request *protocol.EvsMoveProofRequest) (*protocol.EvsMoveProofReply, error)
	repoId      Id
	migrationId Id
	// what the source has proven
	after string
	whole bool
	// all of the repo's rows, in their keys' order: the next one, nil after the last
	next func() (*storageHomeRow, error)
	// those read and not proven yet, no more than one request covers and the one after it
	rows    []*storageHomeRow
	allRead bool
	// the rows of one request
	runCount int
}

// The source holds other rows than this device in a run.
var errStorageHomeDiffers = errors.New("storage: the source and this device don't hold the same")

// Compares the repo and has the source take it as proven; the key that differs, "" for none.
func (self *storageMigrationRun) prove(ctx context.Context, repoId Id) (string, error) {
	mirror, err := self.mirror(repoId)
	if err != nil {
		return "", err
	}
	// what the source says now, which has stopped: the refs' inventory is that of its last state
	synced, err := mirror.syncMigration(ctx)
	if err != nil {
		return "", err
	}
	if 0 < synced.MissingCount {
		return "", fmt.Errorf("%w: the source did not serve %d objects its pushes name", ErrStorageMigrateCopy, synced.MissingCount)
	}
	prover := &storageHomeProver{repoId: repoId, migrationId: self.migration.MigrationId, runCount: EvsMoveProofRunCount}
	prover.post = func(ctx context.Context, request *protocol.EvsMoveProofRequest) (*protocol.EvsMoveProofReply, error) {
		return self.source.Repo(repoId).postMoveProof(ctx, request)
	}
	refs := []*storageHomeRow{}
	if err := mirror.store.visitMigrationRefsErasureFirst(ctx, evsMigrationListedRefs, func(ref EvsMirrorRef) error {
		if 0 < ref.Version {
			chain := ref.Chain
			refs = append(refs, &storageHomeRow{key: EvsMoveProofRefKey(ref.RefId), count: ref.Version, refId: ref.RefId, chain: &chain})
		}
		return nil
	}); err != nil {
		return "", err
	}
	slices.SortFunc(refs, func(a *storageHomeRow, b *storageHomeRow) int { return bytes.Compare(a.refId.Bytes(), b.refId.Bytes()) })
	written := newStorageHomeRowWriter(mirror.store.store, self.engine.settings.ProofMemoryByteCount)
	defer written.abort()
	for _, ref := range refs {
		if err := written.add(ref); err != nil {
			return "", err
		}
	}
	// the objects are compared to the end before anything is said of the repo, the statements last in the list among them
	key, err := storageMigrateCompare(ctx, self.source, self.destination, repoId, self.stagedCheck(mirror), false, func(object *protocol.EvsListedObject) (bool, error) {
		name, err := ParseEvsMirrorName(object.GetKey())
		if err != nil || name.Family != EvsMirrorSegments || !bytes.Equal(name.ObjectId, object.GetSha256()) {
			return false, nil
		}
		staged, err := mirror.store.migrationStaged(name.ObjectId)
		if err != nil || !staged {
			return false, err
		}
		return true, written.add(&storageHomeRow{key: object.GetKey(), unnamed: true})
	}, func(key string) (bool, error) {
		if !EvsMoveProofMayLack(key) {
			return false, nil
		}
		name, err := ParseEvsMirrorName(key)
		if err != nil {
			return false, err
		}
		passed, err := mirror.store.migrationMayLack(name)
		if err != nil || !passed {
			return false, err
		}
		return true, written.add(&storageHomeRow{key: key, unnamed: true})
	}, func(object *protocol.EvsListedObject) error {
		key := object.GetKey()
		if !EvsMoveProofHasRow(key) {
			return nil
		}
		row := &storageHomeRow{key: key, count: object.GetByteCount()}
		if EvsMoveProofMayLack(key) {
			name, err := ParseEvsMirrorName(key)
			if err != nil {
				return err
			}
			if row.unnamed, err = mirror.store.migrationReplaced(name); err != nil {
				return err
			}
		}
		return written.add(row)
	})
	if err != nil || key != "" {
		return key, err
	}
	if err := self.barrier(ctx, StorageMigrateBarrierVerify, repoId); err != nil {
		return "", err
	}
	staged, err := self.replacedStaged(ctx, mirror)
	if err != nil {
		return "", err
	}
	defer staged.Close()
	rows, err := written.rows(staged)
	if err != nil {
		return "", err
	}
	defer rows.close()
	prover.next = rows.next
	err = prover.prove(ctx)
	if errors.Is(err, errStorageHomeDiffers) {
		return "proof", nil
	}
	return "", err
}

// The staged segments of the source's pushes that the history has replaced, those among them that the source served nothing
// of, in their keys' order.
func (self *storageMigrationRun) replacedStaged(ctx context.Context, mirror *EvsMirror) (*EvsDropListed, error) {
	staged, err := openEvsMigrationStaged(mirror.store.store)
	if err != nil {
		return nil, err
	}
	sorter := newEvsDropListSorter(mirror.store.store, NewBlobBudget(self.engine.settings.ProofMemoryByteCount))
	defer sorter.removeRuns()
	if err := staged.each(ctx, func(segmentId [sha256.Size]byte) error {
		replaced, err := mirror.store.migrationReplaced(EvsMirrorSegmentKey(segmentId[:]))
		if err != nil || !replaced {
			return err
		}
		return sorter.add(segmentId[:])
	}); err != nil {
		return nil, err
	}
	listed, _, err := sorter.finish()
	return listed, err
}

// Leaves out the rows that the source has proven, and reads on until those of one request are there and the one after it.
func (self *storageHomeProver) advance() error {
	self.rows = slices.DeleteFunc(self.rows, func(row *storageHomeRow) bool { return row.key <= self.after })
	for len(self.rows) <= self.runCount && !self.allRead {
		row, err := self.next()
		if err != nil {
			return err
		}
		if row == nil {
			self.allRead = true
		} else if self.after < row.key {
			self.rows = append(self.rows, row)
		}
	}
	return nil
}

// Sends the rows.
func (self *storageHomeProver) prove(ctx context.Context) error {
	for !self.whole {
		if err := self.advance(); err != nil {
			return err
		}
		reply, err := self.post(ctx, self.request())
		if err != nil {
			return err
		}
		switch {
		case reply.GetDiffers():
			return fmt.Errorf("%w: from %q", errStorageHomeDiffers, self.after)
		case reply.GetWhole():
			self.whole = true
		case reply.GetThrough() <= self.after && self.after != "":
			// it began anew, which a source that is still stopped never does
			return fmt.Errorf("%w: the source's proof went back", errStorageMigrateRetryPending)
		case reply.GetThrough() == "":
			return fmt.Errorf("%w: the source's proof does not go on", errStorageMigrateRetryPending)
		}
		self.after = reply.GetThrough()
	}
	return nil
}

// The request of the next run.
func (self *storageHomeProver) request() *protocol.EvsMoveProofRequest {
	run := self.rows[:min(len(self.rows), self.runCount)]
	fold := NewEvsMoveProofFold(self.repoId, self.migrationId, self.after)
	request := &protocol.EvsMoveProofRequest{MigrationId: self.migrationId.Bytes(), After: self.after}
	if len(run) < len(self.rows) {
		request.Through = run[len(run)-1].key
	}
	for _, row := range run {
		switch {
		case row.unnamed:
			request.Unnamed = append(request.Unnamed, row.key)
		case row.chain != nil:
			fold.AddRef(row.refId, row.count, *row.chain)
		default:
			fold.AddObject(row.key, row.count)
		}
	}
	digest := fold.Digest()
	request.ObjectCount, request.Sha256 = fold.Count(), digest[:]
	return request
}

// POST .../move/proof. The same request twice is one act, so an answer that was lost is asked for again.
func (self *EvsRepo) postMoveProof(ctx context.Context, request *protocol.EvsMoveProofRequest) (*protocol.EvsMoveProofReply, error) {
	call := &evsCall{
		route:  "POST /evs/v1/repos/{repo_id}/move/proof",
		method: http.MethodPost,
		path:   "/evs/v1/repos/" + evsUrlId(self.repoId) + "/move/proof",
		repoId: self.repoId,
		role:   evsScopeAdmin,
		body:   request,
		retry:  true,
	}
	reply := &protocol.EvsMoveProofReply{}
	return reply, self.client.http.callMessage(ctx, call, reply)
}
