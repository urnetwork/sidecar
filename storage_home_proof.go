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
//	                of the two, or go at the source before that has folded the run
//	staged          small content that this device holds as an object with the right bytes, and that its source hasn't
//	                evacuated from its push's record yet. It may, before it has folded the run
//
// The rows go to the source in runs. A run that was answered needs no second time: after a stop the source says how far it
// is, and the rows up to there are left out.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// A row of the proof. chain is a ref's, whose count is its version.
type storageHomeRow struct {
	key   string
	count uint64
	refId Id
	chain *[32]byte
	// named beside the run (the file header)
	unnamed bool
}

// One repo's proof on its way.
type storageHomeProver struct {
	post        func(ctx context.Context, request *protocol.EvsMoveProofRequest) (*protocol.EvsMoveProofReply, error)
	repoId      Id
	migrationId Id
	// what the source has proven
	after string
	whole bool
	rows  []storageHomeRow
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
	refs := []storageHomeRow{}
	if err := mirror.store.visitMigrationRefsErasureFirst(ctx, evsMigrationListedRefs, func(ref EvsMirrorRef) error {
		if 0 < ref.Version {
			chain := ref.Chain
			refs = append(refs, storageHomeRow{key: EvsMoveProofRefKey(ref.RefId), count: ref.Version, refId: ref.RefId, chain: &chain})
		}
		return nil
	}); err != nil {
		return "", err
	}
	slices.SortFunc(refs, func(a storageHomeRow, b storageHomeRow) int { return bytes.Compare(a.refId.Bytes(), b.refId.Bytes()) })
	// the objects are compared to the end before anything is said of the repo, the statements last in the list among them
	objects := []storageHomeRow{}
	key, err := storageMigrateCompare(ctx, self.source, self.destination, repoId, self.stagedCheck(mirror), false, func(object *protocol.EvsListedObject) (bool, error) {
		name, err := ParseEvsMirrorName(object.GetKey())
		if err != nil || name.Family != EvsMirrorSegments || !bytes.Equal(name.ObjectId, object.GetSha256()) {
			return false, nil
		}
		staged, err := mirror.store.migrationStaged(name.ObjectId)
		if staged {
			objects = append(objects, storageHomeRow{key: object.GetKey(), unnamed: true})
		}
		return staged, err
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
		objects = append(objects, storageHomeRow{key: key, unnamed: true})
		return true, nil
	}, func(object *protocol.EvsListedObject) error {
		key := object.GetKey()
		if !EvsMoveProofHasRow(key) {
			return nil
		}
		row := storageHomeRow{key: key, count: object.GetByteCount()}
		if EvsMoveProofMayLack(key) {
			name, err := ParseEvsMirrorName(key)
			if err != nil {
				return err
			}
			if row.unnamed, err = mirror.store.migrationReplaced(name); err != nil {
				return err
			}
		}
		objects = append(objects, row)
		return nil
	})
	if err != nil || key != "" {
		return key, err
	}
	if err := self.barrier(ctx, StorageMigrateBarrierVerify, repoId); err != nil {
		return "", err
	}
	err = prover.prove(ctx, append(refs, objects...))
	if errors.Is(err, errStorageHomeDiffers) {
		return "proof", nil
	}
	return "", err
}

// Sends rows, which are all of the repo's in their keys' order.
func (self *storageHomeProver) prove(ctx context.Context, rows []storageHomeRow) error {
	for self.rows = rows; !self.whole; {
		first := slices.IndexFunc(self.rows, func(row storageHomeRow) bool { return self.after < row.key })
		if first < 0 {
			first = len(self.rows)
		}
		self.rows = self.rows[first:]
		request, err := self.request()
		if err != nil {
			return err
		}
		reply, err := self.post(ctx, request)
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
func (self *storageHomeProver) request() (*protocol.EvsMoveProofRequest, error) {
	run := self.rows[:min(len(self.rows), self.runCount)]
	fold := NewEvsMoveProofFold(self.repoId, self.migrationId, self.after)
	request := &protocol.EvsMoveProofRequest{MigrationId: self.migrationId.Bytes(), After: self.after}
	if len(run) < len(self.rows) {
		request.Through = run[len(run)-1].key
	}
	for i, row := range run {
		if 0 < i && row.key <= run[i-1].key {
			return nil, fmt.Errorf("%w: the rows are not in their order", ErrStorageMigrateMismatch)
		}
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
	return request, nil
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
