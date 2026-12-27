package evsservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The arrival and verified destination view used to authorize a replacement.
type mergeWitnessOffer struct {
	arrival *protocol.EvsRepoObject
	view    sidecar.GkmAuthView
	// The device whose store the copy is of offers it. Its store takes writes again after a change-over that was cut, so its
	// next boundary may cover more than the last one while the copy still arrives.
	ownDevice bool
}

// Both records name the same hidden arrival.
func sameMergeArrival(held *protocol.EvsRepoObject, arrival *protocol.EvsRepoObject) bool {
	return sidecar.EvsRepoMergeArrival(held.GetState()) &&
		bytes.Equal(held.GetMigrationId(), arrival.GetMigrationId()) &&
		bytes.Equal(held.GetMigrationSourceGenesis(), arrival.GetMigrationSourceGenesis())
}

// The staged signed bytes for this repo and content hash.
func mergeWitnessUpdateKey(repoId sidecar.Id, sha []byte) string {
	return sidecar.EvsMovedRefreshKeyPrefix + sidecar.EvsKeyId(repoId) + "/" + hex.EncodeToString(sha)
}

// Persists the new signed bytes before reserving their If-Match in repo/. Activation and the reservation use
// the same repo/ CAS. Resuming can settle the original marker write even after losing the whole request.
func (self *EvsEngine) replaceMergeWitness(request *EvsRequest, arrival *protocol.EvsRepoObject, refId sidecar.Id, etag string, signed []byte) bool {
	if len(etag) == 0 || len(etag) > sidecar.EvsMergeWitnessEtagMaxByteCount {
		request.Unavailable(nil)
		return false
	}
	sha := sha256.Sum256(signed)
	grant, ok := self.admitOne(request, WriteOperationCreate, int64(len(signed)))
	if !ok {
		return false
	}
	_, err := sidecar.PutImmutable(grant.Context(), request.Cluster, mergeWitnessUpdateKey(request.RepoId, sha[:]), signed, nil)
	grant.Close()
	if !self.answerTransition(request, err) {
		return false
	}
	update := append(refId.Bytes(), sha[:]...)
	update = append(update, etag...)
	held, ok := self.setMergeWitnessUpdate(request, arrival, nil, update)
	return ok && self.finishMergeWitnessUpdate(request, held)
}

// Reserves a single identified replacement, or releases only the reservation whose old ETag has settled.
func (self *EvsEngine) setMergeWitnessUpdate(request *EvsRequest, arrival *protocol.EvsRepoObject, prior []byte, next []byte) (*protocol.EvsRepoObject, bool) {
	raw, err := sidecar.MarshalEvsRepoObject(arrival)
	if !self.answerTransition(request, err) {
		return nil, false
	}
	grant, ok := self.admitOne(request, WriteOperationOverwrite, int64(len(raw)+len(next)+4))
	if !ok {
		return nil, false
	}
	defer grant.Close()
	read, err := transitionRepo(grant.Context(), request.Cluster, self.repos, request.RepoId, self.settings.RepoTransitionRetryCount,
		func(ctx context.Context, objectByteCount int) context.Context { return ctx }, func(read *EvsRepoRead) (*protocol.EvsRepoObject, error) {
			held := read.Object
			update := held.GetMigrationWitnessUpdate()
			if len(next) == 0 && !bytes.Equal(update, prior) {
				return nil, nil // another request already settled it
			}
			if !sameMergeArrival(held, arrival) {
				return nil, newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND, "repo/ no longer holds this arrival")
			}
			if bytes.Equal(update, next) {
				return nil, nil
			}
			if !bytes.Equal(update, prior) {
				return nil, ErrEvsRepoBusy
			}
			object := cloneEvsRepoObject(held)
			object.MigrationWitnessUpdate = next
			return object, nil
		})
	if !self.answerTransition(request, err) {
		return nil, false
	}
	return read.Object, true
}

// Settles the reserved If-Match using its exact original ETag. Even a helper delayed past activation can only
// write with that same old ETag, which must already be gone before the reservation is released.
func (self *EvsEngine) finishMergeWitnessUpdate(request *EvsRequest, arrival *protocol.EvsRepoObject) bool {
	update := arrival.GetMigrationWitnessUpdate()
	if len(update) == 0 {
		return true
	}
	const refSize = len(sidecar.Id{})
	const hashEnd = refSize + sha256.Size
	refId := sidecar.Id(update[:refSize])
	hash, priorEtag := update[refSize:hashEnd], string(update[hashEnd:])
	key := ReseedKey(request.RepoId, refId)
	info, err := request.Cluster.Head(request.Ctx, key)
	if err == nil && info.Etag == priorEtag {
		if !self.writeMergeWitnessUpdate(request, key, refId, hash, priorEtag) {
			return false
		}
		info, err = request.Cluster.Head(request.Ctx, key)
	}
	if err != nil && !errors.Is(err, sidecar.ErrBlobNotFound) || err == nil && info.Etag == priorEtag {
		request.Unavailable(nil)
		return false
	}
	_, ok := self.setMergeWitnessUpdate(request, arrival, update, nil)
	return ok
}

// Applies the prevalidated, immutable candidate only at the ETag the hidden arrival reserved.
func (self *EvsEngine) writeMergeWitnessUpdate(request *EvsRequest, key string, refId sidecar.Id, hash []byte, priorEtag string) bool {
	candidate, err := request.Cluster.Get(request.Ctx, mergeWitnessUpdateKey(request.RepoId, hash))
	if !self.answerTransition(request, err) {
		return false
	}
	signed, err := readAllLimited(candidate, int64(self.settings.ReseedStatementMaxByteCount))
	candidate.Body.Close()
	checksum := sha256.Sum256(signed)
	if err != nil || !bytes.Equal(checksum[:], hash) {
		request.Unavailable(nil)
		return false
	}
	grant, ok := self.admitOne(request, WriteOperationOverwrite, int64(len(signed)))
	if !ok {
		return false
	}
	defer grant.Close()
	barrierKey := barrierRefKey(request.RepoId, refId)
	testHookBarrier(BarrierMigrateWitnessPutBefore, barrierKey)
	_, err = request.Cluster.PutIfMatch(grant.Context(), key, priorEtag, signed, nil)
	var unknown *sidecar.BlobUnknownError
	if errors.Is(err, sidecar.ErrBlobPrecondition) || errors.Is(err, sidecar.ErrBlobNotFound) || errors.As(err, &unknown) {
		return true // the caller checks that this ETag settled
	}
	return self.answerTransition(request, err)
}
