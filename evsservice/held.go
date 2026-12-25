// What a preservation hold keeps of a repo whose removal goes on all the same (§11.12's Migration, §21.9; decision
// 1284): the removal of a repo that moved away copies each object the hold covers into a folder of its own and deletes
// the original, so a repo that moves back waits no longer than for any removal, and never for a hold.
//
//	key     held/<repo>/<removal>/<the object's own key without its repo's id>, on the segment cluster, whatever cluster
//	        the object was on: held/<repo>/<removal>/idx/<ref>/... for idx/<repo>/<ref>/.... The id is left out since a
//	        store takes no key past 1,024 bytes, and the longest index entry's has no room for more. The removal is the
//	        migration or the deletion it runs under, so a repo that comes back and leaves again has a folder for each. A
//	        batch's record has no key, and gets record/<its place>. Where other bytes stand under a name, the copy takes
//	        the name with .<the first 16 digits of its SHA-256>, and both stay
//	write   create-only, before the original goes: evs.shred for a moved repo's families (shred.go), and hourly
//	        evacuation for a record of a held repo that moved away, once the removal has begun on its history, since its
//	        batch holds other repos' records too and waits for no hold (evacuate_resolve.go). A repo deleted for good
//	        has nothing here until EvacuatorSettings.SetAsideDeletedRepos is on. Keys, slots and gkm's objects are never
//	        copied: they go under a hold as well (owner decision 133)
//	read    no route and no job reads it, and no answer tells of it. Whoever hands out what a hold keeps looks here
//	        beside the repo's own families
//	count   no count takes it: the nightly count and the quota list each repo's own families
//	end     evs.shred's final pass deletes the folder once no hold covers the repo, and until then queues itself for the
//	        hold's end. The reconciler's daily walk queues that pass for every folder that stands (reconcile.go)
//
// Safe for concurrent use: the functions hold no state.

package evsservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The family's prefix, and a batch record's place in a folder.
const (
	heldKeyPrefix     = "held/"
	heldRecordKeyPart = "record/"
)

const (
	// A copy up to this size goes in one PUT, a larger one as a stream, as packs and segments do.
	evsHeldPutMaxByteCount = 1 << 20
	// How long a copy's PUT may run before it is cancelled, for the next run to send again: a pack's.
	evsHeldPutTimeout = 8 * time.Minute
)

// The folder of what a hold keeps of the repo's removal.
func heldFolder(repoId sidecar.Id, removalId sidecar.Id) string {
	return heldKeyPrefix + sidecar.EvsKeyId(repoId) + "/" + sidecar.EvsKeyId(removalId) + "/"
}

// The name in folder of the repo's object at key.
func heldObjectKey(folder string, repoId sidecar.Id, key string) string {
	return folder + strings.Replace(key, sidecar.EvsKeyId(repoId)+"/", "", 1)
}

// The folder key lies in, with the repo and the removal it names. false for a key that is none of the family's.
func parseHeldFolder(key string) (folder string, repoId sidecar.Id, removalId sidecar.Id, ok bool) {
	rest, ok := strings.CutPrefix(key, heldKeyPrefix)
	parts := strings.SplitN(rest, "/", 3)
	if !ok || len(parts) != 3 {
		return "", sidecar.Id{}, sidecar.Id{}, false
	}
	repoId, repoErr := parseEvsHexId(parts[0])
	removalId, removalErr := parseEvsHexId(parts[1])
	if repoErr != nil || removalErr != nil {
		return "", sidecar.Id{}, sidecar.Id{}, false
	}
	return heldFolder(repoId, removalId), repoId, removalId, true
}

// The removal a repo in object's state is under, by whose id its folder is named: the migration a moved repo left by,
// the deletion of a shredding or shredded one. false for a repo under none.
func evsRepoRemovalId(object *protocol.EvsRepoObject) (sidecar.Id, bool) {
	removalId := object.GetDeletionId()
	switch object.GetState() {
	case protocol.EvsRepoState_EVS_REPO_MOVED:
		removalId = object.GetMigrationId()
	case protocol.EvsRepoState_EVS_REPO_SHREDDING, protocol.EvsRepoState_EVS_REPO_SHREDDED:
	default:
		return sidecar.Id{}, false
	}
	id, err := sidecar.IdFromBytes(removalId)
	return id, err == nil
}

// Copies the repo's object at key of cluster into folder, its metadata too. An object already gone leaves nothing to
// copy, and a copy that stands with the same bytes is done.
func setAsideObject(ctx context.Context, clock sidecar.Clock, segmentCluster sidecar.BlobCluster, folder string, repoId sidecar.Id, cluster sidecar.BlobCluster, key string) error {
	object, err := cluster.Get(ctx, key)
	if errors.Is(err, sidecar.ErrBlobNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	body, err := io.ReadAll(object.Body)
	object.Body.Close()
	if err != nil {
		return err
	}
	if int64(len(body)) != object.ByteCount {
		return fmt.Errorf("evs held: %d of the %d bytes of %s", len(body), object.ByteCount, key)
	}
	return setAsideBytes(ctx, clock, segmentCluster, heldObjectKey(folder, repoId, key), body, object.Metadata)
}

// Creates key, a folder's, holding body, or where other bytes stand under it the key's second name.
func setAsideBytes(ctx context.Context, clock sidecar.Clock, segmentCluster sidecar.BlobCluster, key string, body []byte, metadata map[string]string) error {
	err := createHeld(ctx, clock, segmentCluster, key, body, metadata)
	if errors.Is(err, sidecar.ErrBlobImmutableMismatch) {
		sum := sha256.Sum256(body)
		return createHeld(ctx, clock, segmentCluster, key+"."+hex.EncodeToString(sum[:8]), body, metadata)
	}
	return err
}

// Creates key holding body: ErrBlobImmutableMismatch where other bytes stand under it.
func createHeld(ctx context.Context, clock sidecar.Clock, segmentCluster sidecar.BlobCluster, key string, body []byte, metadata map[string]string) error {
	sum := sha256.Sum256(body)
	if len(body) <= evsHeldPutMaxByteCount || 0 < len(metadata) {
		_, err := sidecar.PutImmutable(ctx, segmentCluster, key, body, &sidecar.BlobPutOptions{Sha256: sum[:], Metadata: metadata})
		return err
	}
	putCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := clock.AfterFunc(evsHeldPutTimeout, cancel)
	defer stop()
	return putMigrationPathMapStream(putCtx, segmentCluster, key, bytes.NewReader(body), int64(len(body)), sum)
}
