//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"net/http"

	"github.com/urnetwork/sidecar/protocol"
)

// The active repo stores the migration ID and the expectation, Genesis, GroupForm and signed boundary digests.
const EvsMergeActivationReceiptByteCount = len(Id{}) + 4*sha256.Size

// The destination's active incarnation differs from the one the mover expects.
var errStorageMigrateActivationChanged = errors.New("storage: the destination does not prove this activation")

// Folds every nonempty ref in ref ID order at a verified migration boundary.
type EvsMigrationRefsFold struct {
	digest hash.Hash
}

// Starts the fold for a repo, including the case with no committed history.
func NewEvsMigrationRefsFold(repoId Id) *EvsMigrationRefsFold {
	digest := sha256.New()
	digest.Write([]byte("urnetwork/evs-migration-refs/v1\x00"))
	digest.Write(repoId.Bytes())
	return &EvsMigrationRefsFold{digest: digest}
}

// Adds a verified ref boundary. Version zero has no committed history and does not enter the fold.
func (self *EvsMigrationRefsFold) Add(refId Id, version uint64, chain [sha256.Size]byte) {
	if version != 0 {
		var number [8]byte
		binary.BigEndian.PutUint64(number[:], version)
		self.digest.Write(refId.Bytes())
		self.digest.Write(number[:])
		self.digest.Write(chain[:])
	}
}

// The digest of the ordered inventory.
func (self *EvsMigrationRefsFold) Digest() [sha256.Size]byte {
	return [sha256.Size]byte(self.digest.Sum(nil))
}

// Binds publication to the chosen source, exact EVS heads and the signed GKM carry selected by the mover.
func EvsMergeActivationDigest(repoId Id, migrationId Id, sourceGenesis [sha256.Size]byte, refs [sha256.Size]byte, groupForm [sha256.Size]byte) [sha256.Size]byte {
	digest := sha256.New()
	digest.Write([]byte("urnetwork/evs-merge-activation/v1\x00"))
	digest.Write(repoId.Bytes())
	digest.Write(migrationId.Bytes())
	digest.Write(sourceGenesis[:])
	digest.Write(refs[:])
	digest.Write(groupForm[:])
	return [sha256.Size]byte(digest.Sum(nil))
}

// Opens the exact arrival, or checks its active receipt before a source-free write.
func (self *EvsRepo) callMergeActivation(ctx context.Context, method string, migrationId Id, digest []byte) error {
	if migrationId == (Id{}) || len(digest) != sha256.Size {
		return ErrStorageMigrationIncomplete
	}
	call := &evsCall{
		route: method + " /evs/v1/repos/{repo_id}/activate/migration", method: method,
		path: "/evs/v1/repos/" + evsUrlId(self.repoId) + "/activate/migration?migration=" +
			evsUrlId(migrationId) + "&expect=" + hex.EncodeToString(digest),
		repoId: self.repoId, role: evsScopeAdmin,
	}
	err := self.callLifecycle(ctx, call)
	if IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED) ||
		IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND) ||
		IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY) {
		return errors.Join(errStorageMigrateActivationChanged, err)
	}
	return err
}

// Confirms the protected activation on the scoped destination's current repo object.
func (self *EvsRepo) checkMergeActivation(ctx context.Context, migrationId Id, digest []byte) error {
	return self.callMergeActivation(ctx, http.MethodGet, migrationId, digest)
}

// Requests a source transition under its holder-issued cut identity and checks the returned acknowledgement.
func (self *EvsRepo) moveProtectedSource(ctx context.Context, migrationId Id, cut Id, to protocol.EvsRepoState, movedTo protocol.EvsStoreMode) (Id, error) {
	path := "/evs/v1/repos/" + evsUrlId(self.repoId) + "/move/migration"
	if cut != (Id{}) {
		path += "?cut=" + evsUrlId(cut)
	} else if to != protocol.EvsRepoState_EVS_REPO_MOVING {
		return Id{}, fmt.Errorf("%w: the source cut was not recorded", ErrStorageMigrationIncomplete)
	}
	call := &evsCall{
		route: "POST /evs/v1/repos/{repo_id}/move/migration", method: http.MethodPost, path: path,
		repoId: self.repoId, role: evsScopeAdmin, retry: true,
		body: &protocol.EvsMoveRequest{MigrationId: migrationId.Bytes(), To: to, MovedTo: movedTo},
	}
	reply := &protocol.EvsRepoObject{}
	if err := self.client.http.callMessage(ctx, call, reply); err != nil {
		return Id{}, err
	}
	if reply.GetState() != to || !bytes.Equal(reply.GetRepoId(), self.repoId.Bytes()) || reply.GetMovedTo() != movedTo {
		return Id{}, ErrEvsReplyInvalid
	}
	if to == protocol.EvsRepoState_EVS_REPO_ACTIVE {
		return Id{}, nil
	}
	held, err := IdFromBytes(reply.GetMigrationSourceCut())
	if err != nil || held == (Id{}) || cut != (Id{}) && cut != held || !bytes.Equal(reply.GetMigrationId(), migrationId.Bytes()) {
		return Id{}, ErrEvsReplyInvalid
	}
	return held, nil
}
