//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"

	"github.com/urnetwork/sidecar/protocol"
)

// The active repo stores the migration ID and the expectation, Genesis, GroupForm and signed boundary digests.
const EvsMergeActivationReceiptByteCount = len(Id{}) + 4*sha256.Size

// What the receipt begins with, the migration ID and the expectation, is held on a hidden arrival from the moment its
// own device filed it, before that device's store is given over.
const EvsMergeExpectationByteCount = len(Id{}) + sha256.Size

// Asks in place of a digest for the one that evs holds: how a device opens a copy that another one made.
const EvsMergeActivationHeld = "held"

// The arrival and the expectation that a hidden arrival or an opened one holds, false for none.
func EvsMergeExpectationOf(object *protocol.EvsRepoObject) (arrivalId Id, expected []byte, ok bool) {
	receipt := object.GetMigrationActivationReceipt()
	if len(receipt) < EvsMergeExpectationByteCount {
		return Id{}, nil, false
	}
	return Id(receipt[:len(Id{})]), bytes.Clone(receipt[len(Id{}):EvsMergeExpectationByteCount]), true
}

// The destination's active incarnation differs from the one the mover expects.
var errStorageMigrateActivationChanged = errors.New("storage: the destination does not prove this activation")

// Folds every nonempty ref in ref ID order at a verified migration boundary to the root that EvsMovedRefs gives for them,
// holding one digest per level.
type EvsMigrationRefsFold struct {
	repoId Id
	peaks  []evsMigrationRefsPeak
}

// A subtree of 2^height leaves.
type evsMigrationRefsPeak struct {
	height int
	digest [sha256.Size]byte
}

// Starts the fold for a repo, including the case with no committed history.
func NewEvsMigrationRefsFold(repoId Id) *EvsMigrationRefsFold {
	return &EvsMigrationRefsFold{repoId: repoId}
}

// Adds a verified ref boundary. Version zero has no committed history and does not enter the fold.
func (self *EvsMigrationRefsFold) Add(refId Id, version uint64, chain [sha256.Size]byte) {
	if version == 0 {
		return
	}
	peak := evsMigrationRefsPeak{digest: EvsMerkleLeafHash(evsMovedRefLeaf(self.repoId, refId, version, chain))}
	for last := len(self.peaks) - 1; 0 <= last && self.peaks[last].height == peak.height; last-- {
		peak = evsMigrationRefsPeak{height: peak.height + 1, digest: evsMerkleNodeHash(self.peaks[last].digest[:], peak.digest[:])}
		self.peaks = self.peaks[:last]
	}
	self.peaks = append(self.peaks, peak)
}

// The digest of the ordered inventory.
func (self *EvsMigrationRefsFold) Digest() [sha256.Size]byte {
	if len(self.peaks) == 0 {
		return sha256.Sum256(nil)
	}
	last := len(self.peaks) - 1
	root := self.peaks[last].digest
	for i := last - 1; 0 <= i; i-- {
		root = evsMerkleNodeHash(self.peaks[i].digest[:], root[:])
	}
	return root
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
	return mergeActivationError(self.callLifecycle(ctx, self.mergeActivationCall(method, migrationId, hex.EncodeToString(digest))))
}

// The call about a migration's activation, by its method.
func (self *EvsRepo) mergeActivationCall(method string, migrationId Id, expect string) *evsCall {
	return &evsCall{
		route: method + " /evs/v1/repos/{repo_id}/activate/migration", method: method,
		path: "/evs/v1/repos/" + evsUrlId(self.repoId) + "/activate/migration?migration=" +
			evsUrlId(migrationId) + "&expect=" + expect,
		repoId: self.repoId, role: evsScopeAdmin,
	}
}

// Marks the refusals that say that the repo isn't as the move left it.
func mergeActivationError(err error) error {
	if IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED) ||
		IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND) ||
		IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY) {
		return errors.Join(errStorageMigrateActivationChanged, err)
	}
	return err
}

// Has evs check the hidden copy against the digest of what this device closed at home, and hold the digest. Its boundaries
// are filed first. Whoever opens the copy later opens exactly this one.
func (self *EvsRepo) holdMergeActivation(ctx context.Context, migrationId Id, digest []byte) error {
	return self.callMergeActivation(ctx, http.MethodPut, migrationId, digest)
}

// Opens the copy that the merge moveId brought, by the digest that evs holds for it, and answers what it arrived under.
// evs checks the copy against that digest again. Any Owner's device may ask, once the merge entry stands.
func (self *EvsRepo) openHeldMerge(ctx context.Context, moveId Id) (arrivalId Id, digest []byte, err error) {
	if moveId == (Id{}) {
		return Id{}, nil, ErrStorageMigrationIncomplete
	}
	reply := &protocol.EvsRepoObject{}
	call := self.mergeActivationCall(http.MethodPost, moveId, EvsMergeActivationHeld)
	if err := self.client.http.callMessage(ctx, call, reply); err != nil {
		return Id{}, nil, mergeActivationError(err)
	}
	arrivalId, digest, ok := EvsMergeExpectationOf(reply)
	if !ok || !bytes.Equal(reply.GetRepoId(), self.repoId.Bytes()) || !(ConfigHostedMerge{MigrationId: moveId}).Brings(arrivalId) {
		return Id{}, nil, ErrEvsReplyInvalid
	}
	return arrivalId, digest, nil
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
