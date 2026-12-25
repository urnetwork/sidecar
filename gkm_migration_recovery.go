//go:build !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Delivers the carried key to the reading member's current binding (§10.5, D-KEYS-29).
func (self *GkmGroupClient) RecoveryWrapMigration(ctx context.Context, repoId Id, memberId Id) (GkmMigrationDelivery, error) {
	outcome, _, err := self.recoveryWrapMigration(ctx, repoId, memberId, Id{}, "")
	return outcome, err
}

// Returns the confirmed delivery's identity for the migration journal, under the same view used to pick the binding.
func (self *GkmGroupClient) recoveryWrapMigration(ctx context.Context, repoId Id, memberId Id, migrationId Id, completed string) (GkmMigrationDelivery, string, error) {
	waits := func(reason string) (GkmMigrationDelivery, string, error) {
		self.noteMigrationWait(repoId, "a recovery wrap", reason)
		return GkmMigrationWaits, "", nil
	}
	manager := self.manager(repoId)
	manager.flowLock.Lock()
	defer manager.flowLock.Unlock()
	state, err := self.currentState()
	if err != nil {
		return 0, "", err
	}
	pins, err := self.repoPins(repoId)
	if err != nil {
		return 0, "", err
	}
	top, err := self.newestHeldGeneration(repoId)
	if err != nil {
		return 0, "", err
	}
	rotate := top.generation.Rotate
	at := self.clock.Now()
	if generationTime := time.UnixMilli(rotate.GetTimeMs()); at.Before(generationTime) {
		at = generationTime
	}
	holders, err := KeyHolders(state, repoId, at)
	if err != nil {
		return 0, "", err
	}
	if !holders.Contains(GkmHolderRecovery, memberId.Bytes()) {
		return GkmMigrationNoHolder, "", nil
	}
	form, err := self.adoptedForm(repoId)
	if err != nil {
		return 0, "", err
	}
	selfRow := state.SidecarRow(self.args.SidecarId)
	if !gkmRowStanding(selfRow) {
		return waits("this device does not stand in the store's log")
	}
	if form != nil && form.groupId != pins.groupId {
		return waits("the form is another group's than this device's keys")
	}
	if form != nil && form.moved != nil && migrationId != (Id{}) && form.moved.MigrationId != migrationId {
		return waits("the form is another move's")
	}
	moved := form != nil && form.moved != nil && form.signerId == self.args.SidecarId
	ownMember := bytes.Equal(selfRow.GetMemberId(), memberId.Bytes())
	if !moved && !ownMember && (form == nil || form.moved != nil) {
		return waits("the member is another's and this device moved nothing")
	}
	var recoveryKey *GkmRecoveryKey
	switch {
	case self.args.RecoveryKeyAt != nil:
		recoveryKey, err = self.args.RecoveryKeyAt(state, memberId)
	case self.args.RecoveryKey != nil:
		recoveryKey, err = self.args.RecoveryKey(memberId)
	}
	if errors.Is(err, ErrGkmKeyMissing) || errors.Is(err, ErrConfigSealGenerationMissing) {
		return waits("the member's recovery key cannot be read yet")
	}
	if err != nil {
		return 0, "", err
	}
	member := state.Member(memberId)
	if recoveryKey == nil || len(recoveryKey.XwingPublicKey) != gkmXWingPublicKeyByteCount ||
		len(recoveryKey.BindingKeySha256) != gkmDigestByteCount || !bytes.Equal(recoveryKey.BindingKeySha256, member.GetRecoveryKeySha256()) {
		return waits("the recovery key is not the member's current binding")
	}
	// Recovery reads prefer the newest winning wrap for the group's wire prefix. A prior binding sharing that prefix
	// could mask a correct wrap of the moved floor. KeyHolders confirmed the first binding row is effective.
	bindings := member.GetBindings()
	if len(bindings) == 0 {
		return waits("the member has no binding")
	}
	bindingAt := bindings[0].GetAt()
	digest := recoveryKey.BindingKeySha256
	reusedDigest := false
	for _, binding := range bindings[1:] {
		other := binding.GetKeySha256()
		if len(other) != gkmDigestByteCount || !bytes.Equal(other[:gkmDigestPrefixByteCount], digest[:gkmDigestPrefixByteCount]) {
			continue
		}
		if !bytes.Equal(other, digest) {
			return waits("another binding shares the key's prefix")
		}
		reusedDigest = true
	}
	current, err := self.currentMigrationRecoveryGroup(ctx, state, repoId, pins.groupId, form)
	if err != nil {
		return 0, "", err
	}
	if !current {
		return waits("the store's newest form is another")
	}
	if moved && form.generation < rotate.GetGeneration() && (top.key == nil || top.poisoned) {
		// a generation past the form speaks for the floor only where this device opened it: the ladder of one whose key it
		// lacks may lead nowhere, and that of a poisoned one does
		rotate = nil
	}
	if moved && reusedDigest {
		// The public recovery encryption key can change while the Ed25519 digest stays the same. A later
		// generation may still serve ciphertext to the earlier encryption key under this prefix.
		shown, err := self.migrationRecoveryFloorShows(ctx, repoId, form, rotate, bindingAt)
		if err != nil {
			return 0, "", err
		}
		if !shown {
			return waits("a generation past the form may serve another key under a binding filed twice")
		}
	}
	if moved {
		top, err = self.heldGeneration(repoId, form.generation)
		if errors.Is(err, ErrGkmKeyMissing) {
			return waits("this device lacks the form's generation")
		}
		if err != nil {
			return 0, "", err
		}
		if err := self.checkRecoveryLadderEntry(ctx, repoId, form, top.generation); err != nil {
			return 0, "", err
		}
	} else {
		if err := manager.takeGenerationsInFlow(ctx, state); err != nil {
			if errors.Is(err, ErrGkmWait) || errors.Is(err, ErrGkmKeyMissing) || errors.Is(err, ErrGkmAuthAhead) {
				return waits("the newer generations cannot be read yet")
			}
			return 0, "", err
		}
		top, err = self.newestHeldGeneration(repoId)
		if err != nil {
			return 0, "", err
		}
		// A bounded catch-up can exhaust its page limit before reaching the newest wrap's generation.
		later, err := manager.generationsPage(ctx, pins.groupId, top.generation.Rotate.GetGeneration())
		if err != nil {
			return 0, "", err
		}
		if len(later) != 0 {
			return waits("the store has a newer generation")
		}
	}
	if top.key == nil || top.poisoned {
		return waits("this device lacks the key")
	}
	key := top.key
	args := &GkmRecoveryArgs{
		MemberId: memberId, GroupId: key.GroupId(), RecoveryPublicKey: recoveryKey.XwingPublicKey, BindingKeySha256: recoveryKey.BindingKeySha256,
	}
	identity := gkmMigrationRecoveryIdentity(pins.groupId, form, key, args)
	receipt := fmt.Sprintf("%s/%d", identity, bindingAt)
	draftName := gkmMigrationRecoveryDraftName(repoId, identity)
	if moved {
		waiting, err := self.deliverMovedMigrationRecovery(ctx, repoId, form, key, args, draftName, bindingAt, reusedDigest, receipt == completed, rotate)
		if err != nil {
			return 0, "", err
		}
		if waiting != "" {
			return waits(waiting)
		}
		return GkmMigrationDelivered, receipt, nil
	}
	if receipt == completed {
		return GkmMigrationDelivered, receipt, nil
	}
	saved, err := self.getRecord(draftName + "/confirmed")
	if err == nil && gkmMigrationRecoveryProofAt(saved, bindingAt) {
		// A failed directory sync can leave an otherwise valid confirmation visible.
		if err := self.args.Secrets.Put(draftName+"/confirmed", saved); err != nil {
			return 0, "", err
		}
		return GkmMigrationDelivered, receipt, nil
	}
	if err != nil && !errors.Is(err, ErrGkmKeyMissing) {
		return 0, "", err
	}
	if !ownMember {
		return waits("the binding is another member's")
	}
	sealed, err := self.migrationRecoveryDraft(draftName, key, args)
	if err != nil {
		return 0, "", err
	}
	accepted, err := self.uploadOwnMigrationRecoveryWrap(ctx, repoId, pins.groupId, key, args, sealed, draftName)
	if err != nil {
		return 0, "", err
	}
	if !accepted {
		return waits("the store did not take the wrap")
	}
	return GkmMigrationDelivered, receipt, nil
}

const gkmMovedRecoveryReplayHeaderByteCount = 1 + 1 + 8

// A moved wrap can become current again after a different binding retired it. Its exact ciphertext is one
// sealed replay record, outside the keychain. The pending-to-confirmed change is a single file replacement.
// A second client in this process must use the same draft even while the upload's outcome is unknown.
// waiting says why the wrap does not stand yet, and is empty once it does.
func (self *GkmGroupClient) deliverMovedMigrationRecovery(ctx context.Context, repoId Id, form *gkmVerifiedForm, key *EvsRepoKey, args *GkmRecoveryArgs, draftName string, bindingAt uint64, reusedDigest bool, completed bool, newest *protocol.GenRotate) (waiting string, err error) {
	defer lockGkmRepoRecords(repoId)()
	if err := self.records.checkForgotten(repoId); err != nil {
		return "", err
	}
	name := draftName + "/moved"
	byteCount := gkmMovedRecoveryReplayHeaderByteCount + gkmHpkeWrapByteCount
	replay, err := self.records.read(name, byteCount)
	if err != nil && !errors.Is(err, ErrGkmKeyMissing) {
		return "", err
	}
	legacy, err := self.getRecord(draftName)
	if err != nil && !errors.Is(err, ErrGkmKeyMissing) {
		return "", err
	}
	if legacy != nil && len(legacy) != gkmHpkeWrapByteCount {
		return "", fmt.Errorf("%w: a migration recovery draft", ErrGkmMalformed)
	}
	if replay == nil {
		sealed := legacy
		if sealed == nil {
			if completed {
				return "", nil
			}
			sealed, err = SealGkmRecoveryWrap(key, args)
			if err != nil {
				return "", err
			}
		}
		replay = make([]byte, gkmMovedRecoveryReplayHeaderByteCount, byteCount)
		replay[0] = gkmRecordVersion
		replay = append(replay, sealed...)
	}
	if len(replay) != byteCount || replay[0] != gkmRecordVersion || replay[1] > 1 {
		return "", fmt.Errorf("%w: a moved recovery replay", ErrGkmMalformed)
	}
	sealed := replay[gkmMovedRecoveryReplayHeaderByteCount:]
	if legacy != nil && !bytes.Equal(legacy, sealed) {
		return "", fmt.Errorf("%w: the moved recovery draft changed", ErrGkmAuthentication)
	}
	confirmed := replay[1] == 1
	confirmedAt := binary.BigEndian.Uint64(replay[2:gkmMovedRecoveryReplayHeaderByteCount])
	if confirmed && bindingAt < confirmedAt {
		return "the wrap stands confirmed at a later binding", nil
	}
	if !completed {
		// A rename may have succeeded before directory sync failed. Commit the exact
		// replay bytes on every attempt before the service can observe the ciphertext.
		if err := self.records.write(name, replay); err != nil {
			return "", err
		}
		winner, waiting, err := self.uploadMovedRecoveryWrap(ctx, repoId, form, key, args, sealed)
		if err != nil || waiting != "" {
			return waiting, err
		}
		own := bytes.Equal(winner, sealed)
		if !own {
			if own, err = self.sentRecoveryRewrap(repoId, form.groupId, key, args, winner); err != nil {
				return "", err
			}
		}
		if !own && newest.GetGeneration() <= form.generation {
			// another wrap at the path proves nothing: a recovery read opens the floor once the group turned
			return "another wrap stands at its path, and this device opened no generation past the form", nil
		}
		if reusedDigest || !own {
			shown, err := self.migrationRecoveryFloorShows(ctx, repoId, form, newest, bindingAt)
			if err != nil {
				return "", err
			}
			if !shown {
				return "a recovery read at the binding does not open the form's generation yet", nil
			}
		}
	}
	// A completed journal skips the upload and its durable write above. Recommit
	// even a visible confirmation before retiring the legacy keychain copy.
	if !confirmed || bindingAt != confirmedAt || completed && legacy != nil {
		replay[1] = 1
		binary.BigEndian.PutUint64(replay[2:gkmMovedRecoveryReplayHeaderByteCount], bindingAt)
		if err := self.records.write(name, replay); err != nil {
			return "", err
		}
	}
	if legacy != nil {
		if err := self.args.Secrets.Delete(draftName); err != nil {
			return "", err
		}
	}
	return "", nil
}

// Whether a recovery read at a binding filed twice opens the form's generation: a later generation's wrap answers before
// the floor's, so none may stand past the form but newest, held here and signed at or past the binding, whose rotator
// wrapped it to that binding's key and whose ladder opens the floor. A wrap can shadow the floor only after its
// generation wins.
func (self *GkmGroupClient) migrationRecoveryFloorShows(
	ctx context.Context, repoId Id, form *gkmVerifiedForm, newest *protocol.GenRotate, bindingAt uint64,
) (bool, error) {
	since := form.generation
	if since < newest.GetGeneration() {
		if newest.GetAuth().GetVersion() < bindingAt {
			return false, nil
		}
		since = newest.GetGeneration()
		// the member opens the floor by the links alone, while this device may have had each key by a wrap of its own
		leads, err := self.heldLadderLeads(repoId, since, form.generation)
		if err != nil || !leads {
			return false, err
		}
	}
	later, err := self.movedLadderPage(ctx, repoId, form.groupId, since)
	return err == nil && len(later.GetGenerations()) == 0, err
}

// Whether the links of the generations held here open floor's key from top's: false where a key, a statement or a link of
// that ladder is missing or opens nothing.
func (self *GkmGroupClient) heldLadderLeads(repoId Id, top uint64, floor uint64) (bool, error) {
	held, err := self.heldGeneration(repoId, top)
	yield := self.newYield()
	for number := top; err == nil && held.key != nil && floor < number; number -= 1 {
		yield.step()
		key := held.key
		held, err = self.heldGeneration(repoId, number-1)
		if err != nil {
			break
		}
		if held.key, err = key.OpenParent(held.generation); err != nil {
			return false, nil
		}
	}
	if errors.Is(err, ErrGkmKeyMissing) {
		return false, nil
	}
	return err == nil && held.key != nil, err
}

// Checks that the verified group still stands at the holder before reusing a completion.
func (self *GkmGroupClient) currentMigrationRecoveryGroup(ctx context.Context, state GkmAuthView, repoId Id, groupId Id, form *gkmVerifiedForm) (bool, error) {
	var latest *bridge.Signed
	var err error
	if api, ok := self.args.Api.(gkmMigrationFormReader); ok {
		latest, err = api.LatestMigrationForm(ctx, repoId)
	} else if self.records.files == nil {
		latest, err = self.serviceForm(ctx, repoId, Id{})
	} else {
		return false, ErrGkmUnavailable
	}
	if IsGkmStatus(err, http.StatusNotFound) || IsGkmStatus(err, http.StatusServiceUnavailable) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if latest == nil {
		return false, nil
	}
	if form != nil {
		raw, err := gkmSignedBytes(latest)
		return bytes.Equal(raw, form.signedBytes), err
	}
	body := &protocol.GroupForm{}
	if err := proto.Unmarshal(latest.GetBody(), body); err != nil {
		return false, fmt.Errorf("%w: a GroupForm: %w", ErrGkmReplyInvalid, err)
	}
	if !bytes.Equal(body.GetGroupId(), groupId.Bytes()) || len(body.GetPreviousGroupId()) != 0 || len(body.GetMoved()) != 0 {
		return false, nil
	}
	_, err = self.verifyRecoveryGroupForm(ctx, state, repoId, latest)
	if err != nil {
		return false, err
	}
	return true, nil
}

// The recovery batch extension holds this upload to the migration author and a current destination binding.
type gkmMovedRecoveryWriter interface {
	UploadMovedRecoveryWraps(ctx context.Context, repoId Id, groupId Id, migrationId Id, generation uint64, commitment []byte, batch *protocol.GkmRecoveryWrapBatch) (*protocol.GkmWrapBatchReply, error)
}

// Stores the exact carried recovery draft without replacing an existing object: the winner is what then stands
// at its path, and waiting says why nothing of this move does.
func (self *GkmGroupClient) uploadMovedRecoveryWrap(ctx context.Context, repoId Id, form *gkmVerifiedForm, key *EvsRepoKey, args *GkmRecoveryArgs, sealed []byte) (winner []byte, waiting string, err error) {
	api, ok := self.args.Api.(gkmMovedRecoveryWriter)
	if !ok {
		return nil, "this device's store takes no moved wrap", nil
	}
	batch := &protocol.GkmRecoveryWrapBatch{Items: []*protocol.GkmRecoveryWrapItem{{
		MemberId: args.MemberId.Bytes(), BindingPrefix: args.BindingKeySha256[:gkmDigestPrefixByteCount], Ciphertext: sealed,
	}}}
	reply, err := api.UploadMovedRecoveryWraps(ctx, repoId, form.groupId, form.moved.MigrationId, key.Generation(), key.Commitment(), batch)
	if err != nil {
		var refused *GkmError
		if (IsGkmStatus(err, http.StatusConflict) || IsGkmStatus(err, http.StatusForbidden)) && errors.As(err, &refused) {
			return nil, fmt.Sprintf("the store refused the moved wrap: %d", refused.Status), nil
		}
		return nil, "", err
	}
	if len(reply.GetResults()) != 1 {
		return nil, "", ErrGkmReplyInvalid
	}
	result := reply.GetResults()[0]
	switch result.GetStatus() {
	case http.StatusCreated:
		return sealed, "", nil
	case http.StatusPreconditionFailed:
		return result.GetWinner(), "", nil
	}
	return nil, fmt.Sprintf("the store did not take the moved wrap: %d", result.GetStatus()), nil
}

// The member's own migration recovery wrap uses the normal rebind route and the exact-winner rule.
func (self *GkmGroupClient) uploadOwnMigrationRecoveryWrap(ctx context.Context, repoId Id, groupId Id, key *EvsRepoKey, args *GkmRecoveryArgs, sealed []byte, draftName string) (bool, error) {
	api, err := self.recoveryApi()
	if err != nil {
		return false, err
	}
	err = api.UploadRecoveryWrap(ctx, repoId, args.MemberId, &protocol.GkmRecoveryWrap{
		GroupId: groupId.Bytes(), Generation: key.Generation(),
		CommitmentPrefix: bytes.Clone(key.commitment[:gkmDigestPrefixByteCount]),
		BindingPrefix:    bytes.Clone(args.BindingKeySha256[:gkmDigestPrefixByteCount]),
		Ciphertext:       sealed,
	})
	if err == nil {
		return true, nil
	}
	if IsGkmStatus(err, http.StatusConflict) || IsGkmStatus(err, http.StatusForbidden) {
		return false, nil
	}
	var status *GkmError
	if errors.As(err, &status) && status.Status == http.StatusPreconditionFailed {
		if bytes.Equal(status.Winner, sealed) {
			return true, nil
		}
		if known, err := self.knownMigrationRecoveryWinner(draftName, status.Winner); known || err != nil {
			return known, err
		}
		return self.sentRecoveryRewrap(repoId, groupId, key, args, status.Winner)
	}
	return false, err
}
