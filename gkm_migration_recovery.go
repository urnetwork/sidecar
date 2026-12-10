//go:build !ios_extension

package sidecar

import (
	"bytes"
	"context"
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
	if !gkmRowStanding(selfRow) || form != nil && form.groupId != pins.groupId {
		return GkmMigrationWaits, "", nil
	}
	if form != nil && form.moved != nil && migrationId != (Id{}) && form.moved.MigrationId != migrationId {
		return GkmMigrationWaits, "", nil
	}
	moved := form != nil && form.moved != nil && form.signerId == self.args.SidecarId
	ownMember := bytes.Equal(selfRow.GetMemberId(), memberId.Bytes())
	if !moved && !ownMember && (form == nil || form.moved != nil) {
		return GkmMigrationWaits, "", nil
	}
	var recoveryKey *GkmRecoveryKey
	switch {
	case self.args.RecoveryKeyAt != nil:
		recoveryKey, err = self.args.RecoveryKeyAt(state, memberId)
	case self.args.RecoveryKey != nil:
		recoveryKey, err = self.args.RecoveryKey(memberId)
	}
	if errors.Is(err, ErrGkmKeyMissing) || errors.Is(err, ErrConfigSealGenerationMissing) {
		return GkmMigrationWaits, "", nil
	}
	if err != nil {
		return 0, "", err
	}
	member := state.Member(memberId)
	if recoveryKey == nil || len(recoveryKey.XwingPublicKey) != gkmXWingPublicKeyByteCount ||
		len(recoveryKey.BindingKeySha256) != gkmDigestByteCount || !bytes.Equal(recoveryKey.BindingKeySha256, member.GetRecoveryKeySha256()) {
		return GkmMigrationWaits, "", nil
	}
	// Recovery reads prefer the newest winning wrap for the group's wire prefix. A prior binding sharing that prefix
	// could mask a correct wrap of the moved floor. KeyHolders confirmed the first binding row is effective.
	bindings := member.GetBindings()
	bindingAt := bindings[0].GetAt()
	digest := recoveryKey.BindingKeySha256
	reusedDigest := false
	for _, binding := range bindings[1:] {
		other := binding.GetKeySha256()
		if len(other) != gkmDigestByteCount || !bytes.Equal(other[:gkmDigestPrefixByteCount], digest[:gkmDigestPrefixByteCount]) {
			continue
		}
		if !bytes.Equal(other, digest) {
			return GkmMigrationWaits, "", nil
		}
		reusedDigest = true
	}
	current, err := self.currentMigrationRecoveryGroup(ctx, state, repoId, pins.groupId, form)
	if err != nil {
		return 0, "", err
	}
	if !current {
		return GkmMigrationWaits, "", nil
	}
	if moved && reusedDigest {
		// The public recovery encryption key can change while the Ed25519 digest stays the same. A later
		// generation may still serve ciphertext to the earlier encryption key under this prefix.
		if rotate.GetGeneration() > form.generation {
			return GkmMigrationWaits, "", nil
		}
		isNewest, err := self.migrationRecoveryFloorIsNewest(ctx, repoId, form)
		if err != nil {
			return 0, "", err
		}
		if !isNewest {
			return GkmMigrationWaits, "", nil
		}
	}
	if moved {
		top, err = self.heldGeneration(repoId, form.generation)
		if errors.Is(err, ErrGkmKeyMissing) {
			return GkmMigrationWaits, "", nil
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
				return GkmMigrationWaits, "", nil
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
			return GkmMigrationWaits, "", nil
		}
	}
	if top.key == nil || top.poisoned {
		return GkmMigrationWaits, "", nil
	}
	key := top.key
	args := &GkmRecoveryArgs{
		MemberId: memberId, GroupId: key.GroupId(), RecoveryPublicKey: recoveryKey.XwingPublicKey, BindingKeySha256: recoveryKey.BindingKeySha256,
	}
	identity := gkmMigrationRecoveryIdentity(pins.groupId, form, key, args)
	receipt := fmt.Sprintf("%s/%d", identity, bindingAt)
	if receipt == completed {
		return GkmMigrationDelivered, receipt, nil
	}
	draftName := gkmMigrationRecoveryDraftName(repoId, identity)
	if !moved {
		saved, err := self.getRecord(draftName + "/confirmed")
		if err == nil && gkmMigrationRecoveryProofAt(saved, bindingAt) {
			return GkmMigrationDelivered, receipt, nil
		}
		if err != nil && !errors.Is(err, ErrGkmKeyMissing) {
			return 0, "", err
		}
		if !ownMember {
			return GkmMigrationWaits, "", nil
		}
	}
	sealed, err := self.migrationRecoveryDraft(draftName, key, args)
	if err != nil {
		return 0, "", err
	}
	var accepted bool
	if moved {
		accepted, err = self.uploadMovedRecoveryWrap(ctx, repoId, form, key, args, sealed)
	} else {
		accepted, err = self.uploadOwnMigrationRecoveryWrap(ctx, repoId, pins.groupId, key, args, sealed, draftName)
	}
	if err != nil {
		return 0, "", err
	}
	if !accepted {
		return GkmMigrationWaits, "", nil
	}
	if moved && reusedDigest {
		isNewest, err := self.migrationRecoveryFloorIsNewest(ctx, repoId, form)
		if err != nil {
			return 0, "", err
		}
		if !isNewest {
			return GkmMigrationWaits, "", nil
		}
	}
	return GkmMigrationDelivered, receipt, nil
}

// A wrap can shadow the floor only after its generation wins.
func (self *GkmGroupClient) migrationRecoveryFloorIsNewest(ctx context.Context, repoId Id, form *gkmVerifiedForm) (bool, error) {
	later, err := self.movedLadderPage(ctx, repoId, form.groupId, form.generation)
	return err == nil && len(later.GetGenerations()) == 0, err
}

// Checks that the verified group still stands at the holder before reusing a completion.
func (self *GkmGroupClient) currentMigrationRecoveryGroup(ctx context.Context, state GkmAuthView, repoId Id, groupId Id, form *gkmVerifiedForm) (bool, error) {
	var latest *bridge.Signed
	if api, ok := self.args.Api.(gkmMigrationFormReader); ok {
		signed, err := api.LatestMigrationForm(ctx, repoId)
		if IsGkmStatus(err, http.StatusNotFound) || IsGkmStatus(err, http.StatusServiceUnavailable) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		latest = signed
	} else {
		reply, err := self.args.Api.Forms(ctx, repoId)
		if err != nil {
			return false, err
		}
		if forms := reply.GetForms(); len(forms) != 0 {
			latest = forms[len(forms)-1]
		}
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
	_, err := self.verifyRecoveryGroupForm(ctx, state, repoId, latest)
	if err != nil {
		return false, err
	}
	return true, nil
}

// The recovery batch extension holds this upload to the migration author and a current destination binding.
type gkmMovedRecoveryWriter interface {
	UploadMovedRecoveryWraps(ctx context.Context, repoId Id, groupId Id, migrationId Id, generation uint64, commitment []byte, batch *protocol.GkmRecoveryWrapBatch) (*protocol.GkmWrapBatchReply, error)
}

// Stores the exact carried recovery draft without replacing an existing object.
func (self *GkmGroupClient) uploadMovedRecoveryWrap(ctx context.Context, repoId Id, form *gkmVerifiedForm, key *EvsRepoKey, args *GkmRecoveryArgs, sealed []byte) (bool, error) {
	api, ok := self.args.Api.(gkmMovedRecoveryWriter)
	if !ok {
		return false, nil
	}
	batch := &protocol.GkmRecoveryWrapBatch{Items: []*protocol.GkmRecoveryWrapItem{{
		MemberId: args.MemberId.Bytes(), BindingPrefix: args.BindingKeySha256[:gkmDigestPrefixByteCount], Ciphertext: sealed,
	}}}
	reply, err := api.UploadMovedRecoveryWraps(ctx, repoId, form.groupId, form.moved.MigrationId, key.Generation(), key.Commitment(), batch)
	if err != nil {
		if IsGkmStatus(err, http.StatusConflict) || IsGkmStatus(err, http.StatusForbidden) {
			return false, nil
		}
		return false, err
	}
	if len(reply.GetResults()) != 1 {
		return false, ErrGkmReplyInvalid
	}
	result := reply.GetResults()[0]
	return result.GetStatus() == http.StatusCreated ||
		result.GetStatus() == http.StatusPreconditionFailed && bytes.Equal(result.GetWinner(), sealed), nil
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
		return self.knownMigrationRecoveryWinner(draftName, status.Winner)
	}
	return false, err
}
