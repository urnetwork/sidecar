//go:build !ios_extension && !sidecar_http

// What a merge files in its destination's log, and how its source stops writing (§7.9's merge row; §11.13.1's copy,
// keys and readmit rows; D-EVS-77): the authority a Sidecar's own engine opens its merges with.
//
//	create   each moved repo's RepoCreate, under the repo's own id, kind, inbox role and keyed label, before the
//	         destination is asked for it, since evs places no repo its log does not name. The person who confirmed the
//	         move signs it by this device, as for a repo created there, and the destination's rules judge it: a repo
//	         they refuse waits as a clash of its own, which leaves it whole in the source
//	owner    an owner-bound repo's RepoCreate makes its signer's member the owner, so this device files one only for a
//	         repo of its own member's, in both stores
//	grants   the source's RepoGrants and EvsShares for subjects the destination admits, with the same role and end,
//	         an ended one left behind. Nothing else crosses: a repo admin, a rule of the source's policy, a tag or a
//	         repo's settings gives nobody a right in the destination that its own log did not give
//	vault    a member's vault merged into the one the destination has for them takes this device as its admin, where
//	         another of the member's devices made it: this device's own RepoAdmin{add}, which that log takes from a
//	         consented device of the vault's owner alone (§8.8), filed as part of the merge the person chose, since the
//	         merge's EvsMoved is a repo admin's (§11.13.1's boundary row)
//	again    each is judged against the destination's refreshed state first, so a run that repeats a step files
//	         nothing twice
//	presence a statement the destination's log asks a presence check for is refused: the engine has no person to ask
//	source   the source's key service takes no write while its forms and ladder are read (gkmservice's migration
//	         freeze), which only a store this device holds can promise, so a merge from another source is refused

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The destination's log asks for the person's presence on a statement the engine files.
	errStorageMergePresence = errors.New("storage: the destination asks for a presence check this move cannot make")
	// The destination's log names the repo as something else: another kind, another owner, a deleted repo, or one this
	// device is no admin of.
	errStorageMergeRepoDiffers = errors.New("storage: the destination already names this repo as another")
)

// Whether a merge's place is refused only because api's gate does not hold the repo's RepoCreate yet.
func storageMergePlaceLagging(err error) bool {
	return errors.Is(err, errEvsNoServiceToken) && sidecarServiceTokenRefusalOf(err).scopeRefused
}

// Freezes the key writes of a source this device holds, which the storage component's leg sets; nil elsewhere.
var storageMigrationFreezeSource func(ctx context.Context, sidecar *Sidecar, source StorageStoreRef) (func(), error)

// Has the storage component open source where it is the island this device left; nil on a leg with no component.
var storageMigrationReadySource func(sidecar *Sidecar, source StorageStoreRef)

// The authority of this Sidecar's own merges.
func (self *Sidecar) storageMigrationAuthority() StorageMigrationMergeAuthority {
	return StorageMigrationMergeAuthority{
		FreezeSource: func(ctx context.Context, source StorageStoreRef, migrationId Id, repoId Id) (func(), error) {
			if storageMigrationFreezeSource == nil {
				return nil, fmt.Errorf("%w: the source's key writes cannot be frozen", ErrStorageMigrationIncomplete)
			}
			return storageMigrationFreezeSource(ctx, self, source)
		},
		CreateRepo:   self.storageBringCreateRepo,
		CheckReaders: self.storageBringCheckReaders,
		RefileGrants: storageMergeRefileGrants,
	}
}

// Files one statement in this store's log as this device's, and follows the log past it. ErrConfigRefused where the
// log refuses it. A lost answer is the caller's error: the next call finds the statement by its effect.
func (self *StorageMigrationStoreClients) file(ctx context.Context, signedType bridge.SignedType, statement proto.Message) error {
	state, err := self.Refresh(ctx)
	if err != nil {
		return err
	}
	identity := self.driver.identity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	purpose, ok := ConfigStatementPurpose(signedType)
	if !ok {
		return ErrSidecarSignRefused
	}
	nonce := make([]byte, configNonceByteCount)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	header := &bridge.StatementHeader{
		NetworkId: identity.NetworkId.Bytes(), At: state.Pin(), Nonce: nonce,
		NotAfterMs: self.driver.sidecar.statementNotAfterMs(),
	}
	withHeader := proto.Clone(statement)
	switch message := withHeader.(type) {
	case *protocol.RepoCreate:
		message.Header = header
	case *protocol.RepoGrant:
		message.Header = header
	case *protocol.EvsShare:
		message.Header = header
	case *protocol.RepoAdmin:
		message.Header = header
	default:
		return fmt.Errorf("%w: type %#x is no statement a move files", ErrSidecarSignRefused, int32(signedType))
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(withHeader)
	if err != nil {
		return err
	}
	if state.PresenceRequired(&SidecarStatement{SignerId: identity.SidecarId, Type: signedType, Body: body}) {
		return errStorageMergePresence
	}
	signed, err := self.driver.sign(purpose, signedType, body, nil)
	if err != nil {
		return err
	}
	signedBytes, err := proto.Marshal(signed)
	if err != nil {
		return err
	}
	pin, err := self.Log.PostConfigDelta(ctx, signedBytes)
	if configStatementRefused(err) {
		return fmt.Errorf("%w: %w", ErrConfigRefused, err)
	}
	if err != nil {
		return err
	}
	state, err = self.Refresh(ctx)
	if err != nil {
		return err
	}
	if pin.GetVersion() == 0 || state.Pin().GetVersion() < pin.GetVersion() {
		return ErrConfigClientWithheld
	}
	return nil
}

// The file header's create row: the destination's log names the repo, with this device its admin, once it answers.
func (self *Sidecar) storageMergeCreateRepo(ctx context.Context, source *StorageMigrationStoreClients, destination *StorageMigrationStoreClients, migrationId Id, repoId Id) error {
	from, err := source.Refresh(ctx)
	if err != nil {
		return err
	}
	to, err := destination.Refresh(ctx)
	if err != nil {
		return err
	}
	identity := destination.driver.identity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	labelMac := from.Repo(repoId).GetLabelMac()
	if from.Repo(repoId).GetKind() == protocol.RepoKind_REPO_KIND_AGENT {
		// each network's log names an agent's repo under a key of its own (storage_migrate_agents.go)
		if labelMac, err = self.storageMigrateAgentLabel(ctx, source, destination, migrationId, repoId, from, to); err != nil {
			return err
		}
	}
	create, err := storageMergeRepoCreate(from, to, identity.SidecarId, repoId, labelMac)
	if err != nil || create == nil {
		return err
	}
	return destination.file(ctx, bridge.SignedType_SIGNED_REPO_CREATE, create)
}

// The RepoCreate the destination's log lacks for the source's repo, nil where it names the repo already as the same
// one with this device its admin.
func storageMergeRepoCreate(from *ConfigState, to *ConfigState, sidecarId Id, repoId Id, labelMac []byte) (*protocol.RepoCreate, error) {
	row := from.Repo(repoId)
	if row == nil || row.GetDeletion() != nil {
		return nil, fmt.Errorf("%w: the source's log names no such repo", errStorageMergeRepoDiffers)
	}
	toDevice := to.SidecarRow(sidecarId)
	if aclRepoKindOwnerBound(row.GetKind()) || 0 < len(row.GetOwnerMemberId()) {
		fromDevice := from.SidecarRow(sidecarId)
		if fromDevice == nil || toDevice == nil || !bytes.Equal(row.GetOwnerMemberId(), fromDevice.GetMemberId()) {
			return nil, fmt.Errorf("%w: the repo belongs to another member", errStorageMergeRepoDiffers)
		}
	}
	held := to.Repo(repoId)
	if held == nil {
		return &protocol.RepoCreate{
			RepoId: repoId.Bytes(), Kind: row.GetKind(), Inbox: row.GetInbox(), LabelMac: bytes.Clone(labelMac),
		}, nil
	}
	admin := false
	for _, entry := range held.GetAdmins() {
		admin = admin || entry.GetRemovedAt() == 0 && bytes.Equal(entry.GetSidecarId(), sidecarId.Bytes())
	}
	if held.GetDeletion() != nil || !admin || held.GetKind() != row.GetKind() || held.GetInbox() != row.GetInbox() ||
		!bytes.Equal(held.GetLabelMac(), labelMac) ||
		0 < len(held.GetOwnerMemberId()) && !bytes.Equal(held.GetOwnerMemberId(), toDevice.GetMemberId()) {
		return nil, errStorageMergeRepoDiffers
	}
	return nil, nil
}

// The file header's grants row.
func storageMergeRefileGrants(ctx context.Context, source *StorageMigrationStoreClients, destination *StorageMigrationStoreClients, migrationId Id, repoId Id) error {
	from, err := source.Refresh(ctx)
	if err != nil {
		return err
	}
	to, err := destination.Refresh(ctx)
	if err != nil {
		return err
	}
	for _, grant := range storageMergeGrants(from, to, repoId, destination.driver.sidecar.clock.Now().UnixMilli()) {
		signedType := bridge.SignedType_SIGNED_REPO_GRANT
		if _, share := grant.(*protocol.EvsShare); share {
			signedType = bridge.SignedType_SIGNED_EVS_SHARE
		}
		if err := destination.file(ctx, signedType, grant); err != nil {
			return fmt.Errorf("a grant of the source's: %w", err)
		}
	}
	return nil
}

// The source's grants and shares of the repo that the destination lacks, for subjects it admits.
func storageMergeGrants(from *ConfigState, to *ConfigState, repoId Id, nowMs int64) []proto.Message {
	row, held := from.Repo(repoId), to.Repo(repoId)
	statements := []proto.Message{}
	admitted := func(subject []byte, expires int64) bool {
		subjectId, err := IdFromBytes(subject)
		return err == nil && subjectId != (Id{}) && (expires == 0 || nowMs < expires) && storageMigrateAdmits(to, subjectId)
	}
	for _, grant := range row.GetGrants() {
		if !admitted(grant.GetSubject(), grant.GetExpires()) {
			continue
		}
		stands := false
		for _, entry := range held.GetGrants() {
			stands = stands || bytes.Equal(entry.GetSubject(), grant.GetSubject())
		}
		if !stands {
			statements = append(statements, &protocol.RepoGrant{
				RepoId: repoId.Bytes(), Subject: bytes.Clone(grant.GetSubject()), Role: grant.GetRole(), Expires: grant.GetExpires(),
			})
		}
	}
	for _, share := range row.GetShares() {
		if !admitted(share.GetSubject(), share.GetExpires()) {
			continue
		}
		stands := false
		for _, entry := range held.GetShares() {
			stands = stands || bytes.Equal(entry.GetSubject(), share.GetSubject())
		}
		if !stands {
			statements = append(statements, &protocol.EvsShare{
				RepoId: repoId.Bytes(), Subject: bytes.Clone(share.GetSubject()), Expires: share.GetExpires(),
			})
		}
	}
	return statements
}
