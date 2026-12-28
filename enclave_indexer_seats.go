//go:build !ios_extension && !sidecar_http

// Each member chooses the indexer's access to their mailbox. The preference
// lives on the member's devices. Only the signed access log supplies the
// recipient for a mailbox generation (§11.10 and QD-1972).
package sidecar

import (
	"bytes"
	"context"
	"errors"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	ErrEnclaveSharePending      = errors.New("the grant was saved but the mailbox reader is not yet confirmed")
	ErrEnclaveWithdrawalPending = errors.New("the grant was cleared but mailbox access is still pending withdrawal on an authorized device")
)

// The device's two narrowly scoped actions. A confirmed request never
// adds an administrator. The ordinary act and presence rules still apply.
type EnclaveIndexerSeats struct {
	// The authorization position covered by this mailbox's current
	// writable generation. No key leaves the device.
	Covered func(ctx context.Context, mailboxId Id, advance bool) (uint64, error)
	Share   func(context.Context, *protocol.EvsShare) error
	Revoke  func(context.Context, *protocol.RepoRevoke) error
}

// Bind the two statements to this member device. No guest signs for the
// member. Presence-required acts wait for the normal presence channel.
func (self *Sidecar) enclaveIndexerSeats() *EnclaveIndexerSeats {
	return &EnclaveIndexerSeats{
		Covered: func(ctx context.Context, mailboxId Id, advance bool) (uint64, error) {
			client, err := self.Mail()
			if err != nil {
				return 0, err
			}
			repos, _, err := client.mailRepos()
			if err != nil {
				return 0, err
			}
			if repos == nil || repos.gkm == nil {
				return 0, ErrGkmUnavailable
			}
			var current *EvsRepoKey
			if advance {
				current, err = repos.gkm.EnsureWritable(ctx, mailboxId)
			} else {
				current, err = repos.gkm.CurrentRepoKey(ctx, mailboxId)
			}
			if err != nil {
				return 0, err
			}
			if current == nil {
				return 0, ErrGkmWait
			}
			return current.Auth().GetVersion(), nil
		},
		Share: func(ctx context.Context, share *protocol.EvsShare) error {
			return self.runSeatStatement(ctx, bridge.SignedType_SIGNED_EVS_SHARE, share)
		},
		Revoke: func(ctx context.Context, revoke *protocol.RepoRevoke) error {
			return self.runSeatStatement(ctx, bridge.SignedType_SIGNED_REPO_REVOKE, revoke)
		},
	}
}

// Signs a seat's statement and waits for this device's own log to hold it.
// api answers first, and the grant reads the mailbox's readers right after.
// A log that stays behind leaves the grant or the withdrawal pending.
func (self *Sidecar) runSeatStatement(ctx context.Context, signedType bridge.SignedType, statement proto.Message) error {
	pins, err := self.runOneStatementPins(ctx, SidecarActConfirmed, nil, signedType, statement)
	if err != nil {
		return err
	}
	self.followAct(ctx, pins)
	return nil
}

// A verified mailbox belonging to the current signing device's member.
type enclaveMailboxAccess struct {
	state     *ConfigState
	acl       *AclState
	repo      *protocol.AclRepo
	mailboxId Id
	deviceId  Id
	now       int64
}

// The member's mailbox alone, resolved from the verified head. No network,
// member or repo id is taken from a command or remote verifier.
func (self *EnclaveIndexerGrant) access() (*enclaveMailboxAccess, error) {
	if self == nil || self.Config == nil || self.State == nil || self.Clock == nil {
		return nil, ErrEnclaveIndexerGrant
	}
	place, _, err := self.Config.place()
	if err != nil {
		return nil, err
	}
	if place == nil || !place.authority.ConfigWriter(place.sidecarId, place.memberId) {
		return nil, ErrHarnessConfigRefused
	}
	state, err := self.State()
	if err != nil {
		return nil, err
	}
	if state == nil || !state.AuthFeatureOn(AuthFeatureEnclaves) {
		return nil, ErrEnclaveIndexerGrant
	}
	now := self.Clock.Now().UnixMilli()
	_, standing := state.standingSidecar(place.sidecarId, now)
	acl, err := state.Acl()
	if err != nil || acl == nil || !standing || !acl.ConfigSigner(place.sidecarId, place.memberId) || acl.Suspended(place.memberId) {
		return nil, ErrHarnessConfigRefused
	}
	mailboxId, repo, ok := mailRepoOfKind(acl, protocol.RepoKind_REPO_KIND_MAILBOX, func(repo *protocol.AclRepo) bool {
		return mailRepoOwnedBy(repo, place.memberId)
	})
	if !ok || mailboxId == place.vaultId {
		return nil, ErrEnclaveIndexerGrant
	}
	return &enclaveMailboxAccess{state: state, acl: acl, repo: repo, mailboxId: mailboxId, deviceId: place.sidecarId, now: now}, nil
}

// Only live, direct shares addressed to this network indexer's admitted
// incarnations. Never match groups, members, other machines or the vault.
func (self *enclaveMailboxAccess) readers(enclaveId Id) []Id {
	var readers []Id
	for _, share := range self.repo.GetShares() {
		id, err := IdFromBytes(share.GetSubject())
		if err != nil || id == (Id{}) || share.GetExpires() != 0 && share.GetExpires() <= self.now {
			continue
		}
		row, standing := self.state.standingSidecar(id, self.now)
		admission, ok := ConfigRowEnclaveAdmission(row)
		if !standing || !ok || admission.Agents || admission.EnclaveTagId != EnclaveIdTagAtom(enclaveId) {
			continue
		}
		if self.state.evsShareSubjectAt(self.acl, id, self.mailboxId, self.now) {
			readers = append(readers, id)
		}
	}
	return readers
}

// A replacement must pass a fresh device check, match the saved consent
// and still be the exact reader the person reviewed. Only its own admission
// lifetime is granted. An existing share for this guest is idempotent.
func (self *EnclaveIndexerGrant) seat(ctx context.Context, review *EnclaveMailboxReview) error {
	if self.Seats == nil || self.Seats.Share == nil {
		return ErrEnclaveSharePending
	}
	current, err := self.Mailbox(ctx)
	if err != nil {
		return errors.Join(ErrEnclaveSharePending, err)
	}
	if *current != *review {
		return ErrEnclaveSharePending
	}
	access, err := self.access()
	if err != nil {
		return errors.Join(ErrEnclaveSharePending, err)
	}
	indexer, ok := access.state.EnclaveIndexer(access.now, 0, self.Receives)
	if !ok || !indexer.HasRunning || indexer.Running != current.SidecarId || indexer.EnclaveId != current.Consent.EnclaveId ||
		access.mailboxId != current.MailboxId || access.state.NetworkId() != current.networkId ||
		!bytes.Equal(access.repo.GetOwnerMemberId(), current.MemberId.Bytes()) {
		return ErrEnclaveSharePending
	}
	for _, reader := range access.readers(current.Consent.EnclaveId) {
		if reader == current.SidecarId {
			return nil
		}
	}
	row, ok := access.state.standingSidecar(current.SidecarId, access.now)
	if !ok || row.GetNotAfter() <= access.now {
		return ErrEnclaveSharePending
	}
	if err := self.Seats.Share(ctx, &protocol.EvsShare{
		RepoId: access.mailboxId.Bytes(), Subject: current.SidecarId.Bytes(), Expires: row.GetNotAfter(),
	}); err != nil {
		return errors.Join(ErrEnclaveSharePending, err)
	}
	latest, err := self.access()
	if err != nil {
		return errors.Join(ErrEnclaveSharePending, err)
	}
	if latest.mailboxId == access.mailboxId && latest.state.NetworkId() == access.state.NetworkId() {
		for _, reader := range latest.readers(current.Consent.EnclaveId) {
			if reader == current.SidecarId {
				return nil
			}
		}
	}
	return ErrEnclaveSharePending
}

// The member's saved withdrawal stands even when the signer or log
// cannot be reached. An existing mailbox admin or config writer can retry.
// RepoRevoke removes the share and triggers the ordinary generation rule.
func (self *EnclaveIndexerGrant) unseat(ctx context.Context, enclaveId Id) error {
	access, err := self.access()
	if err != nil {
		return errors.Join(ErrEnclaveWithdrawalPending, err)
	}
	readers := access.readers(enclaveId)
	if len(readers) == 0 {
		return self.covered(ctx, access, true)
	}
	device := access.acl.sidecarState(access.deviceId)
	repo := access.acl.repos[access.mailboxId]
	if self.Seats == nil || self.Seats.Revoke == nil || device == nil || repo == nil ||
		!device.configWriter && !access.acl.standingRepoAdmin(device, repo) {
		return ErrEnclaveWithdrawalPending
	}
	for _, reader := range readers {
		read, err := self.Config.Read(ctx)
		if err != nil {
			return errors.Join(ErrEnclaveWithdrawalPending, err)
		}
		if _, exists := read.Key("compute", "indexer_grant"); exists || read.Gap != "" ||
			read.Source == MemberHarnessConfigSourceNotReadToEnd {
			return ErrEnclaveWithdrawalPending
		}
		if err := self.Seats.Revoke(ctx, &protocol.RepoRevoke{
			RepoId: access.mailboxId.Bytes(), Subject: reader.Bytes(),
		}); err != nil {
			return errors.Join(ErrEnclaveWithdrawalPending, err)
		}
	}
	latest, err := self.access()
	if err != nil {
		return errors.Join(ErrEnclaveWithdrawalPending, err)
	}
	if latest.mailboxId != access.mailboxId || latest.state.NetworkId() != access.state.NetworkId() ||
		len(latest.readers(enclaveId)) != 0 || latest.repo.GetHoldersShrunkAt() <= access.repo.GetHoldersShrunkAt() {
		return ErrEnclaveWithdrawalPending
	}
	return self.covered(ctx, latest, true)
}

// A cleared preference is distinct from verified rotation. The mailbox
// generation must cover the most recent removal, including after a retry.
func (self *EnclaveIndexerGrant) covered(ctx context.Context, access *enclaveMailboxAccess, advance bool) error {
	shrinkAt := access.repo.GetHoldersShrunkAt()
	if shrinkAt == 0 {
		return nil
	}
	if self.Seats == nil || self.Seats.Covered == nil {
		return ErrEnclaveWithdrawalPending
	}
	at, err := self.Seats.Covered(ctx, access.mailboxId, advance)
	if err != nil || at < shrinkAt {
		return errors.Join(ErrEnclaveWithdrawalPending, err)
	}
	return nil
}
