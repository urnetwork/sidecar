//go:build !sidecar_http && !ios_extension

// Where the key change of a custom domain's ACME account goes when its key's owner left the network (DESIGN-DETAILS
// 17.2.13's R2; owner decision 425). Nobody writes that owner's secret repo any more, so another network admin's
// ordering desktop moves the key into its own member's secret repo, made when the member has none, and shares it with
// whoever still reads the old one before the CA is asked to require the new key.
//
//	the pass    nobody confirmed it, so it signs no EvsShare (D-CORE-13): it leaves the change due and says so
//	            (sidecarTlsCustomDevices.RollTarget, tls_account_rollover_due)
//	a person    ur tls account roll, confirmed on the terminal, whose yes files the shares (tlsCustomConfirmedRepos)

package sidecar

import (
	"context"
	"errors"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The key repos of a key change its person confirmed: the pass's own, and R2 where the key's repo is that of a member
// who left.
type tlsCustomConfirmedRepos struct {
	TlsCustomKeyRepos
	// The newest verified state, nil while none stands.
	state func() *AclState
	clock Clock
	// This member's own secret repo of account key files, a zero RepoId while there is none.
	secretRepo func(ctx context.Context) (*TlsCustomSecretRepo, error)
	// Makes that repo.
	createRepo func(ctx context.Context, memberId Id) (Id, error)
	// Files a share, returning once the log admits it.
	share func(ctx context.Context, share *protocol.EvsShare) error
}

// The key repos of a key change that the person at this sidecar confirmed, over the network's evs client.
func (self *Sidecar) TlsCustomConfirmedKeyRepos(client *EvsClient) (TlsCustomKeyRepos, error) {
	networkId := self.enrolledNetworkId()
	identity := self.currentIdentity()
	if networkId == nil || identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	devices := &sidecarTlsCustomDevices{sidecar: self, networkId: *networkId, sidecarId: identity.SidecarId}
	return &tlsCustomConfirmedRepos{
		TlsCustomKeyRepos: devices,
		state:             devices.state,
		clock:             self.clock,
		secretRepo:        devices.secretRepo,
		createRepo: func(ctx context.Context, memberId Id) (Id, error) {
			return self.CreateTlsCustomSecretRepo(ctx, client, memberId, true)
		},
		share: func(ctx context.Context, share *protocol.EvsShare) error {
			return self.ConfirmedStatements(nil)(ctx, bridge.SignedType_SIGNED_EVS_SHARE, share)
		},
	}, nil
}

// See TlsCustomKeyRepos. A share that stands already is not filed again.
func (self *tlsCustomConfirmedRepos) RollTarget(ctx context.Context, repoId Id) (Id, uint64, error) {
	targetRepoId, shrunkAt, err := self.TlsCustomKeyRepos.RollTarget(ctx, repoId)
	if !errors.Is(err, ErrTlsCustomRollTarget) {
		return targetRepoId, shrunkAt, err
	}
	// while the repo's owner is a member, the change is that owner's to make
	if _, mayRoll := self.RolloverDue(repoId, 0); !mayRoll {
		return Id{}, 0, err
	}
	secret, err := self.secretRepo(ctx)
	if err != nil {
		return Id{}, 0, err
	}
	if secret.MemberId == (Id{}) {
		return Id{}, 0, ErrTlsCustomRollTarget
	}
	targetRepoId = secret.RepoId
	if targetRepoId == (Id{}) {
		if targetRepoId, err = self.createRepo(ctx, secret.MemberId); err != nil {
			return Id{}, 0, err
		}
	}
	state := self.state()
	if state == nil {
		return Id{}, 0, ErrTlsCustomRollTarget
	}
	for _, share := range tlsCustomMissingShares(state, repoId, targetRepoId, secret.MemberId, self.clock.Now()) {
		if err := self.share(ctx, share); err != nil {
			return Id{}, 0, err
		}
	}
	// the repo as it stands with its new holders
	if state = self.state(); state == nil || state.Repo(targetRepoId) == nil {
		return Id{}, 0, ErrTlsCustomRollTarget
	}
	return targetRepoId, state.Repo(targetRepoId).GetHoldersShrunkAt(), nil
}

// The shares targetRepoId, memberId's, lacks for whoever still reads repoId by a share: one for each subject whose share
// stands, with that share's own end, but none for the member, their own devices, or a device or member who left.
func tlsCustomMissingShares(state *AclState, repoId Id, targetRepoId Id, memberId Id, now time.Time) []*protocol.EvsShare {
	nowMs := now.UnixMilli()
	// each subject's latest end in a repo, 0 for a share with none
	standing := func(repoId Id) ([]Id, map[Id]int64) {
		subjects, ends := []Id{}, map[Id]int64{}
		repo := state.repos[repoId]
		if repo == nil {
			return subjects, ends
		}
		for _, share := range repo.shares {
			if !share.valid || share.expiresMs != 0 && share.expiresMs <= nowMs || repo.revoked[share.subject] {
				continue
			}
			end, found := ends[share.subject]
			if !found {
				subjects = append(subjects, share.subject)
			}
			if !found || share.expiresMs == 0 || end != 0 && end < share.expiresMs {
				ends[share.subject] = share.expiresMs
			}
		}
		return subjects, ends
	}
	left := func(subject Id) bool {
		if sidecar := state.sidecarState(subject); sidecar != nil {
			return !sidecar.valid || sidecar.revoked || sidecar.parked || sidecar.memberGone
		}
		if _, found := state.atomIndexes[subject]; found {
			return false
		}
		return state.view.Member(subject) == nil
	}
	shares := []*protocol.EvsShare{}
	_, held := standing(targetRepoId)
	subjects, ends := standing(repoId)
	for _, subject := range subjects {
		if subject == memberId || state.ConsentedFor(subject, memberId) || left(subject) {
			continue
		}
		end := ends[subject]
		if heldEnd, found := held[subject]; found && (heldEnd == 0 || end != 0 && end <= heldEnd) {
			continue
		}
		shares = append(shares, &protocol.EvsShare{RepoId: targetRepoId.Bytes(), Subject: subject.Bytes(), Expires: end})
	}
	return shares
}
