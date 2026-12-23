//go:build !ios_extension

// ur mount share's act (§11.12's Grants; owner decisions 7, 126): one repo given to a member, a device or a group.
//
//	a repo that takes grants    a RepoGrant of the role asked, by a repo admin or a config writer. One already standing
//	                            that gives the role files nothing, so sharing again for reading never takes a writer's
//	                            place: the access log keeps a subject's newest grant alone
//	an owner-bound kind         an EvsShare, by a consented device of the repo's owner. It gives reading alone, so
//	                            asking for more is refused with ErrEvsShareReadOnly before anything is filed
//
// The key service's upkeep adds the subject's devices to the repo's group once the statement stands.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An owner-bound repo's share asked for more than reading, which an EvsShare does not carry.
var ErrEvsShareReadOnly = errors.New("evs: a repo of this kind is shared for reading alone")

// Files the grant or the share that gives subject role on this repo, with no end: see the file header.
func (self *EvsRepo) Share(ctx context.Context, subject Id, role protocol.RepoGrantRole) error {
	statements := self.statements()
	if statements == nil {
		return ErrEvsNoStatementPoster
	}
	if subject == (Id{}) {
		return fmt.Errorf("%w: a share names its member", errInvalidSettings)
	}
	if self.client.args.Config == nil {
		return ErrEvsNoConfig
	}
	state := self.client.args.Config()
	if state == nil {
		return ErrEvsNoConfig
	}
	row := state.Repo(self.repoId)
	if row == nil {
		return fmt.Errorf("%w: the network's log names no such repo yet", ErrEvsNoConfig)
	}
	if aclRepoKindOwnerBound(row.GetKind()) {
		if role != protocol.RepoGrantRole_REPO_GRANT_ROLE_READER {
			return ErrEvsShareReadOnly
		}
		if err := statements(ctx, bridge.SignedType_SIGNED_EVS_SHARE, &protocol.EvsShare{RepoId: self.repoId.Bytes(), Subject: subject.Bytes()}); err != nil {
			return fmt.Errorf("evs: EvsShare: %w", err)
		}
		return nil
	}
	if mailRepoGrantStands(row, subject, role) {
		return nil
	}
	grant := &protocol.RepoGrant{RepoId: self.repoId.Bytes(), Subject: subject.Bytes(), Role: role}
	if err := statements(ctx, bridge.SignedType_SIGNED_REPO_GRANT, grant); err != nil {
		return fmt.Errorf("evs: RepoGrant: %w", err)
	}
	return nil
}
