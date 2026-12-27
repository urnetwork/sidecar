//go:build !ios_extension && !sidecar_http

// Whom a general repo's admins gave access to it by name, and the person's taking it back (§8.8's RepoGrant and
// RepoRevoke): what a page lists beside the repo, and what the team directory's approvals gave (directory_host.go). A
// policy rule's access is none of these, and is the policy's to change.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The repo is none this state holds live, or of a kind that takes no RepoGrant.
	ErrRepoAccessUnknown = errors.New("no repository that takes access by name")
	// This device is none of the repo's admins.
	ErrRepoAccessAdmin = errors.New("only the repository's own admin device changes who has access")
	// The subject has no access by name now: it was taken back, or it ran out.
	ErrRepoAccessGone = errors.New("there is no such access any more")
)

// One subject's access by name. A subject has one: a later RepoGrant takes the place of the one before.
type RepoAccessRow struct {
	Subject Id `json:"subject"`
	// The subject is a member, all of whose devices have it; else one sidecar.
	SubjectIsMember bool `json:"subject_is_member,omitempty"`
	// The member the access is for: the subject, or the sidecar's own. Zero for a tagged sidecar.
	MemberId Id                     `json:"member_id"`
	Role     protocol.RepoGrantRole `json:"role"`
	// Unix milliseconds; 0 for access that lasts until it is taken back.
	ExpiresMillis int64 `json:"expires_millis,omitempty"`
}

// Whether the access is the device's of sidecarId, by its own id or by its member's, zero for none.
func (self *RepoAccessRow) isOf(sidecarId Id, memberId Id) bool {
	return self.Subject == sidecarId || memberId != (Id{}) && self.Subject == memberId
}

// A repo's access by name at one state, as one device may read it.
type RepoAccess struct {
	RepoId Id `json:"repo_id"`
	// This device is one of the repo's admins: it decides on requests, and takes access back.
	Admin bool `json:"admin,omitempty"`
	// What this device may do there now, by any rule or grant.
	Read  bool `json:"read,omitempty"`
	Write bool `json:"write,omitempty"`
	// Standing access alone, by member and subject: everyone's for an admin device, and for any other its person's own.
	Rows []*RepoAccessRow `json:"rows,omitempty"`
}

// A repo's access by name at this state, as the device sidecarId of the member memberId, zero for none, may read it:
// ErrRepoAccessUnknown for a repo that takes none.
func (self *ConfigState) repoAccess(repoId Id, sidecarId Id, memberId Id, now time.Time) (*RepoAccess, error) {
	acl, err := self.Acl()
	if err != nil {
		return nil, err
	}
	repo := acl.Repo(repoId)
	if repo == nil || !aclRepoRowStands(repo) || !aclRepoKindGeneral(repo.GetKind()) || len(repo.GetOwnerMemberId()) != 0 {
		return nil, ErrRepoAccessUnknown
	}
	access := &RepoAccess{
		RepoId: repoId,
		Admin:  directoryRepoAdminIn(self, repoId, sidecarId, self.n),
		Read:   slices.Contains(acl.RepoReaders(repoId, now), sidecarId),
		Write:  slices.Contains(acl.RepoWriters(repoId, now), sidecarId),
	}
	for _, grant := range repo.GetGrants() {
		subject, err := IdFromBytes(grant.GetSubject())
		if err != nil || grant.GetExpires() != 0 && grant.GetExpires() <= now.UnixMilli() {
			continue
		}
		row := &RepoAccessRow{Subject: subject, Role: grant.GetRole(), ExpiresMillis: grant.GetExpires()}
		if device := self.sidecars[subject]; device != nil {
			if device.GetRevokedAt() != 0 {
				continue
			}
			if memberId, untagged := configRowMember(device); untagged {
				row.MemberId = memberId
			}
		} else if self.memberStands(subject, now.UnixMilli()) {
			row.SubjectIsMember, row.MemberId = true, subject
		} else {
			continue
		}
		if !access.Admin && !row.isOf(sidecarId, memberId) {
			// who else has access is for the repo's admins
			continue
		}
		access.Rows = append(access.Rows, row)
	}
	slices.SortFunc(access.Rows, func(a *RepoAccessRow, b *RepoAccessRow) int {
		return cmp.Or(a.MemberId.Cmp(b.MemberId), a.Subject.Cmp(b.Subject))
	})
	return access, nil
}

// One subject's access by name that stands, as the device sidecarId may read it; nil for none.
func (self *ConfigState) repoAccessOf(repoId Id, subject Id, sidecarId Id, now time.Time) *RepoAccessRow {
	access, err := self.repoAccess(repoId, sidecarId, self.memberIdOf(sidecarId), now)
	if err != nil {
		return nil
	}
	i := slices.IndexFunc(access.Rows, func(row *RepoAccessRow) bool { return row.Subject == subject })
	if i < 0 {
		return nil
	}
	return access.Rows[i]
}

// Who has access to a general repo by name, at this device's newest verified state, as far as this device may read it.
func (self *Sidecar) RepoAccess(repoId Id) (*RepoAccess, error) {
	identity := self.Identity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return nil, err
	}
	return state.repoAccess(repoId, identity.SidecarId, state.memberIdOf(identity.SidecarId), clockOrReal(self.clock).Now())
}

// The member whose untagged device sidecarId is, zero for none.
func (self *ConfigState) memberIdOf(sidecarId Id) Id {
	if row := self.SidecarRow(sidecarId); row != nil {
		if memberId, untagged := configRowMember(row); untagged {
			return memberId
		}
	}
	return Id{}
}

// One subject's access to take back.
type RepoAccessEndArgs struct {
	RepoId  Id
	Subject Id
	// The person's own act in ur or an app, never an agent's.
	Confirmed bool
	// Their presence, where the log asks for it, and always in a browser.
	Check SidecarPresenceCheck
}

// Takes one subject's access by name back, by RepoRevoke. Another subject's stays, and so does what a policy rule gives.
// ErrRepoAccessGone with nothing signed where there is none, ErrSidecarActPending where no answer came: read again.
func (self *Sidecar) EndRepoAccess(ctx context.Context, args *RepoAccessEndArgs) error {
	if args == nil || !args.Confirmed {
		return ErrDirectoryPersonOnly
	}
	if err := directoryPersonCall(ctx); err != nil {
		return err
	}
	access, err := self.RepoAccess(args.RepoId)
	if err != nil {
		return err
	}
	if !access.Admin {
		return ErrRepoAccessAdmin
	}
	if !slices.ContainsFunc(access.Rows, func(row *RepoAccessRow) bool { return row.Subject == args.Subject }) {
		return ErrRepoAccessGone
	}
	act, err := self.newAct(SidecarActConfirmed)
	if err != nil {
		return err
	}
	if err := act.Add(bridge.SignedType_SIGNED_REPO_REVOKE, &protocol.RepoRevoke{RepoId: args.RepoId.Bytes(), Subject: args.Subject.Bytes()}); err != nil {
		return err
	}
	if self.asksInBrowser() {
		// the log asks no key for it, and a page's word is no proof that the person ended it: they confirm the sheet that says
		// whose access ends, or nothing does (owner decisions 1441 and 1463)
		act.keyed = true
		if self.signedActFacts(act.statements) == nil {
			return fmt.Errorf("%w: what would end can't be said", ErrSidecarActPresence)
		}
	}
	if _, err := act.Run(ctx, args.Check); err != nil {
		return fmt.Errorf("access to the repository was not taken back: %w", err)
	}
	return nil
}

// Whether a config writer took the subject's access back, which only a config writer's own grant lifts: another admin's
// would land and give nothing.
func (self *ConfigState) repoAccessBarred(repoId Id, subject Id, signerId Id) bool {
	if self.IsConfigWriter(signerId) {
		return false
	}
	return slices.ContainsFunc(self.Repo(repoId).GetRevokes(), func(revoke *protocol.AclRepoRevokeRow) bool {
		return slices.Equal(revoke.GetSubject(), subject.Bytes())
	})
}
