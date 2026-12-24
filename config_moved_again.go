// What the log says of the repo admins who vouch for merged repos (§11.13.1's vouch row): which repos lost one, and which
// devices may sign in their place. The log names no merge, so which of these repos one made is the store's to say
// (evs_moved_again.go).

package sidecar

import (
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A repo an admin of which stands no more, or is about to.
type configEndedAdmins struct {
	repoId Id
	// The position of the newest end, 0 where every one is only about to.
	endedAt uint64
	// One about to end is an admin that stands now.
	leaving bool
	// The admins that ended, in the log's order, as one text: another one's end is another look at the repo.
	admins string
}

// The repos of this state with an admin who stands as one no more, or is one of leavingIds, in repo id order: a merge's
// EvsMoved may be theirs. A deleted repo's are left out.
func (self *ConfigState) endedRepoAdmins(leavingIds []Id) []*configEndedAdmins {
	acl, err := self.Acl()
	if err != nil {
		return nil
	}
	ended := []*configEndedAdmins{}
	for _, repoId := range acl.RepoIds() {
		repo := acl.Repo(repoId)
		if repo == nil || !aclRepoRowStands(repo) {
			continue
		}
		row := &configEndedAdmins{repoId: repoId}
		found := false
		for _, admin := range repo.GetAdmins() {
			adminId, err := IdFromBytes(admin.GetSidecarId())
			if err != nil {
				continue
			}
			if EvsRepoAdminStands(self, repoId, adminId) {
				if !slices.Contains(leavingIds, adminId) {
					continue
				}
				row.leaving = true
			}
			found = true
			row.admins += adminId.String()
			device := self.SidecarRow(adminId)
			row.endedAt = max(row.endedAt, admin.GetRemovedAt(), device.GetRevokedAt(), device.GetParkedAt())
		}
		if found {
			ended = append(ended, row)
		}
	}
	slices.SortFunc(ended, func(a *configEndedAdmins, b *configEndedAdmins) int { return a.repoId.Cmp(b.repoId) })
	return ended
}

// The devices that may sign what was moved into repoId again once leavingIds are gone: its repo admins that stand, and
// where none does, each device §8.8 lets make itself one (movedAdminMayAdd). In id order, which is the order they take
// their turns in, so that two do not sign at once.
func (self *ConfigState) movedSigners(repoId Id, leavingIds []Id) []Id {
	admins, adders := []Id{}, []Id{}
	for _, sidecarId := range self.SidecarIds() {
		switch {
		case slices.Contains(leavingIds, sidecarId):
		case EvsRepoAdminStands(self, repoId, sidecarId):
			admins = append(admins, sidecarId)
		case self.movedAdminMayAdd(repoId, sidecarId):
			adders = append(adders, sidecarId)
		}
	}
	signers := admins
	if len(signers) == 0 {
		signers = adders
	}
	slices.SortFunc(signers, Id.Cmp)
	return signers
}

// Whether sidecarId may file its own RepoAdmin{add} (§8.8) to sign what was moved into repoId again: a consented device of
// an owner-bound repo's owner that is not read_only, and elsewhere a config writer that reads the repo, since one
// that does not has nothing there to vouch for.
func (self *ConfigState) movedAdminMayAdd(repoId Id, sidecarId Id) bool {
	acl, err := self.Acl()
	if err != nil {
		return false
	}
	repo, added := acl.repos[repoId], acl.sidecarState(sidecarId)
	if repo == nil || repo.deleted || added == nil || added.hardDeny(self.timeMs) != 0 || added.readOnly {
		return false
	}
	switch {
	case repo.kind == protocol.RepoKind_REPO_KIND_DIRECTORY, aclRepoKindListeners(repo.kind):
		return false
	case repo.ownerBound():
		return added.memberId == repo.ownerId && acl.sidecarConsented(added) && !added.suspended
	}
	return self.IsConfigWriter(sidecarId) && self.movedReads(repoId, sidecarId)
}

// Whether sidecarId may read the repo in this state.
func (self *ConfigState) movedReads(repoId Id, sidecarId Id) bool {
	acl, err := self.Acl()
	return err == nil && acl.EvsAccess(AclSidecarSubject(sidecarId), repoId, AclTokenAudienceEvs, time.UnixMilli(self.timeMs)).Rights.Has(AclEvsRead)
}

// Whether anybody but leavingIds and the devices of leavingMemberId reads the repo in this state, or will: an owner who
// stays has the devices they add later.
func (self *ConfigState) movedReadersStay(repoId Id, leavingIds []Id, leavingMemberId *Id) bool {
	acl, err := self.Acl()
	if err != nil {
		return true
	}
	repo := acl.repos[repoId]
	if repo == nil || repo.deleted {
		return false
	}
	if repo.ownerBound() && self.members[repo.ownerId] != nil && (leavingMemberId == nil || repo.ownerId != *leavingMemberId) {
		return true
	}
	return slices.ContainsFunc(self.RepoReaders(repoId), func(readerId Id) bool { return !slices.Contains(leavingIds, readerId) })
}
