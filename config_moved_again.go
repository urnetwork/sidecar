// What the log says of the repo admins who vouch for merged repos (§11.13.1's vouch row): who of them is gone, since when,
// and which devices may sign in their place. The log names no merge, so which repos one made, and who signed for it, is
// the store's to say (evs_moved_again.go).

package sidecar

import (
	"bytes"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An act that ends repo admins, not signed yet: the removal of devices, or a change of roles, which ends those whom the
// policy, or a Team record's rule, made admins by their role, and in a Team's record or directory those by a
// row of their own.
type configMovedEnd struct {
	// the devices it removes, none for a change of roles, and the member it removes with them, nil for devices alone
	removedIds      []Id
	removedMemberId *Id
	// the devices of the members whose roles it changes
	changedIds []Id
	// who signs and reads once the act stands: the state it is signed at with the roles changed, the removed devices in it
	after *ConfigState
}

// The removal of removedIds, and with them of the member removedMemberId, nil for devices alone.
func (self *ConfigState) movedRemoval(removedIds []Id, removedMemberId *Id) *configMovedEnd {
	return &configMovedEnd{removedIds: removedIds, removedMemberId: removedMemberId, after: self}
}

// The change of roles that moves make together.
func (self *ConfigState) movedRoleChange(moves ...MemberRoleMove) *configMovedEnd {
	end := &configMovedEnd{after: configCopyState(self)}
	end.after.members = configCloneMap(self.members)
	for _, move := range moves {
		row := self.members[move.MemberId]
		if row == nil {
			continue
		}
		row = proto.Clone(row).(*bridge.MemberRow)
		row.Role = move.NewRole
		end.after.members[move.MemberId] = row
		end.changedIds = append(end.changedIds, self.standingDeviceIds(move.MemberId)...)
	}
	return end
}

// What an open proposal's removal, or its role changes together, end.
func (self *ConfigState) movedEndOf(proposal *MemberProposal) *configMovedEnd {
	if proposal.removes != nil {
		return self.movedRemoval(self.standingDeviceIds(*proposal.removes), proposal.removes)
	}
	return self.movedRoleChange(proposal.Moves...)
}

// The devices whose word for what was moved into the repo ends with the act, none where no admin of it does: all of
// the devices it removes, and those that a change of roles leaves no admin.
func (self *configMovedEnd) leavingIds(state *ConfigState, repoId Id) []Id {
	if state.movedAdminLeaves(repoId, self.removedIds) {
		return self.removedIds
	}
	leavingIds := []Id{}
	for _, changedId := range self.changedIds {
		if EvsRepoAdminStands(state, repoId, changedId) && !EvsRepoAdminStands(self.after, repoId, changedId) {
			leavingIds = append(leavingIds, changedId)
		}
	}
	return leavingIds
}

// movedSigners once the act stands.
func (self *configMovedEnd) signers(repoId Id) []Id {
	return self.after.movedSigners(repoId, self.removedIds)
}

// movedReadersStay once the act stands.
func (self *configMovedEnd) readersStay(repoId Id) bool {
	return self.after.movedReadersStay(repoId, self.removedIds, self.removedMemberId)
}

// The repos of this state that stand, in id order.
func (self *ConfigState) movedRepoIds() []Id {
	acl, err := self.Acl()
	if err != nil {
		return nil
	}
	repoIds := slices.DeleteFunc(slices.Clone(acl.RepoIds()), func(repoId Id) bool {
		repo := acl.Repo(repoId)
		return repo == nil || !aclRepoRowStands(repo)
	})
	slices.SortFunc(repoIds, Id.Cmp)
	return repoIds
}

// The position at which sidecarId stopped administering the repo by its row there, or was revoked or parked; 0 where the
// log names none, as for a device that still stands, one suspended, one the policy or its member's role made an admin
// until they changed, or one whose own row in the Team's record or directory ended with that role.
func (self *ConfigState) movedAdminEnd(repoId Id, sidecarId Id) uint64 {
	device := self.SidecarRow(sidecarId)
	end := max(device.GetRevokedAt(), device.GetParkedAt())
	if self.movedRowAt(repoId, sidecarId) != 0 {
		// a row filed again since: what removed the one before it ended nothing
		return end
	}
	if acl, err := self.Acl(); err == nil {
		for _, admin := range acl.Repo(repoId).GetAdmins() {
			if bytes.Equal(admin.GetSidecarId(), sidecarId.Bytes()) {
				end = max(end, admin.GetRemovedAt())
			}
		}
	}
	return end
}

// The position of the row that names sidecarId an admin of the repo and that nothing removed, whether or not it counts
// now, 0 for none.
func (self *ConfigState) movedRowAt(repoId Id, sidecarId Id) uint64 {
	acl, err := self.Acl()
	if err != nil {
		return 0
	}
	for _, admin := range acl.Repo(repoId).GetAdmins() {
		if AclRepoAdminStands(admin) && bytes.Equal(admin.GetSidecarId(), sidecarId.Bytes()) {
			return admin.GetAt()
		}
	}
	return 0
}

// Whether the newest base passed the end of sidecarId, which administers the repo no more: such an end holds no other
// base, since nothing is left to keep. The rows give no position to the end of one that is not removed and counts no
// more, as the Team record's maker's once their role ended, but the state at that base says whether it counted there.
// False where nothing tells, as for one that the policy or its member's role alone made an admin.
func (self *ConfigState) movedEndPassed(repoId Id, sidecarId Id) bool {
	base := self.Base().GetVersion()
	if end := self.movedAdminEnd(repoId, sidecarId); end != 0 {
		return end <= base
	}
	if rowAt := self.movedRowAt(repoId, sidecarId); rowAt == 0 || base <= rowAt {
		return false
	}
	at, err := self.StateAt(self.pinAt(base))
	return err == nil && !EvsRepoAdminStands(at, repoId, sidecarId)
}

// The newest position at which any device was revoked or parked.
func (self *ConfigState) newestDeviceEnd() uint64 {
	newest := uint64(0)
	for _, row := range self.sidecars {
		newest = max(newest, row.GetRevokedAt(), row.GetParkedAt())
	}
	return newest
}

// Whoever signed what is owed in the repo, and their newest end, 0 where the log names none.
func (self *ConfigState) movedOwedEnd(repoId Id, owed []*EvsMovedOwed) ([]Id, uint64) {
	signerIds, newest := []Id{}, uint64(0)
	for _, ref := range owed {
		if !slices.Contains(signerIds, ref.SignerId) {
			signerIds = append(signerIds, ref.SignerId)
		}
		newest = max(newest, self.movedAdminEnd(repoId, ref.SignerId))
	}
	return signerIds, newest
}

// The newest position at which any device was revoked or parked or a RepoAdmin of the repo removed: whoever signed a
// moved history may be gone since.
func (self *ConfigState) movedNewestEnd(repoId Id) uint64 {
	newest := self.newestDeviceEnd()
	if acl, err := self.Acl(); err == nil {
		for _, admin := range acl.Repo(repoId).GetAdmins() {
			newest = max(newest, admin.GetRemovedAt())
		}
	}
	return newest
}

// The admins the repo's rows name that stand as one no more, or are among leavingIds, and the position of the newest end,
// 0 with none. Who files a move into a repo creates it there, so its row names it.
func (self *ConfigState) movedRowAdminsGone(repoId Id, leavingIds []Id) ([]Id, uint64) {
	acl, err := self.Acl()
	if err != nil {
		return nil, 0
	}
	goneIds, newest := []Id{}, uint64(0)
	for _, admin := range acl.Repo(repoId).GetAdmins() {
		adminId, err := IdFromBytes(admin.GetSidecarId())
		if err != nil || !slices.Contains(leavingIds, adminId) && EvsRepoAdminStands(self, repoId, adminId) {
			continue
		}
		goneIds = append(goneIds, adminId)
		newest = max(newest, self.movedAdminEnd(repoId, adminId))
	}
	return goneIds, newest
}

// Whether any of leavingIds administers the repo now.
func (self *ConfigState) movedAdminLeaves(repoId Id, leavingIds []Id) bool {
	return slices.ContainsFunc(leavingIds, func(leavingId Id) bool { return EvsRepoAdminStands(self, repoId, leavingId) })
}

// Whether one of leavingIds is an admin the repo's rows name, as whoever moved it in is: where the store can't be asked,
// only such a repo is said to lose something, since the default policy makes a member an admin of every repo they reach.
func (self *ConfigState) movedRowAdminLeaves(repoId Id, leavingIds []Id) bool {
	goneIds, _ := self.movedRowAdminsGone(repoId, leavingIds)
	return slices.ContainsFunc(goneIds, func(goneId Id) bool { return slices.Contains(leavingIds, goneId) })
}

// Whether sidecarId may sign what was moved into the repo again, once it made itself an admin where it is none.
func (self *ConfigState) movedMaySign(repoId Id, sidecarId Id) bool {
	return EvsRepoAdminStands(self, repoId, sidecarId) || self.movedAdminMayAdd(repoId, sidecarId)
}

// The devices that may sign what was moved into repoId again once leavingIds are gone: the devices that administer it, by
// a row or by the policy, and where none does, each device §8.8 lets make itself one (movedAdminMayAdd). In id order, which is the order they take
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
