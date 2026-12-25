// A Go app's sidecar as a subject of the network's rules (DESIGN-COMPUTE.md §58.6; CO-200): it holds the one tag of its
// file, never a user's atom or an autogroup's, and it stands only while the device that started it does and while the
// network has Go apps on. No rule of a policy can name the tag, so what a Go app holds is its RepoGrants.
// On every leg.

package sidecar

import (
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// What a view that knows the Go apps' Delegations answers (ConfigState's): the device whose Go app sidecarId is, its
// member, and the tag that the Go app holds.
type aclGoAppView interface {
	aclGoApp(sidecarId Id) (signerId Id, memberId Id, tagId Id, ok bool)
	aclGoAppAdmission(sidecarId Id) bool
}

// Whether a Go app's Delegation admitted sidecarId, however things stand with it.
func (self *ConfigState) aclGoAppAdmission(sidecarId Id) bool {
	row := self.sidecars[sidecarId]
	return row != nil && len(row.GetDelegationId()) != 0 && configDelegationRowGoApp(self.delegations[string(row.GetDelegationId())])
}

func (self *ConfigState) aclGoApp(sidecarId Id) (Id, Id, Id, bool) {
	row := self.sidecars[sidecarId]
	if row == nil || len(row.GetDelegationId()) == 0 || !self.GoAppsOn() {
		return Id{}, Id{}, Id{}, false
	}
	return self.goAppDelegation(self.delegations[string(row.GetDelegationId())])
}

// Classes a Go app's sidecar, false for any other. One whose device or member is gone, or whose tag isn't what its
// Delegation says, is no admission.
func (self *AclState) indexGoApp(sidecar *aclSidecarState) bool {
	view, tells := self.view.(aclGoAppView)
	if !tells || !view.aclGoAppAdmission(sidecar.id) {
		return false
	}
	signerId, memberId, tagId, ok := view.aclGoApp(sidecar.id)
	sidecar.class, sidecar.goApp = AclSubjectClassEphemeral, true
	sidecar.valid = ok && sidecar.ephemeral && slices.Equal(sidecar.facts.TagIds, []Id{tagId})
	sidecar.configWriter = false
	sidecar.parked = sidecar.parked || self.view.Parked(signerId)
	sidecar.suspended = sidecar.suspended || self.suspended[signerId]
	sidecar.owner, sidecar.hasOwner = memberId, ok
	return true
}

// What a Go app's sidecar may do in a repo: what a RepoGrant to its file's tag says, in a repo of kind general, and
// nothing by any kind's default. So it holds no right on the config and the directory, which every other admitted
// sidecar reads, and its starts and ends move no key of theirs.
func (self *AclState) goAppEvsAccess(sidecar *aclSidecarState, repo *aclRepoState, nowMs int64) AclEvsAccess {
	accumulator := aclEvsAccumulator{}
	if repo.kind == protocol.RepoKind_REPO_KIND_GENERAL && !repo.deleted && repo.takesGrants() {
		for i := range repo.grants {
			grant := &repo.grants[i]
			ended := grant.expiresMs != 0 && grant.expiresMs <= nowMs || repo.revoked[grant.subject] || repo.revoked[sidecar.id]
			if !ended && slices.Contains(sidecar.facts.TagIds, grant.subject) {
				accumulator.add(aclGrantRoleRights(grant.row.GetRole()), AclDecision{Reason: AclReasonRepoGrant, At: grant.row.GetAt()})
			}
		}
	}
	rights := accumulator.rights & (AclEvsRead | AclEvsWrite)
	if rights == 0 {
		return AclEvsAccess{AclDecision: aclDeny(AclReasonNoGrant)}
	}
	if rights.Has(AclEvsWrite) {
		rights |= AclEvsRead
	}
	return AclEvsAccess{Rights: rights, AclDecision: accumulator.decision}
}

// Whether sidecarId is a Go app's, which a list of the person's devices shows as a line under the device it runs on and
// never as one of its own.
func (self *AclState) IsGoAppSidecar(sidecarId Id) bool {
	view, tells := self.view.(aclGoAppView)
	return tells && view.aclGoAppAdmission(sidecarId)
}

// The device that a Go app's sidecar runs on, false for any other sidecar.
func (self *AclState) GoAppDevice(sidecarId Id) (Id, bool) {
	view, tells := self.view.(aclGoAppView)
	if !tells {
		return Id{}, false
	}
	signerId, _, _, ok := view.aclGoApp(sidecarId)
	return signerId, ok
}
