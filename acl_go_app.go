// A Go app's sidecar as a subject of the network's rules (DESIGN-COMPUTE.md §58.6; CO-200): it holds the one tag of its
// file, never a user's atom or an autogroup's, and it stands only while the device that started it does and while the
// network has Go apps on. No rule of a policy can name the tag, so what a Go app holds is its RepoGrants.
// On every leg.

package sidecar

import (
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An AclAuthView that knows the Go apps' Delegations, as ConfigState does.
type AclGoAppView interface {
	// Whether a Go app's Delegation admitted sidecarId, however things stand with it.
	GoAppAdmitted(sidecarId Id) bool
	// The device whose Go app sidecarId is, its member, and the tag that the Go app holds; false where one of them is
	// gone or Go apps are off.
	GoAppOf(sidecarId Id) (deviceId Id, memberId Id, tagId Id, ok bool)
}

// See AclGoAppView.
func (self *ConfigState) GoAppAdmitted(sidecarId Id) bool {
	row := self.sidecars[sidecarId]
	return row != nil && len(row.GetDelegationId()) != 0 && configDelegationRowGoApp(self.delegations[string(row.GetDelegationId())])
}

// See AclGoAppView.
func (self *ConfigState) GoAppOf(sidecarId Id) (Id, Id, Id, bool) {
	row := self.sidecars[sidecarId]
	if row == nil || len(row.GetDelegationId()) == 0 || !self.GoAppsOn() {
		return Id{}, Id{}, Id{}, false
	}
	return self.goAppDelegation(self.delegations[string(row.GetDelegationId())])
}

// Classes a Go app's sidecar, false for any other. One whose device or member is gone, or whose tag isn't what its
// Delegation says, is no admission.
func (self *AclState) indexGoApp(sidecar *aclSidecarState) bool {
	view, tells := self.view.(AclGoAppView)
	if !tells || !view.GoAppAdmitted(sidecar.id) {
		return false
	}
	signerId, memberId, tagId, ok := view.GoAppOf(sidecar.id)
	sidecar.class, sidecar.goApp, sidecar.goAppDeviceId = AclSubjectClassEphemeral, true, signerId
	sidecar.valid = ok && sidecar.ephemeral && slices.Equal(sidecar.facts.TagIds, []Id{tagId})
	sidecar.configWriter = false
	sidecar.parked = sidecar.parked || self.view.Parked(signerId)
	device := (*bridge.SidecarRow)(nil)
	if admitted := self.view.Sidecar(signerId); admitted != nil {
		device = admitted.Row
	}
	itself, person := configRowSuspended(signerId, device, self.suspendNames)
	itself = itself || sidecar.suspended && !sidecar.personSuspended
	sidecar.suspended, sidecar.personSuspended = itself || person, person && !itself
	sidecar.owner, sidecar.hasOwner = memberId, ok
	return true
}

// What a Go app's sidecar may do in a repo: what a RepoGrant to its file's tag says, in a repo of kind general, no more
// than the device that it runs on may do there now, and nothing by any kind's default. So a person who loses a repo
// loses it for their Go apps too, whatever grant stands; and it holds no right on the config and the directory, which
// every other admitted sidecar reads, so its starts and ends move no key of theirs.
func (self *AclState) goAppEvsAccess(sidecar *aclSidecarState, repoId Id, repo *aclRepoState, audience AclTokenAudience, nowMs int64) AclEvsAccess {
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
	if rights.Has(AclEvsWrite) {
		rights |= AclEvsRead
	}
	if rights != 0 {
		// the device is a member's own, never a Go app's, so this asks once more and no further
		device := self.sidecarState(sidecar.goAppDeviceId)
		if device == nil || device.goApp {
			rights = 0
		} else {
			if sidecar.keyHolder {
				device = device.asKeyHolder()
			}
			rights &= self.sidecarEvsAccess(device, repoId, audience, nowMs).Rights
		}
	}
	if !rights.Has(AclEvsRead) {
		return AclEvsAccess{AclDecision: aclDeny(AclReasonNoGrant)}
	}
	return AclEvsAccess{Rights: rights, AclDecision: accumulator.decision}
}

// Whether sidecarId is a Go app's, which a list of the person's devices shows as a line under the device it runs on and
// never as one of its own.
func (self *AclState) IsGoAppSidecar(sidecarId Id) bool {
	view, tells := self.view.(AclGoAppView)
	return tells && view.GoAppAdmitted(sidecarId)
}

// The device that a Go app's sidecar runs on, false for any other sidecar.
func (self *AclState) GoAppDevice(sidecarId Id) (Id, bool) {
	view, tells := self.view.(AclGoAppView)
	if !tells {
		return Id{}, false
	}
	signerId, _, _, ok := view.GoAppOf(sidecarId)
	return signerId, ok
}

// What the RepoGrants to a Go app's tag say now, whatever its device may do itself: the repos, true for one that they let
// it write. For the device that gave them (go_app_delegation.go).
func (self *AclState) goAppGrants(tagId Id, now time.Time) map[Id]bool {
	idWrites, nowMs := map[Id]bool{}, now.UnixMilli()
	for repoId, repo := range self.repos {
		for i := range repo.grants {
			grant := &repo.grants[i]
			if grant.subject != tagId || repo.deleted || repo.revoked[tagId] || grant.expiresMs != 0 && grant.expiresMs <= nowMs {
				continue
			}
			if rights := aclGrantRoleRights(grant.row.GetRole()); rights != 0 {
				idWrites[repoId] = idWrites[repoId] || rights.Has(AclEvsWrite)
			}
		}
	}
	return idWrites
}

// Whether a RepoGrant to a Go app that deviceId signs would be taken for this repo, and give the Go app anything.
func (self *AclState) goAppMayShare(deviceId Id, repoId Id) bool {
	device, repo := self.sidecarState(deviceId), self.repos[repoId]
	if device == nil || repo == nil || repo.kind != protocol.RepoKind_REPO_KIND_GENERAL || repo.deleted || !repo.takesGrants() {
		return false
	}
	return device.configWriter || self.repoAdminSigner(repo, device, 0)
}
