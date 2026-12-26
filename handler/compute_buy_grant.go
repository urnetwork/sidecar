// The policy's compute:buy grant (DESIGN-COMPUTE §9.10, §16.2): whether a rule of the network lets a Member buy credits,
// redeem a promotion code and set auto-renew, as an Owner and a Billing admin do by their role. It reads the verified
// state alone, never the request, and refuses whatever it can't read there:
//
//   - only the role Member takes a grant. §9.10's table gives every other role without billing a plain no
//   - a device must still be that member's own, neither tagged nor an enclave nor admitted by a Delegation, in the same
//     state the rule is read from
//   - the person's own login on the web is judged as the member; an API key, which a program holds, never is
//   - a person whom the network suspended buys nothing, on a device or by their login. A Suspend may name the person or a
//     device of theirs, and ComputeAllows knows the device's alone
//   - on Community no policy is read here, so none is granted
package handler

import (
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Whether a rule in force at now lets caller buy, by one verified state's rows and its acl part. False when in doubt.
func ComputeApiBuyGranted(state ComputeApiVerifiedState, acl *sidecar.AclState, caller *ComputeApiCaller, now time.Time) bool {
	if state == nil || acl == nil || caller == nil || caller.Community || caller.ApiKey || !caller.personSurface() ||
		caller.MemberId == nil || caller.Role != bridge.MemberRole_MEMBER_ROLE_MEMBER {
		return false
	}
	memberId := *caller.MemberId
	member := state.Member(memberId)
	if member == nil || member.GetRole() != bridge.MemberRole_MEMBER_ROLE_MEMBER || acl.Suspended(memberId) {
		return false
	}
	// the login is no sidecar: its subject is the member, as an app device's of theirs is
	subject := sidecar.AclClientSubject(sidecar.Id{}, memberId, nil, "")
	if caller.Credential == ComputeApiCredentialSidecar {
		device, err := NewComputeApiSidecarCaller(state, caller.NetworkId, *caller.SidecarId)
		if err != nil || !device.personSurface() || *device.MemberId != memberId {
			return false
		}
		subject = sidecar.AclSidecarSubject(*caller.SidecarId)
	}
	return acl.ComputeAllows(subject, sidecar.AclComputeTarget{Resource: protocol.AclComputeResource_ACL_COMPUTE_RESOURCE_BUY},
		protocol.AclAction_ACL_ACTION_BUY, now).Allowed
}
