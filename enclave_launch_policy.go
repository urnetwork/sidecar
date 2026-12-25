//go:build !ios_extension && !sidecar_http

// The authenticated device and the hosted broker use the same create
// rule and the same floor. Community keeps this check on the device.
package sidecar

import (
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// QD-2123 makes an exception only for a verified absent floor. Do not
// apply the general policy view's default AP as a label for a room that
// has none. An explicit AP is a requirement, just like A1 or A2.
func cathedralPolicyAllows(rows *protocol.AclComputeRows, shape string) bool {
	// its pill is Privacy light at most: it has no label of its own (enclaveTierOf)
	return shape != "" && modelTierOn(ComputeRowsTiers(rows), ModelTierLight) && rows.GetEnclaveAssuranceFloor() == protocol.ComputeAssurance_COMPUTE_ASSURANCE_UNSPECIFIED &&
		(rows.GetEnclaveShapes() == nil || slices.Contains(rows.GetEnclaveShapes(), shape))
}

// Return the signed create rule to check against its device-only shape
// restrictions. Starting an existing room uses separate sponsor, keeper
// or indexer authority and does not confer a new create permission.
func (self *ConfigState) CathedralLaunchRule(device Id, shape string, start bool, now time.Time) (Id, error) {
	if self == nil || !self.AuthFeatureOn(AuthFeatureEnclaves|AuthFeatureComputePolicy) || device == (Id{}) || now.IsZero() {
		return Id{}, ErrSidecarGateDenied
	}
	row, ok := self.standingSidecar(device, now.UnixMilli())
	member, ordinary := configRowMember(row)
	if !ok || !ordinary || member == (Id{}) || configRowEnclave(row) || self.Parked(device) || self.Suspended(device) {
		return Id{}, ErrSidecarGateDenied
	}
	acl, err := self.Acl()
	if err != nil || acl == nil || !acl.ConfigSigner(device, member) || !cathedralPolicyAllows(acl.ComputeRows(), shape) {
		return Id{}, ErrSidecarGateDenied
	}
	if !acl.teamNetwork() && self.Member(member).GetRole() != bridge.MemberRole_MEMBER_ROLE_OWNER {
		return Id{}, ErrSidecarGateDenied
	}
	if start {
		return Id{}, nil
	}
	decision := acl.ComputeAllows(AclSidecarSubject(device), AclComputeTarget{Resource: protocol.AclComputeResource_ACL_COMPUTE_RESOURCE_ENCLAVE}, protocol.AclAction_ACL_ACTION_CREATE, now)
	if !decision.Allowed || decision.Rule == nil {
		return Id{}, ErrSidecarGateDenied
	}
	id, err := IdFromBytes(decision.Rule.GetRuleId())
	if err != nil || id == (Id{}) {
		return Id{}, ErrSidecarGateDenied
	}
	return id, nil
}

// Whether the network is a Team, whose limits are the Team's (DESIGN-COMPUTE §11.13).
func (self *ConfigState) TeamNetwork() bool {
	return self != nil && self.teamNetwork()
}
