//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Trusted evidence kept beside the card. A pin change invalidates a
// pending request even when the readable arguments happen to match.
type harnessCrossingView struct {
	read    *EnclaveSettingsRead
	owner   *Sidecar
	guest   Id
	sponsor Id
	enclave *protocol.EnclaveFields
	pin     *bridge.AuthPin
	mode    EnclaveEgressMode
	dials   bool
}

// All of these values come from one serving incarnation.
func (self *harnessCrossingView) valid() bool {
	return self != nil && self.owner != nil && self.guest != (Id{}) && self.sponsor != (Id{}) &&
		self.pin != nil && self.enclave != nil && len(self.enclave.EnclaveId) == recordIdByteCount &&
		Id(self.enclave.EnclaveId) != (Id{}) && self.enclave.Incarnation != 0 && slices.Contains(EnclaveEgressModes, self.mode)
}

// No reach is an exemption from this crossing only.
func (self *harnessCrossingView) reaches() bool {
	return HarnessSendIsOutward(true, &HarnessSendTarget{Kind: HarnessSendEnclave, EnclaveEgress: string(self.mode), DialsServices: self.dials})
}

// Use the admitted source, including its denies. Check each current
// peer, and application sockets whose destination need not be an id.
func (self *AclState) enclaveDials(source AclSubject, now time.Time) bool {
	for id := range self.sidecarIndexes {
		if id != source.Id && self.MayDial(source, AclSidecarSubject(id), now).Allowed {
			return true
		}
	}
	return self.resourceDecision(source, now.UnixMilli(), protocol.AclAction_ACL_ACTION_DIAL, func(rule *aclRule) bool { return len(rule.sockets) != 0 }).Allowed
}

// Never infer isolation from the sponsor's desired settings alone.
// The measured daemon's currently applied firewall and route must agree.
func (self *Sidecar) crossingView(ctx context.Context, file *EnclaveSettingsFile, guest Id) (*harnessCrossingView, error) {
	if ctx.Err() != nil || file == nil || len(file.Incarnations) == 0 {
		return nil, ErrConnectionPrivateContainer
	}
	last := file.Incarnations[len(file.Incarnations)-1]
	identity := self.currentIdentity()
	if last == nil || last.SidecarId == nil || *last.SidecarId != guest || identity == nil || identity.SidecarId != guest {
		return nil, ErrConnectionPrivateContainer
	}
	state, err := self.verifiedConfigState()
	if err != nil || state == nil || !state.AuthFeatureOn(AuthFeatureEnclaves) {
		return nil, ErrConnectionPrivateContainer
	}
	acl, err := state.Acl()
	if err != nil || acl == nil {
		return nil, ErrConnectionPrivateContainer
	}
	now := time.UnixMilli(max(state.TimeMs(), clockOrReal(self.clock).Now().UnixMilli()))
	admission, ok := ConfigRowEnclaveAdmission(state.SidecarRow(guest))
	source := AclSidecarSubject(guest)
	current := acl.resolve(&source, now.UnixMilli())
	if !ok || !admission.Agents || admission.EnclaveTagId != EnclaveIdTagAtom(file.EnclaveId) ||
		current.deny != 0 || current.sidecar == nil || !acl.agentsEnclaveAdmission(current.sidecar) ||
		!agentsEnclaveAdmitted(current.sidecar, now.UnixMilli()) || !acl.EvsMember(guest, admission.MemberId, now) {
		return nil, ErrConnectionPrivateContainer
	}
	component, err := sidecarComputeComponent[fetchEnclaveComponent](self, fetchEnclaveComponentName)
	if err != nil || component == nil {
		return nil, ErrConnectionPrivateContainer
	}
	plan, ok := component.installedEgress().(*EnclaveEgressPlan)
	if !ok || plan == nil {
		return nil, ErrConnectionPrivateContainer
	}
	applied, ok := plan.Applied()
	if !ok || applied == nil || string(applied.Mode) != file.Egress {
		return nil, ErrConnectionPrivateContainer
	}
	return &harnessCrossingView{owner: self, guest: guest, sponsor: admission.MemberId, pin: acl.Pin(), mode: applied.Mode,
		dials: acl.enclaveDials(source, now), enclave: &protocol.EnclaveFields{EnclaveId: file.EnclaveId.Bytes(), Name: file.Name, Provider: file.Provider,
			Incarnation: last.Incarnation, Shape: file.Shape, Label: file.Label}}, nil
}
