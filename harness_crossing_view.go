//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"fmt"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Trusted evidence kept beside the card. A later configuration is
// compared with the card's in all that the person's yes rests on
// (harness_crossing_rights.go), even when the readable arguments match.
type harnessCrossingView struct {
	read    *EnclaveSettingsRead
	owner   *Sidecar
	guest   Id
	sponsor Id
	// The sidecar that asks: the enclave itself, or its sponsor's device.
	asker   Id
	enclave *protocol.EnclaveFields
	pin     *bridge.AuthPin
	// The configuration the pin names, and the time it was judged at.
	state *ConfigState
	at    time.Time
	mode  EnclaveEgressMode
	dials bool
	// The sponsor's own view, which holds a card to one version of the settings.
	sponsors bool
}

// All of these values come from one serving incarnation.
func (self *harnessCrossingView) valid() bool {
	return self != nil && self.owner != nil && self.guest != (Id{}) && self.sponsor != (Id{}) &&
		self.pin != nil && self.enclave != nil && len(self.enclave.EnclaveId) == recordIdByteCount &&
		Id(self.enclave.EnclaveId) != (Id{}) && self.enclave.Incarnation != 0 && slices.Contains(EnclaveEgressModes, self.mode)
}

// Whether two views read the same settings of one enclave and reach the
// same. The configuration they were read under may differ.
func (self *harnessCrossingView) sameReach(other *harnessCrossingView) bool {
	return self.read != nil && other.read != nil && self.read.Version == other.read.Version &&
		self.read.WriterSidecarId == other.read.WriterSidecarId && self.mode == other.mode && self.dials == other.dials &&
		proto.Equal(self.enclave, other.enclave)
}

// No reach is an exemption from this crossing only.
func (self *harnessCrossingView) reaches() bool {
	return HarnessSendIsOutward(true, &HarnessSendTarget{Kind: HarnessSendEnclave, EnclaveEgress: string(self.mode), DialsServices: self.dials})
}

// Use the admitted source, including its denies. Check each current
// peer, application sockets whose destination need not be an id, and
// the listener grants, which give no dial of their own (§7.8, §26.7).
func (self *AclState) enclaveDials(source AclSubject, now time.Time) bool {
	if self.ListenerGrantsReach(source, now) {
		return true
	}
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
	refuse := func(why string) (*harnessCrossingView, error) {
		return nil, fmt.Errorf("%w: %s", ErrConnectionPrivateContainer, why)
	}
	if ctx.Err() != nil || file == nil || len(file.Incarnations) == 0 {
		return refuse("no settings to read")
	}
	last := file.Incarnations[len(file.Incarnations)-1]
	identity := self.currentIdentity()
	if last == nil || last.SidecarId == nil || *last.SidecarId != guest || identity == nil || identity.SidecarId != guest {
		return refuse("the settings name another incarnation")
	}
	state, err := self.verifiedConfigState()
	if err != nil || state == nil || !state.AuthFeatureOn(AuthFeatureEnclaves) {
		return refuse("no configuration with enclaves on")
	}
	acl, err := state.Acl()
	if err != nil || acl == nil {
		return refuse("no access rules")
	}
	now := time.UnixMilli(max(state.TimeMs(), clockOrReal(self.clock).Now().UnixMilli()))
	admission, ok := ConfigRowEnclaveAdmission(state.SidecarRow(guest))
	source := AclSidecarSubject(guest)
	// Its row names a sponsor beside its tags, which the ordinary subject checks deny to every enclave.
	if !ok || !admission.Agents || admission.EnclaveTagId != EnclaveIdTagAtom(file.EnclaveId) ||
		admission.MemberId == (Id{}) || acl.harnessEnclaveMember(source, now) != admission.MemberId {
		return refuse("the enclave's admission does not hold")
	}
	component, err := sidecarComputeComponent[fetchEnclaveComponent](self, fetchEnclaveComponentName)
	if err != nil || component == nil {
		return refuse("no egress on this device")
	}
	plan, ok := component.installedEgress().(*EnclaveEgressPlan)
	if !ok || plan == nil {
		return refuse("no egress plan installed")
	}
	applied, ok := plan.Applied()
	if !ok || applied == nil || applied.Mode != enclaveCrossingMode(acl.EgressMode(source), file) {
		return refuse("the egress in force is not the settings' or the rules'")
	}
	return &harnessCrossingView{owner: self, guest: guest, sponsor: admission.MemberId, asker: guest, pin: acl.Pin(), state: state, at: now, mode: applied.Mode,
		dials: acl.enclaveDials(source, now), enclave: &protocol.EnclaveFields{EnclaveId: file.EnclaveId.Bytes(), Name: file.Name, Provider: file.Provider,
			Incarnation: last.Incarnation, Shape: file.Shape, Label: file.Label}}, nil
}

// The mode an enclave leaves by as a crossing takes it, from rows, the config's for its incarnation (AclState.EgressMode,
// auto where none names it), and file, its sponsor's settings: a rule's where one stands, which goes before what the
// settings say, so an enclave whose sponsor chose none reaches out under the network's exits; and the settings' own
// where none does, or for a direct no rule holds at none.
func enclaveCrossingMode(rows bridge.BridgeEgressMode, file *EnclaveSettingsFile) EnclaveEgressMode {
	direct := EnclaveEgressMode(file.Egress) == EnclaveEgressDirect
	switch {
	case rows == bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, direct && rows == bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS:
		return EnclaveEgressMode(file.Egress)
	case rows == bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS:
		return EnclaveEgressExits
	}
	return EnclaveEgressNone
}

// The sponsor's own view, from its device: the settings of its agents' enclave as read and the admission and ACL of
// state. Its newest incarnation serves; settings with a version passed over or written above them show nothing.
func sponsorCrossingView(owner *Sidecar, read *EnclaveSettingsRead, sponsor Id, state *ConfigState, now time.Time) (*harnessCrossingView, error) {
	if read == nil || read.File == nil || read.Version == 0 || len(read.PassedOver) != 0 || read.base != read.Version {
		return nil, ErrEnclaveSettingsUnavailable
	}
	file := read.File
	if file.Role != "agents" || file.EnclaveId != read.EnclaveId || len(file.Incarnations) == 0 {
		return nil, ErrEnclaveSettingsUnavailable
	}
	last := file.Incarnations[len(file.Incarnations)-1]
	if last == nil || last.SidecarId == nil || last.Step != EnclaveStepRunning || state == nil || !state.AuthFeatureOn(AuthFeatureEnclaves) {
		return nil, ErrEnclaveSettingsUnavailable
	}
	acl, err := state.Acl()
	if err != nil || acl == nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	guest := *last.SidecarId
	now = time.UnixMilli(max(state.TimeMs(), now.UnixMilli()))
	admission, ok := ConfigRowEnclaveAdmission(state.SidecarRow(guest))
	if !ok || !admission.Agents || admission.MemberId != sponsor || admission.EnclaveTagId != EnclaveIdTagAtom(file.EnclaveId) || !acl.EvsMember(guest, sponsor, now) {
		return nil, ErrEnclaveSettingsUnavailable
	}
	view := &harnessCrossingView{read: read, owner: owner, guest: guest, sponsor: sponsor, pin: acl.Pin(), state: state, at: now, sponsors: true,
		mode:    enclaveCrossingMode(acl.EgressMode(AclSidecarSubject(guest)), file),
		dials:   acl.enclaveDials(AclSidecarSubject(guest), now),
		enclave: &protocol.EnclaveFields{EnclaveId: file.EnclaveId.Bytes(), Name: file.Name, Provider: file.Provider, Incarnation: last.Incarnation, Shape: file.Shape, Label: file.Label}}
	if !view.valid() {
		return nil, ErrEnclaveSettingsUnavailable
	}
	if identity := owner.currentIdentity(); identity != nil {
		view.asker = identity.SidecarId
	}
	return view, nil
}

// The view as an agent's send names it: the action's field 42 and field 39, and the rule's egress and dial answer.
func (self *harnessCrossingView) agentsReach() (*AgentsEnclaveReach, error) {
	mode, ok := enclaveEgressBridgeMode(self.mode)
	egress := uint32(mode)
	if self.mode == EnclaveEgressDirect {
		egress = approvalComputeEgressModeDirect
	} else if !ok {
		return nil, ErrEnclaveSettingsUnavailable
	}
	return &AgentsEnclaveReach{Fields: self.enclave, EgressMode: egress, Egress: string(self.mode), DialsServices: self.dials}, nil
}
