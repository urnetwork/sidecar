//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// One requested grant covers one verified destination and one other
// member's requesting device. It conveys no right to launch or attach
// to a session, even after an authorization change.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Choose the exact grant at login, and say why there is none. Never switch
// grants or authority classes on a live link, even after a simultaneous
// policy change.
func (self *sshDeviceGrant) authorized(acl *AclState, now time.Time) error {
	if self.login != "" {
		return self.sponsorAllowed(acl, self.login, now)
	}
	dst := AclSidecarSubject(self.target)
	refused := errSshNoRule
	if self.requested == nil {
		if self.enclave != nil {
			refused = self.sponsorAllowed(acl, "agent", now)
		} else if acl.AllowsDeviceHarnessAttach(self.source, dst, "agent", now) {
			refused = nil
		} else if acl.harnessUnconsented(self.source, now.UnixMilli()) || acl.harnessUnconsented(dst, now.UnixMilli()) {
			refused = ErrDeviceUnconsented
		}
		if refused == nil || self.identity != nil {
			return refused
		}
	}
	if self.requestAllowed(acl, dst, now) {
		return nil
	}
	return refused
}

// Whether another member's requested grant admits this link, the same one for
// as long as the link lives.
func (self *sshDeviceGrant) requestAllowed(acl *AclState, dst AclSubject, now time.Time) bool {
	if self.enclave != nil {
		host := self.enclave
		if host.device != self.target || host.network != self.local.network || host.incarnation == 0 ||
			!host.matchesKey(self.local.registry, self.target, self.targetKey) {
			return false
		}
		device := acl.sidecarState(self.target)
		if device == nil || !acl.agentsEnclaveAdmission(device) {
			return false
		}
		admission, ok := ConfigRowEnclaveAdmission(device.facts.Row)
		if !ok || admission.EnclaveTagId != EnclaveIdTagAtom(host.id) {
			return false
		}
	} else if acl.harnessDeviceMember(dst, now.UnixMilli()) == (Id{}) {
		return false
	}
	id := acl.requestedManagement(self.source, dst, now, self.requested)
	if id == nil {
		return false
	}
	if self.identity == nil {
		self.requested = id
	}
	return bytes.Equal(self.requested, id)
}

// The transport alone labels a link as restricted. Generic management
// links have no authority to send instructions or control a remote run.
func sshRequestedManagement(link HarnessAttachLink) bool {
	device, ok := link.(*sshDeviceLink)
	return ok && device != nil && device.grant != nil && len(device.grant.requested) != 0
}

// Whether the person at the other end may reach this agent now: to see whether it works, and with instruct also to
// prompt, steer and stop it. It asks for the agent's own grant at each use, so an end or a taking back counts at the next
// one, and answers that grant. For a grant of every agent there, or a person's own link, there is none and all may.
func sshRequestedAgent(link HarnessAttachLink, agentId Id, instruct bool) (*aclAgentGrant, bool) {
	if !sshRequestedManagement(link) {
		return nil, true
	}
	grant := link.(*sshDeviceLink).grant
	if !bytes.Equal(grant.requested, aclGrantsOfSingleAgents) {
		return nil, true
	}
	if grant.local == nil {
		return nil, false
	}
	state, at := grant.local.registry.current()
	if state == nil {
		return nil, false
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, false
	}
	one := acl.requestedAgentGrant(grant.source, AclSidecarSubject(grant.target), agentId, time.UnixMilli(at), nil)
	return one, one != nil && (!instruct || one.level == protocol.AclAgentLevel_ACL_AGENT_LEVEL_PROMPT)
}

// Build one request over the caller's registered identity and an absolute
// expiration. The same expiration on a retry identifies the same request.
// A pending gate does not authorize an operation before activation lands.
func (self *Sidecar) RequestHarnessManagement(ctx context.Context, target Id, expires time.Time) error {
	if _, agent := HarnessCallFromContext(ctx); agent || target == (Id{}) {
		return ErrHarnessRpcRefused
	}
	local, err := self.followedSshIdentity(ctx)
	if err != nil {
		return err
	}
	follower := self.ConfigFollower()
	if follower == nil || !local.active() {
		return ErrHarnessRpcRefused
	}
	engine, client := follower.StandingPolicy()
	if engine == nil || client == nil || client.NetworkId() != local.network {
		return ErrHarnessRpcRefused
	}
	now := clockOrReal(self.clock).Now()
	if !now.Before(expires) {
		return ErrHarnessRpcRefused
	}
	grants := NewAclGrantFiler(self, engine)
	base := &protocol.CanonicalAction{Kind: uint32(SidecarActionAccessRequest), Version: canonicalActionVersionHarnessGrant}
	ask := &AclGrantRequest{Subject: local.device, GrantDst: []string{"sidecar:" + hex.EncodeToString(target[:])}, GrantAllow: []string{"ssh"}, ExpiresMs: expires.UnixMilli()}
	stored, err := grants.Action(ctx, base, ask, now)
	if err != nil {
		return err
	}
	action, err := NewSidecarAction(stored, SidecarRiskHigh, SidecarRiskNormal, nil, nil)
	if err != nil {
		return err
	}
	action.Effect = grants.Effect(stored)
	if !local.active() || self.ConfigFollower() != follower {
		return ErrHarnessRpcRefused
	}
	err = self.Authorize(ctx, action, nil)
	if pending := (*ApprovalPendingError)(nil); errors.As(err, &pending) {
		self.noteHeldWait(&HarnessWait{Row: "K-50", Cause: HarnessWaitApproval, Holds: HarnessWaitHoldsSession, On: "the sponsor's grant"})
	}
	return err
}

// A device whose management its owner, another member, granted to this one (DESIGN-COMPUTE 7.10), in one verified state.
type requestedSshDevice struct {
	local  *sshDeviceIdentity
	device Id
	member Id
	grant  []byte
	scope  *MemberTeamScope
}

// The device of id as such a one, with this member's scope by capture. Nil with no error where no such grant stands,
// and ErrHarnessRpcRefused, with why, where one does and its use here is refused. It is resolved by its concrete
// admission only: another member's devices are not enumerated, nor that member's settings loaded. isSingleSessions takes
// a device under grants of single sessions alone (requestedDeviceManagementBy). The scope is waited for as one for the
// member's own devices is: right after the grant lands this device's own work holds what the scope reads, and that
// refuses nobody.
func (self *Sidecar) requestedSshDevice(ctx context.Context, capture memberTeamScopeCapture, id Id, isSingleSessions bool) (*requestedSshDevice, error) {
	if _, agent := HarnessCallFromContext(ctx); agent {
		return nil, fmt.Errorf("%w: an agent asks", ErrHarnessRpcRefused)
	}
	settled := func(ctx context.Context, member Id) (*MemberTeamScope, error) {
		return self.settleMemberTeamScope(ctx, capture, member)
	}
	for {
		local, err := self.followedSshIdentity(ctx)
		if err != nil {
			return nil, nil
		}
		state, at := local.registry.current()
		if state == nil || !configRowMemberDevice(state.SidecarRow(id)) {
			return nil, nil
		}
		acl, err := state.Acl()
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrHarnessRpcRefused, err)
		}
		from := AclSidecarSubject(local.device)
		grant := acl.requestedManagement(from, AclSidecarSubject(id), time.UnixMilli(at), nil)
		if grant == nil {
			return nil, nil
		}
		member := acl.harnessDeviceMember(from, at)
		if isSingleSessions {
			if holder := acl.harnessDeviceMember(AclSidecarSubject(id), at); member == (Id{}) || holder == (Id{}) || holder == member ||
				!bytes.Equal(grant, aclGrantsOfSingleAgents) {
				return nil, fmt.Errorf("%w: its grant is not of single sessions of another member's", ErrHarnessRpcRefused)
			}
		}
		scope, err := self.memberScopeWithin(ctx, settled, member)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrHarnessRpcRefused, err)
		}
		if scope.owner.identity.SidecarId != local.device {
			return nil, fmt.Errorf("%w: this device's enrollment changed", ErrHarnessRpcRefused)
		}
		if scope.state == state {
			return &requestedSshDevice{local: local, device: id, member: member, grant: grant, scope: scope}, nil
		}
		// a configuration arrived since the grant was read, which is judged again under it
		if newest, _ := local.registry.current(); newest == state || ctx.Err() != nil {
			return nil, fmt.Errorf("%w: this member's scope is of another configuration than %d", ErrHarnessRpcRefused, state.n)
		}
	}
}

// Opens management of the device of name where such a grant stands, else answers that none was requested. permit is the
// person's permission on a daemon, whose own follower gives the scope then, and nil for an app's own over its member
// replica. An enclave remains on the separate evidence-bound channel.
func (self *Sidecar) requestedDeviceManagement(ctx context.Context, permit *harnessLinkPermit, name string) (*HarnessRemoteSession, bool, error) {
	if permit == nil {
		return self.openRequestedSshDevice(ctx, self.CaptureMemberTeamScope, name, false, false)
	}
	if !strings.HasPrefix(name, "device:") {
		return nil, false, nil
	}
	if !permit.current() {
		return nil, true, fmt.Errorf("%w: the person's permission is over", ErrHarnessRpcRefused)
	}
	session, requested, err := self.openRequestedSshDevice(ctx, permit.capture, name, false, true)
	if err != nil || session == nil {
		return nil, requested, err
	}
	if err := permit.opened(session); err != nil {
		session.Close()
		return nil, true, err
	}
	return session, true, nil
}

// requestedDeviceManagement over the scope that way gives, an app's own over its member replica for nil. By a way, the link
// is one to another member's device under grants of single sessions: not to one of the member's own, whose link needs this
// computer's unlock (harness_device_link.go), nor under a grant of every agent there, which needs it too.
func (self *Sidecar) requestedDeviceManagementBy(ctx context.Context, way *teamAgentWay, name string) (*HarnessRemoteSession, bool, error) {
	if way == nil {
		return self.requestedDeviceManagement(ctx, nil, name)
	}
	return self.openRequestedSshDevice(ctx, way.capture, name, true, false)
}

// Opens management of the device of name, which requestedSshDevice finds with capture. personOnly is the target's.
func (self *Sidecar) openRequestedSshDevice(ctx context.Context, capture memberTeamScopeCapture, name string, isSingleSessions bool, personOnly bool) (*HarnessRemoteSession, bool, error) {
	raw, ok := strings.CutPrefix(name, "device:")
	if !ok {
		return nil, false, nil
	}
	id, valid := harnessWatchId(raw)
	if !valid {
		return nil, false, nil
	}
	requested, err := self.requestedSshDevice(ctx, capture, id, isSingleSessions)
	if err != nil || requested == nil {
		return nil, err != nil, err
	}
	component, err := sidecarComputeComponent[remoteHarnessComponent](self, remoteHarnessComponentName)
	if err != nil {
		return nil, true, err
	}
	target := RemoteHarnessTarget{NetworkId: requested.local.network, MemberId: requested.member, CallerId: requested.local.device,
		Name: name, DeviceId: id, writer: id, scope: requested.scope, personOnly: personOnly}
	session, err := self.openRemoteHarnessTarget(ctx, component.current(), target, Id{})
	if err != nil {
		if requested.differs(err) {
			err = fmt.Errorf("%w: %w", &HarnessLinkRefusal{Reason: HarnessLinkConfigBehind}, err)
		}
		return nil, true, err
	}
	link, ok := session.codec.link.(*sshDeviceLink)
	if !ok || !sshAgentManagement(link) || link.grant.target != id || !bytes.Equal(requested.grant, link.grant.requested) {
		session.Close()
		return nil, true, fmt.Errorf("%w: the link is under another grant", ErrHarnessRpcRefused)
	}
	return session, true, nil
}

// Whether err, of a sign-in at the device, says that it takes this one's key for nothing, while the grant stands in the
// newest configuration here. Both judge it by the same rule, so the two have different configurations.
func (self *requestedSshDevice) differs(err error) bool {
	if !strings.Contains(err.Error(), sshUnauthenticatedText) {
		return false
	}
	state, at := self.local.registry.current()
	if state == nil {
		return false
	}
	acl, aclErr := state.Acl()
	return aclErr == nil && acl.requestedManagement(AclSidecarSubject(self.local.device), AclSidecarSubject(self.device), time.UnixMilli(at), self.grant) != nil
}

// Get a live list on this verified management link. For another member's
// agents the answer contains only ids and current states.
func (self *HarnessRemoteSession) ManagedAgents(ctx context.Context) ([]HarnessManageAgent, error) {
	if self == nil || !sshAgentManagement(self.codec.link) {
		return nil, ErrHarnessRpcRefused
	}
	return self.listAgents(ctx)
}
