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

// Resolve the requested destination by concrete admission only. Do not
// enumerate another member's devices or load that member's settings.
// An enclave remains on the separate evidence-bound channel.
func (self *Sidecar) requestedDeviceManagement(ctx context.Context, name string) (*HarnessRemoteSession, bool, error) {
	return self.requestedDeviceManagementBy(ctx, nil, name)
}

// requestedDeviceManagement over the scope that way gives, an app's own over its member replica for nil. By a way, the link
// is one to another member's device under grants of single sessions: not to one of the member's own, whose link needs this
// computer's unlock (harness_device_link.go), nor under a grant of every agent there.
func (self *Sidecar) requestedDeviceManagementBy(ctx context.Context, way *teamAgentWay, name string) (*HarnessRemoteSession, bool, error) {
	raw, ok := strings.CutPrefix(name, "device:")
	if !ok {
		return nil, false, nil
	}
	id, err := ParseId(raw)
	if err != nil || id == (Id{}) || id.String() != raw {
		return nil, false, nil
	}
	if _, agent := HarnessCallFromContext(ctx); agent {
		return nil, true, ErrHarnessRpcRefused
	}
	local, err := self.followedSshIdentity(ctx)
	if err != nil {
		return nil, false, nil
	}
	state, at := local.registry.current()
	if state == nil || !configRowMemberDevice(state.SidecarRow(id)) {
		return nil, false, nil
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, true, ErrHarnessRpcRefused
	}
	from := AclSidecarSubject(local.device)
	grant := acl.requestedManagement(from, AclSidecarSubject(id), time.UnixMilli(at), nil)
	if grant == nil {
		return nil, false, nil
	}
	member := acl.harnessDeviceMember(from, at)
	capture := self.CaptureMemberTeamScope
	if way != nil {
		if holder := acl.harnessDeviceMember(AclSidecarSubject(id), at); member == (Id{}) || holder == (Id{}) || holder == member ||
			!bytes.Equal(grant, aclGrantsOfSingleAgents) {
			return nil, true, ErrHarnessRpcRefused
		}
		capture = func(ctx context.Context, member Id) (*MemberTeamScope, error) {
			return self.settleMemberTeamScope(ctx, way.capture, member)
		}
	}
	scope, err := capture(ctx, member)
	if err != nil || scope.state != state || scope.owner.identity.SidecarId != local.device {
		return nil, true, ErrHarnessRpcRefused
	}
	component, err := sidecarComputeComponent[remoteHarnessComponent](self, remoteHarnessComponentName)
	if err != nil {
		return nil, true, err
	}
	target := RemoteHarnessTarget{NetworkId: local.network, MemberId: member, CallerId: local.device,
		Name: name, DeviceId: id, writer: id, scope: scope}
	session, err := self.openRemoteHarnessTarget(ctx, component.current(), target, Id{})
	if err != nil {
		return nil, true, err
	}
	link, ok := session.codec.link.(*sshDeviceLink)
	if !ok || !sshAgentManagement(link) || link.grant.target != id || !bytes.Equal(grant, link.grant.requested) {
		session.Close()
		return nil, true, ErrHarnessRpcRefused
	}
	return session, true, nil
}

// Get a live list on this verified management link. For another member's
// agents the answer contains only ids and current states.
func (self *HarnessRemoteSession) ManagedAgents(ctx context.Context) ([]HarnessManageAgent, error) {
	if self == nil || !sshAgentManagement(self.codec.link) {
		return nil, ErrHarnessRpcRefused
	}
	return self.listAgents(ctx)
}
