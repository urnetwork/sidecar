//go:build !ios_extension && !sidecar_http && !js

// The target must be the current verified status writer, independent of
// the device that signed the carried-person origin on the incoming link.
package sidecar

import (
	"context"
	jsonv2 "encoding/json/v2"
)

// The person and an independently verified scheduler can request the
// remote daemon's capacity. Ordinary run lists never carry this grant.
func (self *HarnessRemoteSession) Hosts(ctx context.Context) (*HarnessHostSample, error) {
	if self.target == (Id{}) || self.codec == nil || sshJoinedRun(self.codec.link) != (Id{}) || self.codec.Mode() != HarnessRpcModeManage || self.runList || sshRequestedManagement(self.codec.link) ||
		!self.allowed(ctx) || self.codec.Header().Origin.Kind != HarnessOriginPerson && !self.runHosts {
		return nil, ErrHarnessRpcRefused
	}
	response, err := self.call(ctx, NewHarnessRpcCommand(NewId().String(), HarnessRpcHosts), HarnessRpcHosts)
	if err != nil {
		return nil, err
	}
	if !response.Success || !self.allowed(ctx) {
		return nil, ErrHarnessRpcRefused
	}
	var sample HarnessHostSample
	if jsonv2.Unmarshal(response.Data, &sample, jsonv2.RejectUnknownMembers(true)) != nil ||
		!sample.valid() || sample.SidecarId != self.target {
		return nil, ErrHarnessRpcMalformed
	}
	return &sample, nil
}

// A live personal attachment admits polling through a separate management
// request. Merely listing devices, reading a run card or opening an agent's
// restricted transport never establishes a capacity source. A paired
// device is none either: its Harness keeps a child's records in its own
// island, where the parent reads nothing (D-ACL-29).
//
// A session that a person's permission opened through ur daemon (permit, nil for
// an app's own) is a source while both last, for the agents of this computer's
// own Harness alone (owner, 2026-12-28): the daemon answers other programs too,
// and works for connected harnesses.
func (self *Sidecar) attachRemoteHost(host *RemoteHarnessHost, target RemoteHarnessTarget, permit *harnessLinkPermit, session *HarnessRemoteSession) func() {
	if host == nil || host.scheduler == nil || target.writer == (Id{}) || target.CallerId == target.writer || target.scope == nil ||
		session == nil || session.target != target.writer || session.codec == nil || sshJoinedRun(session.codec.link) != (Id{}) || session.peer != target.CallerId || session.codec.Mode() != HarnessRpcModeSession ||
		session.codec.Header().Origin.Kind != HarnessOriginPerson || session.runList || configRowPaired(target.scope.state.SidecarRow(target.writer)) {
		return func() {}
	}
	component, err := sidecarComputeComponent[sidecarHarness](self, harnessComponentName)
	if err != nil || component.harness == nil || component.harness.hostPool() == nil {
		return func() {}
	}
	source := HarnessHostSource{SidecarId: target.writer, Enclave: target.EnclaveId != (Id{}), Phone: target.EnclaveId == (Id{})}
	source.Allowed = func(ctx context.Context) bool {
		return (permit == nil || permit.current()) && target.standing() && session.allowed(ctx)
	}
	if permit != nil {
		source.admits = (*harnessAgent).ofThisComputer
	}
	source.Sample = func(ctx context.Context) (*HarnessHostSample, error) {
		if !source.Allowed(ctx) {
			return nil, ErrHarnessRpcRefused
		}
		sample, err := host.scheduler(ctx, target)
		if err != nil {
			return nil, err
		}
		if !source.Allowed(ctx) {
			return nil, ErrHarnessRpcRefused
		}
		return sample, nil
	}
	// The placement may reuse the verified identity. It must open a new
	// child-only transport and cannot issue a launch on the sampler link.
	source.launch = func(ctx context.Context, parent *harnessAgent, spec *HarnessLaunchSpec) (harnessPlacedChild, error) {
		if !source.Allowed(ctx) || parent.harness != component.harness || !source.takesStepsOf(parent) {
			return nil, ErrHarnessRpcRefused
		}
		child, err := component.harness.launchRemote(ctx, parent, target, spec)
		if err != nil || child == nil {
			return nil, ErrHarnessRpcRefused
		}
		if !source.Allowed(ctx) {
			child.Cancel()
			return nil, ErrHarnessRpcRefused
		}
		return child, nil
	}
	release, err := component.harness.hostPool().attach(source)
	if err != nil {
		return func() {}
	}
	return release
}

// Whether the agent works in a session of this Harness, for its person alone.
// The helper of a connected harness or of another device's agent doesn't, nor
// does an agent whose loop is another harness's or who works for a guest.
func (self *harnessAgent) ofThisComputer() bool {
	return self != nil && !self.sessionElsewhere && self.driver == nil && !self.worksForGuest()
}

// A scheduler call is single-purpose on both sides. The host responds
// with its own current sample. No other RPC or live session is exposed.
func (self *Sidecar) schedulerHost(ctx context.Context, target RemoteHarnessTarget, dial, dialEnclave SshDeviceDial) (*HarnessHostSample, error) {
	if ctx.Value(sshJoinTarget{}) != nil || target.writer == (Id{}) || target.scope == nil || !target.standing() {
		return nil, ErrHarnessRpcRefused
	}
	ctx = context.WithValue(ctx, sshSchedulerTarget{}, target.writer)
	origin := sshSchedulerOrigin(ctx, target.writer)
	if origin == nil {
		return nil, ErrHarnessRpcRefused
	}
	var args *HarnessRemoteSessionArgs
	var err error
	if target.EnclaveId != (Id{}) {
		args, err = self.openSshEnclaveHarness(ctx, target, Id{}, origin, false, dialEnclave)
	} else {
		if target.DeviceId != target.writer {
			return nil, ErrHarnessRpcRefused
		}
		local, conn, dialErr := self.dialDeviceRoster(ctx, target, dial)
		if dialErr != nil {
			return nil, dialErr
		}
		args, err = local.openDeviceChannel(ctx, conn, target.writer, Id{}, self.SignHarnessAttachOrigin, origin, false)
	}
	if err != nil {
		return nil, err
	}
	args.target = target.writer
	authorize := args.Authorize
	args.Authorize = func(ctx context.Context, link HarnessAttachLink, peer Id) error {
		if authorize == nil || !target.standing() || peer != target.CallerId || !sshDeviceRunHosts(link, sshSchedulerOrigin(ctx, target.writer)) {
			return ErrHarnessRpcRefused
		}
		return authorize(ctx, link, peer)
	}
	remote, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	if err != nil {
		return nil, err
	}
	defer remote.Close()
	return remote.Hosts(ctx)
}
