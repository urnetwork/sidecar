//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// One native child may run on the sponsor's device or enclave. Its channel has a
// second proof for this exchange and cannot serve as a QD-2036 roster link.
package sidecar

import (
	"context"
	"crypto/sha256"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const sshLaunchRequest = "launch@ur.io"
const sshLaunchCommand = "ur harness rpc --manage --launch-only"

// The native parent, established by the local Harness.
type sshLaunchAgent struct{}

// A carried run alone never grants launch, regardless of its taint.
func sshLaunchRun(origin *HarnessOrigin) bool {
	return harnessOriginCheck(origin) == nil && origin.Kind == HarnessOriginRun &&
		*origin.RunId != (Id{}) && *origin.AgentId != (Id{})
}

// Refuse a change to a roster, session or person from a launch request.
func sshLaunchAllowed(ctx context.Context, target, session Id, origin *HarnessOrigin, probe bool) bool {
	_, launch := ctx.Value(sshLaunchTarget{}).(Id)
	_, hosts := ctx.Value(sshSchedulerTarget{}).(Id)
	if joined, joining := ctx.Value(sshJoinTarget{}).(Id); joining {
		// A person may probe the roster without opening any RPC channel.
		// The one subsequent connection must name the exact signed session.
		if ctx.Err() != nil || hosts || ctx.Value(sshCommandDialKey{}) != nil || ctx.Value(sshLaunchTarget{}) != nil ||
			joined == (Id{}) || origin == nil || *origin != *HarnessPersonOrigin() {
			return false
		}
		return probe && session == (Id{}) || !probe && session == joined
	}
	if command, ok := ctx.Value(sshCommandDialKey{}).(*sshCommandDial); ok {
		return command != nil && !hosts && !launch && command.allowed(ctx, target, session, origin, probe)
	}
	if hosts {
		return !launch && !probe && session == (Id{}) && sshSameHostRun(origin, sshSchedulerOrigin(ctx, target))
	}
	if launch {
		return !probe && session == (Id{}) && sshSameLaunchRun(origin, sshLaunchOrigin(ctx, target))
	}
	return sshDeviceOriginAllowed(origin, session)
}

// The native reporter supplies the active agent. The currently admitted
// transport supplies the writer. Neither field comes from a model.
type sshLaunchTarget struct{}

// Match the live run, agent and signer target immediately before every
// dispatch. A closed run cannot borrow personal credentials.
func sshLaunchOrigin(ctx context.Context, target Id) *HarnessOrigin {
	if ctx.Value(sshJoinTarget{}) != nil || ctx.Value(sshCommandDialKey{}) != nil {
		return nil
	}
	if _, ok := ctx.Value(sshSchedulerTarget{}).(Id); ok {
		return nil
	}
	agent, _ := ctx.Value(sshLaunchAgent{}).(*harnessAgent)
	writer, _ := ctx.Value(sshLaunchTarget{}).(Id)
	if ctx.Err() != nil || writer == (Id{}) || writer != target || agent == nil || agent.run == nil || agent.harness == nil || agent.lifeCtx == nil || agent.lifeCtx.Err() != nil {
		return nil
	}
	live, err := agent.harness.workAgent(agent.id, agent.run.Id())
	if err != nil || live != agent || agent.run.AgentId() != agent.id {
		return nil
	}
	return HarnessRunOrigin(agent.run.Id(), agent.id, agent.run.Tainted())
}

// A device's admission must agree on both signed carried origins.
func sshSameLaunchRun(origin, other *HarnessOrigin) bool {
	return sshLaunchRun(origin) && sshLaunchRun(other) && origin.Tainted == other.Tainted &&
		origin.Kind == HarnessOriginRun && other.Kind == HarnessOriginRun && *origin.AgentId == *other.AgentId && *origin.RunId == *other.RunId
}

// A normal attach proof can never satisfy this second, independent proof.
func sshLaunchExchange(exchange []byte) []byte {
	hash := sha256.Sum256(append([]byte("urnetwork-sidecar-v1/launch/ur_launch_agent\x00"), exchange...))
	return hash[:]
}

// Sign the same principal, target, incarnation, mode and carried run as the
// original channel. Bind a separate purpose to the authenticated exchange.
func sshLaunchProof(binding *HarnessAttachOriginArgs, sign func(*protocol.HarnessAttachOrigin) (*bridge.Signed, error)) ([]byte, error) {
	if binding == nil || binding.Mode != HarnessAttachModeCarried || len(binding.ExchangeHash) == 0 || !sshSameLaunchRun(binding.Origin, binding.Origin) || sign == nil {
		return nil, ErrHarnessRpcRefused
	}
	snapshot := *binding
	snapshot.ExchangeHash = sshLaunchExchange(binding.ExchangeHash)
	statement, err := NewHarnessAttachOrigin(&snapshot)
	if err != nil {
		return nil, err
	}
	signed, err := sign(statement)
	if err != nil {
		return nil, err
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(signed)
}

// A signature, identity, device or enclave mismatch rejects the entire
// connection. A link asking for this proof cannot fall back to a list.
func sshVerifyLaunchProof(data, identity []byte, expect *HarnessAttachExpect, first *HarnessAttachHeader) bool {
	if first == nil || expect == nil || len(expect.ExchangeHash) == 0 || first.SidecarId != expect.SidecarId || first.Mode != HarnessAttachModeCarried {
		return false
	}
	signed := &bridge.Signed{}
	if proto.Unmarshal(data, signed) != nil {
		return false
	}
	bound := *expect
	bound.ExchangeHash = sshLaunchExchange(expect.ExchangeHash)
	second, err := VerifyHarnessAttachOrigin(signed, identity, &bound)
	return err == nil && second.SidecarId == first.SidecarId && second.Mode == first.Mode && sshSameLaunchRun(first.Origin, second.Origin)
}

// Select the exact native form after verification, with no shell parser.
func sshLaunchSession(command string, proof bool) (Id, bool) {
	if proof {
		return Id{}, command == sshLaunchCommand
	}
	return sshDeviceSession(command)
}

// A private bit on the authenticated transport is set only after the
// second exchange proof. Copying the origin into an arbitrary link fails.
func sshDeviceRunLaunch(link HarnessAttachLink, origin *HarnessOrigin) bool {
	device, ok := link.(*sshDeviceLink)
	if !ok || device == nil || device.joinOnly != (Id{}) || !device.launchOnly || device.hostsOnly || sshRequestedManagement(link) {
		return false
	}
	header := device.Header()
	return header.Mode == HarnessAttachModeCarried && sshSameLaunchRun(header.Origin, origin)
}

// The host took the link's one launch, so the link now only brings the child's end.
func sshLaunchTaken(link HarnessAttachLink) {
	if device, ok := link.(*sshDeviceLink); ok && device != nil {
		device.launched.Store(true)
	}
}

// Whether the host took the link's one launch.
func sshLaunchWasTaken(link HarnessAttachLink) bool {
	device, ok := link.(*sshDeviceLink)
	return ok && device != nil && device.launched.Load()
}

// Whether the link still serves the run it was opened for, whose origin now is
// given. Until the host took the launch, that must be the origin the link was
// signed with. From then on nothing of the run goes to the host, and the run may
// have read something untrusted meanwhile, as another child's tainted answer: its
// taint may have been added, and may not be gone.
func sshDeviceRunFollow(link HarnessAttachLink, origin *HarnessOrigin) bool {
	if sshDeviceRunLaunch(link, origin) {
		return true
	}
	if !sshLaunchWasTaken(link) || origin == nil || !origin.Tainted {
		return false
	}
	signed := *origin
	signed.Tainted = false
	return sshDeviceRunLaunch(link, &signed)
}

// Hold a launch link to its target and to the parent's run as it is now.
func sshLaunchAuthorize(opening context.Context, target, caller Id, authorize func(context.Context, HarnessAttachLink, Id) error) func(context.Context, HarnessAttachLink, Id) error {
	return func(ctx context.Context, link HarnessAttachLink, peer Id) error {
		if authorize == nil || peer != caller || !sshDeviceRunFollow(link, sshLaunchOrigin(opening, target)) {
			return ErrHarnessRpcRefused
		}
		return authorize(ctx, link, peer)
	}
}

// Open the selected writer and only while its parent is current.
func (self *Sidecar) launchChannel(ctx context.Context, parent *harnessAgent, target RemoteHarnessTarget, dial, dialEnclave SshDeviceDial) (*HarnessRemoteSession, error) {
	ctx = context.WithValue(ctx, sshLaunchAgent{}, parent)
	if target.writer == (Id{}) || target.scope == nil || !target.standing() {
		return nil, ErrHarnessRpcRefused
	}
	ctx = context.WithValue(ctx, sshLaunchTarget{}, target.writer)
	origin := sshLaunchOrigin(ctx, target.writer)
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
	authorize := sshLaunchAuthorize(ctx, target.writer, target.CallerId, args.Authorize)
	args.Authorize = func(ctx context.Context, link HarnessAttachLink, peer Id) error {
		if !target.standing() {
			return ErrHarnessRpcRefused
		}
		return authorize(ctx, link, peer)
	}
	remote, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	if err != nil {
		return nil, err
	}
	return remote, nil
}
