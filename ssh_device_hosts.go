//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A scheduler can observe one sponsor device or enclave. Its channel has a
// second proof for this exchange and cannot serve as a QD-2036 roster link.
package sidecar

import (
	"context"
	"crypto/sha256"
	"runtime"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const sshHostsRequest = "hosts@ur.io"
const sshHostsCommand = "ur harness rpc --manage --hosts-only"

// The native reporter supplies the active agent. The currently admitted
// transport supplies the writer. Neither field comes from a model.
type sshSchedulerTarget struct{}

// Match the live run, agent and signer target immediately before every
// dispatch. A tainted or closed run cannot borrow personal credentials.
func sshSchedulerOrigin(ctx context.Context, target Id) *HarnessOrigin {
	if runtime.GOOS == "js" || ctx.Value(sshJoinTarget{}) != nil || ctx.Value(sshCommandDialKey{}) != nil {
		return nil
	}
	if _, ok := ctx.Value(sshLaunchTarget{}).(Id); ok {
		return nil
	}
	agent, _ := ctx.Value(harnessSchedulerAgent{}).(*harnessAgent)
	writer, _ := ctx.Value(sshSchedulerTarget{}).(Id)
	if ctx.Err() != nil || writer == (Id{}) || writer != target || agent == nil || agent.run == nil || agent.harness == nil || agent.lifeCtx == nil || agent.lifeCtx.Err() != nil {
		return nil
	}
	live, err := agent.harness.workAgent(agent.id, agent.run.Id())
	if err != nil || live != agent || agent.run.AgentId() != agent.id || agent.run.Tainted() {
		return nil
	}
	return HarnessRunOrigin(agent.run.Id(), agent.id, false)
}

// A device's admission must agree on both signed carried origins.
func sshSameHostRun(origin, other *HarnessOrigin) bool {
	return sshDeviceOriginAllowed(origin, Id{}) && sshDeviceOriginAllowed(other, Id{}) &&
		origin.Kind == HarnessOriginRun && other.Kind == HarnessOriginRun && *origin.AgentId == *other.AgentId && *origin.RunId == *other.RunId
}

// A normal attach proof can never satisfy this second, independent proof.
func sshHostsExchange(exchange []byte) []byte {
	hash := sha256.Sum256(append([]byte("urnetwork-sidecar-v1/scheduler/ur_hosts\x00"), exchange...))
	return hash[:]
}

// Sign the same principal, target, incarnation, mode and carried run as the
// original channel. Bind a separate purpose to the authenticated exchange.
func sshHostsProof(binding *HarnessAttachOriginArgs, sign func(*protocol.HarnessAttachOrigin) (*bridge.Signed, error)) ([]byte, error) {
	if binding == nil || binding.Mode != HarnessAttachModeCarried || len(binding.ExchangeHash) == 0 || !sshSameHostRun(binding.Origin, binding.Origin) || sign == nil {
		return nil, ErrHarnessRpcRefused
	}
	snapshot := *binding
	snapshot.ExchangeHash = sshHostsExchange(binding.ExchangeHash)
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
func sshVerifyHostsProof(data, identity []byte, expect *HarnessAttachExpect, first *HarnessAttachHeader) bool {
	if first == nil || expect == nil || len(expect.ExchangeHash) == 0 || first.SidecarId != expect.SidecarId || first.Mode != HarnessAttachModeCarried {
		return false
	}
	signed := &bridge.Signed{}
	if proto.Unmarshal(data, signed) != nil {
		return false
	}
	bound := *expect
	bound.ExchangeHash = sshHostsExchange(expect.ExchangeHash)
	second, err := VerifyHarnessAttachOrigin(signed, identity, &bound)
	return err == nil && second.SidecarId == first.SidecarId && second.Mode == first.Mode && sshSameHostRun(first.Origin, second.Origin)
}

// Select the exact native form after verification, with no shell parser.
func sshHostsSession(command string, proof bool) (Id, bool) {
	if proof {
		return Id{}, command == sshHostsCommand
	}
	return sshDeviceSession(command)
}

// A private bit on the authenticated transport is set only after the
// second exchange proof. Copying the origin into an arbitrary link fails.
func sshDeviceRunHosts(link HarnessAttachLink, origin *HarnessOrigin) bool {
	device, ok := link.(*sshDeviceLink)
	if runtime.GOOS == "js" || !ok || device == nil || device.joinOnly != (Id{}) || !device.hostsOnly || device.launchOnly || sshRequestedManagement(link) {
		return false
	}
	header := device.Header()
	return header.Mode == HarnessAttachModeCarried && sshSameHostRun(header.Origin, origin)
}
