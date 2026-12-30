//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Under a personal or Team floor a read can leave only for the process with the corresponding gateway handle.
// Release skills, writes and outward actions keep their own checks (DESIGN-COMPUTE §47.6): their results name only what
// they did. Those that answer more, enclave_exec's output, a connected service's read and run_restore's preview, which its
// apply repeats, stand under the floor too (McpResult.UnderReadFloor), as do the open threads a session starts with and
// the person's saves its next prompt is told of (floorAtHook).

package mcp

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar"
)

// A hosted network checks both current policies on each read.
type mcpReadSource interface {
	McpModelFloor(ctx context.Context, networkId sidecar.Id) (sidecar.ComputeModelRule, error)
}

// A network that says soon whether its person's settings can't be read at all now. One that doesn't say it is asked by
// McpModelFloor alone.
type mcpReadAway interface {
	McpModelFloorAway(ctx context.Context, networkId sidecar.Id) bool
}

// Only a network hosting the gateway can prove a live grant for this process.
type mcpReadGateway interface {
	McpReadGrant(process sidecar.ProcessIdentity, harness string) (sidecar.Id, error)
}

// Constant refusals name the rule and its fix without returning a tool argument or any protected result.
var (
	errMcpFloorUnknown = NewMcpError(McpCodeRefused, "model_refused: cannot verify the current model policy or session yet. Try again in a moment. If this goes on, check your network and model settings, then reconnect the harness.", true)
	// An Admin admitted the device in its person's name, so it reads none of their settings before they consent to it
	// (DESIGN §8.5): waiting changes nothing, their approval does.
	errMcpFloorUnconsented = NewMcpError(McpCodeRefused, "model_refused: "+sidecar.ErrDeviceUnconsented.Error()+". ur status shows the safety number to compare.", false)
	errMcpFloorTeam        = NewMcpError(McpCodeRefused, "model_refused: Your team allows models in a TEE or on your device. Start it with ur claude, codex --profile ur or ur gateway run.", false)
	errMcpFloorPerson      = NewMcpError(McpCodeRefused, "model_refused: Not private is off. Start it with ur claude, codex --profile ur or ur gateway run, or turn Not private on.", false)
)

// A command that ran while the floor or the session's gateway handle changed: what it printed is not returned, and the
// agent must not read this as a command to send again.
var errMcpFloorCommandRan = NewMcpError(McpCodeRefused, "model_refused: the command ran, and what it printed is not returned, because the model policy or this session changed while it ran. Do not run it again for its output: ask the person to run ur status in their own terminal.", false)

// An apply of run_restore that ran while the floor or the handle changed: the same preview_id answers the recorded
// result again, and moves nothing twice.
var errMcpFloorRestoreRan = NewMcpError(McpCodeRefused, "model_refused: the restore ran, and what it did is not returned, because the model policy or this session changed while it ran. The same preview_id answers it once this session may read again.", false)

// An apply of run_restore while the store that holds the person's settings is away (DESIGN §16.7: a restore needs no
// network): it ran, and its session hears no more until the rule can be read.
var errMcpFloorRestoreRanAway = NewMcpError(McpCodeRefused, "model_refused: the restore ran, and what it did is not returned, because the model policy cannot be read while the network's storage does not answer. The same preview_id answers it once this session may read again.", false)

// Replacing a grant, process, network or sidecar while a tool is computing a result must not transfer that result.
type mcpReadBinding struct {
	networkId  sidecar.Id
	sidecarId  sidecar.Id
	clientId   sidecar.Id
	generation int64
	rule       sidecar.ComputeModelRule
	process    sidecar.ProcessIdentity
	grantId    sidecar.Id
}

// Read the relay and its nearest harness again from the daemon's process table. A session's hello cannot supply a pid
// or stand in for a run handle. The authenticated peer and harness must both still be the original processes.
func (self *McpSession) readProcess() (sidecar.ProcessIdentity, bool) {
	if self == nil || self.server == nil || self.server.binder == nil || !self.caller.harness.Known() ||
		self.caller.harness.StartMillis <= 0 || len(self.caller.ancestors) == 0 || !self.caller.ancestors[0].Known() ||
		self.caller.ancestors[0].Pid != int(self.hello.PeerPid) || self.caller.ancestors[0].StartMillis <= 0 {
		return sidecar.ProcessIdentity{}, false
	}
	now := self.server.binder.callerProcessOf(&self.hello)
	if len(now.ancestors) == 0 || now.ancestors[0] != self.caller.ancestors[0] || now.harness != self.caller.harness {
		return sidecar.ProcessIdentity{}, false
	}
	return now.harness, true
}

// The network whose rule binds the call: one with an installed policy, whose sidecar is still the session's own and may
// act. Every other is refused before any rule is read.
func mcpFloorNetwork(call *McpCall) (McpToolNetwork, *sidecar.SidecarIdentity, error) {
	network, ok := mcpToolNetworkOf(call)
	if !ok || !network.PolicyInstalled() {
		return nil, nil, errMcpFloorUnknown
	}
	if hosted, ok := network.(*mcpSidecarNetwork); ok && hosted.follow {
		if call.Session == nil || call.Session.server == nil {
			return nil, nil, errMcpFloorUnknown
		}
		current, found := call.Session.server.daemon.Network(call.NetworkId)
		live, known := current.(*mcpSidecarNetwork)
		if !found || !known || live.Sidecar != hosted.Sidecar {
			return nil, nil, errMcpFloorUnknown
		}
		switch hosted.Status().State {
		case sidecar.SidecarStateLocked, sidecar.SidecarStateUnenrolled, sidecar.SidecarStateRevoked:
			return nil, nil, errMcpFloorUnknown
		}
	}
	identity := network.Identity()
	if identity == nil {
		return nil, nil, errMcpFloorUnknown
	}
	return network, identity, nil
}

// Whether the person's settings can't be read now because their store is away, on a network and for a session that a
// read would be judged for.
func mcpFloorAway(ctx context.Context, call *McpCall) bool {
	network, _, err := mcpFloorNetwork(call)
	if err != nil {
		return false
	}
	source, ok := network.(mcpReadAway)
	return ok && source.McpModelFloorAway(ctx, call.NetworkId)
}

// Inspect the current session for an R result or a private resource.
func mcpReadFloor(ctx context.Context, call *McpCall) (mcpReadBinding, error) {
	network, identity, err := mcpFloorNetwork(call)
	if err != nil {
		return mcpReadBinding{}, err
	}
	source, ok := network.(mcpReadSource)
	if !ok {
		return mcpReadBinding{}, errMcpFloorUnknown
	}
	rule, err := source.McpModelFloor(ctx, call.NetworkId)
	if errors.Is(err, sidecar.ErrDeviceUnconsented) {
		return mcpReadBinding{}, errMcpFloorUnconsented
	}
	if err != nil {
		return mcpReadBinding{}, errMcpFloorUnknown
	}
	binding := mcpReadBinding{
		networkId: call.NetworkId, sidecarId: identity.SidecarId, clientId: identity.ClientId,
		generation: identity.Generation, rule: rule,
	}
	var refusal error
	switch rule {
	case "":
		return binding, nil
	case sidecar.ComputeModelRuleFloor:
		refusal = errMcpFloorTeam
	case sidecar.ComputeModelRuleTeeOnly:
		refusal = errMcpFloorPerson
	default:
		return mcpReadBinding{}, errMcpFloorUnknown
	}
	if mcpOutsideOf(call) != nil {
		return mcpReadBinding{}, mcpOutsideFloor(rule)
	}
	process, found := call.Session.readProcess()
	if !found {
		return mcpReadBinding{}, refusal
	}
	gateway, ok := network.(mcpReadGateway)
	if !ok {
		return mcpReadBinding{}, refusal
	}
	grantId, err := gateway.McpReadGrant(process, call.Session.hello.Harness)
	if err != nil || grantId == (sidecar.Id{}) {
		return mcpReadBinding{}, refusal
	}
	binding.process = process
	binding.grantId = grantId
	return binding, nil
}

// Suppress even a result computed before a policy change or grant revocation.
func (self mcpReadBinding) recheck(ctx context.Context, call *McpCall) error {
	now, err := mcpReadFloor(ctx, call)
	if err != nil {
		return err
	}
	if now != self {
		return errMcpFloorUnknown
	}
	return nil
}

// Holds the call to the floor before its tool reads anything of the network's into result, and again before the result
// leaves (mcpRunTool): every R tool does, and a W tool whose result is more than what it did calls it first (§47.6).
// ran is what a tool that has acted by then answers where the floor changed meanwhile; nil answers the floor's own
// refusal, which a read may be sent again after.
func (self *McpResult) UnderReadFloor(ctx context.Context, ran *McpError) error {
	binding, err := mcpReadFloor(ctx, self.call)
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.readFloor, self.readFloorRan = &binding, ran
	return nil
}

// The floor's last word on a call UnderReadFloor held, callErr its tool's own refusal: nil where the result may leave.
func (self *McpResult) recheckReadFloor(ctx context.Context, callErr error) error {
	self.stateLock.Lock()
	binding, ran := self.readFloor, self.readFloorRan
	self.stateLock.Unlock()
	if binding == nil || callErr != nil && ran != nil {
		// a tool that acts answers its own refusal: it says whether anything was done
		return nil
	}
	if err := binding.recheck(ctx, self.call); err != nil {
		if ran != nil {
			return ran
		}
		return err
	}
	return nil
}

// A status inquiry inspects the session's existing networks without creating a run or resolving a new project.
func (self *McpSession) usesNetwork(networkId sidecar.Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return networkId != (sidecar.Id{}) && (networkId == self.startNetworkId || self.networkIdBindings[networkId] != nil)
}

// For local status only. Keep the relay's name constant unless it is a known harness, and omit caller text entirely.
func (self *McpServer) ReadRefusals(ctx context.Context, networkId sidecar.Id) []string {
	network, ok := self.daemon.Network(networkId)
	if !ok {
		return nil
	}
	var lines []string
	for _, session := range self.Sessions() {
		if !session.usesNetwork(networkId) {
			continue
		}
		call := &McpCall{Session: session, NetworkId: networkId, Network: network}
		_, err := mcpReadFloor(ctx, call)
		if err != errMcpFloorTeam && err != errMcpFloorPerson && err != errMcpFloorUnknown && err != errMcpFloorUnconsented {
			continue
		}
		name := "harness"
		switch session.hello.Harness {
		case sidecar.HarnessModelsClaudeCode, sidecar.HarnessModelsCodex:
			name = session.hello.Harness
		}
		if session.hello.PeerPid > 0 {
			name = fmt.Sprintf("%s relay %d", name, session.hello.PeerPid)
		}
		lines = append(lines, fmt.Sprintf("MCP:        network %s: %s: %s", networkId, name, err.Error()))
	}
	slices.Sort(lines)
	return lines
}
