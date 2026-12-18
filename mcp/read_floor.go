//go:build !js && !ios && !android && !sdk_mobile_bind

// Under a personal or Team floor a read can leave only for the process with the corresponding gateway handle.
// Release skills, writes and outward actions keep their own checks (DESIGN-COMPUTE §47.6).

package mcp

import (
	"context"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar"
)

// A hosted network checks both current policies on each read.
type mcpReadSource interface {
	McpModelFloor(ctx context.Context, networkId sidecar.Id) (sidecar.ComputeModelRule, error)
}

// Only a network hosting the gateway can prove a live grant for this process.
type mcpReadGateway interface {
	McpReadGrant(process sidecar.ProcessIdentity, harness string) (sidecar.Id, error)
}

// Unreadable member settings or a missing network head cannot establish an open route.
func (self *mcpSidecarNetwork) McpModelFloor(ctx context.Context, networkId sidecar.Id) (sidecar.ComputeModelRule, error) {
	identity := self.Identity()
	if identity == nil || identity.NetworkId != networkId || !self.PolicyInstalled() {
		return "", errMcpFloorUnknown
	}
	view, err := self.ComputePolicy()
	if err != nil || view == nil {
		return "", errMcpFloorUnknown
	}
	key, err := self.ModelsKey(ctx)
	if err != nil || key == nil || key.Unreadable || key.Key == nil {
		return "", errMcpFloorUnknown
	}
	models := view.NetworkModels()
	if models == nil {
		return "", errMcpFloorUnknown
	}
	switch models.Floor {
	case sidecar.ComputeLabelAp, sidecar.ComputeLabelA1, sidecar.ComputeLabelA2:
		return sidecar.ComputeModelRuleFloor, nil
	case sidecar.ComputeLabelNone:
		if key.Key.TeeOnly {
			return sidecar.ComputeModelRuleTeeOnly, nil
		}
		return "", nil
	default:
		return "", errMcpFloorUnknown
	}
}

// Constant refusals name the rule and its fix without returning a tool argument or any protected result.
var (
	errMcpFloorUnknown = NewMcpError(McpCodeRefused, "model_refused: cannot verify the current model policy or session. Check your network and model settings, then reconnect the harness.", true)
	errMcpFloorTeam    = NewMcpError(McpCodeRefused, "model_refused: Your team allows models in a TEE or on your device. Start it with ur claude, codex --profile ur or ur gateway run.", false)
	errMcpFloorPerson  = NewMcpError(McpCodeRefused, "model_refused: TEE only is on. Start it with ur claude, codex --profile ur or ur gateway run, or turn TEE only off.", false)
)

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

// Inspect the current session for an R result or a private resource.
func mcpReadFloor(ctx context.Context, call *McpCall) (mcpReadBinding, error) {
	network, ok := mcpToolNetworkOf(call)
	if !ok || !network.PolicyInstalled() {
		return mcpReadBinding{}, errMcpFloorUnknown
	}
	if hosted, ok := network.(*mcpSidecarNetwork); ok && hosted.follow {
		if call.Session == nil || call.Session.server == nil {
			return mcpReadBinding{}, errMcpFloorUnknown
		}
		current, found := call.Session.server.daemon.Network(call.NetworkId)
		live, known := current.(*mcpSidecarNetwork)
		if !found || !known || live.Sidecar != hosted.Sidecar {
			return mcpReadBinding{}, errMcpFloorUnknown
		}
		switch hosted.Status().State {
		case sidecar.SidecarStateLocked, sidecar.SidecarStateUnenrolled, sidecar.SidecarStateRevoked:
			return mcpReadBinding{}, errMcpFloorUnknown
		}
	}
	source, ok := network.(mcpReadSource)
	if !ok {
		return mcpReadBinding{}, errMcpFloorUnknown
	}
	identity := network.Identity()
	if identity == nil {
		return mcpReadBinding{}, errMcpFloorUnknown
	}
	rule, err := source.McpModelFloor(ctx, call.NetworkId)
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
		if err != errMcpFloorTeam && err != errMcpFloorPerson && err != errMcpFloorUnknown {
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
