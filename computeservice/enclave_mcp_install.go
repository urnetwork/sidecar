// The networks' own MCP enclaves in an installed broker (DESIGN-MCP.md §51.6, §51.7). The broker's launches, stops and
// deletes go to the same orchestrator the device routes use, through the relay that hands a room its B, and the
// orchestrator takes from it whose report an enclave's own incarnation may bring (enclave_mcp_agent.go). The idle sweep
// runs beside the rooms' review (startEnclaveLoops).

package computeservice

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
)

// What the account work answers for the networks' MCP enclaves. All three are required.
type ComputeMcpEnclaveInstallation struct {
	Plans       McpEnclavePlans
	Networks    McpEnclaveNetworks
	Disclosures McpEnclaveDisclosures
	// Nil takes DefaultMcpEnclaveSettings.
	Settings *McpEnclaveSettings
}

// The MCP enclaves this block keeps, for the hosted MCP's enclave tools. Nil where none is installed.
func (self *ComputeEngine) McpEnclaves() *McpEnclaveBroker {
	if self.deps.enclaves == nil {
		return nil
	}
	return self.deps.enclaves.mcp
}

// Builds the MCP enclaves' broker over this one's rooms. A nil installation keeps none.
func (self *EnclaveBroker) installMcp(engine *ComputeEngine, installation *ComputeMcpEnclaveInstallation) error {
	if installation == nil {
		return nil
	}
	broker, err := NewMcpEnclaveBroker(&McpEnclaveBrokerArgs{
		Launcher: &mcpEnclaveRooms{broker: self}, Store: NewMcpEnclaveStore(engine.Env()),
		Plans: installation.Plans, Networks: installation.Networks, Disclosures: installation.Disclosures,
		Metrics: engine.host.Metrics, Clock: engine.clock, Settings: installation.Settings, Formats: self.rooms.settings.Enclave.Formats,
	})
	if err != nil {
		return err
	}
	self.mcp = broker
	self.rooms.agentReports = broker
	return nil
}

// The broker's rooms as the MCP enclaves' launcher: the orchestrator, with the relay a room fetches its B from, which
// the device routes begin for theirs (EnclaveBroker.dispatch).
type mcpEnclaveRooms struct {
	broker *EnclaveBroker
}

var _ McpEnclaveLauncher = (*mcpEnclaveRooms)(nil)

// See McpEnclaveLauncher.
func (self *mcpEnclaveRooms) Create(ctx context.Context, request *EnclaveLaunchRequest) (*EnclaveRecord, error) {
	return self.launch(ctx, request, self.broker.rooms.Create)
}

// See McpEnclaveLauncher.
func (self *mcpEnclaveRooms) Start(ctx context.Context, request *EnclaveLaunchRequest) (*EnclaveRecord, error) {
	return self.launch(ctx, request, self.broker.rooms.Start)
}

// Starts request's room beside a relay of its own, under a token drawn here alone, so no caller holds what the room
// reads its B with. A launch that made its room already answers with its row, and never replaces the token.
func (self *mcpEnclaveRooms) launch(ctx context.Context, request *EnclaveLaunchRequest,
	run func(context.Context, *EnclaveLaunchRequest) (*EnclaveRecord, error)) (*EnclaveRecord, error) {
	if request == nil || request.Spec == nil || request.Shape == nil {
		return nil, ErrEnclaveInvalid
	}
	launch, spec := *request, *request.Spec
	launch.Spec = &spec
	if launch.Egress == "" {
		launch.Egress = sidecar.EnclaveEgressAuto
	}
	ref := EnclaveIncarnation{NetworkId: launch.NetworkId, EnclaveId: spec.EnclaveId, Incarnation: spec.Incarnation}
	previous, err := self.broker.rooms.Read(ctx, ref)
	if err == nil && previous != nil {
		if !launch.madeRoom(previous) {
			return nil, ErrEnclaveConflict
		}
		return previous, nil
	}
	if !errors.Is(err, ErrEnclaveNotFound) {
		return nil, err
	}
	spec.VmToken = enclaveVmToken()
	defer clear(spec.VmToken)
	relay := &self.broker.relay
	if !relay.begin(self.broker.rooms.clock, ref, spec.VmToken, spec.Bootstrap) {
		// another call launches it now
		return nil, ErrEnclaveConflict
	}
	row, err := run(ctx, &launch)
	if err != nil || row == nil || row.Ref != ref {
		relay.close(ref)
	}
	return row, err
}

// See McpEnclaveLauncher.
func (self *mcpEnclaveRooms) Stop(ctx context.Context, ref EnclaveIncarnation) (*EnclaveRecord, error) {
	row, err := self.broker.rooms.Stop(ctx, ref)
	if err == nil {
		self.broker.relay.close(ref)
	}
	return row, err
}

// See McpEnclaveLauncher.
func (self *mcpEnclaveRooms) Delete(ctx context.Context, ref EnclaveIncarnation) (*EnclaveRecord, error) {
	row, err := self.broker.rooms.Delete(ctx, ref)
	if err == nil {
		self.broker.relay.close(ref)
	}
	return row, err
}

// See McpEnclaveLauncher.
func (self *mcpEnclaveRooms) Read(ctx context.Context, ref EnclaveIncarnation) (*EnclaveRecord, error) {
	return self.broker.rooms.Read(ctx, ref)
}
