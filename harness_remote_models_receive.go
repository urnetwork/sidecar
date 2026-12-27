//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
)

// Answers the person's other device with this host's own picker, read as this
// host's surfaces read it, so its settings and its hardware decide the rows. The
// grant is checked again before anything is released.
func (self *HarnessRpcServer) serveModels(ctx context.Context, codec *HarnessRpcCodec, peer Id, command *HarnessRpcCommand) (*HarnessRpcResponse, error) {
	asked := &HarnessRemoteModels{}
	if len(command.fields) != 2 || !command.Decode("task", &asked.Task) || !command.Decode("all", &asked.All) ||
		command.Origin == nil || command.Origin.Kind != HarnessOriginPerson || !harnessSponsorPerson(codec.link) ||
		!self.mayListAgents(ctx, codec.link, peer) {
		return nil, ErrHarnessRpcRefused
	}
	network, ok := self.harness.network.(*harnessSidecarNetwork)
	if !ok || network.sidecar == nil {
		return nil, ErrHarnessRpcRefused
	}
	picker, err := network.sidecar.InferTaskPicker(ctx, asked.Task, asked.All)
	if err != nil {
		return nil, err
	}
	response, err := NewHarnessRpcSuccess(command.Id, command.Type, picker)
	if err != nil {
		return nil, err
	}
	encoded, err := response.MarshalJSON()
	if err != nil || self.harness.settings.RpcLineByteCount <= len(encoded) || !self.mayListAgents(ctx, codec.link, peer) {
		return nil, ErrHarnessRpcRefused
	}
	return response, nil
}
