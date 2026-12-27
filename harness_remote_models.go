//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The picker of another of the person's hosts (DESIGN-COMPUTE §40.16): what
// that host may run under its person's settings, its own local model first,
// with the tags and picks their devices show.
package sidecar

import (
	"context"
	"encoding/json"
)

// The type of work asked about, and whether the rows past the gate come too.
type HarnessRemoteModels struct {
	Task string `json:"task"`
	All  bool   `json:"all,omitempty"`
}

// Reads the host's picker. It names what the person's own host holds, so only
// their management link asks, never a run or another member's device.
func (self *HarnessRemoteSession) managedModels(ctx context.Context, asked *HarnessRemoteModels) (*InferPicker, error) {
	if self == nil || self.codec.Mode() != HarnessRpcModeManage || !harnessSponsorPerson(self.codec.link) || asked == nil ||
		PickerTask(asked.Task).Label() == "" {
		return nil, ErrHarnessRpcRefused
	}
	command := NewHarnessRpcCommand(self.codec.newId(), HarnessRpcModels)
	if command.SetField("task", asked.Task) != nil || command.SetField("all", asked.All) != nil {
		return nil, ErrHarnessRpcRefused
	}
	response, err := self.call(ctx, command, HarnessRpcModels)
	if err != nil {
		return nil, err
	}
	picker := &InferPicker{}
	if response == nil || !response.Success || json.Unmarshal(response.Data, picker) != nil || picker.Task != PickerTask(asked.Task) {
		return nil, ErrHarnessRpcRefused
	}
	return picker, nil
}

// Reads the managed host's picker for one type of work.
func (self *HarnessManagement) Models(ctx context.Context, asked *HarnessRemoteModels) (*InferPicker, error) {
	var picker *InferPicker
	err := self.ask(ctx, self.answerTimeout(), func(ctx context.Context, link *HarnessRemoteSession) (err error) {
		picker, err = link.managedModels(ctx, asked)
		return err
	})
	if err != nil {
		return nil, err
	}
	return picker, nil
}
