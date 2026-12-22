//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A person's own acts on a run open on another of their devices: its
// deadline, its card and the questions its agent asked (§34.7, §35.5).
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
)

// One run's questions, and the person's answer to one of them.
type HarnessRunQuestions struct {
	Run      Id                       `json:"run"`
	Response *HarnessQuestionResponse `json:"response,omitempty"`
}

// The caller's body for one agent, sent as the command's one argument.
type HarnessRemotePersonAct struct {
	Agent  string          `json:"agent"`
	Params json.RawMessage `json:"params"`
}

// Whether operation is an act only the run's own person has.
func harnessRemotePersonOperation(operation string) bool {
	return operation == HarnessRpcDeadline || operation == HarnessRpcQuestions
}

// Reads the command's argument into dst, refusing any field dst does not have.
func (self *HarnessRpcCommand) personParams(dst any) bool {
	raw := self.Field("params")
	if len(self.fields) != 2 || !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
		return false
	}
	if _, err := CanonicalJson(raw); err != nil {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	return decoder.Decode(dst) == nil && decoder.Decode(new(any)) == io.EOF
}

// Submits one act and returns the receiver's reading. An act is never sent twice.
func (self *HarnessRemoteSession) personAct(ctx context.Context, id Id, operation string, params json.RawMessage) (json.RawMessage, error) {
	if self == nil || self.codec.Mode() != HarnessRpcModeManage || !harnessSponsorPerson(self.codec.link) || !harnessRemotePersonOperation(operation) {
		return nil, ErrHarnessRpcRefused
	}
	command := NewHarnessRpcCommand(self.codec.newId(), operation)
	if command.SetField("agent", id.String()) != nil || command.SetField("params", params) != nil {
		return nil, ErrHarnessRpcRefused
	}
	response, err := self.call(ctx, command, operation)
	if err != nil {
		return nil, err
	}
	if response == nil || !response.Success {
		return nil, ErrHarnessRpcRefused
	}
	return response.Data, nil
}

// Reads or changes one open run's deadline, card or questions as this device's person.
func (self *HarnessManagement) PersonAct(ctx context.Context, agent Id, operation string, params json.RawMessage) (json.RawMessage, error) {
	self.host.lock.Lock()
	defer self.host.lock.Unlock()
	link, err := self.currentWithLock(ctx)
	if err != nil {
		return nil, err
	}
	return link.personAct(ctx, agent, operation, params)
}
