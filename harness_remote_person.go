//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A person's own acts on a run open on another of their devices: its deadline
// and its card (§35.5), what it still asks (§34.7), and a thread it left
// (§36.12, thread_owner.go). The answer to a question is
// harness_remote_question.go's.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
)

// The run whose open questions are read.
type HarnessRunQuestions struct {
	Run Id `json:"run"`
}

// The caller's body for one agent, sent as the command's one argument.
type HarnessRemotePersonAct struct {
	Agent  string          `json:"agent"`
	Params json.RawMessage `json:"params"`
}

// Whether operation is an act only the run's own person has.
func harnessRemotePersonOperation(operation string) bool {
	return operation == HarnessRpcDeadline || operation == HarnessRpcQuestions || operation == HarnessRpcThread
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

// Reads or changes one open run's deadline or card, reads its questions, or decides a thread of it, as this device's
// person.
func (self *HarnessManagement) PersonAct(ctx context.Context, agent Id, operation string, params json.RawMessage) (json.RawMessage, error) {
	var reading json.RawMessage
	turn := &harnessLinkTurn{agent: agent, limit: self.answerTimeout()}
	err := self.askInTurn(ctx, turn, self.answerTimeout(), func(ctx context.Context, link *HarnessRemoteSession) (err error) {
		reading, err = link.personAct(ctx, agent, operation, params)
		return err
	})
	if err != nil {
		return nil, err
	}
	return reading, nil
}
