//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
)

// One link's request on its way in, and its answer on its way out (harness_remote_thread_work.go). It holds one at a
// time: a new request takes the place of the last one's answer.
type harnessThreadWorkReceiver struct {
	server  *HarnessRpcServer
	codec   *HarnessRpcCodec
	peer    Id
	request bytes.Buffer
	answer  []byte
}

// What the store that knows the person's devices says of the one that asks.
type threadContainerAsker interface {
	// Whether device may decide what happens to the person's work: an approval-capable device of theirs (QD-2064).
	threadContainerAsker(device Id) bool
}

// Whether the peer may ask now: the person themselves, on a device of theirs that takes their approvals.
func (self *harnessThreadWorkReceiver) allowed(ctx context.Context, command *HarnessRpcCommand) bool {
	threads := self.server.harness.threads
	if command.Origin == nil || command.Origin.Kind != HarnessOriginPerson || !harnessSponsorPerson(self.codec.link) || threads == nil ||
		!self.server.mayListAgents(ctx, self.codec.link, self.peer) {
		return false
	}
	askers, ok := threads.store.(threadContainerAsker)
	return ok && askers.threadContainerAsker(self.peer)
}

// Takes one part and answers it. A part no request has ends that request.
func (self *harnessThreadWorkReceiver) serve(ctx context.Context, command *HarnessRpcCommand) error {
	reply, err := self.take(ctx, command)
	if err == nil && self.allowed(ctx, command) {
		response, err := NewHarnessRpcSuccess(command.Id, command.Type, reply)
		if err != nil {
			return err
		}
		return self.codec.WriteResponse(response)
	}
	self.request.Reset()
	self.answer = nil
	return self.codec.WriteResponse(NewHarnessRpcFailure(command.Id, command.Type, harnessRpcManageRefusal))
}

// See serve.
func (self *harnessThreadWorkReceiver) take(ctx context.Context, command *HarnessRpcCommand) (*harnessThreadWorkReply, error) {
	if !self.allowed(ctx, command) {
		return nil, ErrHarnessRpcRefused
	}
	settings := self.server.harness.threads.store.Settings()
	part := &harnessThreadWorkPart{}
	decoder := json.NewDecoder(bytes.NewReader(command.Field("params")))
	decoder.DisallowUnknownFields()
	if len(command.fields) != 1 || decoder.Decode(part) != nil {
		return nil, ErrHarnessRpcMalformed
	}
	if part.From != 0 {
		if len(part.Part) != 0 || part.More || part.From < 0 || int64(len(self.answer)) <= part.From {
			return nil, ErrHarnessRpcMalformed
		}
		return self.answerFrom(part.From, settings), nil
	}
	self.answer = nil
	if len(part.Part) == 0 || settings.ArchiveByteCount+settings.ContainerReplyByteCount < int64(self.request.Len()+len(part.Part)) {
		return nil, ErrHarnessRpcMalformed
	}
	self.request.Write(part.Part)
	if part.More {
		return &harnessThreadWorkReply{}, nil
	}
	request := self.request.Bytes()
	self.request = bytes.Buffer{}
	answer, err := self.server.harness.answerThreadContainerWork(ctx, request)
	if err != nil {
		return nil, err
	}
	self.answer = answer
	return self.answerFrom(0, settings), nil
}

// The answer's part that starts at from.
func (self *harnessThreadWorkReceiver) answerFrom(from int64, settings *ThreadSettings) *harnessThreadWorkReply {
	part := self.answer[from:]
	return &harnessThreadWorkReply{Part: part[:min(len(part), settings.ContainerPartByteCount)], Size: int64(len(self.answer))}
}
