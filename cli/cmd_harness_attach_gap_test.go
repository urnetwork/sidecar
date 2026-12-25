package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A daemon whose events polls answer replies in turn, then nothing new.
type testUrRemoteReplies struct {
	replies []*sidecar.HarnessRemoteReply
	// closed once the last of replies was answered
	read chan struct{}
}

// One poll. The attach asks nothing else of this daemon.
func (self *testUrRemoteReplies) Call(ctx context.Context, method string, params any, confirmed bool, result any) error {
	if p, ok := params.(*sidecar.HarnessRemoteParams); !ok || p.Operation != "events" {
		return sidecar.ErrHarnessRpcRefused
	}
	if len(self.replies) == 0 {
		return nil
	}
	*result.(*sidecar.HarnessRemoteReply), self.replies = *self.replies[0], self.replies[1:]
	if len(self.replies) == 0 {
		close(self.read)
	}
	return nil
}

// An event of agent's on enclave:studio as the daemon gives it.
func testUrRemoteEvent(t *testing.T, agent string, event *sidecar.HarnessEvent, seq uint64) json.RawMessage {
	t.Helper()
	event.Agent, event.Enclave, event.Seq = agent, "enclave:studio", seq
	raw, err := event.Json()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// While the person has a file open in an editor, the run's host starts anew: the poll that says so carries no event, and
// the next brings the agent's first under its new numbers. Back at the terminal both are drawn and the attach goes on.
func TestUrHarnessRemoteGapIsHeldAside(t *testing.T) {
	cli, out, notices := newTestUrCli("unreachable")
	agent := sidecar.NewId().String()
	client := &testUrRemoteReplies{read: make(chan struct{}), replies: []*sidecar.HarnessRemoteReply{
		{Gap: true},
		{Events: []json.RawMessage{testUrRemoteEvent(t, agent, sidecar.NewHarnessAgentStartEvent(), 1)}},
	}}
	attach := &urHarnessAttach{view: &urHarnessView{cli: cli, person: true, json: true, network: "example", agent: &sidecar.HarnessAgentReply{Agent: agent}}, name: "enclave:studio", client: client, last: 40}
	if err := attach.aside(t.Context(), func() error {
		select {
		case <-client.read:
			return nil
		case <-t.Context().Done():
			return t.Context().Err()
		}
	}); err != nil {
		t.Fatalf("back from the editor the attach ends: %v", err)
	}
	if said := out.String() + notices.String(); !strings.Contains(said, urHarnessGapNotice) || !strings.Contains(out.String(), `"agent_start"`) || attach.last != 1 {
		t.Fatalf("back from the editor the terminal shows %s and stands at event %d", said, attach.last)
	}
}
