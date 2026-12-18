//go:build !ios_extension && !sidecar_http && !js

// A receiving session keeps one server-selected agent and file grant.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

// Records the receiving editor's grant for a session.
type testHarnessFileReceiver struct {
	grants []Id
}

// Capture the agent the receiving Harness chose.
func (self *testHarnessFileReceiver) FileSessionHandler(agentId Id) func(context.Context, *HarnessRpcCommand) (*HarnessRpcResponse, error) {
	self.grants = append(self.grants, agentId)
	return nil
}

// The requested run selects a single local agent. Its replacement
// under the same ids has no right to continue an earlier connection.
func TestHarnessRemoteSessionBindsEditorToReceivingAgent(t *testing.T) {
	h := &Harness{settings: DefaultHarnessSettings(), agents: map[Id]*harnessAgent{}}
	agent := testHarnessManageAgent(h, Id{1}, Id{2}, "editor", "fixture/example")
	h.agents[agent.id] = agent
	editor := &testHarnessFileReceiver{}
	header := testHarnessManageVerifiedHeader(t, HarnessAttachModeCarried, HarnessPersonOrigin())
	caller, receiver := NewHarnessAttachPipe(header, nil)
	authorize := func(want HarnessAttachLink) func(context.Context, HarnessAttachLink, Id) error {
		return func(ctx context.Context, link HarnessAttachLink, peer Id) error {
			if link != want || peer != header.SidecarId {
				return ErrHarnessRpcRefused
			}
			return ctx.Err()
		}
	}
	done := make(chan error, 1)
	go func() {
		done <- h.serveRemoteAttach(t.Context(), &HarnessRemoteSessionArgs{
			Link: receiver, Authorize: authorize(receiver),
		}, agent.run.Id(), editor)
	}()
	session, err := NewHarnessRemoteSession(t.Context(), &HarnessRemoteSessionArgs{Link: caller, Authorize: authorize(caller)})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	for _, id := range []string{"first", "second"} {
		response, err := session.Call(t.Context(), NewHarnessRpcCommand(id, HarnessRpcGetState))
		var row HarnessManageAgent
		if err != nil || !response.Success || json.Unmarshal(response.Data, &row) != nil || row.Id != agent.id || row.Run != agent.run.Id() {
			t.Fatalf("state = %+v, %v", response, err)
		}
	}
	replacement := testHarnessManageAgent(h, agent.id, agent.run.Id(), "other", "fixture/example")
	h.stateLock.Lock()
	h.agents[agent.id] = replacement
	h.stateLock.Unlock()
	if response, err := session.Call(t.Context(), NewHarnessRpcCommand("late", HarnessRpcGetState)); err == nil || response != nil {
		t.Fatalf("replacement spoke on the grant: %+v, %v", response, err)
	}
	if err := <-done; !errors.Is(err, ErrHarnessRpcRefused) || len(editor.grants) != 1 || editor.grants[0] != agent.id {
		t.Fatalf("receiving grants = %v, %v", editor.grants, err)
	}
}

// Neither an agent id nor a duplicate run id can select a session.
func TestHarnessRemoteSessionRefusesAmbiguousWorkspace(t *testing.T) {
	h := &Harness{agents: map[Id]*harnessAgent{}}
	for _, id := range []Id{{1}, {2}} {
		h.agents[id] = testHarnessManageAgent(h, id, Id{3}, "editor", "fixture/example")
	}
	for _, id := range []Id{{}, {1}, {2}, {3}, {4}} {
		if agent, err := h.remoteSessionAgent(id); agent != nil || !errors.Is(err, ErrHarnessRpcRefused) {
			t.Fatalf("session %v = %v, %v", id, agent, err)
		}
	}
}
