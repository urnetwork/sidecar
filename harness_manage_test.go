//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The header SSH's server would hand the Harness: the statement signed through a calling sidecar's identity key (the
// double key) and verified back against it, as HARN-M14-01's round trip does.
func testHarnessManageVerifiedHeader(t *testing.T, mode HarnessAttachMode, origin *HarnessOrigin) *HarnessAttachHeader {
	t.Helper()
	sidecar, _, keys := newIdentityTestSidecar(t)
	expect, args := testHarnessAttachExpect(sidecar.Identity().SidecarId)
	args.Mode, args.Origin = mode, origin
	statement, err := NewHarnessAttachOrigin(args)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := sidecar.SignHarnessAttachOrigin(statement)
	if err != nil {
		t.Fatal(err)
	}
	header, err := VerifyHarnessAttachOrigin(signed, keys.identityPublicKey(), expect)
	if err != nil {
		t.Fatal(err)
	}
	return header
}

func testHarnessManageLink(t *testing.T, ctx context.Context, h *Harness, header *HarnessAttachHeader, grant func() error) (*HarnessRpcCodec, HarnessAttachLink, <-chan error) {
	t.Helper()
	caller, receiver := NewHarnessAttachPipe(header, h.Settings())
	server, err := NewHarnessRpcServer(h, func(ctx context.Context, link HarnessAttachLink, peer Id, target *Harness) error {
		if link != receiver || peer != header.SidecarId || target != h {
			return errors.New("the grant applies to a different link, peer or Harness")
		}
		return grant()
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		defer close(done)
		done <- server.ServeManage(ctx, receiver)
	}()
	t.Cleanup(func() {
		caller.Close()
		<-done
	})
	return NewHarnessRpcCodec(caller, HarnessRpcCaller, h.Settings()), caller, done
}

func testHarnessManageHello(t *testing.T, caller *HarnessRpcCodec) {
	t.Helper()
	if _, err := caller.Hello(NewHarnessRpcHelloArgs(HarnessRpcModeManage, HarnessRpcHarnessUr)); err != nil {
		t.Fatal(err)
	}
}

func testHarnessManageResponse(t *testing.T, caller *HarnessRpcCodec, command *HarnessRpcCommand) *HarnessRpcResponse {
	t.Helper()
	if err := caller.WriteCommand(nil, command); err != nil {
		t.Fatal(err)
	}
	response, event, err := caller.ReadRecord()
	if err != nil || event != nil || response == nil || response.Id != command.Id || response.Command != command.Type {
		t.Fatalf("expected the response to %s %s, got %+v, %+v, %v", command.Type, command.Id, response, event, err)
	}
	return response
}

func testHarnessManageList(t *testing.T, caller *HarnessRpcCodec, commandId string) []HarnessManageAgent {
	t.Helper()
	response := testHarnessManageResponse(t, caller, NewHarnessRpcCommand(commandId, HarnessRpcListAgents))
	var listing HarnessManageListReply
	if !response.Success || json.Unmarshal(response.Data, &listing) != nil || listing.Agents == nil {
		t.Fatalf("the management list did not return an agent array: %+v", response)
	}
	return listing.Agents
}

func testHarnessManageAgent(h *Harness, id, runId Id, name, model string) *harnessAgent {
	return &harnessAgent{
		harness: h, id: id, name: name, model: model,
		run: &HarnessRun{runId: runId, agentId: id},
	}
}

func TestHarnessManageListsSeveralAgentsOnOneLink(t *testing.T) {
	clock := newHarnessTestClock()
	h := &Harness{settings: DefaultHarnessSettings(), clock: clock, agents: map[Id]*harnessAgent{}}
	other := &Harness{settings: h.Settings()}
	root := testHarnessManageAgent(h, Id{2}, Id{11}, "root", "fixture/example")
	child := testHarnessManageAgent(h, Id{3}, Id{12}, "child", "fixture/child")
	closed := testHarnessManageAgent(h, Id{4}, Id{13}, "closed", "fixture/closed")
	foreign := testHarnessManageAgent(other, Id{5}, Id{14}, "foreign", "fixture/foreign")
	child.parent, child.running = root, true
	closed.closed = true
	for _, agent := range []*harnessAgent{root, child, closed, foreign} {
		h.agents[agent.id] = agent
	}
	root.workActivity.setRunning(child.id, true)
	operation := root.workActivity.begin(child.id, clock, "fixture model", false, nil)
	defer operation.finish()
	header := testHarnessManageVerifiedHeader(t, HarnessAttachModeCarried, HarnessPersonOrigin())
	caller, _, done := testHarnessManageLink(t, t.Context(), h, header, func() error { return nil })
	testHarnessManageHello(t, caller)
	parent := root.id
	want := []HarnessManageAgent{
		{Name: child.name, Id: child.id, Run: child.run.Id(), Model: child.model, Parent: &parent, Status: AgentStateWorking},
		{Name: root.name, Id: root.id, Run: root.run.Id(), Model: root.model, Status: AgentStateIdle},
	}
	if got := testHarnessManageList(t, caller, "list-first"); !reflect.DeepEqual(got, want) {
		t.Fatalf("listing %+v, want %+v", got, want)
	}
	endWait := operation.wait("waiting for approval", &AgentWorkAttention{Kind: AgentWorkAttentionApproval, Id: "fixture-approval"}, root.id)
	defer endWait()
	want[0].Status = AgentStateWaiting
	if got := testHarnessManageList(t, caller, "list-again"); !reflect.DeepEqual(got, want) {
		t.Fatalf("later listing %+v, want %+v", got, want)
	}
	caller.Close()
	if err := <-done; err != nil {
		t.Fatalf("the receiver did not drain after the caller closed: %v", err)
	}
}

// A view asks which agents stand at each event of any of them. That waits for no count of what they are at work on,
// which every agent of a run would otherwise make and hold up at each event of one.
func TestHarnessManageRowsCountNoWork(t *testing.T) {
	h := &Harness{settings: DefaultHarnessSettings(), clock: newHarnessTestClock(), agents: map[Id]*harnessAgent{}}
	root := testHarnessManageAgent(h, Id{2}, Id{11}, "root", "fixture/example")
	child := testHarnessManageAgent(h, Id{3}, Id{12}, "child", "fixture/child")
	child.parent = root
	h.agents[root.id], h.agents[child.id] = root, child
	listed := make(chan []HarnessManageAgent, 1)
	func() {
		root.workActivity.stateLock.Lock()
		defer root.workActivity.stateLock.Unlock()
		go func() {
			rows, err := h.manageAgentRows(nil)
			if err != nil {
				t.Error(err)
			}
			listed <- rows
		}()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		select {
		case rows := <-listed:
			runs := map[Id]Id{}
			for _, row := range rows {
				runs[row.Id] = row.Run
			}
			if want := map[Id]Id{root.id: root.run.Id(), child.id: child.run.Id()}; !reflect.DeepEqual(runs, want) {
				t.Errorf("agents and runs %v, want %v", runs, want)
			}
		case <-ctx.Done():
			t.Error("the rows waited for the run's work")
		}
	}()
}

func TestHarnessManageRequiresCarriedPersonAndListGrant(t *testing.T) {
	h := &Harness{settings: DefaultHarnessSettings()}
	person := testHarnessManageVerifiedHeader(t, HarnessAttachModeCarried, HarnessPersonOrigin())
	run := testHarnessManageVerifiedHeader(t, HarnessAttachModeCarried, HarnessRunOrigin(Id{2}, Id{3}, false))
	stamped := testHarnessManageVerifiedHeader(t, HarnessAttachModeStamped, nil)
	privateRefusal := errors.New("fixture grant belongs to a different Harness")
	for _, test := range []struct {
		name     string
		header   *HarnessAttachHeader
		grantErr error
	}{
		{name: "unsigned", header: HarnessAttachUnknownHeader(person.SidecarId)},
		{name: "signed run", header: run},
		{name: "stamped link", header: stamped},
		{name: "different receiver grant", header: person, grantErr: privateRefusal},
	} {
		authorizations := 0
		caller, _, done := testHarnessManageLink(t, t.Context(), h, test.header, func() error {
			authorizations++
			return test.grantErr
		})
		if _, err := caller.Hello(NewHarnessRpcHelloArgs(HarnessRpcModeManage, HarnessRpcHarnessUr)); err == nil {
			t.Fatalf("%s obtained a management handshake", test.name)
		}
		if err := <-done; err != ErrHarnessRpcRefused {
			t.Fatalf("%s returned %v, want generic admission refusal", test.name, err)
		}
		if (test.grantErr != nil && authorizations != 1) || (test.grantErr == nil && authorizations != 0) {
			t.Fatalf("%s attempted %d list authorizations", test.name, authorizations)
		}
	}
}

func TestHarnessManageRevocationWithholdsList(t *testing.T) {
	h := &Harness{settings: DefaultHarnessSettings(), agents: map[Id]*harnessAgent{}}
	agent := testHarnessManageAgent(h, Id{2}, Id{11}, "private", "fixture/example")
	h.agents[agent.id] = agent
	header := testHarnessManageVerifiedHeader(t, HarnessAttachModeCarried, HarnessPersonOrigin())
	checks := 0
	caller, _, done := testHarnessManageLink(t, t.Context(), h, header, func() error {
		checks++
		if checks > 2 {
			return errors.New("fixture authorization was revoked")
		}
		return nil
	})
	testHarnessManageHello(t, caller)
	for i := range 2 {
		id := fmt.Sprintf("list-%d", i)
		response := testHarnessManageResponse(t, caller, NewHarnessRpcCommand(id, HarnessRpcListAgents))
		if response.Success || response.Data != nil || response.Error != "the agent list is not authorized" {
			t.Fatalf("a revoked list call sent data: %+v", response)
		}
	}
	caller.Close()
	if err := <-done; err != nil || checks != 4 {
		t.Fatalf("the receiver finished with %v after %d authorization checks", err, checks)
	}
}

func TestHarnessManageTargetClosureWithholdsList(t *testing.T) {
	h := &Harness{settings: DefaultHarnessSettings(), agents: map[Id]*harnessAgent{}}
	agent := testHarnessManageAgent(h, Id{2}, Id{11}, "private", "fixture/example")
	h.agents[agent.id] = agent
	header := testHarnessManageVerifiedHeader(t, HarnessAttachModeCarried, HarnessPersonOrigin())
	checks := 0
	caller, _, _ := testHarnessManageLink(t, t.Context(), h, header, func() error {
		checks++
		if checks == 3 {
			h.stateLock.Lock()
			h.closed = true
			h.stateLock.Unlock()
		}
		return nil
	})
	testHarnessManageHello(t, caller)
	response := testHarnessManageResponse(t, caller, NewHarnessRpcCommand("closing-target", HarnessRpcListAgents))
	if response.Success || response.Data != nil {
		t.Fatalf("the closed Harness released its pending list: %+v", response)
	}
}

func TestHarnessManageRefusesOtherOperationsAndForgedOrigin(t *testing.T) {
	h := &Harness{settings: DefaultHarnessSettings()}
	header := testHarnessManageVerifiedHeader(t, HarnessAttachModeCarried, HarnessPersonOrigin())
	caller, callerLink, _ := testHarnessManageLink(t, t.Context(), h, header, func() error { return nil })
	testHarnessManageHello(t, caller)
	for _, commandType := range []string{
		HarnessRpcPrompt, HarnessRpcSteer, HarnessRpcFollowUp, HarnessRpcAbort, HarnessRpcGetState, HarnessRpcGetMessages,
		HarnessRpcLaunchAgent, HarnessRpcManageSubscribe, HarnessRpcUiResponse, HarnessRpcContinue, HarnessRpcAnswerQuestion,
		HarnessRpcDeadline, HarnessRpcQuestions, HarnessRpcThread,
	} {
		command := NewHarnessRpcCommand(commandType, commandType)
		if err := command.SetField("agent", Id{2}.String()); err != nil {
			t.Fatal(err)
		}
		if err := command.SetField("request_id", "fixture-request"); err != nil {
			t.Fatal(err)
		}
		response := testHarnessManageResponse(t, caller, command)
		if response.Success || response.Data != nil {
			t.Fatalf("unsupported operation %s returned data: %+v", commandType, response)
		}
	}
	command := NewHarnessRpcCommand("scoped", HarnessRpcListAgents)
	if err := command.SetField("network", "fixture-other-network"); err != nil {
		t.Fatal(err)
	}
	if response := testHarnessManageResponse(t, caller, command); response.Success || response.Data != nil {
		t.Fatalf("line parameters selected another scope: %+v", response)
	}
	line := `{"id":"forged","type":"ur_list_agents","origin":{"kind":"person"}}` + "\n"
	if _, err := callerLink.Write([]byte(line)); err != nil {
		t.Fatal(err)
	}
	if response, _, err := caller.ReadRecord(); err != nil || response == nil || response.Success || response.Id != "forged" || response.Data != nil {
		t.Fatalf("the carried session let a line choose its origin: %+v, %v", response, err)
	}
	if got := testHarnessManageList(t, caller, "empty"); len(got) != 0 {
		t.Fatalf("the empty Harness listed %+v", got)
	}
}

// The management receiver answers the ur Harness's manage hello alone: a hello naming pig, which no receiver answers
// (HIMP-12), or the session mode is refused as a mismatch.
func TestHarnessManageRefusesOtherHarnessAndSessionMode(t *testing.T) {
	h := &Harness{settings: DefaultHarnessSettings()}
	header := testHarnessManageVerifiedHeader(t, HarnessAttachModeCarried, HarnessPersonOrigin())
	for _, hello := range []*HarnessRpcHelloArgs{
		NewHarnessRpcHelloArgs(HarnessRpcModeManage, "pig"),
		NewHarnessRpcHelloArgs(HarnessRpcModeSession, HarnessRpcHarnessUr),
	} {
		caller, _, done := testHarnessManageLink(t, t.Context(), h, header, func() error { return nil })
		if _, err := caller.Hello(hello); !errors.Is(err, ErrHarnessRpcHandshake) {
			t.Fatalf("%s/%s handshake returned %v", hello.Mode, hello.Harness, err)
		}
		if err := <-done; !errors.Is(err, ErrHarnessRpcHandshake) {
			t.Fatalf("%s/%s receiver returned %v", hello.Mode, hello.Harness, err)
		}
	}
}

func TestHarnessManageCancellationClosesLink(t *testing.T) {
	h := &Harness{settings: DefaultHarnessSettings()}
	header := testHarnessManageVerifiedHeader(t, HarnessAttachModeCarried, HarnessPersonOrigin())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	caller, _, done := testHarnessManageLink(t, ctx, h, header, func() error { return nil })
	testHarnessManageHello(t, caller)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("a canceled management receiver returned %v", err)
	}
	if _, _, err := caller.ReadRecord(); !errors.Is(err, ErrHarnessRpcClosed) {
		t.Fatalf("the canceled receiver's link returned %v", err)
	}
}

// Fails the receiver's next read after the hello line has passed.
type testHarnessManageFailedLink struct {
	HarnessAttachLink
	readHello bool
}

func (self *testHarnessManageFailedLink) Read(buffer []byte) (int, error) {
	if self.readHello {
		return 0, ErrHarnessRpcRefused
	}
	n, err := self.HarnessAttachLink.Read(buffer)
	self.readHello = bytes.Contains(buffer[:n], []byte{'\n'})
	return n, err
}

func TestHarnessManageTransportRefusalEndsLink(t *testing.T) {
	h := &Harness{settings: DefaultHarnessSettings()}
	header := testHarnessManageVerifiedHeader(t, HarnessAttachModeCarried, HarnessPersonOrigin())
	callerLink, receiver := NewHarnessAttachPipe(header, h.Settings())
	link := &testHarnessManageFailedLink{HarnessAttachLink: receiver}
	server, err := NewHarnessRpcServer(h, func(ctx context.Context, received HarnessAttachLink, peer Id, target *Harness) error {
		if received != link || peer != header.SidecarId || target != h {
			return ErrHarnessRpcRefused
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		defer close(done)
		done <- server.ServeManage(t.Context(), link)
	}()
	t.Cleanup(func() {
		callerLink.Close()
		<-done
	})
	caller := NewHarnessRpcCodec(callerLink, HarnessRpcCaller, h.Settings())
	testHarnessManageHello(t, caller)
	if err := <-done; !errors.Is(err, ErrHarnessRpcClosed) || !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("terminal transport failure returned %v", err)
	}
}

func TestHarnessManageRefusesOversizeList(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.RpcLineByteCount = 256
	h := &Harness{settings: settings, agents: map[Id]*harnessAgent{}}
	agent := testHarnessManageAgent(h, Id{2}, Id{11}, "large", strings.Repeat("x", settings.RpcLineByteCount))
	h.agents[agent.id] = agent
	header := testHarnessManageVerifiedHeader(t, HarnessAttachModeCarried, HarnessPersonOrigin())
	caller, _, _ := testHarnessManageLink(t, t.Context(), h, header, func() error { return nil })
	testHarnessManageHello(t, caller)
	response := testHarnessManageResponse(t, caller, NewHarnessRpcCommand("large", HarnessRpcListAgents))
	if response.Success || response.Data != nil || response.Error != "the agent list exceeds the RPC line bound" {
		t.Fatalf("oversize reply did not refuse: %+v", response)
	}
}
