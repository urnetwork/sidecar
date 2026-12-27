//go:build sidecar_testhooks && !js && !ios_extension && !sidecar_http

// The Node page runs a real Harness through the Go fixture host. C4 and the
// page-to-desktop EVS journal are local stand-ins. The Harness, inference
// router, workspace, approval gate and approval signer exercise their normal
// entry points.
package computetest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

const (
	pageHarnessQuestion = "Find the fixture meeting brief and prepare an invitation."
	pageHarnessAnswer   = "The invitation for the fixture meeting was filed."
	pageHarnessEmail    = "sam@meeting.example"
	pageHarnessBrief    = "https://briefs.compute.example/meeting"
)

// C4's missing page carrier answers only the scripted search and fetch.
// It records requests before the methods return, in the Harness's order.
type pageCarrier struct {
	requests []string
}

// The fixture's two scripted requests. Tool data is untrusted in the Harness.
func (self *pageCarrier) call(method string, query string) (*sidecar.HarnessToolResult, error) {
	self.requests = append(self.requests, method+" "+query)
	switch {
	case method == "web_search" && query == "fixture meeting":
		return &sidecar.HarnessToolResult{Text: pageHarnessBrief, Trust: sidecar.HarnessToolUntrusted}, nil
	case method == "web_fetch" && query == pageHarnessBrief:
		return &sidecar.HarnessToolResult{Text: "Meeting at 10:00", Trust: sidecar.HarnessToolUntrusted}, nil
	default:
		return nil, errors.New("unexpected fixture carrier request")
	}
}

// A fixture tool's registration and handler, called by the real Harness.
type pageHarnessTool struct {
	name    string
	tier    string
	schema  string
	execute func(context.Context, []byte) (*sidecar.HarnessToolResult, error)
}

func (self *pageHarnessTool) Name() string        { return self.name }
func (self *pageHarnessTool) Description() string { return "Fixture operation " + self.name + "." }
func (self *pageHarnessTool) Mode() string        { return sidecar.HarnessToolSequential }
func (self *pageHarnessTool) Tier() string        { return self.tier }
func (self *pageHarnessTool) Schema() []byte      { return []byte(self.schema) }

// Executes with the workspace, provenance and run attached by the Harness.
func (self *pageHarnessTool) Execute(ctx context.Context, callId string, args []byte, update func(*sidecar.HarnessToolUpdate)) (*sidecar.HarnessToolResult, error) {
	return self.execute(ctx, args)
}

// The outward fixture tool hands the canonical effect to the real gate.
type pageInvitationTool struct {
	*pageHarnessTool
	approvals *sidecartest.ApprovalWorld
}

// Builds an approval from the fixture mail action, with one counted effect.
func (self *pageInvitationTool) Outward(ctx context.Context, call *sidecar.HarnessCall, args []byte) (*sidecar.HarnessAuthorizeRequest, error) {
	canonical, err := self.approvals.MailAction(pageHarnessEmail)
	if err != nil {
		return nil, err
	}
	return &sidecar.HarnessAuthorizeRequest{
		Kind: sidecar.SidecarActionMail, Action: canonical,
		PolicyRisk: sidecar.SidecarRiskNormal, AgentAskedRisk: sidecar.SidecarRiskNormal,
		Effect: self.approvals.Sink(sidecar.SidecarActionMail),
	}, nil
}

// The requesting Harness's approval status and canonical render.
type pageHarnessApprovals struct {
	*sidecar.ApprovalInbox
	log *sidecartest.ApprovalWorldLog
}

// Shows the real approval request with its canonical effect fields.
func (self *pageHarnessApprovals) Render(approvalId sidecar.Id) (*sidecar.ApprovalRender, error) {
	request := self.log.Request(approvalId)
	if request == nil {
		return nil, sidecar.ErrApprovalUnknown
	}
	return sidecar.RenderApprovalRequest(request), nil
}

// The page asks another device for nothing here, so there is nothing to take back.
func (self *pageHarnessApprovals) CancelAsked(ctx context.Context, asked *sidecar.ApprovalAsked, origin sidecar.SidecarActOrigin) (func(ctx context.Context) error, error) {
	return nil, sidecar.ErrSidecarApprovalNotEligible
}

// Supplies the page's approver with the fixture's approval log.
type pageDecisionLog struct {
	sidecar.ApproverLog
	requests *sidecartest.ApprovalWorldRequests
}

// Lists from the same request records the Harness gate filed.
func (self *pageDecisionLog) Pending(ctx context.Context) ([]*sidecar.RecordPendingApproval, error) {
	return self.requests.Pending(ctx)
}

// Files the decision signed by the page's device into the gate's inbox.
func (self *pageDecisionLog) FileDecision(ctx context.Context, logId sidecar.Id, signed []byte, runId *sidecar.Id) (*sidecar.RecordEntryRef, error) {
	return self.requests.FileDecision(ctx, logId, signed, runId)
}

// The fixture EVS boundary holds the page's journal as serialized Nodes.
// The desktop receives only copies deserialized from that boundary.
type pageHarnessJournal struct {
	*scriptedTestJournal
	store sidecar.SidecarStore
	nodes []*sidecar.HarnessJournalNode
}

// Journals with the production renderer and records the node for EVS commit.
func (self *pageHarnessJournal) Journal(ctx context.Context, node *sidecar.HarnessJournalNode) error {
	if err := self.scriptedTestJournal.Journal(ctx, node); err != nil {
		return err
	}
	self.nodes = append(self.nodes, node)
	return nil
}

// Publishes the completed turn to the fixture EVS store.
func (self *pageHarnessJournal) TurnEnd(ctx context.Context, runId sidecar.Id) error {
	writer, err := self.store.Create(runId.String())
	if err != nil {
		return err
	}
	defer writer.Close()
	if err := json.NewEncoder(writer).Encode(self.nodes); err != nil {
		return err
	}
	return writer.Commit()
}

// Seeds the desktop renderer with the parent nodes read from fixture EVS,
// under the new run id, before journaling the continuation's system node.
type pageContinuationJournal struct {
	*scriptedTestJournal
	parentNodes []*sidecar.HarnessJournalNode
}

// Restores parent context at the Harness continuation's first linked node.
func (self *pageContinuationJournal) Journal(ctx context.Context, node *sidecar.HarnessJournalNode) error {
	if node.ParentRunId != nil {
		parent := self.parentNodes[len(self.parentNodes)-1]
		parentId, _ := node.Entry.ParentId()
		if *node.ParentRunId != parent.RunId || parentId != parent.Entry.Id() {
			return errors.New("continuation did not link to the saved EVS run's last node")
		}
		for _, parent := range self.parentNodes {
			copied := *parent
			copied.RunId = node.RunId
			if err := self.scriptedTestJournal.Journal(ctx, &copied); err != nil {
				return err
			}
		}
		// The stand-in renders the imported nodes and the new system node as
		// one local path after it has checked the cross-run link.
		linked := *node
		linked.ParentRunId = nil
		return self.scriptedTestJournal.Journal(ctx, &linked)
	}
	return self.scriptedTestJournal.Journal(ctx, node)
}

// A local page prompt retries one failed engine turn, writes a file, searches
// and fetches via C4, and waits for the person before spending the approval.
// After a page reload, a desktop continues the recorded run from its journal.
func TestPageHarnessUsesCarrierApprovalAndContinuesOnDesktop(t *testing.T) {
	world := NewPageWorld(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	approvalWorld, err := sidecartest.NewApprovalWorld(net, "fixture-page-harness")
	if err != nil {
		t.Fatal(err)
	}
	pageDevice, err := net.AddSidecar("fixture page signer", nil)
	if err != nil {
		t.Fatal(err)
	}
	identity := pageDevice.Sidecar().Identity()
	approvalWorld.SetMemberDevices([]*sidecartest.ApprovalWorldDevice{{SidecarId: identity.SidecarId, MemberId: approvalWorld.Member, PublicKey: identity.IdentityPublicKey}}, nil)
	authority := sidecartest.NewFakeAuthority()
	authority.SetPin(approvalWorld.State().Pin())
	authority.AdmitSidecar(&sidecartest.FakeAuthorityAdmission{SidecarId: identity.SidecarId, MemberId: approvalWorld.Member, IdentityPublicKey: identity.IdentityPublicKey})
	authority.SetConsented(identity.SidecarId, approvalWorld.Member, true)
	t.Cleanup(pageDevice.Sidecar().InstallAuthority(authority))
	approver := sidecar.NewApprovalApprover(pageDevice.Sidecar(), &pageDecisionLog{requests: approvalWorld.Requests()})
	// The invite first returns its K-29 ticket. Its result wakes the agent in a new turn (§34.6).
	parked := NewScriptedStall(0)
	resumed := NewScriptedStall(0)
	defer parked.Release()
	defer resumed.Release()
	model, err := NewScriptedModel(&ScriptedModelArgs{Clock: net.Clock(), Turns: []*ScriptedTurn{
		{Match: &ScriptedMatch{UserText: pageHarnessQuestion}, Fail: &sidecar.InferError{Code: sidecar.InferErrorEngineFailed, Message: "fixture device lost"}},
		{Match: &ScriptedMatch{UserText: pageHarnessQuestion}, ToolCalls: []*ScriptedToolCall{{Id: "write", Name: "write", Arguments: `{"text":"fixture invitation draft"}`}}},
		{Match: &ScriptedMatch{ToolCallId: "write", ToolResultText: "fixture invitation draft"}, ToolCalls: []*ScriptedToolCall{{Id: "search", Name: "web_search", Arguments: `{"query":"fixture meeting"}`}}},
		{Match: &ScriptedMatch{ToolCallId: "search", ToolResultText: pageHarnessBrief}, ToolCalls: []*ScriptedToolCall{{Id: "fetch", Name: "web_fetch", Arguments: `{"query":"` + pageHarnessBrief + `"}`}}},
		{Match: &ScriptedMatch{ToolCallId: "fetch", ToolResultText: "Meeting at 10:00"}, ToolCalls: []*ScriptedToolCall{{Id: "invite", Name: "invite", Arguments: `{}`}}},
		{Match: &ScriptedMatch{ToolCallId: "invite", ToolResultText: `"parked"`}, Text: []string{"Waiting for your approval."}, Stall: parked},
		{Match: &ScriptedMatch{UserText: "it was approved and ran: fixture invitation sent"}, Text: []string{pageHarnessAnswer}, Stall: resumed},
	}})
	if err != nil {
		t.Fatal(err)
	}
	router, err := model.Router(nil)
	if err != nil {
		t.Fatal(err)
	}
	carrier := &pageCarrier{}
	tools := map[string]*sidecar.HarnessToolSpec{}
	register := func(tool sidecar.HarnessTool) {
		tools[tool.Name()] = &sidecar.HarnessToolSpec{
			Name: tool.Name(), Profiles: []sidecar.HarnessProfile{sidecar.HarnessProfileLocal},
			New: func(*sidecar.Harness) (sidecar.HarnessTool, error) { return tool, nil },
		}
	}
	register(&pageHarnessTool{name: "write", tier: sidecar.HarnessToolTierWrite, schema: `{"type":"object","properties":{"text":{"type":"string"}}}`, execute: func(ctx context.Context, args []byte) (*sidecar.HarnessToolResult, error) {
		var input struct{ Text string }
		if err := json.Unmarshal(args, &input); err != nil {
			return nil, err
		}
		call, ok := sidecar.HarnessCallFromContext(ctx)
		if !ok || call.Workspace() == nil {
			return nil, errors.New("fixture write has no workspace")
		}
		if _, err := call.Workspace().WriteFile("invitation.txt", []byte(input.Text)); err != nil {
			return nil, err
		}
		read, _, err := call.Workspace().ReadFile("invitation.txt", 256)
		if err != nil {
			return nil, err
		}
		return &sidecar.HarnessToolResult{Text: string(read), Trust: sidecar.HarnessToolTrusted}, nil
	}})
	for _, method := range []string{"web_search", "web_fetch"} {
		register(&pageHarnessTool{name: method, tier: sidecar.HarnessToolTierRead, schema: `{"type":"object","properties":{"query":{"type":"string"}}}`, execute: func(ctx context.Context, args []byte) (*sidecar.HarnessToolResult, error) {
			var input struct{ Query string }
			if err := json.Unmarshal(args, &input); err != nil {
				return nil, err
			}
			return carrier.call(method, input.Query)
		}})
	}
	register(&pageInvitationTool{
		approvals: approvalWorld,
		pageHarnessTool: &pageHarnessTool{name: "invite", tier: sidecar.HarnessToolTierOutward, schema: `{"type":"object"}`, execute: func(ctx context.Context, args []byte) (*sidecar.HarnessToolResult, error) {
			call, ok := sidecar.HarnessCallFromContext(ctx)
			if !ok || call.Outcome() == nil || call.Outcome().State != sidecar.ApprovalOutcomeDone {
				return nil, errors.New("fixture invitation has no approved effect")
			}
			return &sidecar.HarnessToolResult{Text: "fixture invitation sent", Trust: sidecar.HarnessToolTrusted}, nil
		}},
	})
	fixtureEvs := sidecartest.NewFakeStore().Root()
	journal := &pageHarnessJournal{scriptedTestJournal: newScriptedTestJournal(), store: fixtureEvs}
	settings := sidecar.DefaultHarnessSettings()
	settings.RetryCount, settings.RetryBase = 1, 0
	approvalPending := make(chan string, 1)
	retryCount := 0
	skill := &scriptedTestSkill{text: "Complete the fixture meeting task."}
	harness, err := sidecar.NewHarness(&sidecar.HarnessArgs{
		Settings: settings, Clock: net.Clock(), Router: router, Journal: journal, Skill: skill, Runs: approvalWorld.Runs(),
		Gate: approvalWorld.Gate(), Approvals: &pageHarnessApprovals{ApprovalInbox: approvalWorld.Gate().Inbox(), log: approvalWorld.Log()},
		Tools: tools, TurnHooks: map[string]sidecar.HarnessTurnHook{}, WorkspaceParent: t.TempDir(),
		Observer: func(agentId sidecar.Id, event *sidecar.HarnessEvent) {
			switch event.Type {
			case sidecar.HarnessEventApprovalPending:
				var approvalId string
				if event.Decode("approvalId", &approvalId) {
					select {
					case approvalPending <- approvalId:
					default:
					}
				}
			case sidecar.HarnessEventAutoRetryStart:
				retryCount++
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(harness.Close)
	agent, err := harness.NewAgent(ctx, &sidecar.HarnessAgentSpec{Name: "fixture-page", Model: ScriptedModelDefaultName})
	if err != nil {
		t.Fatal(err)
	}
	// the page approves the request that it drew
	var shownRequestSha256 string
	world.host = func(_ context.Context, method string, request json.RawMessage) (any, error) {
		var requested string
		if err := json.Unmarshal(request, &requested); err != nil {
			return nil, err
		}
		switch method {
		case "prompt":
			if err := agent.Prompt(ctx, requested, nil); err != nil {
				return nil, err
			}
			select {
			case approvalId := <-approvalPending:
				items, err := approver.Pending(ctx)
				if err != nil || len(items) != 1 || items[0].ApprovalId.String() != approvalId || items[0].Render == nil || !strings.Contains(items[0].Render.Text(), pageHarnessEmail) {
					return nil, fmt.Errorf("page did not render the invitation: %v (%d items)", err, len(items))
				}
				shownRequestSha256 = items[0].RequestSha256
				return approvalId, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		case "approve":
			approvalId, err := sidecar.ParseId(requested)
			if err != nil {
				return nil, err
			}
			if err := approver.Decide(ctx, approvalId, &sidecar.SidecarRequestDecision{Decision: sidecar.SidecarDecisionApprove, RequestSha256: shownRequestSha256}, sidecar.SidecarActConfirmed, nil); err != nil {
				return nil, err
			}
			// The previous turn is idle until the approved result reaches the model.
			select {
			case <-resumed.Reached():
				resumed.Release()
			case <-ctx.Done():
				return nil, fmt.Errorf("waiting for the approved invitation result: %w", ctx.Err())
			}
			return agent.Run().Id().String(), agent.WaitForIdle(ctx)
		default:
			return nil, fmt.Errorf("unknown page harness command %s", method)
		}
	}
	var approvalIdText string
	if err := world.call("prompt", pageHarnessQuestion, &approvalIdText, nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-parked.Reached():
	case <-ctx.Done():
		t.Fatal("the model did not see the parked invitation")
	}
	if effects := approvalWorld.Sink(sidecar.SidecarActionMail).EffectCount(); effects != 0 {
		t.Fatalf("outward effect ran before the person's decision: %d", effects)
	}
	if !agent.Running() || !agent.Run().Tainted() {
		t.Fatal("the run must wait for the person with its carrier content tainted")
	}
	parked.Release()
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	calls := harness.ParkedCalls(agent.Run().Id())
	if len(calls) != 1 || calls[0].CallId != "invite" || calls[0].Row != "K-29" || calls[0].ApprovalId.String() != approvalIdText || model.Remaining() != 1 {
		t.Fatal("expected only the invitation to await the page's approval")
	}
	var runIdText string
	if err := world.call("approve", approvalIdText, &runIdText, nil); err != nil {
		t.Fatal(err)
	}
	approvalId, err := sidecar.ParseId(approvalIdText)
	if err != nil {
		t.Fatal(err)
	}
	decisions, err := approvalWorld.Decisions(approvalId)
	if err != nil || len(decisions) != 1 || !bytes.Equal(decisions[0].Signed.GetSignerId(), identity.SidecarId.Bytes()) || decisions[0].Decision.GetChannel() != uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE) {
		t.Fatalf("fixture approval came from a different signer or channel: %v (%d decisions)", err, len(decisions))
	}
	if err := approvalWorld.CheckEffects(true); err != nil {
		t.Fatal(err)
	}
	if effects := approvalWorld.Sink(sidecar.SidecarActionMail).EffectCount(); effects != 1 || retryCount != 1 || model.Remaining() != 0 {
		t.Fatalf("effects %d, engine retries %d, unused model turns %d", effects, retryCount, model.Remaining())
	}
	if !slices.Equal(carrier.requests, []string{"web_search fixture meeting", "web_fetch " + pageHarnessBrief}) {
		t.Fatalf("carrier requests: %v", carrier.requests)
	}
	runId := agent.Run().Id()
	if runIdText != runId.String() {
		t.Fatalf("page returned run %s, want %s", runIdText, runId)
	}
	taint := agent.Run().TaintReasons()
	agent.Close()
	world.Reload()
	stored, err := fixtureEvs.Open(runIdText)
	if err != nil {
		t.Fatal(err)
	}
	var parentNodes []*sidecar.HarnessJournalNode
	readErr := json.NewDecoder(stored).Decode(&parentNodes)
	stored.Close()
	if readErr != nil || len(parentNodes) == 0 {
		t.Fatalf("desktop read no run nodes from EVS: %v", readErr)
	}
	entries := make([]*sidecar.HarnessPiEntry, 0, len(parentNodes))
	for _, node := range parentNodes {
		if node.RunId != runId {
			t.Fatalf("journal node belongs to another run: %s", node.RunId)
		}
		entries = append(entries, node.Entry)
	}
	const prompt = "What did we do on the page?"
	desktopModel, err := NewScriptedModel(&ScriptedModelArgs{Clock: net.Clock(), Turns: []*ScriptedTurn{{Match: &ScriptedMatch{UserText: prompt}, Text: []string{"We filed the fixture invitation."}}}})
	if err != nil {
		t.Fatal(err)
	}
	desktopRouter, err := desktopModel.Router(nil)
	if err != nil {
		t.Fatal(err)
	}
	desktopRuns, err := sidecar.NewRunStore(sidecartest.NewFakeStore().Root(), sidecar.DefaultSidecarSettings().Mcp, net.Clock())
	if err != nil {
		t.Fatal(err)
	}
	desktop, err := sidecar.NewHarness(&sidecar.HarnessArgs{
		Clock: net.Clock(), Router: desktopRouter, Journal: &pageContinuationJournal{scriptedTestJournal: newScriptedTestJournal(), parentNodes: parentNodes},
		Skill: skill, Runs: desktopRuns, Tools: map[string]*sidecar.HarnessToolSpec{},
		TurnHooks: map[string]sidecar.HarnessTurnHook{}, WorkspaceParent: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(desktop.Close)
	continued, err := desktop.Continue(ctx, &sidecar.HarnessAgentSpec{Name: "fixture-desktop", Model: ScriptedModelDefaultName}, &sidecar.HarnessContinuation{
		ParentRunId: runId, ParentNodeId: entries[len(entries)-1].Id(), Nodes: entries, TaintReasons: taint, PreviousModel: ScriptedModelDefaultName,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := continued.Prompt(ctx, prompt, nil); err != nil {
		t.Fatal(err)
	}
	if err := continued.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	if !continued.Run().Tainted() || desktopModel.Remaining() != 0 || !desktopModel.Saw([]byte(pageHarnessAnswer)) {
		t.Fatal("desktop continuation lost the recorded context or taint")
	}
}
