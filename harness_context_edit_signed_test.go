//go:build !ios_extension && !sidecar_http && !js && !wasip1 && !ios && !android && !sdk_mobile_bind

// Exercise the native observer using the synthetic signed policy and record
// fixtures. The only editor is a test refusal. No eligibility is issued.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Both runs sign a tool_call with identical contents and return the same tool
// message. Only one required approval. A successful association with a signed
// result does not establish whether this particular slot was approval-free.
func TestHarnessContextEditSignedReceiptsDoNotProveEligibility(t *testing.T) {
	read, plain := harnessEditSignedRun(t, false)
	approved, gated := harnessEditSignedRun(t, true)
	if !proto.Equal(read, approved) || !bytes.Equal(plain, gated) {
		t.Fatal("the two controls no longer present identical tool bodies and result messages")
	}
}

// Use the native router, journal, writer and observer on the ordinary Prompt
// path. Leave the legacy catalog callback absent. The model_call entries must
// therefore come from actual turn receipts. The provider and signing identity are synthetic.
func harnessEditSignedRun(t *testing.T, approval bool) (*protocol.ToolCallBody, []byte) {
	t.Helper()
	ctx := t.Context()
	infer, _, _ := testInferHarnessStrengthCheck(t)
	// Both signed controls require the typed lookup to return its own result.
	// A parked lookup would return a notice and send the result separately.
	measured := testHarnessSettingsPolicy(t, `"measured_on":"2026-12-14","typed_tools":true,"park_calls":false`)
	infer.policy.setPolicy(measured, nil)
	host := &Sidecar{log: NewNoopLogger()}
	registration := newSidecarComputeRegistration(computeInferComponentName, func(*Sidecar) (*sidecarInfer, error) {
		return &sidecarInfer{router: infer.router}, nil
	}, nil)
	host.compute.Store(newSidecarComputeComponents(host, []*sidecarComputeRegistration{registration}))
	defer host.closeComputeComponents()
	instance, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	store := instance.Store(&testNetworkId)
	records, err := store.Directory(recordComponentName, recordComponentName)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := store.Directory(sessionComponentName, sessionComponentName)
	if err != nil {
		t.Fatal(err)
	}
	ingest := DefaultSidecarSettings().Ingest
	spool, err := NewSpool(store, ingest)
	if err != nil {
		t.Fatal(err)
	}
	clock := newHarnessTestClock()
	world := newTestRecordBodyWorld()
	record := world.recordWith(t, records, func(args *SidecarRecordArgs) {
		args.Clock, args.Runs, args.Spool = clock, sessionGatewayRunStore{runs: runs}, spool
	})
	native, err := NewSessionJournal(&SessionJournalArgs{
		Record: record, Store: sessions, Redactor: spool.Redactor(), Clock: clock, Ingest: ingest,
	})
	if err != nil {
		t.Fatal(err)
	}
	journal := newHarnessSessionJournal(func() (harnessSessionStore, error) { return native, nil })
	recorder := newHarnessRecorder(&harnessRecorderArgs{
		Writer: func() (RecordWriter, error) { return record.Writer(), nil }, Runs: runs, Clock: clock,
	}, journal)

	decisions := newHarnessTestApprovals()
	gate := &harnessTestGate{approvals: decisions, runs: runs, approvalId: NewId()}
	effect := &harnessTestEffect{}
	action := (&harnessApprovalWorld{effect: effect}).request(t)
	var lookups, edits atomic.Int32
	tool := &harnessTestOutwardTool{harnessTestTool: &harnessTestTool{name: "fixture_lookup", tier: HarnessToolTierRead}}
	if approval {
		tool.tier = HarnessToolTierOutward
	}
	tool.outward = func(*HarnessCall, []byte) (*HarnessAuthorizeRequest, error) { return action, nil }
	tool.execute = func(ctx context.Context, id string, _ []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		call, ok := HarnessCallFromContext(ctx)
		if !ok || id != "lookup" || (call.Outcome() != nil) != approval || (approval && call.Outcome().State != ApprovalOutcomeDone) {
			return nil, fmt.Errorf("unexpected lookup authorization")
		}
		lookups.Add(1)
		return &HarnessToolResult{Text: "first\nmiddle\nlast", Trust: HarnessToolTrusted}, nil
	}
	args := `{"ids":["outcome"],"op":"drop"}`
	editor := &harnessTestTool{name: harnessToolContextEdit, tier: HarnessToolTierWrite}
	editor.execute = func(ctx context.Context, id string, raw []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		call, ok := HarnessCallFromContext(ctx)
		if !ok || call.ToolName() != harnessToolContextEdit || call.ToolCallId() != id || id != "edit" || string(raw) != args || lookups.Load() != 1 {
			return nil, fmt.Errorf("unexpected edit dispatch")
		}
		edits.Add(1)
		return nil, errHarnessContextEditRefused
	}
	settings := DefaultHarnessSettings()
	settings.SmallToolNames = []string{tool.Name()}
	names := []string{tool.Name(), editor.Name()}
	harness, err := NewHarness(&HarnessArgs{
		Settings: settings, Router: &harnessSidecarRouter{sidecar: host}, Journal: journal, Observer: journal.observe,
		Runs: runs, Clock: clock, Skill: &harnessTestSkill{text: harnessStrengthTestSkillText}, WorkspaceParent: t.TempDir(),
		Gate: gate, Approvals: decisions, TurnHooks: map[string]HarnessTurnHook{},
		Tools: map[string]*HarnessToolSpec{
			tool.Name(): harnessTestSpec(tool, true, HarnessProfileLocal), editor.Name(): harnessTestSpec(editor, true, HarnessProfileLocal),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer harness.Close()
	recorder.bind(harness)
	budget := &HarnessBudget{Id: NewId()}
	agent, err := harness.NewAgent(ctx, &HarnessAgentSpec{Model: harnessStrengthTestWeakModel, Budget: budget, Tools: slices.Clone(names)})
	if err != nil {
		t.Fatal(err)
	}
	infer.direct.script = func(_ context.Context, _ *InferCall, emit InferEmit) error {
		var reply *harnessScriptedCall
		switch len(infer.direct.called()) {
		case 1:
			reply = harnessToolsCall([3]string{"lookup", tool.Name(), "{}"})
		case 2:
			reply = harnessToolsCall([3]string{"edit", editor.Name(), args})
		default:
			reply = harnessTextCall("done")
		}
		for _, event := range reply.events[:len(reply.events)-1] {
			emit(event)
		}
		return nil
	}
	events := harnessCollect(t, agent)
	if err := agent.Prompt(ctx, "Keep the original result.", nil); err != nil {
		t.Fatal(err)
	}
	var seen []*HarnessEvent
	want := 0
	if approval {
		want = 1
		seen = events.until(t, HarnessEventApprovalPending)
		if infer.dispatched() != 1 || effect.count() != 0 || lookups.Load() != 0 {
			t.Fatal("the pending decision did not precede the lookup")
		}
		decisions.decide(gate.approvalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	}
	seen = append(seen, events.until(t, HarnessEventAgentSettled)...)
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	pending, resolved := 0, 0
	for _, event := range seen {
		if event.Type == HarnessEventCallParked {
			t.Fatal("the lookup parked despite the model's signed setting")
		}
		if event.Type != HarnessEventApprovalPending && event.Type != HarnessEventApprovalResolved {
			continue
		}
		var id string
		if !event.Decode("approvalId", &id) || id != gate.approvalId.String() {
			t.Fatal("wrong decision identity")
		}
		if event.Type == HarnessEventApprovalPending {
			pending++
		} else {
			var state string
			if pending != 1 || !event.Decode("state", &state) || state != string(ApprovalStatusApproved) {
				t.Fatal("unexpected decision")
			}
			resolved++
		}
	}
	presented, reserved := gate.counts()
	calls := infer.direct.called()
	if pending != want || resolved != want || presented != 2*want || reserved != want || effect.count() != want ||
		lookups.Load() != 1 || edits.Load() != 1 || len(calls) != 3 || infer.dispatched() != 3 || spool.ByteCount() != 0 {
		t.Fatal("unexpected approval, execution, dispatch or spool counts")
	}
	runId, agentId := agent.Run().Id(), agent.Id()
	for i, call := range calls {
		r := call.Request
		system, declared := harnessStrengthTestRequest(t, r)
		if call.Policy != measured || call.Name != harnessStrengthTestWeakModel || call.Entry.HarnessStrength != HarnessStrengthWeak ||
			r.RunId == nil || *r.RunId != runId || r.AgentId == nil || *r.AgentId != agentId ||
			r.Budget == nil || r.Budget.Id != budget.Id || r.Budget.Kind != InferBudgetHarness ||
			system != testHarnessSystem(agent.(*harnessAgent), harnessWeakPrompt+"\n\n"+harnessStrengthTestSkillText) ||
			!slices.Equal(declared, names) || !reflect.DeepEqual(r.Tools, calls[0].Request.Tools) {
			t.Fatalf("wrong signed selection or declarations on request %d", i+1)
		}
		if i > 0 {
			before := calls[i-1].Request.Messages
			if len(r.Messages) <= len(before) || !reflect.DeepEqual(r.Messages[:len(before)], before) {
				t.Fatal("the new request changed earlier messages")
			}
		}
	}
	rows := testHarnessStrongRows(t, records, world, world.auth.logId)
	return harnessEditSignedLinks(t, rows, calls, runId, agentId, names, args)
}

// The helper above verifies every pending signature and opens the original
// commitments. Also require both chains, exact request hashes, the named result
// and each recorder link to agree before comparing any tool bodies.
func harnessEditSignedLinks(t *testing.T, rows []testHarnessStrongRow, calls []*InferCall, runId, agentId Id, names []string, args string) (*protocol.ToolCallBody, []byte) {
	t.Helper()
	var system, previous *protocol.SessionEntryBody
	var assistants, results []*protocol.SessionEntryBody
	var models, tools, resultRows, assistantRows []testHarnessStrongRow
	var messages []*HarnessPiMessage
	var user *protocol.SessionEntryBody
	var revision uint64
	for _, row := range rows {
		h := row.header
		if !bytes.Equal(h.GetRunId(), runId.Bytes()) || !bytes.Equal(h.GetAgentId(), agentId.Bytes()) {
			t.Fatal("foreign signed entry")
		}
		switch b := row.body.(type) {
		case *protocol.SessionEntryBody:
			if err := SessionNodeCheck(b, &SessionNodeCheckArgs{ParentChainSha256: previous.GetChainSha256()}); err != nil || !bytes.Equal(b.GetParentNodeId(), previous.GetNodeId()) {
				t.Fatalf("the signed session chain changed at %d: %v", h.GetSeq(), err)
			}
			var pi HarnessPiEntry
			if json.Unmarshal(b.GetItem(), &pi) != nil || pi.Type() == harnessPiContextEdit {
				t.Fatal("unexpected stored edit")
			}
			// A clock change is signed against the current leaf but is a
			// side branch. It cannot parent a model input or response.
			var kind string
			if pi.Type() == HarnessPiEntryCustom && json.Unmarshal(pi.Field("customType"), &kind) == nil && kind == harnessDeadlineEntry {
				var reading HarnessDeadline
				if json.Unmarshal(pi.Field("data"), &reading) != nil || reading.Run != runId || reading.Revision != revision+1 {
					t.Fatal("the signed deadline branch changed")
				}
				revision = reading.Revision
				continue
			}
			previous = b
			msg := pi.Message()
			if msg == nil {
				continue
			}
			switch msg.Role() {
			case HarnessPiRoleSystem:
				system = b
			case HarnessPiRoleUser:
				user = b
			case HarnessPiRoleAssistant:
				assistants = append(assistants, b)
				assistantRows = append(assistantRows, row)
			case HarnessPiRoleToolResult:
				results = append(results, b)
				resultRows = append(resultRows, row)
				messages = append(messages, msg)
			}
		case *protocol.ModelCallBody:
			models = append(models, row)
		case *protocol.ToolCallBody:
			tools = append(tools, row)
		}
	}
	if revision == 0 {
		t.Fatal("missing signed deadline branch")
	}
	if len(assistants) != 3 || len(models) != 3 || len(tools) != 2 || len(results) != 2 || user == nil || system == nil {
		t.Fatal("missing or duplicate signed model and tool receipts")
	}
	inputs := []*protocol.SessionEntryBody{user, results[0], results[1]}
	ids := []string{"lookup", "edit"}
	texts := []string{"first\nmiddle\nlast", errHarnessContextEditRefused.Error()}
	for i, model := range models {
		body := model.body.(*protocol.ModelCallBody)
		scope := body.GetContext()
		request := calls[i].Request
		hash, err := SessionRequestSha256Of(request)
		if err != nil || !scope.GetExact() || scope.GetRenderer() != SessionRendererHarness3 ||
			!bytes.Equal(scope.GetRequestSha256(), hash[:]) || !bytes.Equal(scope.GetSystemNodeId(), system.GetNodeId()) ||
			!bytes.Equal(scope.GetInputNodeId(), inputs[i].GetNodeId()) || !bytes.Equal(assistants[i].GetParentNodeId(), inputs[i].GetNodeId()) ||
			len(scope.GetOutputNodeIds()) != 1 || !bytes.Equal(scope.GetOutputNodeIds()[0], assistants[i].GetNodeId()) ||
			body.GetModel() != harnessStrengthTestWeakModel || body.GetRoute() != RecordModelCallRouteDirect ||
			model.header.GetSeq() <= assistantRows[i].header.GetSeq() {
			t.Fatalf("model receipt %d did not bind the admitted request and signed assistant", i+1)
		}
		if i == len(tools) {
			continue
		}
		var pi HarnessPiEntry
		if json.Unmarshal(assistants[i].GetItem(), &pi) != nil {
			t.Fatal("missing signed assistant")
		}
		if i == 1 {
			if bound, ok := pi.contextEditCalls(0, ids[i], []byte(args)); !ok || len(bound) != 1 {
				t.Fatal("signed assistant did not preserve the edit invocation")
			}
		}
		batch := pi.Message().ToolCalls()
		tool, result := tools[i], resultRows[i]
		record := tool.body.(*protocol.ToolCallBody)
		msg := messages[i]
		if len(batch) != 1 || batch[0].Id != ids[i] || batch[0].Name != names[i] || record.GetToolName() != names[i] ||
			record.GetToolUseId() != ids[i] || len(tool.header.GetGrantId()) != 0 || msg.ToolCallId() != ids[i] || msg.ToolName() != names[i] || msg.Text() != texts[i] ||
			msg.IsError() != (i == 1) || msg.TurnMeter() == nil || msg.TurnMeter().Turn != uint64(i+1) ||
			!bytes.Equal(results[i].GetParentNodeId(), assistants[i].GetNodeId()) ||
			result.header.GetSeq() <= model.header.GetSeq() || tool.header.GetSeq() != result.header.GetSeq()+1 ||
			tool.header.GetSeq() >= assistantRows[i+1].header.GetSeq() {
			t.Fatalf("the signed tool pair or order changed at %d", i+1)
		}
		action, err := RecordToolActionId(runId, ids[i])
		refs := tool.header.GetContent()
		if err != nil || !bytes.Equal(tool.header.GetActionId(), action[:]) || len(refs) != 1 ||
			!bytes.Equal(refs[0].GetRepoId(), result.header.GetLogId()) ||
			!bytes.Equal(refs[0].GetObjectId(), result.header.GetEntryId()) ||
			!bytes.Equal(refs[0].GetCommitment(), result.header.GetBodyCommitment()) {
			t.Fatalf("the recorder did not commit the exact result at %d", i+1)
		}
		next := calls[i+1].Request.Messages
		if len(next) < 2 {
			t.Fatal("missing next request")
		}
		last, prior := next[len(next)-1], next[len(next)-2]
		if last.Role != InferRoleTool || last.ToolCallId != ids[i] || len(last.Parts) != 2 ||
			last.Parts[0].Text != texts[i] || last.Parts[1].Text != "\n"+msg.TurnMeter().ModelText() ||
			prior.Role != InferRoleAssistant || len(prior.ToolCalls) != 1 || prior.ToolCalls[0].Id != ids[i] || prior.ToolCalls[0].Name != names[i] {
			t.Fatal("the next admitted request changed the signed tool pair")
		}
	}
	// the meter's counts say how many approvals the run was given, and not that this slot had one (CO-289)
	meter := messages[0].TurnMeter()
	meter.Counts = nil
	messages[0].object.set(harnessTurnMeterMember, meter)
	result, err := json.Marshal(messages[0])
	if err != nil {
		t.Fatal(err)
	}
	return tools[0].body.(*protocol.ToolCallBody), result
}
