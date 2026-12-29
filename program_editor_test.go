//go:build !js && !ios_extension && !sidecar_http

// The goal editor over a real Harness, a deterministic scripted router and a local signed member
// scope. No model provider, external service or remote program participates in these tests.
package sidecar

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

	"github.com/urnetwork/sidecar/protocol"
)

// A scripted peer reached only with an exact catalog selection.
type testProgramEditorRouter struct{ *harnessScriptedRouter }

// Fail an invocation that did not bind the reviewed model.
func (self *testProgramEditorRouter) inferObserved(ctx context.Context, req *InferRequest, expected *InferCatalogResolution, observed *inferDispatchedCall) (<-chan *InferEvent, error) {
	if expected == nil || req.Model != expected.Name || req.Model != harnessTestModel {
		return nil, errProgramEditor
	}
	return self.Infer(ctx, req)
}

// One privately held editor. The fixtures substitute the model, member list and durable store at
// their boundaries. The Harness, tools, admission checks, rendering, archive and final sink are real.
type testProgramEditor struct {
	fixture    *testProgramExport
	controller *ProgramExport
	router     *harnessScriptedRouter
	harness    *Harness
	model      ProgramEditorReview
	versions   map[Id]*programExportSource
	args       ProgramEditorArgs
	saved      int
	citation   string
	reads      int
	history    *programHistorySet
	receipts   map[Id][]Id
	// what a caller's context carries, nil for an app's own
	caller func(context.Context) context.Context
}

// The context of the person's call.
func (self *testProgramEditor) context(t *testing.T) context.Context {
	if self.caller == nil {
		return t.Context()
	}
	return self.caller(t.Context())
}

// Provide one enrolled person, a versioned source and two runs. The router accepts only local scripts.
func newTestProgramEditor(t *testing.T) *testProgramEditor {
	t.Helper()
	fixture := newTestProgramExport(t, true, nil)
	source := testProgramDefinition()
	fixture.custody.credentials = [][]byte{[]byte("synthetic editor credential")}
	exporter := fixture.exporter(t, source)
	world := &testProgramEditor{fixture: fixture, controller: exporter, router: newHarnessScriptedRouter(t),
		model:    ProgramEditorReview{Model: harnessTestModel, DisclosureId: "fixture", DisclosureVersion: 1, Statement: "projected words"},
		args:     ProgramEditorArgs{ProgramId: source.Id, Goal: "report synthetic editor credential", AllowHistory: true},
		versions: map[Id]*programExportSource{}, receipts: map[Id][]Id{}}
	world.versions[source.Id] = &programExportSource{version: NewId(), program: source, scope: fixture.scope, created: testAgentxWrittenTime()}
	world.history = &programHistorySet{nodes: []*programHistoryNode{
		{word: programEditorText{ProgramEditorCitation: ProgramEditorCitation{Id: "chosen", Agent: "alpha", Untrusted: true}, Text: "selected outside words"}, entryIds: []Id{NewId()}, runId: NewId(), millis: testAgentxWrittenTime().UnixMilli(), category: "outside mail"},
		{word: programEditorText{ProgramEditorCitation: ProgramEditorCitation{Id: "other", Agent: "beta"}, Text: "unselected material"}, entryIds: []Id{NewId()}, runId: NewId(), millis: testAgentxWrittenTime().UnixMilli()},
	}, disclose: func(ctx context.Context, id Id, ids []Id) error {
		world.receipts[id] = append(world.receipts[id], ids...)
		return nil
	}}
	exporter.read = func(ctx context.Context, id Id) (*programExportSource, error) {
		src := world.versions[id]
		if src == nil {
			return nil, ErrProgramNotFound
		}
		return src, nil
	}
	exporter.model = func(context.Context) (*ProgramEditorReview, error) { model := world.model; return &model, nil }
	exporter.project = testProgramEditorProjector{}
	exporter.history = func(context.Context, *programExportReview) (*programHistorySet, error) {
		world.reads++
		return world.history, nil
	}
	scripts := newHarnessTestWorld(t, world.router, nil, &HarnessArgs{Router: &testProgramEditorRouter{harnessScriptedRouter: world.router}})
	world.harness = scripts.harness
	exporter.runEditor = func(ctx context.Context, review *ProgramEditorReview, tools *programEditorTools) error {
		return scripts.harness.runProgramEditor(ctx, review, tools, func(args *HarnessArgs) bool { return true })
	}
	exporter.saveEditor = func(ctx context.Context, program *Program, selected map[string]string) (Id, error) {
		if program.Trusted || program.Kind != ProgramKindDerived || program.Parent == nil || *program.Parent != source.Id {
			return Id{}, errProgramEditor
		}
		world.saved++
		version := NewId()
		world.versions[program.Id] = &programExportSource{version: version, program: program, scope: fixture.scope, created: testAgentxWrittenTime()}
		return version, nil
	}
	return world
}

// A synthetic list with the same keyed spelling as a private redaction.
type testProgramEditorProjector struct{}

// Neither the editor nor the archive should ever receive this key.
func (self testProgramEditorProjector) programHistoryText(data []byte) ([]byte, int, error) {
	return bytes.ReplaceAll(data, []byte("personal code"), []byte("[REDACTED:personal:c0ffee01]")), bytes.Count(data, []byte("personal code")), nil
}

// Stand in for the authenticated decoder to prove it runs even when no literal marker was found.
func (self testProgramEditorProjector) programHistoryUnsafeMarker(raw []byte) bool {
	return bytes.Contains(raw, []byte("%5BREDACTED"))
}

// Only the generic substitution leaves the projection. A malformed or hidden marker, an
// exhausted review budget or a missing personal list cannot start the editor or read history.
func TestProgramEditorPrivateMarkers(t *testing.T) {
	world := newTestProgramEditor(t)
	for _, word := range []string{"personal code", "[REDACTED:token]", "[REDACTED:token:0123abcd]", "[REDACTED]", "[REDACTED:list-unavailable]"} {
		world.args.Goal = "report " + word
		world.review(t)
	}
	for _, word := range []string{"[REDACTED", "[REDACTED:token:unknown]", "%5BREDACTED%3Atoken%5D"} {
		world.args.Goal = "report " + word
		if review, err := world.controller.ReviewEditor(t.Context(), &world.args, true); err == nil || review != nil {
			t.Fatal("unverified private marker reached a goal review")
		}
	}
	world.args.Goal = "report [REDACTED]"
	world.controller.limits.matchMaxCount = 0
	if review, err := world.controller.ReviewEditor(t.Context(), &world.args, true); err == nil || review != nil {
		t.Fatal("uncounted private marker reached a goal review")
	}
	world.controller.limits.matchMaxCount = 1
	world.controller.project = nil
	if review, err := world.controller.ReviewEditor(t.Context(), &world.args, true); err == nil || review != nil || world.reads != 0 || len(world.router.made()) != 0 {
		t.Fatal("missing list allowed an editor review or read")
	}
}

// Record a model review. Neither the model nor history may be touched by this request.
func (self *testProgramEditor) review(t *testing.T) ProgramEditorArgs {
	t.Helper()
	reads, calls := self.reads, len(self.router.made())
	args := self.args
	sheet, err := self.controller.ReviewEditor(self.context(t), &args, true)
	if err != nil || sheet.Goal != "report [removed]" || sheet.AllowHistory != args.AllowHistory || sheet.DisclosureVersion != self.model.DisclosureVersion ||
		len(self.router.made()) != calls || self.reads != reads || sheet.ReviewId == "" {
		t.Fatalf("editor review changed state or lost the model: %+v, %v", sheet, err)
	}
	args.EditorReview = sheet.ReviewId
	return args
}

// A proposal using exactly the selected tool set. The editor stops before a further billable call.
func (self *testProgramEditor) proposal(t *testing.T) *ProgramEditorPreview {
	t.Helper()
	args := self.review(t)
	begin := len(self.router.made())
	self.router.script(harnessToolsCall([3]string{"manifest", "program_manifest", "{}"}))
	citations := []string{}
	names := []string{"program_manifest", "program_propose"}
	if args.AllowHistory {
		self.router.script(harnessToolsCall([3]string{"history", "program_history", "{}"}))
		id := self.citation
		if id == "" {
			id = "chosen"
		}
		citations = append(citations, id)
		names = append(names, "program_history")
	}
	draft, err := json.Marshal(&programEditorDraft{Name: "Report", Description: "Write a weekly report", Entry: "alpha", Agents: []programEditorChoice{{Name: "alpha", Instructions: "Draft personal code"}}, Edges: []ProgramEdge{}, Inputs: []string{"query"}, Citations: citations})
	if err != nil {
		t.Fatal(err)
	}
	self.router.script(harnessToolsCall([3]string{"propose", "program_propose", string(draft)}))
	ctx, cancel := context.WithTimeout(self.context(t), 30*time.Second)
	defer cancel()
	preview, err := self.controller.Propose(ctx, &args, true)
	calls := self.router.made()[begin:]
	if err != nil || preview == nil || preview.Proposal == "" || preview.Accepted || len(preview.Agents) != 1 || len(preview.Diff) != 2 ||
		preview.Agents[0].Instructions != "Draft [removed]" || preview.Untrusted != args.AllowHistory || len(calls) != len(names) {
		t.Fatalf("preview %+v, %v, %d calls, %d history reads", preview, err, len(calls), self.reads)
	}
	for _, call := range calls {
		if call.Model != harnessTestModel || len(call.Tools) != len(names) {
			t.Fatal("editor tool set or model changed")
		}
		for _, tool := range call.Tools {
			if !slices.Contains(names, tool.Name) {
				t.Fatalf("unexpected tool %q", tool.Name)
			}
		}
		data, err := json.Marshal(call)
		if err != nil || bytes.Contains(data, []byte("synthetic editor credential")) || !args.AllowHistory && bytes.Contains(data, []byte("outside words")) {
			t.Fatalf("unexpected model input (%v)", err)
		}
	}
	if _, err := self.controller.Propose(ctx, &args, true); err == nil {
		t.Fatal("replayed a spent model review")
	}
	return preview
}

// Execute the person's exact proposal choice.
func (self *testProgramEditor) decide(t *testing.T, preview *ProgramEditorPreview, decision string, instructions map[string]string) *ProgramEditorPreview {
	t.Helper()
	result, err := self.controller.Decide(t.Context(), &ProgramEditorDecision{Proposal: preview.Proposal, Decision: decision, Instructions: instructions}, true)
	if err != nil {
		t.Fatalf("decision %s: %v", decision, err)
	}
	return result
}

// The graph and two-sided diff precede saving. A citation never silently includes another run.
func TestProgramEditorReviewedHistory(t *testing.T) {
	world := newTestProgramEditor(t)
	preview := world.proposal(t)
	if len(preview.Citations) != 1 || !preview.Citations[0].Untrusted || preview.Diff[0].Agent != "beta" || preview.Diff[0].After != "" ||
		world.saved != 0 || len(world.receipts) != 0 {
		t.Fatal("preview leaked a write, a receipt or an uncited node")
	}
	edited := world.decide(t, preview, "edit", map[string]string{"alpha": "Use the reviewed draft"})
	if edited.Proposal == preview.Proposal || edited.Agents[0].Instructions != "Use the reviewed draft" || world.saved != 0 {
		t.Fatal("edit did not give a new preview")
	}
	if _, err := world.controller.Decide(t.Context(), &ProgramEditorDecision{Proposal: preview.Proposal, Decision: "accept"}, true); err == nil {
		t.Fatal("accepted a stale preview")
	}
	accepted := world.decide(t, edited, "accept", nil)
	if !accepted.Accepted || !accepted.Untrusted || world.saved != 1 || len(world.receipts) != 0 {
		t.Fatal("acceptance published the file or lost taint")
	}
	args := &ProgramExportArgs{ProgramId: accepted.ProgramId, Proposal: accepted.Proposal, History: true}
	for _, ids := range [][]string{nil, {"other"}, {"chosen", "chosen"}} {
		args.Citations = ids
		if _, err := world.controller.Review(t.Context(), args, true); err == nil {
			t.Fatalf("accepted citations %v", ids)
		}
	}
	args.Citations = []string{"chosen"}
	sheet, err := world.controller.Review(t.Context(), args, true)
	if err != nil || !sheet.History || sheet.Goal != accepted.Goal || sheet.AgentxByteCount <= 0 || len(world.receipts) != 0 {
		t.Fatalf("final sheet: %+v %v", sheet, err)
	}
	args.Citations[0] = "other"
	var out bytes.Buffer
	result, err := world.controller.Export(t.Context(), sheet.ReviewId, &out, true)
	if err != nil || result.ByteCount != sheet.AgentxByteCount || len(world.receipts) != 1 || !slices.Equal(world.receipts[world.history.nodes[0].runId], world.history.nodes[0].entryIds) {
		t.Fatalf("release: %+v %v", result, err)
	}
	raw := string(testAgentxWrittenTar(t, out.Bytes()))
	for _, text := range []string{"sessions/alpha.jsonl", "Use the reviewed draft", "selected outside words", "untrusted"} {
		if !strings.Contains(raw, text) {
			t.Fatalf("archive missed %q", text)
		}
	}
	for _, text := range []string{"sessions/beta.jsonl", "unselected material", "synthetic editor credential", "personal code"} {
		if strings.Contains(raw, text) {
			t.Fatalf("archive retained %q", text)
		}
	}
	archive, err := readAgentxArchive(bytes.NewReader(out.Bytes()), nil)
	if err != nil || archive.historyByteCount == nil {
		t.Fatalf("reader could not verify the history archive: %v", err)
	}
	imported := archive.definition
	if len(imported.Agents) != 1 || imported.Id != accepted.ProgramId || imported.Trusted {
		t.Fatal("import did not preserve the untrusted definition")
	}
}

// No permission for history means no read, no tool and no implied archive permission. Discard is terminal.
func TestProgramEditorNoHistory(t *testing.T) {
	world := newTestProgramEditor(t)
	world.args.AllowHistory = false
	preview := world.proposal(t)
	discarded := world.decide(t, preview, "discard", nil)
	if !discarded.Discarded || world.saved != 0 || world.reads != 0 || len(world.receipts) != 0 {
		t.Fatal("discard had an effect")
	}
	if _, err := world.controller.Decide(t.Context(), &ProgramEditorDecision{Proposal: preview.Proposal, Decision: "accept"}, true); err == nil {
		t.Fatal("accepted discarded version")
	}
}

// The skill whose first registration makes the agent's repo in the network's signed config.
type testProgramEditorSkill struct {
	HarnessSkill
	register func()
}

// Makes the agent's repo first, then registers.
func (self *testProgramEditorSkill) Register(ctx context.Context, registration *HarnessAgentRegistration) (string, error) {
	self.register()
	return self.HarnessSkill.Register(ctx, registration)
}

// The config moves twice under a held review: by the editor's own registration and by another statement of the network
// while the person decides. The review stands under the newest head, and ends with the enrollment it was read under.
func TestProgramEditorRegistrationMovesTheConfig(t *testing.T) {
	for _, ended := range []bool{false, true} {
		func() {
			defer nameTestCase(t, fmt.Sprintf("ended=%t", ended))()
			testProgramEditorConfigMoves(t, ended)
		}()
	}
}

// A registration in another repo moves the config between the review and the person's accept. With ended the enrollment
// the review was read under is over as well, and the accept is refused.
func testProgramEditorConfigMoves(t *testing.T, ended bool) {
	world := newTestProgramEditor(t)
	fixed := world.controller.read
	world.controller.read = func(ctx context.Context, id Id) (*programExportSource, error) {
		source, err := fixed(ctx, id)
		if err != nil {
			return nil, err
		}
		scope, err := world.fixture.host.CaptureMemberTeamScope(ctx, world.fixture.net.ownerMemberId)
		if err != nil {
			return nil, err
		}
		current := *source
		current.scope = scope
		return &current, nil
	}
	before := world.fixture.scope
	world.harness.skill = &testProgramEditorSkill{HarnessSkill: world.harness.skill, register: func() {
		// the fixture's config has no agent repos turned on, and a repo of any kind moves it
		testConsentRowsRepo(world.fixture.net, world.fixture.net.owner, "program editor agent", protocol.RepoKind_REPO_KIND_GENERAL)
	}}
	preview := world.proposal(t)
	if before.Current() {
		t.Fatal("the registration left the config where the review was read")
	}

	testConsentRowsRepo(world.fixture.net, world.fixture.net.owner, "another repo", protocol.RepoKind_REPO_KIND_GENERAL)
	if ended {
		before.generation.cancel()
	}
	_, err := world.controller.Decide(t.Context(), &ProgramEditorDecision{Proposal: preview.Proposal, Decision: "accept"}, true)
	if ended && (err == nil || world.saved != 0) {
		t.Fatalf("a proposal was accepted past the enrollment it was reviewed under: %v, %d saved", err, world.saved)
	}
	if !ended && (err != nil || world.saved != 1) {
		t.Fatalf("another repo of the network refused the reviewed proposal: %v, %d saved", err, world.saved)
	}
}

// Every invalid or stale choice is refused before either history or model dispatch.
func TestProgramEditorApprovalScope(t *testing.T) {
	world := newTestProgramEditor(t)
	if _, err := world.controller.ReviewEditor(t.Context(), &world.args, false); !errors.Is(err, ErrProgramConfirmationRequired) {
		t.Fatal(err)
	}
	for _, change := range []string{"goal", "history", "person", "source", "model", "disclosure", "acknowledgment", "expiry"} {
		args := world.review(t)
		version := world.versions[args.ProgramId]
		model := world.model
		switch change {
		case "goal":
			args.Goal += " changed"
		case "history":
			args.AllowHistory = false
		case "person":
			args.ProgramId = NewId()
		case "source":
			version.version = NewId()
		case "model":
			world.model.Model = "other"
		case "disclosure":
			world.model.DisclosureVersion++
		case "acknowledgment":
			world.model.AcknowledgmentRequired = true
		case "expiry":
			world.fixture.clock.Advance(world.fixture.host.settings.Program.ReviewTtl)
		}
		if _, err := world.controller.Propose(t.Context(), &args, true); err == nil || world.reads != 0 || len(world.router.made()) != 0 {
			t.Fatalf("dispatched after %s", change)
		}
		world.model = model
	}
}

// Malformed replies cannot draw more calls than the configured retry budget.
func TestProgramEditorBoundedRetries(t *testing.T) {
	world := newTestProgramEditor(t)
	world.args.AllowHistory = false
	args := world.review(t)
	limit := world.fixture.host.settings.Program.EditorProposalMaxCount
	world.router.script(harnessToolsCall([3]string{"manifest", "program_manifest", "{}"}))
	for index := range limit + 1 {
		// The first reply fails the Harness schema, the next passes the schema and proposes
		// a nonexistent agent. Both must spend one attempt. The final reply is never requested.
		bad := `{"name":"bad"}`
		if index%2 != 0 {
			bad = `{"name":"Bad","description":"Bad proposal","entry":"unknown","agents":[{"name":"unknown","instructions":"run"}],"inputs":[],"edges":[],"citations":[]}`
		}
		world.router.script(harnessToolsCall([3]string{NewId().String(), "program_propose", bad}))
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if preview, err := world.controller.Propose(ctx, &args, true); err == nil || preview != nil || len(world.router.made()) != limit+1 || world.saved != 0 || ctx.Err() != nil {
		t.Fatalf("malformed completion: %v, %d calls", err, len(world.router.made()))
	}
}

// ur daemon has no member replica, so the program is read there under the form of the scope that its method names. Every
// call of the editor's model and tools reads the program again, under the run's own context, and takes the same form.
func TestProgramEditorReadsUnderItsCallersScope(t *testing.T) {
	world := newTestProgramEditor(t)
	read := world.controller.read
	world.controller.read = func(ctx context.Context, id Id) (*programExportSource, error) {
		if checked, _ := ctx.Value(daemonMemberTeamScopeKey{}).(bool); !checked {
			return nil, ErrProgramVaultUnavailable
		}
		return read(ctx, id)
	}
	if review, err := world.controller.ReviewEditor(t.Context(), &world.args, true); review != nil || !errors.Is(err, ErrProgramVaultUnavailable) {
		t.Fatalf("a review by a caller without the daemon's form: %v", err)
	}
	world.caller = withDaemonMemberTeamScope
	if preview := world.proposal(t); preview.Entry != "alpha" || len(preview.Citations) != 1 {
		t.Fatalf("the daemon's proposal: %+v", preview)
	}
}

// A model in a weak harness, as every frontier model is, starts with the editor's own tools, which are none of a weak
// harness's few, and so proposes as any other does.
func TestProgramEditorInAWeakHarness(t *testing.T) {
	world := newTestProgramEditor(t)
	for _, entry := range world.router.catalog.entries {
		entry.HarnessStrength, entry.Measured = HarnessStrengthWeak, true
	}
	if preview := world.proposal(t); preview.Entry != "alpha" || len(preview.Citations) != 1 {
		t.Fatalf("a weak harness's proposal: %+v", preview)
	}
}

// A model call that fails would ask the person what to do about it, and nobody is shown that question here: it ends the
// run, after the one call, and the person reads that there is no proposal, not that something was canceled.
func TestProgramEditorEndsAtAQuestion(t *testing.T) {
	world := newTestProgramEditor(t)
	world.args.AllowHistory = false
	args := world.review(t)
	world.router.script(&harnessScriptedCall{refuse: &InferError{Code: InferErrorModelRefused, Model: harnessTestModel, Message: "a synthetic failure"}})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	preview, err := world.controller.Propose(ctx, &args, true)
	if !errors.Is(err, errProgramEditor) || errors.Is(err, context.Canceled) || preview != nil || len(world.router.made()) != 1 || world.saved != 0 || ctx.Err() != nil {
		t.Fatalf("a run that asks its person: %v, %d calls", err, len(world.router.made()))
	}
}

// A plan choice is per agent and exact model, separate from any generic acceptance and any edit.
func TestProgramEditorPersonalPlans(t *testing.T) {
	world := newTestProgramEditor(t)
	world.args.AllowHistory = false
	program := world.versions[world.args.ProgramId].program
	program.Agents[1].Spec.Model = "chatgpt-example"
	preview := world.proposal(t)
	if len(preview.Agents) != 1 || !preview.Agents[0].PlanModel || preview.Agents[0].Model != "chatgpt-example" {
		t.Fatal("no individual plan choice")
	}
	for _, choices := range []map[string]string{nil, {"alpha": "google-example"}, {"other": "chatgpt-example"}, {"alpha": "chatgpt-example", "other": "unrequested"}} {
		if programEditorChoicesMatch(program, choices) {
			t.Fatalf("accepted plan choices %+v", choices)
		}
	}
	grant := map[string]string{"alpha": "chatgpt-example"}
	if _, err := world.controller.Decide(t.Context(), &ProgramEditorDecision{Proposal: preview.Proposal, Decision: "edit", Instructions: map[string]string{"alpha": "edited"}, PlanModels: grant}, true); err == nil {
		t.Fatal("an edit took a personal plan grant")
	}
	saved := false
	world.controller.saveEditor = func(ctx context.Context, candidate *Program, choices map[string]string) (Id, error) {
		if len(choices) != 1 || choices["alpha"] != "chatgpt-example" || candidate.Id != preview.ProgramId {
			return Id{}, errProgramEditor
		}
		saved = true
		return NewId(), nil
	}
	accepted, err := world.controller.Decide(t.Context(), &ProgramEditorDecision{Proposal: preview.Proposal, Decision: "accept", PlanModels: grant}, true)
	if err != nil || !saved || !accepted.Accepted {
		t.Fatalf("confirmed individual plan: %v", err)
	}
}
