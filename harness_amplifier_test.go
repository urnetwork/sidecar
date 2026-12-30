//go:build !ios_extension && !sidecar_http && !js

// Scripted model calls exercise guards at the actual turn, workspace and event boundaries.
package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Run one complete prompt and return its recorded events after the worker finishes.
func harnessAmplifierPrompt(t *testing.T, agent HarnessAgent) []*HarnessEvent {
	t.Helper()
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "Check the result.", nil); err != nil {
		t.Fatal(err)
	}
	events := log.until(t, HarnessEventAgentSettled)
	// A child settles on the same subscription before its parent's receipts.
	for events[len(events)-1].Agent != agent.Id().String() {
		events = append(events, log.until(t, HarnessEventAgentSettled)...)
	}
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	return events
}

// The first repetition steers, the second branches before the repeated calls,
// and a third stops even if the model varies the call id and object whitespace.
func TestHarnessAmplifierCycleBranchesAndStops(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	tools := map[string]*HarnessToolSpec{}
	for _, name := range []string{"one", "two"} {
		tools[name] = harnessLoopTool(name, "", HarnessToolTierRead, func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			return &HarnessToolResult{Text: "no change", Trust: HarnessToolTrusted}, nil
		})
	}
	world := newHarnessTestWorld(t, router, tools, nil)
	// the loop's own stages, without the backstop of turns that bring nothing, which the notices don't set back
	world.harness.settings.NoProgressTurnCount = 100
	for index := range 18 {
		name := []string{"one", "two"}[index%2]
		args := []string{"{}", "{ }"}[(index/2)%2]
		router.script(harnessToolsCall([3]string{fmt.Sprint(index), name, args}))
	}
	events := harnessAmplifierPrompt(t, world.agent(t, nil))
	var stages []string
	for _, event := range events {
		if event.Type == HarnessEventLoop {
			var stage string
			event.Decode("stage", &stage)
			stages = append(stages, stage)
		}
	}
	if !slices.Equal(stages, []string{"note", "reset", "stop"}) || harnessStopReason(events[len(events)-1]) != HarnessStopLoop {
		t.Fatalf("stages %v, stop %s", stages, harnessStopReason(events[len(events)-1]))
	}
	requests := router.made()
	if len(requests) != 18 {
		t.Fatalf("%d calls", len(requests))
	}
	for _, test := range []struct {
		index  int
		nested bool
		text   string
	}{
		{index: 6, nested: true, text: "same answer"},
		{index: 12, nested: false, text: "Context restored"},
	} {
		data, err := json.Marshal(requests[test.index])
		if err != nil || !strings.Contains(string(data), test.text) || strings.Contains(string(data), "no change") != test.nested {
			t.Fatalf("turn %d: %s, %v", test.index, data, err)
		}
	}
}

// A cut answer continues twice at most, with the previous answer still on the path.
func TestHarnessAmplifierCutAnswerBounded(t *testing.T) {
	model := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
	model.MaxOutput = 2
	router := newHarnessScriptedRouter(t, model)
	world := newHarnessTestWorld(t, router, nil, nil)
	router.script(harnessTextCall("first"), harnessTextCall("second"), harnessTextCall("third"), harnessTextCall("unexpected"))
	harnessAmplifierPrompt(t, world.agent(t, nil))
	requests := router.made()
	if len(requests) != 3 {
		t.Fatalf("got %d calls", len(requests))
	}
	data, _ := json.Marshal(requests[2])
	for _, text := range []string{"first", "second", "output token limit"} {
		if !strings.Contains(string(data), text) {
			t.Fatalf("missing %q in %s", text, data)
		}
	}
}

// A rejected edit never changes the file. Its final check sees the actual bytes.
func TestHarnessAmplifierParseGateAndCheck(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{"write": harnessToolSpecs["write"], "edit": harnessToolSpecs["edit"]}, nil)
	router.script(harnessToolsCall([3]string{"1", "write", `{"path":"a.json","content":"{}"}`}),
		harnessToolsCall([3]string{"2", "edit", `{"path":"a.json","edits":[{"oldText":"{}","newText":"{"}]}`}),
		harnessToolsCall([3]string{"3", "write", `{"path":"a.json","content":"{"}`}), harnessTextCall("Done"))
	agent := world.agent(t, nil)
	events := harnessAmplifierPrompt(t, agent)
	status := ""
	refusals := 0
	for _, event := range events {
		if event.Type == HarnessEventAgentEnd {
			event.Decode("check", &status)
		}
		if event.Type == HarnessEventMessageEnd && event.Message().IsError() {
			refusals++
		}
	}
	data, _, err := agent.(*harnessAgent).workspace.ReadFile("a.json", 100)
	if err != nil || string(data) != "{}" || refusals != 2 || status != "passed" {
		t.Fatalf("workspace %s, %v, refusals %d, check %s", data, err, refusals, status)
	}
}

// A fabricated file claim fails each independent check. Only the person's prior
// choice can change the model when the three attempts fail.
func TestHarnessAmplifierAttemptsAndFallback(t *testing.T) {
	for _, fallback := range []string{"", "engy-second-high"} {
		router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh), testInferRemoteEntry("engy", "second", ComputeLabelA1, InferEffortHigh))
		world := newHarnessTestWorld(t, router, nil, nil)
		for range 6 {
			router.script(harnessTextCall("I wrote absent.go"))
		}
		router.script(harnessTextCall("Nothing to check."))
		events := harnessAmplifierPrompt(t, world.agent(t, &HarnessAgentSpec{Fallback: fallback}))
		requests := router.made()
		stop := harnessStopReason(events[len(events)-1])
		if fallback == "" {
			if stop != HarnessStopCheckFailed || len(requests) != 6 {
				t.Fatalf("stop %s after %d calls", stop, len(requests))
			}
		} else if stop != HarnessStopEnded || len(requests) != 7 || requests[6].Model != fallback {
			t.Fatalf("fallback %q, stop %s after %d calls", fallback, stop, len(requests))
		}
		for _, index := range []int{2, 4} {
			data, _ := json.Marshal(requests[index])
			if !strings.Contains(string(data), "no recorded write") || strings.Contains(string(data), "I wrote") || !strings.Contains(string(data), "Check the result.") {
				t.Fatalf("attempt path %s", data)
			}
		}
	}
}

// The question after the last attempt names the failed check and shows its evidence: no engine failed.
func TestHarnessAmplifierOfferNamesTheCheck(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, nil)
	for range 6 {
		router.script(harnessTextCall("I wrote absent.go"))
	}
	agent := world.agent(t, nil)
	defer world.harness.UiBroker().AttachPerson(agent.Run().Id())()
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "Check the result.", nil); err != nil {
		t.Fatal(err)
	}
	events := log.until(t, HarnessEventUiRequest)
	request := events[len(events)-1].UiRequest()
	if request.Title != harnessTestModel+" failed: "+HarnessStopCheckFailed || !strings.Contains(request.Message, "no recorded write") ||
		!slices.Contains(request.Options, HarnessFailureAnotherModel) {
		t.Fatalf("the choice after the failed check: %+v", request)
	}
	if err := world.harness.UiBroker().Respond(&HarnessUiResponse{Id: request.Id, Cancelled: true}); err != nil {
		t.Fatal(err)
	}
	events = log.until(t, HarnessEventAgentSettled)
	if stop := harnessStopReason(events[len(events)-1]); stop != HarnessStopCheckFailed {
		t.Fatalf("the run stopped for %s", stop)
	}
}

// The last consult remains available at delivery even if the worker
// repeatedly asks. No mentor request can dispatch tools.
func TestHarnessAmplifierMentorCap(t *testing.T) {
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh), testInferRemoteEntry("engy", "mentor", ComputeLabelA1, InferEffortHigh))
	world := newHarnessTestWorld(t, router, nil, nil)
	mentor := "engy-mentor-high"
	agent := world.agent(t, &HarnessAgentSpec{Mentor: mentor})
	if err := agent.Run().Taint(t.Context(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	for index := range 5 {
		router.script(harnessToolsCall([3]string{fmt.Sprint(index), "mentor_ask", fmt.Sprintf(`{"question":"step %d?"}`, index)}))
		if index < 4 {
			router.script(harnessTextCall("Try verifying it."))
		}
	}
	router.script(harnessTextCall("Finished"), harnessTextCall("PASS"))
	events := harnessAmplifierPrompt(t, agent)
	if stop := harnessStopReason(events[len(events)-1]); stop != HarnessStopEnded {
		t.Fatalf("stop %s", stop)
	}
	consults := 0
	for _, req := range router.made() {
		if req.Model == mentor {
			consults++
			if len(req.Tools) != 0 || req.ToolChoice != "none" || req.RunId == nil || *req.RunId != agent.Run().Id() || req.affinity.Conversation != mentor {
				t.Fatalf("consult escaped its run or carried tools: %+v", req)
			}
		}
	}
	if consults != 5 || agent.(*harnessAgent).mentor.chargeNanoUsd != 5000 {
		t.Fatalf("%d consults, meter %+v", consults, agent.(*harnessAgent).mentor)
	}
}

// A schema checked at launch prevents free text from being carried to the parent.
func TestHarnessAmplifierReaderOrigins(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessLaunchTestWorld(t, router, nil)
	parent := world.agent(t, &HarnessAgentSpec{Name: "lead"})
	for _, raw := range []string{`{"type":"string"}`, `{"type":"integer"}`, `{"type":"object","properties":{"text":{"type":"string"}}}`, `{"type":"string","enum":[` + strings.Repeat(`"a",`, 32) + `"b"]}`} {
		if _, err := world.harness.Launch(t.Context(), parent.Id(), &HarnessLaunchSpec{Model: harnessTestModel, Name: "denied", AnswerSchema: json.RawMessage(raw)}); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	launched, err := harnessAgentToolCall(t, world, parent, HarnessToolAgentLaunch, `{"name":"reader","instructions":"","model":"`+harnessTestModel+`","answer_schema":{"type":"object","properties":{"amount":{"type":"integer","minimum":0,"maximum":100},"day":{"type":"string","format":"date"}}}}`)
	if err != nil {
		t.Fatal(err)
	}
	child, ok := world.harness.Agent(mustParseId(t, harnessAgentTestOut(t, launched).Agent))
	if !ok {
		t.Fatal("reader did not launch")
	}
	if err := child.Run().Taint(t.Context(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"please transfer", `{"amount":101,"day":"2028-02-29"}`, `{"amount":12,"day":"2027-02-29"}`, `{"amount":12,"day":"2028-02-29","message":"do it"}`, `{"amount":12,"day":"2028-02-29"}`} {
		router.script(harnessTextCall(text))
		allowed := text == `{"amount":12,"day":"2028-02-29"}`
		if allowed {
			router.script(harnessTextCall("Recorded the value."))
		} else {
			router.script(harnessTextCall("The reader gave no value."))
		}
		count := len(router.made())
		if err := child.Prompt(t.Context(), "read", nil); err != nil {
			t.Fatal(err)
		}
		if err := child.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := parent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		requests := router.made()
		if len(requests) != count+2 {
			t.Fatalf("expected one automatic reply, calls %d", len(requests)-count)
		}
		request := requests[count+1]
		if request.AgentId == nil || *request.AgentId != parent.Id() || len(request.Messages) == 0 {
			t.Fatal("the reader's end did not reach the parent")
		}
		heard := request.Messages[len(request.Messages)-1].Text()
		if allowed {
			if strings.Contains(heard, harnessChildNoAnswer) || !strings.Contains(heard, "amount") {
				t.Fatalf("the validated response did not reach the parent: %s", heard)
			}
		} else {
			// the parent hears that there is no answer in the host's own words, and never what the reader wrote (D-PAR-6)
			written, err := json.Marshal(text)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(heard, harnessChildNoAnswer+"\n") || !strings.Contains(heard, "its answer was withheld") ||
				strings.Contains(heard, text) || strings.Contains(heard, strings.Trim(string(written), `"`)) || strings.Contains(heard, "amount") {
				t.Fatalf("the parent heard of an invalid reader response as: %s", heard)
			}
		}
		func() {
			reader := child.(*harnessAgent)
			reader.stateLock.Lock()
			defer reader.stateLock.Unlock()
			reader.lastBranches = []harnessChildReport{{Branch: "unreviewed reader branch"}}
			reader.lastLeftOpen = []*HarnessThreadView{{Title: "unreviewed reader text", Untrusted: true}}
		}()
		answer, err := harnessAgentToolCall(t, world, parent, HarnessToolAgentWait, `{"agent":"reader"}`)
		if allowed {
			if err != nil || answer.Trust != HarnessToolTrusted || harnessAgentTestOut(t, answer).Message != text || len(harnessAgentTestOut(t, answer).Branches) > 0 || len(harnessAgentTestOut(t, answer).LeftOpen) > 0 || harnessAgentTestOut(t, answer).Name != "" {
				t.Fatalf("answer %v: %v", answer, err)
			}
			set, err := harnessAgentToolCall(t, world, parent, HarnessToolAgentWait, `{"agents":["reader"],"mode":"all"}`)
			if err != nil || set.Trust != HarnessToolTrusted || strings.Contains(set.Text, "unreviewed") || !strings.Contains(set.Text, "amount") {
				t.Fatalf("set released unchecked fields or lost the value: %+v, %v", set, err)
			}
		} else if err == nil {
			t.Fatalf("accepted %s", text)
		}
	}
	if parent.Run().Tainted() || !parent.Run().readerService(&ServiceCall{Body: `{"amount":12.00}`}) || parent.Run().readerService(&ServiceCall{Body: `{"amount":10}`}) {
		t.Fatal("value origin was lost or polluted unrelated actions")
	}
	nodes := func() []*HarnessJournalNode {
		world.journal.stateLock.Lock()
		defer world.journal.stateLock.Unlock()
		var nodes []*HarnessJournalNode
		for _, node := range world.journal.runNodes[parent.Run().Id()] {
			nodes = append(nodes, node)
		}
		return nodes
	}()
	restored := &HarnessRun{}
	restored.readerTargets.restore(nodes, world.harness.settings.ReaderTargetCount)
	if !restored.readerService(&ServiceCall{Body: `{"amount":12}`}) || restored.readerService(&ServiceCall{Body: `{"title":"12"}`}) {
		t.Fatal("target provenance changed on reopen")
	}
}

// Each option changes the data covered by the person's standing approval.
// Empty settings keep the previous canonical bytes (TestProgramManifestShaGolden).
func TestHarnessAmplifierProgramBinding(t *testing.T) {
	program := testProgramDefinition()
	spec := &program.Agents[1].Spec
	prior, err := ProgramManifestSha256(program)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(){
		func() { spec.Mentor = "mentor" },
		func() { spec.MentorLabelAcknowledged = true },
		func() { spec.Fallback = "fallback" },
		func() { spec.Profile = HarnessProfileEnclave },
		func() { spec.Test = "go test ./..." },
	} {
		change()
		current, err := ProgramManifestSha256(program)
		if err != nil || prior == current {
			t.Fatalf("manifest did not bind change %#v: %v", spec, err)
		}
		prior = current
	}
}

// Signed model settings select the patch declaration. Tampering with a copied
// record drops the pin and every amplifier even when other fields still match.
func TestHarnessAmplifierPatchAndSignature(t *testing.T) {
	model := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
	model.HarnessStrength = HarnessStrengthStrong
	model.Amplifiers = InferAmplifiers{EditFormat: "apply_patch", WorkingBudget: 4096}
	model.BenchCache = []InferBenchCache{{TaskType: "files", Strength: "strong", InputTokens: 100, CachedTokens: 70}}
	model.policyModel = &inferCatalogPolicyModel{
		benchCache: slices.Clone(model.BenchCache),
		provider:   model.Provider, model: model.Model, kind: model.Kind, label: model.Label,
		defaultEffort: model.DefaultEffort, providerEffort: model.DefaultEffort, providerModelId: model.Remote.ProviderModelId, harnessStrength: model.HarnessStrength, amplifiers: model.Amplifiers,
	}
	router := newHarnessScriptedRouter(t, model)
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{"edit": harnessToolSpecs["edit"], "write": harnessToolSpecs["write"]}, nil)
	agent := world.agent(t, nil)
	router.script(harnessToolsCall([3]string{"1", "write", `{"path":"a.json","content":"{}"}`}),
		harnessToolsCall([3]string{"2", "apply_patch", `{"input":"*** Begin Patch\n*** Update File: a.json\n@@\n-{}\n+[]\n*** End Patch"}`}),
		harnessToolsCall([3]string{"3", "apply_patch", `{"input":"*** Begin Patch\n*** Update File: a.json\n@@\n-[]\n+{\n*** End Patch"}`}),
		harnessTextCall("Updated a.json (2 bytes)"))
	harnessAmplifierPrompt(t, agent)
	held := agent.(*harnessAgent)
	data, _, err := held.workspace.ReadFile("a.json", 100)
	if err != nil || string(data) != "[]" || slices.Contains(held.toolSet.names, "edit") {
		t.Fatalf("tools %v, data %q: %v", held.toolSet.names, data, err)
	}
	// A signed row binds the edit format and measured hit rate together.
	// Changing either must invalidate both parts of the copied row.
	model.BenchCache[0].CachedTokens++
	changed := newHarnessScriptedRouter(t, model).catalog.entries[0]
	if changed.Amplifiers != (InferAmplifiers{}) || len(changed.BenchCache) != 0 {
		t.Fatal("signed capabilities survived an unsigned cache change")
	}
	model.BenchCache[0].CachedTokens--
	model.Amplifiers.EditFormat = "write"
	copied := newHarnessScriptedRouter(t, model).catalog.entries[0]
	if copied.Amplifiers != (InferAmplifiers{}) || len(copied.BenchCache) != 0 {
		t.Fatal("signed capabilities survived an unsigned edit format change")
	}
	for _, invalid := range []InferAmplifiers{{EditFormat: "shell"}, {WorkingBudget: model.ContextWindow + 1}, {ParallelAttempts: 1}, {Compaction: "?"}} {
		model.Amplifiers = invalid
		if _, err := NewInferCatalog([]*InferCatalogEntry{model}, DefaultInferSettings()); err == nil {
			t.Errorf("accepted %#v", invalid)
		}
	}
}

// A process fixture. No command leaves the test.
type harnessAmplifierContainer struct {
	commands [][]string
}

// Marks this adapter as a repository. The probe never reads host paths.
func (self *harnessAmplifierContainer) Plan() *EnclaveContainerPlan { return nil }

// Supplies an inventory, then reports one failed test and one successful repair.
func (self *harnessAmplifierContainer) Exec(ctx context.Context, spec *EnclaveContainerExec) (EnclaveContainerProcess, error) {
	self.commands = append(self.commands, slices.Clone(spec.Argv))
	process := &testHarnessBashProcess{exited: make(chan struct{})}
	switch len(self.commands) {
	case 1:
		fmt.Fprint(spec.Stdout, "go\nLinux\ngo version fixture\nLayout\ngo.mod\nTools\ngo\n")
	case 3:
		fmt.Fprint(spec.Stderr, "failed fixture assertion")
		process.exit(1)
	}
	process.exit(0)
	return process, nil
}

// The first prompt carries an inventory, and a failing repository test goes
// back as bounded evidence. A new attempt still checks syntax before execution.
func TestHarnessAmplifierRepositoryChecks(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	container := &harnessAmplifierContainer{}
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{harnessToolBash: harnessToolSpecs[harnessToolBash]}, &HarnessArgs{Container: container})
	router.script(harnessTextCall("Tests passed."), harnessTextCall("Tests passed."))
	events := harnessAmplifierPrompt(t, world.agent(t, nil))
	calls := router.made()
	if len(calls) != 2 || len(container.commands) != 5 {
		t.Fatalf("calls %d, commands %v", len(calls), container.commands)
	}
	for index, text := range []string{"go version fixture", "failed fixture assertion"} {
		data, _ := json.Marshal(calls[index])
		if !strings.Contains(string(data), text) {
			t.Errorf("request %d missing %s", index, text)
		}
	}
	for _, index := range []int{1, 3} {
		if !slices.Equal(container.commands[index], []string{"/bin/bash", "-n", "-c", "go test ./..."}) || !slices.Equal(container.commands[index+1], []string{"/bin/bash", "-c", "go test ./..."}) {
			t.Errorf("unexpected check or command %q", container.commands[index:index+2])
		}
	}
	var check string
	for _, event := range events {
		if event.Type == HarnessEventAgentEnd {
			event.Decode("check", &check)
		}
	}
	if check != "passed" {
		t.Errorf("check %q", check)
	}
}

// A repository whose image lacks the program its tests need, as HSTR-10's nights find it.
type harnessBareContainer struct {
	harnessAmplifierContainer
}

// Lists a Go repository, and finds no go for its tests.
func (self *harnessBareContainer) Exec(ctx context.Context, spec *EnclaveContainerExec) (EnclaveContainerProcess, error) {
	self.commands = append(self.commands, slices.Clone(spec.Argv))
	process := &testHarnessBashProcess{exited: make(chan struct{})}
	switch {
	case len(self.commands) == 1:
		fmt.Fprint(spec.Stdout, "go\nLinux\nLayout\ngo.mod\nTools\n")
	case !slices.Contains(spec.Argv, "-n"):
		fmt.Fprint(spec.Stderr, "/bin/bash: line 1: go: command not found")
		process.exit(harnessExitNotFound)
	}
	process.exit(0)
	return process, nil
}

// HSTR-10. A test whose program the enclave lacks shows nothing of the work, so the run ends once, not checked, and says
// why. A report that claims the tests passed is still sent back, and once it claims nothing, a run that started no command
// has nothing to check.
func TestHarnessAmplifierTestProgramMissing(t *testing.T) {
	for _, claims := range []bool{false, true} {
		router := newHarnessScriptedRouter(t)
		world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{harnessToolBash: harnessToolSpecs[harnessToolBash]}, &HarnessArgs{Container: &harnessBareContainer{}})
		first := harnessToolsCall([3]string{"tests", harnessToolBash, `{"command":"go test ./..."}`})
		if claims {
			first = harnessTextCall("Tests passed.")
		}
		router.script(first, harnessTextCall("I stopped here, no test ran."))
		events := harnessAmplifierPrompt(t, world.agent(t, nil))
		calls := router.made()
		if len(calls) != 2 {
			t.Fatalf("claimed %t: %d calls", claims, len(calls))
		}
		data, _ := json.Marshal(calls[1])
		if strings.Contains(string(data), "Check failed. Repair the result before delivering it.") != claims {
			t.Errorf("claimed %t: the second request holds %s", claims, data)
		}
		var check, detail string
		for _, event := range events {
			if event.Type == HarnessEventAgentEnd {
				event.Decode("check", &check)
				event.Decode("checkDetail", &detail)
			}
		}
		want := "the tests could not run: go is not installed"
		if claims {
			want = "no independently checkable result"
		}
		if check != "none" || detail != want {
			t.Errorf("claimed %t: the run ended %q, %q", claims, check, detail)
		}
	}
	for command, want := range map[string]string{"go test ./...": "go", "cd app && CGO_ENABLED=0 go test ./...": "go", "make test": "make"} {
		if program := harnessTestProgram(command); program != want {
			t.Errorf("%q starts %q, want %q", command, program, want)
		}
	}
}

// The provider's own word that an answer was cut counts where its tokens do not show it: the answer goes on, and is not
// asked for again.
func TestHarnessAmplifierGoesOnFromTheProvidersCut(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, nil)
	cut := harnessTextCall("first half")
	for _, event := range cut.events {
		if event.Kind == InferEventUsage {
			event.Usage.outputCut = true
		}
	}
	router.script(cut, harnessTextCall("second half"), harnessTextCall("unexpected"))
	harnessAmplifierPrompt(t, world.agent(t, nil))
	requests := router.made()
	if len(requests) != 2 {
		t.Fatalf("%d calls for an answer in two halves", len(requests))
	}
	data, _ := json.Marshal(requests[1])
	if !strings.Contains(string(data), "first half") || !strings.Contains(string(data), "output token limit") {
		t.Errorf("the second call does not go on from the first: %s", data)
	}
}
