//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Only records commands. The two workers see disjoint directories and
// the fake publishes only the selected patch. No process is executed.
type harnessAttemptContainer struct {
	stateLock sync.Mutex
	roots     map[string]bool
	clones    []string
	applied   string
	// The copies a worker's own command reached.
	written []string
	// Whether the test fails in the first copy.
	failing bool
}

// What a worker runs to change its copy.
const harnessAttemptWrite = "echo done > result.txt"

// Advertise the fixed workspace layout used in the test inventory.
func (self *harnessAttemptContainer) Plan() *EnclaveContainerPlan { return nil }

// Report a passing check in every copy. Distinct diffs force a tie break.
func (self *harnessAttemptContainer) Exec(ctx context.Context, spec *EnclaveContainerExec) (EnclaveContainerProcess, error) {
	cmd := spec.Argv[len(spec.Argv)-1]
	result := &testHarnessBashProcess{exited: make(chan struct{})}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch {
	case cmd == harnessEnvironmentProbe:
		if spec.Dir == "" {
			fmt.Fprint(spec.Stdout, "workspace\n")
		}
		fmt.Fprint(spec.Stdout, "go\nLinux\n")
	case strings.HasPrefix(cmd, "git clone "):
		fields := strings.Fields(cmd)
		self.clones = append(self.clones, fields[len(fields)-1])
	case cmd == "go test ./..." && strings.HasPrefix(spec.Dir, "/tmp/"):
		self.roots[spec.Dir] = true
		if self.failing && spec.Dir == self.clones[0] {
			fmt.Fprint(spec.Stdout, "FAIL\n")
			result.exit(1)
		}
	case cmd == harnessAttemptWrite && spec.Argv[1] != "-n":
		self.written = append(self.written, spec.Dir)
	case strings.HasPrefix(cmd, harnessCheckoutStart) && strings.Contains(cmd, "Original checks"):
		// the tree and the commit an agent that holds the plan pins before its first command
		fmt.Fprintln(spec.Stdout, strings.Repeat("a", 40)+"\n"+strings.Repeat("d", 40))
	case strings.Contains(cmd, "git add -A"):
		fmt.Fprint(spec.Stdout, "fixture patch from ", strings.Fields(cmd)[1])
	case strings.Contains(cmd, "git apply --binary"):
		self.applied = cmd
	}
	result.exit(0)
	return result, nil
}

// Admission needs both the signed measurement and the available balance.
func TestHarnessAttemptsPickPassingCopy(t *testing.T) {
	for _, variant := range []string{"eligible", "disabled", "budget"} {
		model := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
		model.HarnessStrength = HarnessStrengthStrong
		model.Amplifiers = InferAmplifiers{ParallelAttempts: 2}
		model.policyModel = &inferCatalogPolicyModel{provider: model.Provider, model: model.Model, kind: model.Kind, label: model.Label, defaultEffort: model.DefaultEffort, providerEffort: model.DefaultEffort, providerModelId: model.Remote.ProviderModelId, harnessStrength: model.HarnessStrength, amplifiers: model.Amplifiers}
		router := newHarnessScriptedRouter(t, model)
		container := &harnessAttemptContainer{roots: map[string]bool{}}
		world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{harnessToolBash: harnessToolSpecs[harnessToolBash], HarnessToolAgentLaunch: harnessToolSpecs[HarnessToolAgentLaunch]}, &HarnessArgs{Container: container})
		budget := harnessRunBudgetTestWorstCase * 8
		if variant == "budget" {
			budget = harnessRunBudgetTestWorstCase
		}
		agent := world.agent(t, &HarnessAgentSpec{Name: "planner", SingleAttempt: variant == "disabled", Budget: &HarnessBudget{Id: NewId(), RunNanoUsd: budget}})
		if variant == "eligible" {
			router.script(harnessTextCall("first copy"), harnessTextCall("second copy"), harnessTextCall("2"))
		}
		router.script(harnessTextCall("Tests passed."))
		events := harnessAmplifierPrompt(t, agent)
		var attempts, metered []HarnessAttempt
		promptTurn := 0
		children := map[string]bool{}
		for _, e := range events {
			if meter := e.TurnMeter(); meter != nil && e.Agent == agent.Id().String() {
				metered, promptTurn = meter.Attempts, meter.PromptTurn
			}
			if e.Type == HarnessEventAgentSettled && e.Agent != agent.Id().String() {
				children[e.Agent] = true
			}
			if e.Type == HarnessEventAgentEnd && e.Agent == agent.Id().String() {
				e.Decode("attempts", &attempts)
			}
		}
		if variant != "eligible" {
			if len(children) != 0 || len(attempts) != 0 || len(container.clones) != 0 || len(router.made()) != 1 {
				t.Fatalf("%s launched attempts %+v", variant, attempts)
			}
			continue
		}
		if len(children) != 2 || len(attempts) != 2 || attempts[0].Status != "passed" || attempts[1].Status != "selected" || attempts[0].Run == attempts[1].Run || attempts[0].NanoUsd != 1000 || attempts[1].NanoUsd != 1000 {
			worker := agent.(*harnessAgent)
			count, _ := worker.attemptBudget(t.Context())
			t.Fatalf("attempt receipts %+v, eligible %d, profile %s, test %q, directory %q, copies %v, calls %d, stop %s", attempts,
				count, worker.profile, worker.repositoryTest, worker.enclaveDir, container.clones, len(router.made()), worker.lastStopReason)
		}
		// the run answered with no tool, so the answer's own usage carries the meter
		if !slices.Equal(metered, attempts) {
			t.Fatalf("the meter shows the attempts %+v, want %+v", metered, attempts)
		}
		// the attempts were the prompt's first turn, whose number the cap bounds
		if promptTurn != 1 {
			t.Fatalf("the meter shows turn %d of the prompt, want 1", promptTurn)
		}
		if len(container.roots) != 2 || len(container.clones) != 2 || !strings.Contains(container.applied, container.clones[1]) || len(router.made()) != 4 {
			t.Fatalf("roots %v, copies %v, publish %q", container.roots, container.clones, container.applied)
		}
	}
}

// A strong harness refuses every write before the first plan, and a shorter
// tool list cannot waive that. So each worker is offered the plan, whether its
// parent holds the profile's tools or names some without it, and its command
// reaches its own copy.
func TestHarnessAttemptsPlanBeforeWriting(t *testing.T) {
	for _, named := range [][]string{nil, {harnessToolBash, HarnessToolAgentLaunch}} {
		model := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
		model.HarnessStrength = HarnessStrengthStrong
		model.Amplifiers = InferAmplifiers{ParallelAttempts: 2}
		model.policyModel = &inferCatalogPolicyModel{provider: model.Provider, model: model.Model, kind: model.Kind, label: model.Label, defaultEffort: model.DefaultEffort, providerEffort: model.DefaultEffort, providerModelId: model.Remote.ProviderModelId, harnessStrength: model.HarnessStrength, amplifiers: model.Amplifiers}
		router := newHarnessScriptedRouter(t, model)
		container := &harnessAttemptContainer{roots: map[string]bool{}}
		tools := map[string]*HarnessToolSpec{}
		for _, name := range []string{harnessToolBash, HarnessToolAgentLaunch, AgentToolWorkPlan} {
			tools[name] = harnessToolSpecs[name]
		}
		world := newHarnessTestWorld(t, router, tools, &HarnessArgs{Container: container})
		agent := world.agent(t, &HarnessAgentSpec{Name: "planner", Tools: named,
			Budget: &HarnessBudget{Id: NewId(), RunNanoUsd: harnessRunBudgetTestWorstCase * 12}})
		if _, _, held := agent.(*harnessAgent).toolSet.tool(AgentToolWorkPlan); held != (named == nil) {
			t.Fatalf("a parent naming %q holds the plan: %t", named, held)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		t.Cleanup(cancel)
		// both workers ask before either is answered, so each takes one plan and one ending
		both := make(chan struct{})
		for range 2 {
			planned := harnessToolsCall([3]string{"plan", AgentToolWorkPlan, `{"goal":"Write the result","done":"The tests pass","first_pass":["result"],"deadline":"in an hour"}`},
				[3]string{"write", harnessToolBash, fmt.Sprintf(`{"command":%q}`, harnessAttemptWrite)})
			planned.release = both
			router.script(planned)
		}
		router.script(harnessTextCall("first copy"), harnessTextCall("second copy"), harnessTextCall("2"), harnessTextCall("Tests passed."))
		go func() {
			defer close(both)
			for range 2 {
				select {
				case <-router.called:
				case <-ctx.Done():
				}
			}
		}()
		// Nothing listens to the agents here. A listener is owed each plan's last
		// report, which waits for a clock that stands still in this test.
		if err := errors.Join(agent.Prompt(ctx, "Write the result.", nil), agent.WaitForIdle(ctx)); err != nil {
			t.Fatalf("a parent naming %q: %v", named, err)
		}
		if reason := agent.(*harnessAgent).lastStopReason; reason != HarnessStopEnded {
			t.Fatalf("a parent naming %q ended as %s", named, reason)
		}
		slices.Sort(container.written)
		if slices.Sort(container.clones); len(container.clones) != 2 || !slices.Equal(container.written, container.clones) {
			t.Fatalf("under a parent naming %q the workers wrote in %v of their copies %v", named, container.written, container.clones)
		}
		for _, request := range router.made()[:2] {
			for _, name := range []string{harnessToolBash, AgentToolWorkPlan} {
				if !slices.ContainsFunc(request.Tools, func(tool *InferTool) bool { return tool.Name == name }) {
					t.Fatalf("under a parent naming %q a worker was not offered %s", named, name)
				}
			}
		}
	}
}

// A strong model the bench measured two attempts for, as the signed policy says it.
func testHarnessAttemptsModel() *InferCatalogEntry {
	model := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
	model.HarnessStrength = HarnessStrengthStrong
	model.Amplifiers = InferAmplifiers{ParallelAttempts: 2}
	model.policyModel = &inferCatalogPolicyModel{provider: model.Provider, model: model.Model, kind: model.Kind, label: model.Label, defaultEffort: model.DefaultEffort, providerEffort: model.DefaultEffort, providerModelId: model.Remote.ProviderModelId, harnessStrength: model.HarnessStrength, amplifiers: model.Amplifiers}
	return model
}

// The person's app follows each worker's run too. A worker whose test keeps
// failing is one result of two, so it ends without a question to them.
func TestHarnessAttemptsFailWithoutAsking(t *testing.T) {
	router := newHarnessScriptedRouter(t, testHarnessAttemptsModel())
	container := &harnessAttemptContainer{roots: map[string]bool{}, failing: true}
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{harnessToolBash: harnessToolSpecs[harnessToolBash], HarnessToolAgentLaunch: harnessToolSpecs[HarnessToolAgentLaunch]}, &HarnessArgs{Container: container})
	agent := world.agent(t, &HarnessAgentSpec{Name: "planner", Budget: &HarnessBudget{Id: NewId(), RunNanoUsd: harnessRunBudgetTestWorstCase * 8}})
	// no worker is answered until the app watches it
	watched := make(chan struct{})
	spawned := 0
	t.Cleanup(agent.Subscribe(func(event *HarnessEvent) {
		run := Id{}
		if event.Type != HarnessEventAgentSpawned || !event.Decode("run", &run) {
			return
		}
		agent.(*harnessAgent).harness.ui.AttachPerson(run)
		if spawned++; spawned == 2 {
			close(watched)
		}
	}))
	// the failed check goes back once in each of its worker's three goes, and the copy that passes is answered once
	for index := range 2*3 + 1 {
		call := harnessTextCall("Done")
		if index < 2 {
			call.release = watched
		}
		router.script(call)
	}
	router.script(harnessTextCall("Tests passed."))
	var attempts []HarnessAttempt
	for _, event := range harnessAmplifierPrompt(t, agent) {
		switch event.Type {
		case HarnessEventUiRequest:
			t.Fatalf("a worker asked the person: %s", event.Field("title"))
		case HarnessEventAgentEnd:
			event.Decode("attempts", &attempts)
		}
	}
	if len(attempts) != 2 || attempts[0].Status != "failed" || attempts[0].NanoUsd != 6000 || attempts[1].Status != "selected" || attempts[1].NanoUsd != 1000 {
		t.Fatalf("the attempts ended as %+v", attempts)
	}
}

// The member's review switch is on for the agents an agent launches. An attempt is none of them: its test alone checks
// it, and it neither waits for a reviewer nor ends for want of one.
func TestHarnessAttemptsTakeNoReviewer(t *testing.T) {
	router := newHarnessScriptedRouter(t, testHarnessAttemptsModel())
	container := &harnessAttemptContainer{roots: map[string]bool{}}
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{harnessToolBash: harnessToolSpecs[harnessToolBash], HarnessToolAgentLaunch: harnessToolSpecs[HarnessToolAgentLaunch]}, &HarnessArgs{Container: container})
	world.harness.reviewSettings = func(context.Context) (*harnessReviewSettings, error) {
		return &harnessReviewSettings{defaultChoice: harnessReviewChoice{Reviewer: HarnessReviewer{Model: "auto", On: true}}}, nil
	}
	agent := world.agent(t, &HarnessAgentSpec{Name: "planner", Budget: &HarnessBudget{Id: NewId(), RunNanoUsd: harnessRunBudgetTestWorstCase * 8}})
	router.script(harnessTextCall("first copy"), harnessTextCall("second copy"), harnessTextCall("2"), harnessTextCall("Tests passed."))
	var attempts []HarnessAttempt
	for _, event := range harnessAmplifierPrompt(t, agent) {
		if event.Type == HarnessEventAgentEnd && event.Agent == agent.Id().String() {
			event.Decode("attempts", &attempts)
		}
	}
	if len(attempts) != 2 || attempts[0].Status != "passed" || attempts[1].Status != "selected" {
		t.Fatalf("the attempts ended as %+v", attempts)
	}
}

// A mentor that costs more than its worker picks among the passing diffs also
// where the workers spent their whole shares. A budget one unit short of that
// makes a single attempt.
func TestHarnessAttemptsFundTheMentorsChoice(t *testing.T) {
	const priceRatio = 4
	for _, short := range []uint64{0, 1} {
		mentor := testInferRemoteEntry("engy", "mentor", ComputeLabelA1, InferEffortHigh)
		mentor.Remote.InputNanoUsdPerMillion *= priceRatio
		mentor.Remote.OutputNanoUsdPerMillion *= priceRatio
		router := newHarnessScriptedRouter(t, testHarnessAttemptsModel(), mentor)
		container := &harnessAttemptContainer{roots: map[string]bool{}}
		world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{harnessToolBash: harnessToolSpecs[harnessToolBash], HarnessToolAgentLaunch: harnessToolSpecs[HarnessToolAgentLaunch]}, &HarnessArgs{Container: container})
		// a call of each worker's and of their parent's, the mentor's choice and its delivery consult
		agent := world.agent(t, &HarnessAgentSpec{Name: "planner", Mentor: "engy-mentor-high",
			Budget: &HarnessBudget{Id: NewId(), RunNanoUsd: harnessRunBudgetTestWorstCase*(2+1+2*priceRatio) - short}})
		if short == 0 {
			for range 2 {
				router.script(harnessRunBudgetTextCall("Done", harnessRunBudgetTestWorstCase))
			}
			router.script(harnessTextCall("2"))
		}
		router.script(harnessTextCall("Tests passed."), harnessTextCall("PASS"))
		var attempts []HarnessAttempt
		for _, event := range harnessAmplifierPrompt(t, agent) {
			if event.Type == HarnessEventAgentEnd && event.Agent == agent.Id().String() {
				event.Decode("attempts", &attempts)
			}
		}
		if short != 0 {
			if len(attempts) != 0 || len(container.clones) != 0 {
				t.Fatalf("a budget %d short made the attempts %+v", short, attempts)
			}
			continue
		}
		if len(attempts) != 2 || attempts[0].Status != "passed" || attempts[1].Status != "selected" {
			t.Fatalf("the mentor chose the second diff, and the attempts ended as %+v", attempts)
		}
	}
}

// The child may finish another successful prompt before its parent chooses a
// patch. A passing check belongs only to the prompt whose idle signal fired.
func TestHarnessAttemptsRejectLaterVerdict(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{"write": harnessToolSpecs["write"]}, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	launch := func(file string) *harnessAttempt {
		t.Helper()
		body := fmt.Sprintf("{\"path\":%q,\"content\":\"{}\"}", file)
		router.script(harnessToolsCall([3]string{file, "write", body}), harnessTextCall("Done"),
			harnessTextCall(testRubricAnswer("{}", "valid object", true)))
		idle, err := agent.promptWithIdle(t.Context(), HarnessPersonOrigin(), "Write "+file, nil)
		if err != nil {
			t.Fatal(err)
		}
		select {
		case <-idle:
		case <-t.Context().Done():
			t.Fatal(t.Context().Err())
		}
		return &harnessAttempt{agent: agent, idle: idle}
	}
	first := launch("one.json")
	if !first.passed() {
		t.Fatal("lost the first independent verdict")
	}
	second := launch("two.json")
	if !second.passed() || first.passed() {
		t.Fatal("a later successful prompt authorized an earlier attempt")
	}
}
