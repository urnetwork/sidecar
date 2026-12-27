//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What an agent does for a guest (harness_guest_tools.go): every tool is decided, a refused one never runs, nothing
// private is read or passed on, only priced and local models are called, all of it ends with the grant, and nothing from
// the agents' container starts more. Synthetic values only.

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

// A tool that counts its calls.
type harnessGuestTestTool struct {
	HarnessTool
	calls int
}

func (self *harnessGuestTestTool) Tier() string { return HarnessToolTierRead }

func (self *harnessGuestTestTool) Execute(context.Context, string, []byte, func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	self.calls += 1
	return &HarnessToolResult{Text: "ran", Trust: HarnessToolTrusted}, nil
}

// Runs one call of agent to the tool of this name and answers whether it ran.
func testGuestCall(t *testing.T, agent *harnessAgent, name string, args string) (bool, error) {
	t.Helper()
	call := agent.newLoopCall(agent.run, &HarnessPiToolCall{Id: NewId().String(), Name: name, Arguments: []byte(args)})
	return testGuestRun(t, call, name, args)
}

// Runs call.
func testGuestRun(t *testing.T, call *HarnessCall, name string, args string) (bool, error) {
	t.Helper()
	tool := &harnessGuestTestTool{}
	spec := &HarnessToolSpec{Name: name, Profiles: []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave}, BuiltIn: true}
	_, err := harnessRunToolCall(t.Context(), call, spec, tool, []byte(args), nil)
	return tool.calls == 1, err
}

// Every tool that a Harness can have is in the table, so one that is added fails here until it is decided. The ones that
// hand the work to something that can't count it, or reach another person, are refused by name.
func TestHarnessGuestToolsAreDecided(t *testing.T) {
	names := append(slices.Collect(maps.Keys(harnessToolSpecs)), slices.Collect(maps.Keys(harnessNetworkSearchSpecs))...)
	for _, name := range append(names, "mentor_ask") {
		if _, decided := harnessGuestTools[name]; decided == harnessGuestOutTools[name] {
			t.Errorf("%s: may it serve a teammate who only prompts this agent?", name)
		}
	}
	for _, name := range []string{harnessToolBash, "ssh_exec", "enclave_create", HarnessToolAgentLaunch, HarnessToolAgentPrompt,
		HarnessToolAgentStop, HarnessToolContinue, AgentToolSend, AgentToolBroadcast, HarnessToolMailRead, harnessMailSendName,
		ServiceToolCall, HarnessToolComputeBudgetRaise, WebFetchToolName, HarnessToolEvsWrite, HarnessToolRecordAppend,
		HarnessToolThreadFile} {
		if serves, decided := harnessGuestTools[name]; serves || !decided && !harnessGuestOutTools[name] {
			t.Errorf("%s serves a guest", name)
		}
	}
}

// A refused tool doesn't run for a guest, and one that nobody decided doesn't either. The person's own work has them all.
func TestHarnessGuestToolsRefuse(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	own := agent.newLoopCall(agent.run, &HarnessPiToolCall{Id: "own", Name: harnessToolBash, Arguments: []byte(`{}`)})
	agent.takeWork(testGuestOrigin(1), true)
	for name, serves := range harnessGuestTools {
		ran, err := testGuestCall(t, agent, name, `{"args":["status"]}`)
		if ran != serves || errors.Is(err, ErrHarnessGuestTool) == serves {
			t.Errorf("%s for a guest: ran %v, %v", name, ran, err)
		}
	}
	if ran, err := testGuestCall(t, agent, "somebody_elses_tool", `{}`); ran || !errors.Is(err, ErrHarnessGuestTool) {
		t.Errorf("a tool nobody decided: %v, %v", ran, err)
	}
	// a call that began for the person stays theirs, also where a guest comes into the run before it is made again
	if ran, err := testGuestRun(t, own, harnessToolBash, `{}`); !ran {
		t.Errorf("the person's own call: %v", err)
	}
	agent.takeWork(HarnessPersonOrigin(), true)
	for name := range harnessGuestTools {
		if ran, err := testGuestCall(t, agent, name, `{}`); !ran {
			t.Errorf("%s for the person: %v", name, err)
		}
	}
}

// Nothing private is read for a guest, and once the run has read some of it for the person, no search leaves for the guest.
func TestHarnessGuestToolsKeepPrivate(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	read := func() error {
		call := agent.newLoopCall(agent.run, &HarnessPiToolCall{Id: NewId().String(), Name: HarnessToolEvsRead, Arguments: []byte(`{}`)})
		return call.mark(t.Context(), HarnessMarkPrivate)
	}
	guest := testGuestOrigin(1)
	agent.takeWork(guest, true)
	if err := read(); !errors.Is(err, ErrHarnessGuestPrivate) {
		t.Errorf("a private read for a guest: %v", err)
	}
	if marks, err := agent.run.Marks(); err != nil || marks != 0 {
		t.Fatalf("the refused read marked the run %v, %v", marks, err)
	}
	if ran, err := testGuestCall(t, agent, WebSearchToolName, `{}`); !ran {
		t.Errorf("a search of a run that read nothing private: %v", err)
	}
	agent.takeWork(HarnessPersonOrigin(), true)
	if err := read(); err != nil {
		t.Fatal(err)
	}
	agent.takeWork(guest, true)
	if ran, err := testGuestCall(t, agent, WebSearchToolName, `{}`); ran || !errors.Is(err, ErrHarnessGuestPrivate) {
		t.Errorf("a search of a run that read something private: ran %v, %v", ran, err)
	}
}

// What others can read isn't written for a guest; a commit stays here. The person's own work writes it all.
func TestHarnessGuestWritesNothingOut(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	out := map[string][]string{HarnessToolEvsWrite: {`{}`}, HarnessToolEvsDelete: {`{}`}, HarnessToolRecordAppend: {`{}`},
		HarnessToolThreadFile: {`{}`}, HarnessToolReportProblem: {`{}`}, AgentToolClose: {`{}`},
		HarnessToolGit: {`{"args":["push"]}`, `{"args":["push","origin","main"]}`, `{"args":"push"}`},
		HarnessToolJj:  {`{"args":["git","push"]}`}}
	for _, guest := range []bool{true, false} {
		if guest {
			agent.takeWork(testGuestOrigin(1), true)
		} else {
			agent.takeWork(HarnessPersonOrigin(), true)
		}
		for name, each := range out {
			for _, args := range each {
				if ran, err := testGuestCall(t, agent, name, args); ran == guest || errors.Is(err, ErrHarnessGuestOut) != guest {
					t.Errorf("%s %s, for a guest %v: ran %v, %v", name, args, guest, ran, err)
				}
			}
		}
		for name, args := range map[string]string{HarnessToolGit: `{"args":["commit","-m","one"]}`, HarnessToolJj: `{"args":["describe","-m","one"]}`, "write": `{}`} {
			if ran, err := testGuestCall(t, agent, name, args); !ran {
				t.Errorf("%s, which stays here, for a guest %v: %v", name, guest, err)
			}
		}
	}
}

// No way starts a helper for a guest: a plan's step, a launch, or attempts side by side. The person's next prompt has them.
func TestHarnessGuestStartsNoHelper(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	launching := `{"goal":"g","steps":[{"id":"a","title":"a","agent":{"model":"m","instructions":"i"}}]}`
	agent.takeWork(testGuestOrigin(1), true)
	for _, args := range []string{launching, `{"steps":7}`} {
		if ran, err := testGuestCall(t, agent, AgentToolWorkPlan, args); ran || !errors.Is(err, ErrHarnessGuestTool) {
			t.Errorf("the plan %s for a guest: ran %v, %v", args, ran, err)
		}
	}
	if ran, err := testGuestCall(t, agent, AgentToolWorkPlan, `{"goal":"g","steps":[{"id":"a","title":"a","agent":null}]}`); !ran {
		t.Errorf("a plan for the agent itself: %v", err)
	}
	if child, err := world.harness.launch(t.Context(), agent.id, &HarnessLaunchSpec{Name: "helper", Model: agent.currentModel()}); child != nil || !errors.Is(err, ErrHarnessGuestTool) {
		t.Errorf("a launch for a guest: %v", err)
	}
	if count, _ := agent.attemptBudget(t.Context()); count != 0 {
		t.Errorf("%d attempts for a guest", count)
	}
	agent.takeWork(HarnessPersonOrigin(), true)
	if ran, err := testGuestCall(t, agent, AgentToolWorkPlan, launching); !ran {
		t.Errorf("the person's own plan: %v", err)
	}
	if _, err := world.harness.launch(t.Context(), agent.id, &HarnessLaunchSpec{Name: "helper", Model: agent.currentModel()}); errors.Is(err, ErrHarnessGuestTool) {
		t.Errorf("the person's own launch: %v", err)
	}
}

// The repository's test isn't run for a guest, who can have had it written, and the check says so rather than that it passed.
func TestHarnessGuestRunsNoTest(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	agent.repositoryTest = "make test"
	agent.takeWork(testGuestOrigin(1), true)
	if got := agent.outcome(t.Context(), "all checks passed"); got.status != "none" || !strings.Contains(got.detail, harnessGuestUntested) {
		t.Errorf("the check of a guest's work: %+v", got)
	}
}

// A network of which only the guest's grants are asked.
type harnessGuestTestNetwork struct {
	harnessDesignNetwork
	stands bool
}

func (self *harnessGuestTestNetwork) GuestStands(harnessGuest) bool { return self.stands }

// The grant's end stops tools and models alike, a free one too, whether its time came or it was taken back. A network
// that can't tell gives nothing.
func TestHarnessGuestEnds(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	guest := testGuestOrigin(harnessRunBudgetTestWorstCase)
	agent.takeWork(guest, true)
	selection, err := world.harness.modelEntry(t.Context(), agent.currentModel())
	if err != nil {
		t.Fatal(err)
	}
	local := &InferCatalogResolution{Name: "local", Entry: &InferCatalogEntry{Provider: "local", Kind: InferCatalogKindLocal}}
	check := func(name string, stands bool) {
		t.Helper()
		if ran, err := testGuestCall(t, agent, "read", `{}`); ran != stands || !stands && !errors.Is(err, ErrHarnessGuestEnded) {
			t.Errorf("%s: a tool ran %v, %v", name, ran, err)
		}
		for _, model := range []*InferCatalogResolution{selection, local} {
			hold, refused := agent.admitRunBudget(model)
			if (refused == nil) != stands || refused != nil && (refused.Budget != ComputeBudgetNameGuest || refused.Message != ErrHarnessGuestEnded.Error()) {
				t.Errorf("%s: %s is refused %v", name, model.Name, refused)
			}
			hold.release()
		}
		if capNanoUsd := agent.callBudgetChain()[0].CapNanoUsd; (capNanoUsd != 0) != stands {
			t.Errorf("%s: %d may be spent", name, capNanoUsd)
		}
	}
	check("before the end", true)
	network := &harnessGuestTestNetwork{stands: true}
	world.harness.network = network
	check("while the network has the grant", true)
	network.stands = false
	check("taken back", false)
	world.harness.network = struct{ harnessDesignNetwork }{}
	check("a network that can't tell", false)
	world.harness.network = nil
	agent.takeWork(&HarnessOrigin{Kind: HarnessOriginUnknown, work: &harnessWork{guests: []harnessGuest{{
		Grant: NewId(), LimitNanoUsd: harnessRunBudgetTestWorstCase, EndsMs: world.clock.Now().UnixMilli()}}}}, true)
	check("at the end", false)
}

// A model of the person's plan, of another harness's login, or one that nobody named serves no guest.
func TestHarnessGuestModels(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	kinds := []InferCatalogKind{InferCatalogKindPlan, InferCatalogKindAttached, InferCatalogKindSearch, ""}
	for _, guest := range []bool{false, true} {
		if guest {
			agent.takeWork(testGuestOrigin(harnessRunBudgetTestWorstCase), true)
		}
		for _, kind := range kinds {
			hold, refused := agent.admitRunBudget(&InferCatalogResolution{Name: "a model", Entry: &InferCatalogEntry{Kind: kind}})
			if hold != nil || (refused != nil) != guest || guest && (refused.Budget != ComputeBudgetNameGuest || refused.Message != ErrHarnessGuestModel.Error()) {
				t.Errorf("kind %q for a guest %v: %v", kind, guest, refused)
			}
		}
		if _, refused := agent.admitRunBudget(nil); (refused != nil) != guest {
			t.Errorf("no model for a guest %v: %v", guest, refused)
		}
	}
}

// A check that was reserved before the guest came into the run counts against their limit as it is sent, and isn't sent
// where the limit has no room for it.
func TestHarnessGuestPaysReservedReview(t *testing.T) {
	for _, limit := range []uint64{harnessRunBudgetTestWorstCase, harnessRunBudgetTestWorstCase - 1} {
		world := newHarnessTestWorld(t, nil, nil, nil)
		agent := world.agent(t, &HarnessAgentSpec{Budget: &HarnessBudget{Id: NewId(), RunNanoUsd: 3 * harnessRunBudgetTestWorstCase}}).(*harnessAgent)
		selection, err := world.harness.modelEntry(t.Context(), agent.currentModel())
		if err != nil {
			t.Fatal(err)
		}
		review, err := agent.reserveReview(selection)
		if err != nil {
			t.Fatal(err)
		}
		defer review.close()
		guest := testGuestOrigin(limit)
		agent.takeWork(guest, false)
		charge, err := review.start()
		if limit < harnessRunBudgetTestWorstCase {
			if !errors.Is(err, ErrBudgetExceeded) || testGuestRoom(world.runBudgets, guest) != limit {
				t.Errorf("past the limit: %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if room := testGuestRoom(world.runBudgets, guest); room != 0 {
			t.Errorf("while the check runs %d of the limit is left", room)
		}
		charge.record(harnessRunBudgetTestCharge)
		if err := charge.replace(); !errors.Is(err, ErrBudgetExceeded) {
			t.Errorf("a second call for one hold: %v", err)
		}
		charge.finish()
		if room := testGuestRoom(world.runBudgets, guest); room != limit-harnessRunBudgetTestCharge {
			t.Errorf("after the check %d of the limit is left", room)
		}
	}
}

// What a search costs counts against the limit of whom the call is for, and against no guest's for the person's own.
func TestHarnessGuestPaysToolPrice(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	budgets := func() []*ComputeBudget {
		call := agent.newLoopCall(agent.run, &HarnessPiToolCall{Id: NewId().String(), Name: WebSearchToolName, Arguments: []byte(`{}`)})
		return harnessGuestBudgetsOf(harnessCallContext(t.Context(), call))
	}
	if held := budgets(); len(held) != 0 {
		t.Errorf("the person's own search: %+v", held)
	}
	guest := testGuestOrigin(7)
	agent.takeWork(guest, true)
	if held := budgets(); len(held) != 1 || held[0].SubjectId != guest.work.guests[0].Grant || held[0].CapNanoUsd != 7 {
		t.Errorf("a guest's search: %+v", held)
	}
	if held := harnessGuestBudgetsOf(t.Context()); len(held) != 0 {
		t.Errorf("a search of no call: %+v", held)
	}
}

// Whatever may come of a guest's text from outside the Harness opens and prompts nothing: a caller under the run that
// works for them, and in the agents' container any caller while one does.
func TestHarnessGuestOutside(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent, other := world.agent(t, nil).(*harnessAgent), world.agent(t, nil).(*harnessAgent)
	if err := world.harness.outsideRefusal(agent.run.Id()); err != nil {
		t.Fatalf("the person's own run: %v", err)
	}
	agent.takeWork(testGuestOrigin(1), true)
	if err := world.harness.outsideRefusal(agent.run.Id()); !errors.Is(err, ErrHarnessGuestCaller) {
		t.Errorf("a caller under the guest's run: %v", err)
	}
	if err := errors.Join(world.harness.outsideRefusal(other.run.Id()), world.harness.outsideRefusal()); err != nil {
		t.Errorf("callers on a device, where an agent has no shell: %v", err)
	}
	runId := agent.run.Id()
	if _, err := world.harness.StartSubagent(t.Context(), &HarnessSubagentStart{Asker: &RunAsker{RunId: &runId}, Model: harnessTestModel, Task: "go"}); !errors.Is(err, ErrHarnessGuestCaller) {
		t.Errorf("another harness under the guest's run: %v", err)
	}
	world.harness.container = struct{ HarnessContainer }{}
	if err := world.harness.outsideRefusal(); err != nil {
		t.Errorf("in the container while no agent works: %v", err)
	}
	agent.stateLock.Lock()
	agent.running = true
	agent.stateLock.Unlock()
	if err := world.harness.outsideRefusal(other.run.Id()); !errors.Is(err, ErrHarnessGuestCaller) {
		t.Errorf("in the container while one works for a guest: %v", err)
	}
	agent.stateLock.Lock()
	agent.running = false
	agent.stateLock.Unlock()
	world.harness.container = nil
}

var _ harnessGuestNetwork = (*harnessGuestTestNetwork)(nil)

// The end is judged by the clock the Harness keeps, to the millisecond.
func TestHarnessGuestEndsOnTheHarnessClock(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	ends := world.clock.Now().Add(time.Minute)
	guest := harnessGuest{Grant: NewId(), LimitNanoUsd: 1, EndsMs: ends.UnixMilli()}
	if !world.harness.guestStands(guest) {
		t.Error("ended before its time")
	}
	world.clock.Advance(time.Minute)
	if world.harness.guestStands(guest) {
		t.Error("stands past its end")
	}
}
