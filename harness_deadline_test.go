//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Scripted model turns and an explicit clock exercise first-pass authority,
// proposal correction and the hard stop with no provider or real account.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// DUE-1. Only the person's request sets a time. The model cannot replace
// it by putting another time in a work_plan tool call.
func TestHarnessDeadlinePersonBeforeFirstWrite(t *testing.T) {
	var writes atomic.Int64
	edit := harnessLoopTool("edit", "", HarnessToolTierWrite, func(context.Context, []byte) (*HarnessToolResult, error) {
		writes.Add(1)
		return &HarnessToolResult{Text: "changed", Trust: HarnessToolTrusted}, nil
	})
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan], edit.Name: edit,
	}, nil)
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, agent)
	started := world.clock.Now()
	const plan = `{"goal":"Fix login","done":"Login test passes","first_pass":["fix"],"deadline":"tomorrow","estimate":12,"later":[{"text":"cleanup","kind":"offer","why":"readability"}],"steps":[{"id":"fix","title":"Fix login","state":"doing","estimate":12,"makes":["login.go"]}]}`
	world.router.script(harnessToolsCall([3]string{"before", "edit", `{"path":"login.go"}`}),
		harnessToolsCall([3]string{"plan", AgentToolWorkPlan, plan}),
		harnessToolsCall([3]string{"after", "edit", `{"path":"login.go"}`}), harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "Fix the login bug in 20 minutes")
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	calls := world.router.made()
	if len(calls) != 4 || writes.Load() != 1 || !strings.Contains(testHarnessAskToolText(t, calls[1], "before"), "first_pass") {
		t.Fatalf("write gate %d model calls and %d writes", len(calls), writes.Load())
	}
	reading, err := world.harness.Deadline(agent.id, agent.run.Id())
	if err != nil || reading.Source != HarnessDeadlinePerson || !reading.Due.Equal(started.Add(20*time.Minute)) || reading.LaterCount != 1 {
		t.Fatalf("deadline %+v, %v", reading, err)
	}
	zone := time.FixedZone("local", -6*60*60)
	now := time.Date(2026, time.March, 21, 15, 0, 0, 0, zone)
	for text, span := range map[string]time.Duration{"By 5 pm": 2 * time.Hour, "in an hour": time.Hour, "in 1 day": 24 * time.Hour} {
		if due := harnessRequestDeadline(text, now.UTC(), zone); !due.Equal(now.Add(span)) {
			t.Fatalf("%s became %v", text, due)
		}
	}
}

// A summary the Harness asks for is the agent's account of what it did, no step towards the new prompt, so it needs no
// plan of that prompt (CACHE-1, DESIGN-COMPUTE 20.6 and 33.6). The prompt's own first write still does.
func TestHarnessDeadlineSummaryNeedsNoPlan(t *testing.T) {
	ran := map[string]int{}
	tools := map[string]*HarnessToolSpec{AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]}
	for _, name := range []string{AgentToolSummary, "edit"} {
		tools[name] = harnessLoopTool(name, "", HarnessToolTierWrite, func(context.Context, []byte) (*HarnessToolResult, error) {
			ran[name] += 1
			return &HarnessToolResult{Text: name + " ran", Trust: HarnessToolTrusted}, nil
		})
	}
	world := newHarnessTestWorld(t, nil, tools, nil)
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"summary", AgentToolSummary, `{"text":"The login test passes."}`}),
		harnessToolsCall([3]string{"change", "edit", `{"path":"login.go"}`}), harnessTextCall("It still passes."))
	harnessPromptIdle(t, agent, "Check it once more.")
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	calls := world.router.made()
	if len(calls) != 3 || ran[AgentToolSummary] != 1 || ran["edit"] != 0 {
		t.Fatalf("%d model calls, and the tools ran %v", len(calls), ran)
	}
	if summary, change := testHarnessAskToolText(t, calls[2], "summary"), testHarnessAskToolText(t, calls[2], "change"); summary != AgentToolSummary+" ran" ||
		!strings.Contains(change, errHarnessFirstPass.Error()) {
		t.Fatalf("the summary answered %q, and the prompt's first write %q", summary, change)
	}
}

// A tool that only fetches in one of its calls.
type testHarnessFetchingTool struct {
	HarnessTool
}

func (*testHarnessFetchingTool) fetches(args []byte) bool {
	return strings.Contains(string(args), "clone")
}

// Bringing a project into the workspace is how an agent reads it, so it comes before the plan of what it understood.
// A commit still waits for that (CO-249).
func TestHarnessFetchingComesBeforeThePlan(t *testing.T) {
	ran := []string{}
	fetching := harnessLoopTool(HarnessToolGit, "", HarnessToolTierWrite, func(_ context.Context, args []byte) (*HarnessToolResult, error) {
		ran = append(ran, string(args))
		return &HarnessToolResult{Text: "done", Trust: HarnessToolTrusted}, nil
	})
	made := fetching.New
	fetching.New = func(harness *Harness) (HarnessTool, error) {
		tool, err := made(harness)
		return &testHarnessFetchingTool{HarnessTool: tool}, err
	}
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan], HarnessToolGit: fetching}, nil)
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, agent)
	const clone = `{"args":["clone","ur://orchard/lantern"]}`
	world.router.script(harnessToolsCall([3]string{"clone", HarnessToolGit, clone}),
		harnessToolsCall([3]string{"commit", HarnessToolGit, `{"args":["commit","-am","Later"]}`}), harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "Turn the light off later.")
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	calls := world.router.made()
	if len(calls) != 3 || len(ran) != 1 || ran[0] != clone || !strings.Contains(testHarnessAskToolText(t, calls[2], "commit"), errHarnessFirstPass.Error()) {
		t.Fatalf("%d model calls, and git ran %v", len(calls), ran)
	}
}

// DUE-2. A proposal has exactly one correction, a cap and explicit removal.
func TestHarnessDeadlineCorrectedProposal(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	agent.controls.DeadlineEstimatePercent = 125
	now := world.clock.Now()
	const plan = `{"goal":"Sort notes","done":"Notes are in folders","first_pass":["sort"],"deadline":"propose","estimate":12,"steps":[{"id":"sort","title":"File notes","state":"doing","estimate":12,"makes":["folders"]}]}`
	harnessWorkPrompt(t, world, agent, [3]string{"plan", AgentToolWorkPlan, plan})
	reading, err := world.harness.Deadline(agent.id, agent.run.Id())
	if err != nil || reading.Source != HarnessDeadlineProposal || reading.EstimateMinutes != 15 || !reading.Due.Equal(now.Add(30*time.Minute)) {
		t.Fatalf("proposal %+v, %v", reading, err)
	}
	initial := agent.deadlineMeter(now.Add(8 * time.Minute))
	if text := initial.text(); text != "8 of 30 min · first pass 0 of 1 · about 15 min for it" {
		t.Fatalf("meter %s", text)
	}
	extended, err := world.harness.ChangeDeadline(t.Context(), agent.id, agent.run.Id(), HarnessDeadlineChange{Extend: 15 * time.Minute})
	if err != nil || !extended.Due.Equal(now.Add(45*time.Minute)) || initial.Window != 30 || extended.Source != HarnessDeadlinePerson {
		t.Fatalf("extended %+v, earlier %+v, %v", extended, initial, err)
	}
	removed, err := world.harness.ChangeDeadline(t.Context(), agent.id, agent.run.Id(), HarnessDeadlineChange{Remove: true})
	if err != nil || !removed.Due.IsZero() || agent.deadlineMeter(now) != nil {
		t.Fatalf("removed %+v, %v", removed, err)
	}
	if _, err := world.harness.ChangeDeadline(t.Context(), agent.id, agent.run.Id(), HarnessDeadlineChange{}); err == nil {
		t.Fatal("omitted action removed a deadline")
	}
	harnessWorkPrompt(t, world, agent, [3]string{"long", AgentToolWorkPlan, strings.ReplaceAll(plan, ":12", ":180")})
	reading, err = world.harness.Deadline(agent.id, agent.run.Id())
	if err != nil || !reading.Due.Equal(now.Add(4*time.Hour)) {
		t.Fatalf("proposal cap %+v, %v", reading, err)
	}
}

// DUE-3, DUE-6 and DUE-9. Finalize and wrap-up are enforced on the host,
// and the phase-only framing cannot bypass either limit.
func TestHarnessDeadlineTiersAndLaterCutoff(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	start := world.clock.Now()
	agent.startDeadline(&harnessInput{requested: start, text: "in one hour", origin: HarnessPersonOrigin()})
	later := AgentWorkStep{Id: "polish", Pass: AgentWorkLater, Estimate: 15}
	if err := agent.canStartStep(later, agent.deadlineSnapshot(start), start); err == nil {
		t.Fatal("later work started before the first pass")
	}
	agent.deadline.lock.Lock()
	agent.deadline.current.FirstReady = start.Add(20 * time.Minute)
	agent.deadline.lock.Unlock()
	at := start.Add(30 * time.Minute)
	if err := agent.canStartStep(later, agent.deadlineSnapshot(at), at); err == nil {
		t.Fatal("later work would overrun finalize")
	}
	later.Estimate = 10
	if err := agent.canStartStep(later, agent.deadlineSnapshot(at), at); err != nil {
		t.Fatal(err)
	}
	for minute, phase := range map[int]string{42: "finalize", 54: "wrap-up", 60: "stop"} {
		now := start.Add(time.Duration(minute) * time.Minute)
		reading := agent.deadlineSnapshot(now)
		if reading.Phase != phase || agent.canStartStep(later, reading, now) == nil {
			t.Fatalf("minute %d: %+v", minute, reading)
		}
	}
	agent.controls.DeadlineClock = "phase"
	if got := agent.deadlineMeter(start.Add(54 * time.Minute)).text(); got != "wrap-up" {
		t.Fatal(got)
	}
	for span, window := range map[time.Duration]time.Duration{5 * time.Minute: time.Minute, 4 * time.Hour: 10 * time.Minute} {
		reading, err := agent.changeDeadline(start, HarnessDeadlineChange{Due: start.Add(span)})
		if err != nil || reading.Due.Sub(reading.WrapAt) != window {
			t.Fatalf("%v: %+v, %v", span, reading, err)
		}
	}
}

// DUE-3. The refusal reads as the design writes it, however many steps are open.
func TestHarnessDeadlineNamesOpenSteps(t *testing.T) {
	for want, ids := range map[string][]string{
		"step 1 is": {"1"}, "steps 1 and 2 are": {"1", "2"}, "steps 1, 2 and 3 are": {"1", "2", "3"},
	} {
		if got := harnessOpenSteps(ids); got != want {
			t.Errorf("%v read %q, want %q", ids, got, want)
		}
	}
}

// DUE-10. A grace is a single interval for the known remaining critical
// path. Missing outputs, investigations and excessive work fail closed.
func TestHarnessDeadlineGraceKnownPath(t *testing.T) {
	for _, task := range []struct {
		title   string
		minutes int
		makes   string
		grace   bool
	}{
		{title: "update tests", minutes: 7, makes: "login_test.go", grace: true},
		{title: "find why tests flake", minutes: 7, makes: "notes", grace: false},
		{title: "update tests", minutes: 14, makes: "login_test.go", grace: false},
		{title: "update tests", minutes: 7, grace: false},
	} {
		world, value := newHarnessWorkEventWorld(t, nil)
		agent := value.(*harnessAgent)
		start := world.clock.Now()
		agent.startDeadline(&harnessInput{requested: start, text: "in 40 minutes", origin: HarnessPersonOrigin()})
		step := AgentWorkStep{Id: "tests", Title: task.title, Estimate: task.minutes, State: AgentWorkDoing}
		if task.makes != "" {
			step.Makes = []string{task.makes}
		}
		work := &agent.run.work
		work.stateLock.Lock()
		work.current = &agentWorkGoal{goal: "login", steps: []agentWorkStepState{{step: step}}}
		work.stateLock.Unlock()
		world.clock.Advance(40 * time.Minute)
		end := agent.deadlineBoundary(t.Context())
		reading := agent.deadlineSnapshot(world.clock.Now())
		if !task.grace {
			if end == nil || !reading.GraceEnd.IsZero() {
				t.Fatalf("unexpected grace for %+v: %+v", task, reading)
			}
			continue
		}
		if end != nil || reading.Phase != "Overdue" || !reading.GraceEnd.Equal(start.Add(50*time.Minute)) {
			t.Fatalf("grace %+v, end %+v", reading, end)
		}
		world.clock.Advance(10 * time.Minute)
		if agent.deadlineBoundary(t.Context()) == nil {
			t.Fatal("grace repeated")
		}
	}
}

// DUE-4 and DUE-5. A real work plan and a real file mutation precede
// independent checks. The later change is admitted only as a follow-up.
func TestHarnessDeadlineDeliversBeforeLaterItem(t *testing.T) {
	var notices atomic.Int64
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		"write": harnessToolSpecs["write"], AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
	}, &HarnessArgs{FirstPassWake: func() { notices.Add(1) }})
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, agent)
	const plan = `{"goal":"Prepare the report","done":"The report parses","first_pass":["report"],"estimate":8,"deadline":"20 minutes","later":[{"text":"Index","kind":"do","why":"navigation"},{"text":"Archive","kind":"offer","why":"backup"}],"steps":[{"id":"report","title":"Report","state":"doing","makes":["report.json"],"estimate":8},{"id":"index","title":"Index","state":"todo","pass":"later","estimate":1,"makes":["index.json"]}]}`
	world.router.script(
		harnessToolsCall([3]string{"plan", AgentToolWorkPlan, plan}),
		harnessToolsCall([3]string{"write-report", "write", `{"path":"report.json","content":"{}"}`}),
		harnessToolsCall([3]string{"done", AgentToolWorkPlan, strings.Replace(plan, `"state":"doing"`, `"state":"done"`, 1)}),
		harnessTextCall("The report is ready."),
		harnessTextCall(`[{"criterion":"report parses","met":true,"evidence":"{}"}]`),
		harnessToolsCall([3]string{"write-index", "write", `{"path":"index.json","content":"[]"}`}),
		harnessTextCall("The index is ready."),
	)
	harnessPromptIdle(t, agent, "Prepare the report in 20 minutes")
	events := log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	calls := world.router.made()
	if len(calls) != 7 {
		t.Fatalf("expected six model turns and one independent check, got %d calls", len(calls))
	}
	check, err := json.Marshal(calls[4].Messages)
	if err != nil || len(calls[4].Tools) != 0 || !strings.Contains(string(check), "Grade the result.") || !strings.Contains(string(check), "report.json") {
		t.Fatalf("unexpected first-pass check %s, %v", check, err)
	}
	if result := testHarnessAskToolText(t, calls[6], "write-index"); !strings.Contains(result, "Successfully wrote") {
		t.Fatalf("index write failed: %s", result)
	}
	green, later := 0, 0
	for i, event := range events {
		switch event.Type {
		case HarnessEventFirstPass:
			var result HarnessPassResult
			var run string
			if !event.Decode("run", &run) || run != agent.run.Id().String() || event.Agent != agent.id.String() {
				t.Fatalf("notice crossed run or agent: %s %s", run, event.Agent)
			}
			if green != 0 || !event.Decode("first_pass", &result) || !result.Notice || result.Stage != "delivered" || result.Checkpoint == "" || world.journal.node(agent.run.Id(), result.Checkpoint) == nil {
				t.Fatalf("delivery %+v", result)
			}
			green = i
		case HarnessEventLaterStep:
			var result HarnessPassResult
			if !event.Decode("later_step", &result) || result.Stage != "kept" {
				t.Fatalf("later %+v", result)
			}
			later = i
		}
	}
	if green == 0 || green >= later || notices.Load() != 1 {
		t.Fatalf("first=%d later=%d notices=%d calls=%d", green, later, notices.Load(), len(world.router.made()))
	}
	for name, want := range map[string]string{"report.json": "{}", "index.json": "[]"} {
		data, _, err := agent.workspace.ReadFile(name, agent.workspace.CapByteCount())
		if err != nil || string(data) != want {
			t.Fatalf("%s returned %q, %v", name, data, err)
		}
	}
}

// DUE-15. A step cut from a first pass that didn't fit is one of the run's later items, and starts once the rest is
// delivered with time left.
func TestHarnessDeadlineStartsACutStepLater(t *testing.T) {
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		"write": harnessToolSpecs["write"], AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
	}, nil)
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, agent)
	plan := func(first, later, report, index string) string {
		return `{"goal":"Prepare the report","done":"The report parses","first_pass":[` + first + `],"estimate":40,"deadline":"60 minutes","later":[` + later +
			`],"steps":[{"id":"report","title":"Report","state":"` + report + `","makes":["report.json"],"estimate":20},` +
			`{"id":"index","title":"Index","state":"todo","after":["report"],"makes":["index.json"],"estimate":20` + index + `}]}`
	}
	const later, cut = `{"text":"Index","kind":"do","why":"The page can wait."}`, `,"pass":"later","note":"The page can wait."`
	world.router.script(
		harnessToolsCall([3]string{"draft", AgentToolWorkPlan, plan(`"report","index"`, "", "todo", "")}),
		harnessToolsCall([3]string{"cut", AgentToolWorkPlan, plan(`"report"`, later, "doing", cut)}),
		harnessToolsCall([3]string{"write-report", "write", `{"path":"report.json","content":"{}"}`}),
		harnessToolsCall([3]string{"done", AgentToolWorkPlan, plan(`"report"`, later, "done", cut)}),
		harnessTextCall("The report is ready."),
		harnessTextCall(`[{"criterion":"report parses","met":true,"evidence":"{}"}]`),
		harnessToolsCall([3]string{"write-index", "write", `{"path":"index.json","content":"[]"}`}),
		harnessTextCall("The index is ready."),
	)
	harnessPromptIdle(t, agent, "Prepare the report in 60 minutes")
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	card, err := world.harness.RunCard(t.Context(), agent.id, agent.run.Id())
	if err != nil || len(card.Fit.Cuts) != 1 || card.Fit.Cuts[0].Step != "index" || len(card.Later) != 1 {
		t.Fatalf("the cut plan shows %+v, %v", card, err)
	}
	if clock := card.Clock; clock.FirstCount != 1 || clock.LaterCount != 1 || clock.LaterKept != 1 || len(world.router.made()) != 8 {
		t.Fatalf("the run counts %d first and %d of %d later items in %d calls", clock.FirstCount, clock.LaterKept, clock.LaterCount, len(world.router.made()))
	}
	if data, _, err := agent.workspace.ReadFile("index.json", agent.workspace.CapByteCount()); err != nil || string(data) != "[]" {
		t.Fatalf("the cut step left %q, %v", data, err)
	}
}

// DUE-4. The final delivery takes the mentor's consult again only where a later item changed what the mentor read, and
// only while the cap has one left. An item beside that work takes none.
func TestHarnessDeadlineFinalDeliveryConsult(t *testing.T) {
	const mentor = "engy-mentor-high"
	const plan = `{"goal":"Prepare the index","done":"The index parses","first_pass":["index"],"estimate":5,"deadline":"40 minutes","later":[{"text":"Sort it","kind":"do","why":"faster lookups"},{"text":"Archive it","kind":"do","why":"backup"}],"steps":[{"id":"index","title":"Index","state":"doing","makes":["index.json"],"estimate":5},{"id":"sort","title":"Sort it","state":"todo","pass":"later","estimate":1,"makes":["index.json"]},{"id":"archive","title":"Archive it","state":"todo","pass":"later","estimate":1,"makes":["archive.json"]}]}`
	for _, limit := range []int{5, 1} {
		settings := DefaultHarnessSettings()
		settings.MentorConsultCount = limit
		router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh), testInferRemoteEntry("engy", "mentor", ComputeLabelA1, InferEffortHigh))
		world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{
			"write": harnessToolSpecs["write"], AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
		}, &HarnessArgs{Settings: settings})
		// a trailing work report waits for the clock before the agent can close
		t.Cleanup(func() { world.clock.Advance(time.Second) })
		agent := world.agent(t, &HarnessAgentSpec{Mentor: mentor}).(*harnessAgent)
		log := harnessCollect(t, agent)
		router.script(
			harnessToolsCall([3]string{"plan", AgentToolWorkPlan, plan}),
			harnessToolsCall([3]string{"write-index", "write", `{"path":"index.json","content":"[]"}`}),
			harnessToolsCall([3]string{"done", AgentToolWorkPlan, strings.Replace(plan, `"state":"doing"`, `"state":"done"`, 1)}),
			harnessTextCall("The first delivery reads well."),
			harnessTextCall("The index is ready."),
			harnessToolsCall([3]string{"write-sorted", "write", `{"path":"index.json","content":"[1]"}`}),
			harnessTextCall("The index is sorted."),
		)
		if limit > 1 {
			router.script(harnessTextCall("The sorted index reads well."))
		}
		router.script(
			harnessToolsCall([3]string{"write-archive", "write", `{"path":"archive.json","content":"{}"}`}),
			harnessTextCall("The archive is ready."),
		)
		harnessPromptIdle(t, agent, "Prepare the index in 40 minutes")
		log.until(t, HarnessEventAgentSettled)
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		reviews := []string{"The first delivery reads well.", "", ""}
		if limit > 1 {
			reviews[1] = "The sorted index reads well."
		}
		results := agent.delivery.results
		if len(results) != len(reviews) || results[0].Stage != "delivered" || results[1].Stage != "kept" || results[2].Stage != "kept" {
			t.Fatalf("with %d consults the run came to %+v", limit, results)
		}
		for i, review := range reviews {
			if review == "" && results[i].Review != "" || !strings.Contains(results[i].Review, review) {
				t.Fatalf("with %d consults result %d has the review %q, want %q", limit, i, results[i].Review, review)
			}
		}
	}
}

// A failed later item never lands on top of the verified state, including
// a candidate that silently replaces one of the original checks. A turn after
// it is checked on the delivery and the person's request, not on the item's
// files, which closed with its copy.
func TestHarnessDeadlineLaterRollback(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	agent.startDeadline(&harnessInput{requested: world.clock.Now()})
	agent.startAmplifier()
	for name, text := range map[string]string{"out.json": "{}", "base_test.go": "package p"} {
		if _, err := agent.workspace.WriteFile(name, []byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	if err := agent.freezeChecks(t.Context()); err != nil {
		t.Fatal(err)
	}
	agent.reviewer = &harnessDeliveryReviewer{agent: agent}
	agent.reviewer.task.Task.Request = "Prepare the output"
	agent.delivery.asked = "Prepare the output"
	for i, defect := range []string{"syntax", "changed test", "past limit"} {
		if err := agent.openLaterWorkspace(t.Context()); err != nil {
			t.Fatal(err)
		}
		agent.delivery.laterActive = i + 1
		agent.pinReviewCheckout(t.Context())
		w := agent.checkingWorkspace()
		if w == agent.workspace {
			t.Fatal("later candidate shared the delivery")
		}
		content := "[]"
		if defect == "syntax" {
			content = "["
		}
		if _, err := w.WriteFile("out.json", []byte(content)); err != nil {
			t.Fatal(err)
		}
		if _, err := w.WriteFile("extra.json", []byte("{}")); err != nil {
			t.Fatal(err)
		}
		agent.amplifier.files["out.json"], agent.amplifier.files["extra.json"] = true, true
		if defect == "changed test" {
			if _, err := w.WriteFile("base_test.go", []byte("package q")); err != nil {
				t.Fatal(err)
			}
		}
		if defect == "past limit" {
			world.clock.Advance(time.Hour)
		}
		if err := agent.finishLater(t.Context(), "", false); err != nil {
			t.Fatal(err)
		}
		if result := agent.delivery.results[i]; result.Stage != "tried, not kept" || result.Checkpoint == "" || !strings.Contains(result.Branch, "/tried/") {
			t.Fatalf("%s: %+v", defect, result)
		}
		if data, _, err := agent.workspace.ReadFile("out.json", agent.workspace.CapByteCount()); err != nil || string(data) != "{}" {
			t.Fatalf("%s touched original %q %v", defect, data, err)
		}
		if checks := agent.outcome(t.Context(), "It is ready."); checks.status == "failed" {
			t.Fatalf("after the %s item the delivery fails its checks: %+v", defect, checks)
		}
		if input, err := agent.reviewer.input(t.Context(), "It is ready.", nil); err != nil || input.Task.Request != "Prepare the output" {
			t.Fatalf("after the %s item the delivery is judged on %+v, %v", defect, input, err)
		}
	}
}

// §49.6. An item that changes the first pass's own work is kept only once the reviewer has passed the delivery with it,
// against the person's request and within the hold. A fail, or a hold with no check left, leaves the work it passed as it
// was. An item beside that work asks nobody, and neither does one that lands while the prompt's own delivery is to come.
func TestHarnessDeadlineLaterItemIsReviewed(t *testing.T) {
	const pass = `{"pass":true,"severity":"none","criteria":["Sorted?"],"reasons":[]}`
	const fail = `{"pass":false,"severity":"major","criteria":["Sorted?"],"reasons":[{"criterion":"Sorted?","finding":"It lost a row.","evidence":"out.json"}]}`
	for _, each := range []struct {
		name, file, reply string
		spent, asked      int
		ahead, kept, late bool
		detail            string
	}{
		{name: "passed", file: "out.json", reply: pass, asked: 1, kept: true},
		{name: "failed", file: "out.json", reply: fail, asked: 1, detail: harnessLaterReviewFailed},
		{name: "malformed twice", file: "out.json", reply: "yes", asked: 2, detail: harnessLaterReviewNone},
		{name: "no check left", file: "out.json", reply: pass, spent: 1, detail: harnessLaterReviewSpent},
		{name: "passed after the deadline", file: "out.json", reply: pass, asked: 1, late: true, detail: "The deadline has passed."},
		{name: "beside the first pass", file: "extra.json", reply: fail, kept: true},
		{name: "before the prompt's own delivery", file: "out.json", reply: fail, ahead: true, kept: true},
	} {
		world, value := newHarnessWorkEventWorld(t, nil)
		agent := value.(*harnessAgent)
		agent.startDeadline(&harnessInput{requested: world.clock.Now()})
		agent.startAmplifier()
		if _, err := agent.workspace.WriteFile("out.json", []byte("{}")); err != nil {
			t.Fatal(err)
		}
		if err := agent.freezeChecks(t.Context()); err != nil {
			t.Fatal(err)
		}
		agent.delivery.first = map[string]bool{"out.json": true}
		selection, err := agent.harness.modelEntry(t.Context(), agent.currentModel())
		if err != nil {
			t.Fatal(err)
		}
		if err := agent.openLaterWorkspace(t.Context()); err != nil {
			t.Fatal(err)
		}
		agent.delivery.laterActive, agent.delivery.laterStep = 1, AgentWorkStep{Title: "Sort it", Makes: []string{each.file}}
		asked := []string{}
		// the first pass took one of the run's two checks, and an item before this one maybe the other
		budget := &harnessReviewBudget{checks: 1 + each.spent, cost: 40}
		agent.reviewer = &harnessDeliveryReviewer{agent: agent, model: selection, budget: budget, dispatch: func(ctx context.Context, request *InferRequest, expected *InferCatalogResolution, receive func(*InferEvent)) error {
			asked = append(asked, request.Messages[1].Text())
			if each.late {
				world.clock.Advance(3 * time.Hour)
			}
			receive(&InferEvent{Kind: InferEventText, Text: each.reply})
			receive(&InferEvent{Kind: InferEventUsage, Usage: &InferUsage{}})
			receive(&InferEvent{Kind: InferEventEnd})
			return nil
		}}
		agent.reviewer.task.Task.Request = "The item ended."
		agent.delivery.asked = "Prepare the output"
		agent.pinReviewCheckout(t.Context())
		if each.ahead {
			agent.reviewer.judged = false
		}
		earlier := &HarnessReview{Model: "earlier"}
		agent.reviewer.last = earlier
		if _, err := agent.checkingWorkspace().WriteFile(each.file, []byte("[]")); err != nil {
			t.Fatal(err)
		}
		agent.amplifier.files[each.file] = true
		if err := agent.finishLater(t.Context(), "It is sorted.", false); err != nil {
			t.Fatal(err)
		}
		if len(asked) != each.asked {
			t.Fatalf("%s: the reviewer was asked %d times, want %d", each.name, len(asked), each.asked)
		}
		if len(asked) != 0 && (!strings.Contains(asked[0], `"request":"Prepare the output"`) || !strings.Contains(asked[0], `"name":"out.json","content":"[]"`) ||
			!strings.Contains(asked[0], `"output":"Sort it"`) || !strings.Contains(asked[0], `"answer":"It is sorted."`)) {
			t.Fatalf("%s: the reviewer was shown %s", each.name, asked[0])
		}
		stage, branch, content := "tried, not kept", "/tried/", "{}"
		if each.kept {
			stage, branch, content = "kept", "", "[]"
		}
		result := agent.delivery.results[0]
		if result.Stage != stage || !strings.Contains(result.Branch, branch) || result.Checkpoint == "" || !each.kept && result.Detail != each.detail {
			t.Fatalf("%s: the item came to %+v", each.name, result)
		}
		if each.file == "out.json" {
			if data, _, err := agent.workspace.ReadFile("out.json", agent.workspace.CapByteCount()); err != nil || string(data) != content {
				t.Fatalf("%s: the run delivers %q, %v", each.name, data, err)
			}
		}
		if checks, cost := agent.reviewer.spent(); checks != 1+each.spent+min(each.asked, 1) || cost != 40 {
			t.Fatalf("%s: the run's reviews came to %d checks for %d", each.name, checks, cost)
		}
		if agent.reviewer.blocked {
			t.Fatalf("%s: nothing the run delivers from here on can be reviewed", each.name)
		}
		if standing := agent.reviewer.last == earlier; standing != (!each.kept || each.asked == 0) {
			t.Fatalf("%s: the delivery's verdict is %+v", each.name, agent.reviewer.last)
		}
	}
}

// DUE-15. A priced later call that would fit the nominal budget must
// leave the final checks' reserve unspent, without opening a ledger hold.
func TestHarnessDeadlineReservesFinalCheckRoom(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	cap := uint64(harnessRunBudgetTestWorstCase)
	newAgent := func(later bool) *harnessAgent {
		return world.agent(t, &HarnessAgentSpec{laterStep: later, Budget: &HarnessBudget{Id: NewId(), RunNanoUsd: cap}}).(*harnessAgent)
	}
	first, later := newAgent(false), newAgent(true)
	selection := &InferCatalogResolution{Name: harnessTestModel, Entry: testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)}
	hold, refused := first.admitRunBudget(selection)
	if refused != nil || hold == nil {
		t.Fatalf("first pass lost its budget: %v", refused)
	}
	hold.release()
	if hold, refused = later.admitRunBudget(selection); hold != nil || refused == nil || refused.Reason != InferQuotaReasonBudget {
		t.Fatalf("later budget admission: %v %v", hold, refused)
	}
	if world.runBudgets.holds() != 0 || world.runBudgets.room(later.run.Id(), cap) != cap {
		t.Fatal("a refused later call charged the ledger")
	}
}

// An independent read still uses the selected checkout. Neither fresh
// dispatch nor a parked call can shed the person's planning restriction.
func TestHarnessDeadlineLoopCallPreservesPlan(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	agent.startDeadline(&harnessInput{requested: world.clock.Now()})
	agent.stateLock.Lock()
	agent.planning.required = true
	agent.enclaveDir = "/tmp/ur-attempt-test"
	agent.stateLock.Unlock()
	call := agent.newLoopCall(agent.run, &HarnessPiToolCall{Id: "original", Name: "write"})
	if !call.planFirst || call.enclaveDir != "/tmp/ur-attempt-test" || call.workspace != agent.workspace {
		t.Fatal("the approved workspace or planning gate changed")
	}
	agent.stateLock.Lock()
	agent.planning.required = false
	agent.enclaveDir = ""
	agent.stateLock.Unlock()
	next := agent.newLoopCall(agent.run, &HarnessPiToolCall{Id: "original", Name: "write"})
	if next.planFirst || next.enclaveDir != "" || !call.planFirst || call.enclaveDir == "" {
		t.Fatal("one invocation changed another's planning snapshot")
	}
}

// Check native provenance separately from a flagged run, and use the
// verified sequence when two deliveries arrive in reverse order.
func TestHarnessDeadlineReopenOrderAndTrust(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	runId := agent.run.Id()
	now := world.clock.Now()
	node := func(run Id, revision uint64) *HarnessJournalNode {
		reading := HarnessDeadline{Run: run, Requested: now, Due: now.Add(time.Duration(revision) * time.Hour),
			Source: HarnessDeadlinePerson, Revision: revision}
		data, err := json.Marshal(reading)
		if err != nil {
			t.Fatal(err)
		}
		entry := NewHarnessPiCustomEntry(NewHarnessPiEntryId(), "", now, harnessDeadlineEntry, data)
		return &HarnessJournalNode{AgentId: agent.id, RunId: runId, Tainted: true, Entry: entry, recordSequence: revision}
	}
	restore := func(nodes ...*HarnessJournalNode) (*harnessAgent, error) {
		recovered := &harnessAgent{harness: world.harness, id: agent.id, run: agent.run}
		return recovered, recovered.restoreDeadline(nodes)
	}
	first, second := node(runId, 1), node(runId, 2)
	recovered, err := restore(second, first)
	if err != nil || recovered.deadline.current.Revision != 2 || !recovered.deadline.current.Due.Equal(now.Add(2*time.Hour)) {
		t.Fatalf("tainted run lost its native deadline: %+v, %v", recovered.deadline.current, err)
	}
	untrusted, foreign, reversed := node(runId, 3), node(runId, 3), node(runId, 1)
	untrusted.Untrusted = true
	foreign.untrustedAccounting = true
	reversed.recordSequence = 3
	for _, bad := range []*HarnessJournalNode{untrusted, foreign, node(NewId(), 3), reversed, second} {
		if _, err := restore(first, second, bad); !errors.Is(err, ErrHarnessReopenUnread) {
			t.Fatalf("invalid native deadline reopened: %v", err)
		}
	}
}

// A previous goal cannot release an item's first write on the next
// person prompt. The same update succeeds on a fresh, complete plan.
func TestHarnessDeadlineFirstWriteNativeItems(t *testing.T) {
	world, agent := newHarnessWorkEventWorld(t, nil)
	const plan = `{"goal":"Review boxes","done":"Report each box","first_pass":["box"],"deadline":"in an hour","steps":[{"id":"box","title":"Review","state":"doing"}]}`
	const report = `{"step":"box","items":[{"id":"a","name":"First box","state":"done"}]}`
	harnessWorkPrompt(t, world, agent, [3]string{"prior", AgentToolWorkPlan, plan})
	harnessWorkPrompt(t, world, agent, [3]string{"refused", AgentToolWorkItems, report})
	calls := world.router.made()
	if len(calls) != 4 || !strings.Contains(testHarnessAskToolText(t, calls[3], "refused"), "first_pass") {
		t.Fatalf("the previous plan released an item update on a new prompt, %d calls", len(calls))
	}
	current, err := world.harness.WorkState(agent.Id(), agent.Run().Id())
	if err != nil || current == nil || current.Revision != 1 {
		t.Fatalf("the refused update affected the plan: %+v, %v", current, err)
	}
	harnessWorkPrompt(t, world, agent, [3]string{"current", AgentToolWorkPlan, plan},
		[3]string{"accepted", AgentToolWorkItems, report})
	page, err := world.harness.WorkItems(agent.Id(), agent.Run().Id(), HarnessWorkItemQuery{Step: "box"})
	if err != nil || page == nil || len(page.Items) != 1 || page.Items[0].Id != "a" {
		t.Fatalf("a complete first plan did not release the item: %+v, %v", page, err)
	}
}

// SKL-19. The first plan's answer says what the next write would be refused for, and that refusal names only what is missing.
func TestWorkPlanSaysWhatTheFirstWriteStillNeeds(t *testing.T) {
	edits := 0
	edit := harnessLoopTool("edit", "", HarnessToolTierWrite, func(context.Context, []byte) (*HarnessToolResult, error) {
		edits += 1
		return &HarnessToolResult{Text: "changed", Trust: HarnessToolTrusted}, nil
	})
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan], edit.Name: edit}, nil)
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, agent)
	const asked = `"ask":"The lantern project should switch the light off after 45 minutes now, not 30.","goal":"Switch the light off after 45 minutes","done":"Every place says 45 minutes, and it is pushed"`
	const steps = `"steps":[{"id":"change","title":"Change the minutes","state":"doing","makes":["config.json"]}]`
	world.router.script(
		harnessToolsCall([3]string{"none", "edit", `{"path":"config.json"}`}),
		harnessToolsCall([3]string{"plan", AgentToolWorkPlan, `{` + asked + `,` + steps + `}`}),
		harnessToolsCall([3]string{"half", "edit", `{"path":"config.json"}`}),
		harnessToolsCall([3]string{"whole", AgentToolWorkPlan, `{` + asked + `,"first_pass":["change"],"deadline":"20 minutes",` + steps + `}`}),
		harnessToolsCall([3]string{"write", "edit", `{"path":"config.json"}`}), harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "Switch the light off after 45 minutes, in 20 minutes")
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	calls := world.router.made()
	if len(calls) != 6 || edits != 1 {
		t.Fatalf("%d model calls, %d edits", len(calls), edits)
	}
	for id, want := range map[string]string{
		"none":  "write what you understood first: work_plan's goal, done, first_pass and deadline. Reading, git clone and git fetch need no plan",
		"plan":  "Work plan updated. It still needs first_pass and deadline before anything can be written: send it again, whole.",
		"half":  "write what you understood first: your plan still needs first_pass and deadline, so send work_plan again, whole. Reading, git clone and git fetch need no plan",
		"whole": "Work plan updated.",
		"write": "changed",
	} {
		if text := testHarnessAskToolText(t, calls[5], id); text != want {
			t.Errorf("%s answered %q, not %q", id, text, want)
		}
	}
	if err := harnessFirstPlanRefusal(nil, nil, HarnessDeadline{}); !errors.Is(err, errHarnessFirstPass) || strings.Contains(err.Error(), "deadline") {
		t.Errorf("a run without a deadline is asked for one: %v", err)
	}
}
