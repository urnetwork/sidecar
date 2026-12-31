package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Reads a wire plan with the private step-view representation used by the daemon.
func testUrHarnessWorkSnapshot(t *testing.T) *sidecar.AgentWorkSnapshot {
	t.Helper()
	var snapshot sidecar.AgentWorkSnapshot
	if err := json.Unmarshal([]byte(`{"goal":"Review records","goal_revision":1,"revision":2,"source":"agent",
		"updated":"2026-12-04T12:00:00Z","counts":{"done":1,"blocked":1},"steps":[
		{"id":"read","title":"Read entries","state":"done"},
		{"id":"send","title":"Send entries","state":"blocked","note":"Needs review"}]}`), &snapshot); err != nil {
		t.Fatal(err)
	}
	return &snapshot
}

// A native work event as the daemon's event poll would deliver it.
func testUrHarnessWorkEvent(t *testing.T, agent string, seq uint64, update *sidecar.HarnessWorkUpdate) json.RawMessage {
	t.Helper()
	event := sidecar.NewHarnessWorkUpdateEvent(update)
	event.Agent, event.Seq = agent, seq
	raw, err := event.Json()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Runs the actual CLI with a person's terminal and scripted daemon responses.
func testUrHarnessWorkCommand(t *testing.T, fake *testUrHarnessDaemon, options ...string) (*syncBuffer, *testUrHarnessTty, func()) {
	t.Helper()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.register)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	stdout := newSyncBuffer()
	cli.stdout = stdout
	tty := &testUrHarnessTty{lines: make(chan string, 4)}
	cli.openTty = func() (urTty, error) { return tty, nil }
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	t.Cleanup(func() {
		cancel()
		close(tty.lines)
	})
	finished := make(chan int, 1)
	go func() {
		finished <- cli.main(ctx, append([]string{"ur", "harness"}, options...))
	}()
	wait := func() {
		t.Helper()
		select {
		case code := <-finished:
			if code != urExitOk {
				t.Fatalf("exit %d: %s", code, stderr.String())
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	return stdout, tty, wait
}

// A missed log recovers a plan from the authorized poll, keeps ordinary output
// in order, sanitizes text and presents the same-revision terminal update.
func TestUrHarnessWorkPollRendersPlanAndTerminal(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	runId, _ := sidecar.ParseId(fake.agent.Run)
	plan := testUrHarnessWorkSnapshot(t)
	plan.Goal = "Review **records**\x1b\u202e"
	plan.Steps[1].Note = "Needs review\nfor this entry"
	fraction, remaining := 0.5, int64(600)
	plan.Progress = &sidecar.AgentWorkProgress{Kind: sidecar.AgentWorkProgressSteps, Done: 1, Total: 2,
		Open: 1, Fraction: &fraction, TimeLeftS: &remaining}
	initial := &sidecar.HarnessWorkUpdate{RunId: runId, Revision: 2, ProgressRevision: 3, Work: plan}
	fake.replies <- &sidecar.HarnessEventsReply{
		Next: 5, Gap: true, Work: initial, Activity: &sidecar.AgentWorkActivity{Busy: sidecar.AgentStateWorking},
		Events: []json.RawMessage{json.RawMessage(fmt.Sprintf(`{"type":"message_end","agent":%q,"seq":5,
			"message":{"role":"assistant","content":[{"type":"text","text":"Ordinary answer"}]}}`, fake.agent.Agent))},
	}
	stdout, _, wait := testUrHarnessWorkCommand(t, fake)
	stdout.awaitContains(t, "Working · [#####-----] 1 of 2 steps finished · about 10 min left")
	kept := stdout.String()
	if answer, checklist := strings.Index(kept, "Ordinary answer"), strings.Index(kept, "Work reported by the agent · Review **records**"); answer < 0 || checklist <= answer {
		t.Fatalf("log and recovered checklist are out of order: %q", kept)
	}
	if !strings.Contains(kept, "[Blocked] Send entries · Needs review") ||
		strings.Contains(kept, "\nfor this entry") || testUrHarnessHoldsControl(kept) || strings.ContainsRune(kept, '\u202e') {
		t.Fatalf("the checklist did not render literal, single-line fields: %q", kept)
	}

	terminalPlan, progress := *plan, *plan.Progress
	ended := sidecar.AgentWorkOutcomeStopped
	progress.Ended, progress.TimeLeftS = &ended, nil
	terminalPlan.Progress = &progress
	terminal := &sidecar.HarnessWorkUpdate{RunId: runId, Revision: 2, ProgressRevision: 4, Work: &terminalPlan}
	fake.replies <- &sidecar.HarnessEventsReply{
		Next: 6, Events: []json.RawMessage{testUrHarnessWorkEvent(t, fake.agent.Agent, 6, terminal)},
		Activity: &sidecar.AgentWorkActivity{Busy: sidecar.AgentStateIdle},
	}
	stdout.awaitContains(t, "Idle · [#####-----] Stopped at 1 of 2 steps finished")
	cleared := &sidecar.HarnessWorkUpdate{RunId: runId, Revision: 3}
	fake.replies <- &sidecar.HarnessEventsReply{Next: 7, Gap: true, Work: cleared, Closed: true,
		Events: []json.RawMessage{testUrHarnessWorkEvent(t, fake.agent.Agent, 7, cleared)}}
	wait()
	output := stdout.String()
	for _, line := range []string{"Work reported by the agent", "about 10 min left", "Stopped at", "Work · Goal cleared"} {
		if strings.Count(output, line) != 1 {
			t.Errorf("expected one %q in %q", line, output)
		}
	}
}

// A known clear still shows current activity on subsequent caught-up polls.
func TestUrHarnessWorkClearShowsMeasuredActivity(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	runId, _ := sidecar.ParseId(fake.agent.Run)
	fake.replies <- &sidecar.HarnessEventsReply{
		Next: 1, Work: &sidecar.HarnessWorkUpdate{RunId: runId, Revision: 2},
		Activity: &sidecar.AgentWorkActivity{Busy: sidecar.AgentStateWorking, NeedsYou: 1},
	}
	stdout, _, wait := testUrHarnessWorkCommand(t, fake)
	working := "Work · Working · Needs you (1) · Goal cleared"
	stdout.awaitContains(t, working)
	fake.replies <- &sidecar.HarnessEventsReply{Next: 1,
		Activity: &sidecar.AgentWorkActivity{Busy: sidecar.AgentStateWaiting, NeedsYou: 1}}
	waiting := "Work · Waiting · Needs you (1) · Goal cleared"
	stdout.awaitContains(t, waiting)
	fake.replies <- &sidecar.HarnessEventsReply{Next: 1,
		Activity: &sidecar.AgentWorkActivity{Busy: sidecar.AgentStateIdle}}
	idle := "Work · Idle · Goal cleared"
	stdout.awaitContains(t, idle)
	fake.queue(1, true)
	wait()
	output := stdout.String()
	after := -1
	for _, line := range []string{working, waiting, idle, "Work · Goal cleared"} {
		line += "\n"
		at := strings.Index(output, line)
		if at <= after || strings.Count(output, line) != 1 {
			t.Fatalf("expected one %q at the next transition in %q", line, output)
		}
		after = at
	}
}

// A caught-up reply can refresh the estimate without a new event or plan.
func TestUrHarnessWorkPollRefreshesMatchingEstimate(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	runId, _ := sidecar.ParseId(fake.agent.Run)
	plan := testUrHarnessWorkSnapshot(t)
	fraction := 0.5
	plan.Progress = &sidecar.AgentWorkProgress{Kind: sidecar.AgentWorkProgressSteps, Done: 1, Total: 2,
		Fraction: &fraction, SampledAt: plan.UpdatedAt}
	activity := &sidecar.AgentWorkActivity{Busy: sidecar.AgentStateWorking}
	initial := &sidecar.HarnessWorkUpdate{RunId: runId, Revision: 2, ProgressRevision: 4, Work: plan}
	fake.replies <- &sidecar.HarnessEventsReply{Next: 5, Work: initial, Activity: activity}
	stdout, _, wait := testUrHarnessWorkCommand(t, fake)
	stdout.awaitContains(t, "Working · [#####-----] 1 of 2 steps finished")
	left := int64(120)
	sample := &sidecar.HarnessWorkEstimateSample{RunId: runId, Revision: 2, ProgressRevision: 4,
		SampledAt: plan.Progress.SampledAt.Add(time.Minute), TimeLeftS: &left}
	fake.replies <- &sidecar.HarnessEventsReply{Next: 5, Activity: activity, WorkEstimate: sample}
	stdout.awaitContains(t, "about 2 min left")
	wrongLeft := int64(600)
	wrongCursor := *sample
	wrongCursor.ProgressRevision++
	wrongCursor.TimeLeftS = &wrongLeft
	wrongCursor.SampledAt = sample.SampledAt.Add(time.Second)
	fake.replies <- &sidecar.HarnessEventsReply{Next: 5, Activity: activity, WorkEstimate: &wrongCursor}
	stale := *sample
	stale.TimeLeftS = &wrongLeft
	stale.SampledAt = sample.SampledAt.Add(-time.Second)
	fake.replies <- &sidecar.HarnessEventsReply{Next: 5, Activity: activity, WorkEstimate: &stale, Closed: true}
	wait()
	output := stdout.String()
	if strings.Contains(output, "about 10 min left") || strings.Count(output, "Work reported by the agent") != 1 {
		t.Fatalf("a stale or mismatched sample changed the view: %q", output)
	}
}

// One selected run's frozen plan, for the close result and event fixtures.
func testUrHarnessTerminalWork(t *testing.T, runId sidecar.Id) *sidecar.HarnessWorkUpdate {
	t.Helper()
	plan := testUrHarnessWorkSnapshot(t)
	fraction, outcome := 0.5, sidecar.AgentWorkOutcomeStopped
	plan.Progress = &sidecar.AgentWorkProgress{Kind: sidecar.AgentWorkProgressSteps, Done: 1, Total: 2,
		Fraction: &fraction, Ended: &outcome}
	return &sidecar.HarnessWorkUpdate{RunId: runId, Revision: 2, ProgressRevision: 4, Work: plan}
}

// The close reply can identify a plan even before the first view reply. Keep
// the poll open until the terminal event and close marker are delivered.
func TestUrHarnessWorkCloseDrainsTerminalUpdate(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	runId, _ := sidecar.ParseId(fake.agent.Run)
	terminal := testUrHarnessTerminalWork(t, runId)
	fake.holdCloseEvents = true
	fake.closeReply = &sidecar.HarnessCloseReply{WorkRunId: runId, Work: terminal}
	stdout, tty, wait := testUrHarnessWorkCommand(t, fake)
	fake.await(t, sidecar.HarnessDaemonMethodEvents)
	tty.lines <- "/close"
	stdout.awaitContains(t, "Waiting for the final work update.")
	foreign, otherPlan := *terminal, *terminal.Work
	otherPlan.Goal = "Other run's plan"
	foreign.RunId, foreign.Work = sidecar.NewId(), &otherPlan
	fake.replies <- &sidecar.HarnessEventsReply{Next: 2, Closed: true, Events: []json.RawMessage{
		testUrHarnessWorkEvent(t, fake.agent.Agent, 1, &foreign),
		testUrHarnessWorkEvent(t, fake.agent.Agent, 2, terminal),
	}}
	wait()
	output := stdout.String()
	terminalAt, closedAt := strings.Index(output, "Stopped at 1 of 2 steps"), strings.Index(output, "the run is closed")
	if terminalAt < 0 || closedAt <= terminalAt || strings.Count(output, "Stopped at 1 of 2 steps") != 1 ||
		strings.Contains(output, otherPlan.Goal) {
		t.Fatalf("close did not retain one terminal update for the selected run: %q", output)
	}
}

// The terminal event may have measured activity even though the next closed
// response cannot measure the removed agent. Its fallback is the same sample.
func TestUrHarnessWorkCloseKeepsDisplayedTerminalActivity(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	runId, _ := sidecar.ParseId(fake.agent.Run)
	terminal := testUrHarnessTerminalWork(t, runId)
	fake.holdCloseEvents = true
	fake.closeReply = &sidecar.HarnessCloseReply{WorkRunId: runId, Work: terminal}
	fake.replies <- &sidecar.HarnessEventsReply{Next: 1, Activity: &sidecar.AgentWorkActivity{Busy: sidecar.AgentStateIdle},
		Events: []json.RawMessage{testUrHarnessWorkEvent(t, fake.agent.Agent, 1, terminal)}}
	stdout, tty, wait := testUrHarnessWorkCommand(t, fake)
	stdout.awaitContains(t, "Idle · [#####-----] Stopped at 1 of 2 steps")
	tty.lines <- "/close"
	stdout.awaitContains(t, "Waiting for the final work update.")
	fake.queue(1, true)
	wait()
	output := stdout.String()
	if strings.Count(output, "Stopped at 1 of 2 steps") != 1 || !strings.Contains(output, "the run is closed") {
		t.Fatalf("an empty close poll repeated the displayed terminal state: %q", output)
	}
}

// A retained measurement belongs to its terminal cursor. An accepted
// lifecycle change or a fresh measurement can give the view a new status.
func TestUrHarnessWorkClosedActivityStaysWithTerminalCursor(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	view := newUrHarnessWorkView(fake.agent.Agent, fake.agent.Run)
	terminal := testUrHarnessTerminalWork(t, view.runId)
	notice := func(string) {}
	view.setActivity(&sidecar.AgentWorkActivity{Busy: sidecar.AgentStateIdle}, false)
	view.accept(terminal, notice)
	view.setActivity(nil, true)
	newer, plan, progress := *terminal, *terminal.Work, *terminal.Work.Progress
	outcome := sidecar.AgentWorkOutcomeFailed
	progress.Ended, plan.Progress, newer.Work = &outcome, &progress, &plan
	newer.ProgressRevision++
	view.accept(&newer, notice)
	if view.activity != nil || !strings.Contains(view.lastStatus, "Failed at") {
		t.Fatalf("the newer cursor used an older measurement: %q", view.lastStatus)
	}
	view.setActivity(&sidecar.AgentWorkActivity{Busy: sidecar.AgentStateOffline}, true)
	view.showStatus(notice)
	if !strings.Contains(view.lastStatus, "Offline") {
		t.Fatalf("the terminal view lost an explicit activity transition: %q", view.lastStatus)
	}
}

// A closed gap can recover the terminal plan from the close reply.
func TestUrHarnessWorkCloseRecoversMissingTerminal(t *testing.T) {
	testUrHarnessWorkCloseGap(t, "missing")
}

// An authoritative clear in the close reply fills an empty closed gap.
func TestUrHarnessWorkCloseRecoversMissingClear(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	runId, _ := sidecar.ParseId(fake.agent.Run)
	plan := &sidecar.HarnessWorkUpdate{RunId: runId, Revision: 2, Work: testUrHarnessWorkSnapshot(t)}
	clear := &sidecar.HarnessWorkUpdate{RunId: runId, Revision: 3}
	fake.closeReply = &sidecar.HarnessCloseReply{WorkRunId: runId, Work: clear}
	fake.holdCloseEvents = true
	fake.replies <- &sidecar.HarnessEventsReply{Next: 1, Gap: true, Work: plan,
		Activity: &sidecar.AgentWorkActivity{Busy: sidecar.AgentStateWorking}}
	stdout, tty, wait := testUrHarnessWorkCommand(t, fake)
	stdout.awaitContains(t, "Work reported by the agent · "+plan.Work.Goal)
	tty.lines <- "/close"
	stdout.awaitContains(t, "Waiting for the final work update.")
	fake.replies <- &sidecar.HarnessEventsReply{Next: 2, Gap: true, Closed: true}
	wait()
	output := stdout.String()
	clearAt, closedAt := strings.Index(output, "Work · Goal cleared"), strings.Index(output, "the run is closed")
	if clearAt < 0 || closedAt <= clearAt || strings.Count(output, "Goal cleared") != 1 {
		t.Fatalf("close did not render one clear before closing the view: %q", output)
	}
}

// A known work run can still drain when its optional close snapshot is absent
// or invalid. It never substitutes a clear from another run or invalid cursor.
// The cases run in turn, each on its own daemon, and the log names the case
// that was running when a wait fails.
func TestUrHarnessWorkCloseIgnoresInvalidClear(t *testing.T) {
	runId := sidecar.NewId()
	for _, test := range []struct {
		name  string
		clear any
	}{
		{"legacy envelope", nil},
		{"foreign run", &sidecar.HarnessWorkUpdate{RunId: sidecar.NewId(), Revision: 3}},
		{"zero revision", &sidecar.HarnessWorkUpdate{RunId: runId}},
		{"progress without plan", &sidecar.HarnessWorkUpdate{RunId: runId, Revision: 3, ProgressRevision: 4}},
		{"missing work member", json.RawMessage(fmt.Sprintf(`{"run":%q,"revision":3}`, runId.String()))},
		{"string revision", json.RawMessage(fmt.Sprintf(`{"run":%q,"revision":"3","work":null}`, runId.String()))},
		{"non-object snapshot", json.RawMessage(`["invalid"]`)},
	} {
		t.Logf("case %s", test.name)
		fake := newTestUrHarnessDaemon()
		fake.agent.Run = runId.String()
		fake.closeReply = struct {
			WorkRunId sidecar.Id `json:"work_run"`
			Work      any        `json:"work,omitempty"`
		}{WorkRunId: runId, Work: test.clear}
		fake.holdCloseEvents = true
		stdout, tty, wait := testUrHarnessWorkCommand(t, fake)
		fake.await(t, sidecar.HarnessDaemonMethodEvents)
		tty.lines <- "/close"
		stdout.awaitContains(t, "Waiting for the final work update.")
		fake.replies <- &sidecar.HarnessEventsReply{Next: 1, Gap: true, Closed: true}
		wait()
		if output := stdout.String(); strings.Contains(output, "Goal cleared") || !strings.Contains(output, "the run is closed") {
			t.Fatalf("%s: an unavailable clear changed the closed view: %q", test.name, output)
		}
	}
}

// A clear delivered during closed-gap recovery wins over the close reply.
func TestUrHarnessWorkCloseGapKeepsNewerClear(t *testing.T) {
	testUrHarnessWorkCloseGap(t, "cleared")
}

// A replacement plan delivered during closed-gap recovery wins over the close reply.
func TestUrHarnessWorkCloseGapKeepsNewerPlan(t *testing.T) {
	testUrHarnessWorkCloseGap(t, "replaced")
}

// Exercises the close reply alongside the events received while it drains.
func testUrHarnessWorkCloseGap(t *testing.T, mode string) {
	t.Helper()
	fake := newTestUrHarnessDaemon()
	runId, _ := sidecar.ParseId(fake.agent.Run)
	terminal := testUrHarnessTerminalWork(t, runId)
	fake.holdCloseEvents = true
	fake.closeReply = &sidecar.HarnessCloseReply{WorkRunId: runId, Work: terminal}
	stdout, tty, wait := testUrHarnessWorkCommand(t, fake)
	fake.await(t, sidecar.HarnessDaemonMethodEvents)
	tty.lines <- "/close"
	stdout.awaitContains(t, "Waiting for the final work update.")
	reply := &sidecar.HarnessEventsReply{Next: 8, Gap: true, Closed: true}
	want := "Stopped at 1 of 2 steps"
	if mode != "missing" {
		newer := &sidecar.HarnessWorkUpdate{RunId: runId, Revision: 3}
		want = "Work · Goal cleared"
		if mode == "replaced" {
			replacement := *terminal.Work
			replacement.GoalRevision, replacement.Revision, replacement.Goal = 3, 3, "New plan"
			newer.Work, newer.ProgressRevision = &replacement, 5
			want = "Work reported by the agent · New plan"
		}
		reply.Events = []json.RawMessage{testUrHarnessWorkEvent(t, fake.agent.Agent, 8, newer)}
	}
	fake.replies <- reply
	wait()
	output := stdout.String()
	if !strings.Contains(output, want) || mode != "missing" && strings.Contains(output, terminal.Work.Goal) {
		t.Fatalf("expected %q without reviving a newer report's predecessor: %q", want, output)
	}
}

// A close without a plan exits the view immediately.
func TestUrHarnessWorkCloseWithoutPlanDoesNotDrain(t *testing.T) {
	testUrHarnessWorkCloseWithoutDrain(t, nil, nil)
}

// A close reply for a different run leaves this view without work to drain.
func TestUrHarnessWorkCloseOnlyDrainsMatchingRun(t *testing.T) {
	foreign := sidecar.NewId()
	testUrHarnessWorkCloseWithoutDrain(t, &sidecar.HarnessCloseReply{WorkRunId: foreign,
		Work: &sidecar.HarnessWorkUpdate{RunId: foreign, Revision: 3}}, nil)
}

// A failed close leaves the input and event view running until quit.
func TestUrHarnessWorkCloseFailureLeavesViewRunning(t *testing.T) {
	testUrHarnessWorkCloseWithoutDrain(t, nil, errors.New("close refused"))
}

// Exercises a close that leaves this view without a terminal update to drain.
func testUrHarnessWorkCloseWithoutDrain(t *testing.T, reply *sidecar.HarnessCloseReply, closeErr error) {
	t.Helper()
	fake := newTestUrHarnessDaemon()
	fake.closeReply, fake.closeError, fake.holdCloseEvents = reply, closeErr, true
	stdout, tty, wait := testUrHarnessWorkCommand(t, fake)
	fake.await(t, sidecar.HarnessDaemonMethodEvents)
	tty.lines <- "/close"
	if closeErr != nil {
		stdout.awaitContains(t, closeErr.Error())
		tty.lines <- "/quit"
	}
	wait()
	if output := stdout.String(); strings.Contains(output, "Waiting for the final work update.") || strings.Contains(output, "Goal cleared") {
		t.Fatalf("a close without a matching work run rendered final work: %q", output)
	}
}

// The thread status is separate from the event stream. An older poll
// still renders its ordinary events without adding a work snapshot.
func TestUrHarnessWorkOldPollKeepsOrdinaryOutput(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	fake.queue(1, true, fmt.Sprintf(`{"type":"queue_update","agent":%q,"seq":1,"steering":["hi"],"followUp":[]}`,
		fake.agent.Agent))
	stdout, _, wait := testUrHarnessWorkCommand(t, fake)
	wait()
	want := fmt.Sprintf("helper on engy-glm-5.2-high, run %s. Type to prompt; /help lists the commands.\n"+
		"Left open unavailable\n⋯ queued: 1 to steer, 0 to follow up\nthe run is closed\n", fake.agent.Run)
	if got := stdout.String(); got != want {
		t.Fatalf("old poll output: %q, want %q", got, want)
	}
}

// In JSON mode the poll snapshot and measured state add no event lines.
func TestUrHarnessWorkJsonKeepsWireEvents(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	runId, _ := sidecar.ParseId(fake.agent.Run)
	update := &sidecar.HarnessWorkUpdate{RunId: runId, Revision: 2, ProgressRevision: 1, Work: testUrHarnessWorkSnapshot(t)}
	raw := testUrHarnessWorkEvent(t, fake.agent.Agent, 1, update)
	fake.replies <- &sidecar.HarnessEventsReply{Next: 1, Work: update, Activity: &sidecar.AgentWorkActivity{Busy: sidecar.AgentStateIdle},
		Events: []json.RawMessage{raw}}
	left := int64(600)
	fake.replies <- &sidecar.HarnessEventsReply{Next: 1, WorkEstimate: &sidecar.HarnessWorkEstimateSample{
		RunId: runId, Revision: 2, ProgressRevision: 1, SampledAt: update.Work.UpdatedAt, TimeLeftS: &left,
	}}
	clear := &sidecar.HarnessWorkUpdate{RunId: runId, Revision: 3}
	rawClear := testUrHarnessWorkEvent(t, fake.agent.Agent, 2, clear)
	fake.replies <- &sidecar.HarnessEventsReply{Next: 2, Closed: true, Work: clear,
		Activity: &sidecar.AgentWorkActivity{Busy: sidecar.AgentStateWaiting, NeedsYou: 1},
		Events:   []json.RawMessage{rawClear}}
	stdout, _, wait := testUrHarnessWorkCommand(t, fake, "--json")
	wait()
	want := string(raw) + "\n" + string(rawClear) + "\n"
	if got := stdout.String(); got != want {
		t.Fatalf("JSON stream: %q, want %q", got, want)
	}
}

// The cursor is scoped to the selected run and older snapshots cannot undo
// a newer estimate, needs-you status or terminal view.
func TestUrHarnessWorkOrdersSnapshots(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	view := newUrHarnessWorkView(fake.agent.Agent, fake.agent.Run)
	plan := testUrHarnessWorkSnapshot(t)
	base := &sidecar.HarnessWorkUpdate{RunId: view.runId, Revision: plan.Revision, Work: plan}
	var lines []string
	notice := func(line string) { lines = append(lines, line) }
	view.accept(base, notice)
	if !strings.Contains(lines[len(lines)-1], "[#####-----] 1 of 2 steps finished") ||
		strings.Contains(strings.Join(lines, "\n"), "min left") {
		t.Fatalf("older native snapshot: %v", lines)
	}
	sampled := plan.UpdatedAt.Add(time.Minute)
	statusPlan := *plan
	left, fraction := int64(600), 0.5
	statusPlan.Progress = &sidecar.AgentWorkProgress{Kind: sidecar.AgentWorkProgressSteps, Done: 1, Total: 2, Fraction: &fraction,
		SampledAt: sampled, TimeLeftS: &left}
	current := &sidecar.HarnessWorkUpdate{RunId: view.runId, Revision: plan.Revision, ProgressRevision: 4, Work: &statusPlan}
	view.activity = &sidecar.AgentWorkActivity{Busy: sidecar.AgentStateWorking, NeedsYou: 1}
	view.accept(current, notice)
	if last := lines[len(lines)-1]; !strings.Contains(last, "Working · Needs you (1)") || strings.Contains(last, "min left") {
		t.Fatalf("independent human wait: %q", last)
	}
	oldPlan, oldProgress := statusPlan, *statusPlan.Progress
	oldProgress.SampledAt = sampled.Add(-time.Second)
	oldPlan.Progress = &oldProgress
	old := &sidecar.HarnessWorkUpdate{RunId: view.runId, Revision: plan.Revision, ProgressRevision: 4, Work: &oldPlan}
	foreign := *current
	foreign.RunId = sidecar.NewId()
	view.accept(old, notice)
	view.accept(&foreign, notice)
	if view.latest != current || len(lines) != 3 {
		t.Fatalf("stale or foreign update changed the view: %+v, %v", view.latest, lines)
	}
	newPlan, newProgress := statusPlan, *statusPlan.Progress
	lessTime := int64(300)
	newProgress.SampledAt, newProgress.TimeLeftS = sampled.Add(time.Second), &lessTime
	newPlan.Progress = &newProgress
	newer := &sidecar.HarnessWorkUpdate{RunId: view.runId, Revision: plan.Revision, ProgressRevision: 4, Work: &newPlan}
	view.activity = &sidecar.AgentWorkActivity{Busy: sidecar.AgentStateWorking}
	view.accept(newer, notice)
	if !strings.Contains(lines[len(lines)-1], "about 5 min left") || view.latest != newer {
		t.Fatalf("a newer sample within the same cursor was lost: %v", lines)
	}
	view.activity = &sidecar.AgentWorkActivity{Busy: sidecar.AgentStateOffline}
	view.showStatus(notice)
	if !strings.Contains(lines[len(lines)-1], "Offline") {
		t.Fatalf("an unreachable view lost its explicit state: %v", lines)
	}
	reopened := newUrHarnessWorkView(fake.agent.Agent, foreign.RunId.String())
	reopened.accept(&foreign, notice)
	if reopened.latest != &foreign {
		t.Fatal("the previous run's progress cursor affected the new view")
	}
}

// A changed step and an item summary do not repeat the rest of a long plan.
func TestUrHarnessWorkShowsChangedSteps(t *testing.T) {
	steps := make([]json.RawMessage, 13)
	for i := range steps {
		steps[i] = json.RawMessage(fmt.Sprintf(`{"id":"step-%d","title":"Step %02d","state":"todo"}`, i, i))
	}
	plan := testUrHarnessWorkSnapshot(t)
	setSteps := func(plan *sidecar.AgentWorkSnapshot) {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"steps": steps})
		if err != nil {
			t.Fatal(err)
		}
		// A wire snapshot starts with fresh step values.
		plan.Steps = nil
		if err := json.Unmarshal(raw, plan); err != nil {
			t.Fatal(err)
		}
	}
	setSteps(plan)
	current := *plan
	steps[4] = json.RawMessage(`{"id":"step-4","title":"Step 04","state":"doing",
		"items":{"known":4,"total":20,"counts":{"todo":1,"done":1,"failed":1,"blocked":1}}}`)
	setSteps(&current)
	if first := strings.Split(urHarnessChecklist(nil, plan), "\n"); len(first) != 14 {
		t.Fatalf("initial checklist: %v", first)
	}
	want := "Work reported by the agent · Review records\n  [Doing] Step 04 · 2 of 20 items finished · 1 to do · 1 failed · 1 blocked"
	if diff := urHarnessChecklist(plan, &current); diff != want {
		t.Fatalf("checklist changes: %q, want %q", diff, want)
	}
	doing := *plan
	steps[4] = json.RawMessage(`{"id":"step-4","title":"Step 04","state":"doing",
		"items":{"known":4,"total":20,"counts":{"doing":1,"done":1,"failed":1,"blocked":1}}}`)
	setSteps(&doing)
	want = strings.Replace(want, "1 to do", "1 doing", 1)
	if diff := urHarnessChecklist(&current, &doing); diff != want {
		t.Fatalf("item activity change: %q, want %q", diff, want)
	}
	steps[0], steps[1] = steps[1], steps[0]
	reordered := *plan
	setSteps(&reordered)
	want = "Work reported by the agent · Review records\n  [To do] Step 01 · now row 1\n  [To do] Step 00 · now row 2"
	if diff := urHarnessChecklist(&doing, &reordered); diff != want {
		t.Fatalf("reordered checklist: %q, want %q", diff, want)
	}
}

// The interactive earlier-goals command uses the current run and the page
// cursor, and prints the stored result's state counts.
func TestUrHarnessWorkEarlierUsesRunAndCursor(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	earlier := testUrHarnessWorkSnapshot(t)
	earlier.Goal = "Earlier review"
	fake.earlier = &sidecar.HarnessWorkEarlierReply{Goals: []*sidecar.AgentWorkSnapshot{earlier}, NextBefore: 1}
	stdout, tty, wait := testUrHarnessWorkCommand(t, fake)
	fake.await(t, sidecar.HarnessDaemonMethodEvents)
	tty.lines <- "/work earlier 8"
	call := fake.await(t, sidecar.HarnessDaemonMethodWorkEarlier)
	var params sidecar.HarnessWorkEarlierParams
	if err := json.Unmarshal(call.params, &params); err != nil || !call.confirmed || params.Agent.String() != fake.agent.Agent ||
		params.Run.String() != fake.agent.Run || params.Before != 8 {
		t.Fatalf("wrong earlier-goals request: %+v, %+v, %v", call, params, err)
	}
	stdout.awaitContains(t, "Earlier review · 1 done · 0 failed · 0 skipped · 1 left open")
	stdout.awaitContains(t, "Older goals · /work earlier 1")
	fake.queue(0, true)
	wait()
}

// The person may be needed while the run's other agents are working. Show
// minute-old waits once and keep untrusted control sequences out of the line.
func TestUrHarnessParallelStatus(t *testing.T) {
	waits := []sidecar.HarnessWaitRecord{
		{On: "your approval to push", DurationMs: 240000},
		{On: "an earlier write", DurationMs: 59999},
	}
	view := &sidecar.AgentWorkActivity{Busy: sidecar.AgentStateWorking, RunningCount: 3, NeedsYou: 1, Waits: waits}
	line := urHarnessWorkStatus(view, nil, false)
	if !strings.Contains(line, "Working · 1 waiting on you · 3 running · waiting on your approval to push · 4 min") ||
		strings.Contains(line, "earlier write") {
		t.Fatal(line)
	}
	program := urProgramStatusText(&sidecar.ProgramStatus{Busy: view.Busy, RunningCount: view.RunningCount, NeedsYou: view.NeedsYou, Waits: waits})
	if !strings.Contains(program, "1 waiting on you") || !strings.Contains(program, "3 running") || strings.Contains(program, "earlier write") {
		t.Fatal(program)
	}
}
