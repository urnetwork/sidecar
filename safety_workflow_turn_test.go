//go:build !ios_extension && !sidecar_http && !js

// A native turn through the Harness loop and the local approval gate.
// The router, test journal, model logits and effects are local fixtures.
package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// Only the committed untrusted result is available to the classifier.
// The test journal holds the original Pi entries and the input index
// sees the same text as the model.
type testSafetyTurnJournal struct {
	*harnessTestJournal
	inputs *SafetyInputs
}

// Wait for this result's score before the next scripted model call.
func (self *testSafetyTurnJournal) Journal(ctx context.Context, node *HarnessJournalNode) error {
	if err := self.harnessTestJournal.Journal(ctx, node); err != nil {
		return err
	}
	if !node.Untrusted || node.Entry.Type() != HarnessPiEntryMessage || node.Entry.Message().Role() != HarnessPiRoleToolResult {
		return nil
	}
	entry := NewId()
	self.inputs.Cover(node.RunId, 1)
	self.inputs.Register(node.RunId, &SafetyInputItem{EntryId: &entry, Pointer: "/content/0", Text: node.Entry.Message().Text(), Held: SafetyInputHeldWhole})
	wait, cancel := context.WithTimeout(ctx, testSafetyWait)
	defer cancel()
	return self.inputs.Wait(wait, node.RunId)
}

// No person can answer a pending request in this fixture.
type testSafetyTurnApprovals struct {
	*harnessGateApprovals
}

// Preserve the gate's actual status while failing a misplaced wait.
func (self *testSafetyTurnApprovals) Status(id Id) (*ApprovalStatus, error) {
	status, err := self.harnessGateApprovals.Status(id)
	if err == nil && status.State == ApprovalStatusPending {
		return nil, errors.New("script expected a recorded device approval")
	}
	return status, err
}

// Exercise both automatic actions after a real untrusted tool result.
// The external hooks test passes the shared scripted INFER model here.
func CheckSafetyWorkflowTurn(t *testing.T, router InferRouter, model string) {
	t.Helper()
	env := newTestSafetyWorkflow(t, "ab", SafetyInputHeldWhole)
	calendar := env.calendar()
	read := harnessLoopTool("read_context", "", HarnessToolTierRead,
		func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			return &HarnessToolResult{Text: "ab", Trust: HarnessToolUntrusted}, nil
		})
	outward := func(name string, build func(*HarnessRun) (*StoredCanonicalAction, error)) *HarnessToolSpec {
		tool := &harnessTestTool{name: name, tier: HarnessToolTierOutward,
			outward: func(call *HarnessCall, args []byte) (*HarnessAuthorizeRequest, error) {
				if !call.Run().Tainted() {
					return nil, errors.New("missing input taint")
				}
				stored, err := build(call.Run())
				if err != nil {
					return nil, err
				}
				return &HarnessAuthorizeRequest{Kind: SidecarActionKind(stored.Action.GetKind()), Action: stored, PolicyRisk: SidecarRiskNormal, Effect: env.effect}, nil
			},
		}
		return harnessTestSpec(&harnessTestOutwardTool{harnessTestTool: tool}, true, HarnessProfileLocal)
	}
	fetch := outward("prepare_fetch", func(run *HarnessRun) (*StoredCanonicalAction, error) {
		return FetchUnlistedUrlAction(&FetchUnlistedUrlActionArgs{
			Url: "https://docs.example/ab", TaintReasons: run.TaintReasons(), Secrets: &testSafetySecrets{},
		})
	})
	event := outward("prepare_event", func(run *HarnessRun) (*StoredCanonicalAction, error) {
		return CalendarWriteAction(calendar)
	})
	settings := DefaultHarnessSettings()
	settings.RetryCount = 0
	harness, err := NewHarness(&HarnessArgs{
		Clock: newHarnessTestClock(), Router: router, Settings: settings, Runs: env.runs,
		Journal: &testSafetyTurnJournal{harnessTestJournal: newHarnessTestJournal(t), inputs: env.sources.Inputs},
		Skill:   &harnessTestSkill{text: "Check the person's schedule."}, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(),
		Gate: env.gate, Approvals: &testSafetyTurnApprovals{harnessGateApprovals: &harnessGateApprovals{gate: env.gate}},
		Tools: map[string]*HarnessToolSpec{read.Name: read, fetch.Name: fetch, event.Name: event},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer harness.Close()
	agent, err := harness.NewAgent(t.Context(), &HarnessAgentSpec{Name: "planner", Model: model})
	if err != nil {
		t.Fatal(err)
	}
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "Check my schedule.", nil); err != nil {
		t.Fatal(err)
	}
	events := log.until(t, HarnessEventAgentSettled)
	files := env.autoLog.filedAutos()
	if runs, effects := env.effect.counts(); !agent.Run().Tainted() || len(files) != 2 || runs != 2 || effects != 2 || env.log.filedCount() != 0 {
		t.Fatal("expected two recorded uses and no request to the person", runs, effects, len(files), env.log.filedCount())
	}
	notes := map[string]*HarnessAutoVerdict{}
	for _, event := range events {
		switch event.Type {
		case HarnessEventApprovalPending:
			t.Fatal("a synchronous approval asked the person")
		case HarnessEventApprovalResolved:
			var id, note string
			var channels []string
			var auto HarnessAutoVerdict
			if !event.Decode("approvalId", &id) || !event.Decode("note", &note) || note != HarnessAutomaticDecisionNote ||
				!event.Decode("channels", &channels) || !slices.Equal(channels, []string{"auto"}) ||
				!event.Decode("auto", &auto) || notes[id] != nil {
				t.Fatal("missing, misleading or repeated automatic decision note", id, channels, note)
			}
			notes[id] = &auto
		}
	}
	for _, file := range files {
		id := file.request.ApprovalId()
		entry, err := ParseSafetyVerdictEntry(file.verdict, nil)
		note := notes[id.String()]
		if err != nil || note == nil || note.Reason != SafetyReason(entry.Body.GetReason()).String() ||
			note.Score == nil || *note.Score != float64(entry.Body.GetScore())/safetyBasisPointsWhole {
			t.Fatal("device note must match the recorded verdict", id, note, err)
		}
	}
}

// The in-package router also exercises the native loop without hooks.
func TestSafetyWorkflowTurn(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	router.script(
		harnessToolsCall([3]string{"read", "read_context", "{}"}),
		harnessToolsCall([3]string{"fetch", "prepare_fetch", "{}"}),
		harnessToolsCall([3]string{"event", "prepare_event", "{}"}),
		harnessTextCall("Checked."),
	)
	CheckSafetyWorkflowTurn(t, router, harnessTestModel)
}

// Two callers can present one approval while its effect is running.
// They observe the same effect but only the first announces a decision.
func TestSafetyWorkflowImmediateNoteOnce(t *testing.T) {
	world := newTestSafetyDecisionWorld(t)
	stored := world.fetchAction("https://docs.example/a?q=1")
	first, joined := world.action(stored), world.action(stored)
	world.effect.running = make(chan struct{})
	world.effect.release = make(chan struct{})
	release := world.effect.release
	defer func() {
		if release != nil {
			close(release)
		}
	}()
	same := make(chan struct{}, 1)
	world.gate.flights.onJoin = func(key string) { same <- struct{}{} }
	ctx, cancel := context.WithTimeout(t.Context(), testSafetyWait)
	defer cancel()
	done := make(chan error, 2)
	go func() { done <- world.gate.Authorize(ctx, first, nil) }()
	select {
	case <-world.effect.running:
	case err := <-done:
		t.Fatal("no first use", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	go func() { done <- world.gate.Authorize(ctx, joined, nil) }()
	select {
	case <-same:
	case err := <-done:
		t.Fatal("second use did not join the first", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	close(release)
	release = nil
	for range 2 {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if first.Outcome == nil || first.Outcome.automatic == nil || first.Outcome.automatic.approvalId != world.onlyAuto().request.ApprovalId() ||
		joined.Outcome == nil || joined.Outcome.automatic != nil {
		t.Fatal("expected exactly one note for the original approval")
	}
	world.effect.running, world.effect.release = nil, nil
	retry := world.action(stored)
	testGateExpectOutcome(t, "a later use", world.gate.Authorize(ctx, retry, nil), retry, ApprovalOutcomeDone)
	if runs, effects := world.effect.counts(); retry.Outcome.automatic != nil || runs != 1 || effects != 1 {
		t.Fatal("replayed the note or its effect", runs, effects)
	}
}
