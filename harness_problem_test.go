//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// Scripted problem calls, owner-only closure, replay and per-run quota at the thread writer.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Two unattended runs report the same problem. It shows once with both ids and disappears
// from the next program context and page only after the person marks it fixed.
func TestHarnessProblemReportsReachProgramAndEnd(t *testing.T) {
	store, _ := newThreadTestStore(nil)
	tools := map[string]*HarnessToolSpec{HarnessToolReportProblem: harnessToolSpecs[HarnessToolReportProblem]}
	world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{Threads: store})
	listWorld := newTestProgramListWorld()
	program := listWorld.program("nightly-tests", "entry")
	list := listWorld.list(t)
	list.sources.Threads = store.List
	run := func(title string, prior bool) Id {
		t.Helper()
		// This program explicitly runs with one worker. The scripted router has no independent reviewer.
		agent := world.agent(t, &HarnessAgentSpec{
			Program:  &program.Id,
			Reviewer: &HarnessReviewer{On: false, Model: "auto"},
		})
		before := len(world.router.made())
		if title != "" {
			report := fmt.Sprintf(`{"what":%q,"why":"Build tool missing","blocks":true}`, title)
			world.router.script(harnessToolsCall([3]string{"tool-call", HarnessToolReportProblem, report}), harnessTextCall("Stopped at the missing compiler."))
		} else {
			world.router.script(harnessTextCall("Build passed."))
		}
		log := harnessCollect(t, agent)
		if err := agent.Prompt(t.Context(), "Run the tests.", nil); err != nil {
			t.Fatal(err)
		}
		events := log.until(t, HarnessEventAgentSettled)
		calls := world.router.made()[before:]
		if len(calls) == 0 {
			t.Fatal("the program never reached its worker")
		}
		if harnessThreadTestRequestHolds(calls[0], "Open problems from earlier runs") != prior {
			t.Fatalf("incorrect prior problem context, expected %t", prior)
		}
		views := harnessThreadTestLeftOpen(t, events)
		var terminal bytes.Buffer
		renderer := NewHarnessTerminalRenderer(&HarnessTerminalRendererArgs{Out: &terminal})
		for _, event := range events {
			if event.Type == HarnessEventAgentEnd {
				renderer.Render(t.Context(), event)
			}
		}
		if title != "" && !strings.Contains(terminal.String(), "Problem reported: "+title) {
			t.Fatalf("missing terminal result: %q", terminal.String())
		}
		if title != "" {
			if len(calls) != 2 || !harnessThreadTestRequestHolds(calls[1], harnessProblemAck) ||
				len(views) != 1 || views[0].Title != title || !views[0].Blocks || views[0].Kind != "problem" {
				t.Fatalf("problem acknowledgment or result missing: %d calls, %+v", len(calls), views)
			}
		} else if len(views) != 0 {
			t.Fatalf("fixed problem reached the result: %+v", views)
		}
		return agent.Run().Id()
	}
	first := run("Tests cannot run", false)
	second := run("tests  CANNOT run", true)
	versions, err := store.List(t.Context())
	if err != nil || len(versions) != 1 || versions[0].Thread.Where.Count != 2 ||
		!slices.Equal(versions[0].ProblemRunIds, []Id{second, first}) {
		t.Fatalf("grouping: %+v %v", versions, err)
	}
	thread := versions[0].Thread
	if thread.Source.Session != string(HarnessProfileLocal) || thread.Source.Model == "" || thread.Where.Message != program.Id.String() {
		t.Fatalf("source: %+v", thread.Source)
	}
	page, err := list.Show(t.Context(), program.Id)
	if err != nil || page.Program.ProblemCount != 1 || len(page.Problems) != 1 || !slices.Equal(page.Problems[0].ProblemRunIds, []string{second.String(), first.String()}) ||
		len(harnessProgramProblems(versions, NewId())) != 0 {
		t.Fatalf("program view: %+v %v", page, err)
	}
	closing := &ThreadClose{By: ThreadCloserPerson, AtMillis: store.Now().UnixMilli(), Evidence: ThreadEvidenceFinished}
	if _, err := store.Close(t.Context(), thread.Id, ThreadStateFinished, closing, RecordSourceObserved); !errors.Is(err, ErrThreadInvalid) {
		t.Fatalf("unauthorized closure: %v", err)
	}
	if _, err := store.Close(t.Context(), thread.Id, ThreadStateFinished, closing, RecordSourceApprover); err != nil {
		t.Fatal(err)
	}
	run("", false)
	page, err = list.Show(t.Context(), program.Id)
	if err != nil || page.Program.ProblemCount != 0 || len(page.Problems) != 0 {
		t.Fatalf("closed problem: %+v %v", page, err)
	}
}

// Caller-supplied destinations, extra objects and a call outside its live run never write.
func TestHarnessProblemRejectsInvalidCalls(t *testing.T) {
	store, log := newThreadTestStore(nil)
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Threads: store})
	agent := world.agent(t, nil)
	tool := &harnessProblemTool{harness: world.harness}
	call := NewHarnessCall(&HarnessCallArgs{Run: agent.Run(), Profile: HarnessProfileLocal, ToolCallId: "report"})
	ctx := harnessCallContext(t.Context(), call)
	valid := []byte(`{"what":"Broken","why":"Missing dependency"}`)
	for _, raw := range []string{`{}`, `{"what":" ","why":"missing"}`, `{"what":"broken","why":"missing","blocks":null}`,
		`{"what":"broken","why":"missing","program":"unexpected"}`, string(valid) + " {}",
		`{"what":"broken","why":"missing","why":"different"}`, `{"what":"broken","WHY":"missing"}`,
		fmt.Sprintf(`{"what":%q,"why":"missing"}`, strings.Repeat("界", 121))} {
		if _, err := tool.Execute(ctx, "report", []byte(raw), nil); !errors.Is(err, ErrThreadInvalid) {
			t.Errorf("malformed input %s: %v", raw, err)
		}
	}
	if _, err := tool.Execute(ctx, "other", valid, nil); !errors.Is(err, ErrHarnessRunInvalid) {
		t.Fatalf("wrong call id: %v", err)
	}
	if _, err := tool.Execute(t.Context(), "report", valid, nil); !errors.Is(err, ErrHarnessRunInvalid) || len(log.bodies) != 0 {
		t.Fatalf("missing run: %v, writes %d", err, len(log.bodies))
	}
	if result, err := tool.Execute(ctx, "report", valid, nil); err != nil || result.Text != harnessProblemAck || result.Trust != HarnessToolTrusted {
		t.Fatalf("valid call: %+v %v", result, err)
	}
}

// Repeated reports share one visible thread. Their quota survives closure and a reopened store
// even when two agents race to use the final allowance.
func TestHarnessProblemQuotaAcrossClosureAndReopen(t *testing.T) {
	store, log := newThreadTestStore(nil)
	run, agent := NewId(), NewId()
	file := func(ctx context.Context, id byte, why string) error {
		caller := agent
		caller[0] = id
		_, err := store.File(ctx, &ThreadFileArgs{Source: RecordSourceObserved, Agent: true, Thread: &Thread{
			Kind: ThreadKindProblem, Title: "Tests blocked", Why: why, Next: harnessProblemBlocks,
			Source: ThreadSource{Kind: ThreadSourceRun, RunId: &run, AgentId: &caller},
			Where:  ThreadWhere{Fingerprint: bytes.Repeat([]byte{id}, 32)},
		}})
		return err
	}
	for i := byte(1); i <= 4; i++ {
		if err := file(t.Context(), i, "missing compiler"); err != nil {
			t.Fatal(err)
		}
	}
	versions, err := store.List(t.Context())
	if err != nil || len(versions) != 1 || len(log.bodies) != 4 || versions[0].Thread.Where.Count != 1 {
		t.Fatalf("grouped filing: %v %+v, %d writes", err, versions, len(log.bodies))
	}
	closing := &ThreadClose{By: ThreadCloserPerson, AtMillis: store.Now().UnixMilli(), Evidence: ThreadEvidenceFinished}
	if _, err := store.Close(t.Context(), versions[0].Thread.Id, ThreadStateFinished, closing, RecordSourceApprover); err != nil {
		t.Fatal(err)
	}
	store = newThreadStoreOn(log, nil, nil)
	if err := file(t.Context(), 1, "missing compiler"); err != nil || len(log.bodies) != 5 {
		t.Fatalf("replay: %v, writes %d", err, len(log.bodies))
	}
	if err := file(t.Context(), 1, "different"); !errors.Is(err, ErrThreadInvalid) {
		t.Fatalf("changed replay: %v", err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, id := range []byte{5, 6} {
		go func() { <-start; results <- file(t.Context(), id, "missing compiler") }()
	}
	close(start)
	accepted, refused := 0, 0
	for range 2 {
		err := <-results
		switch {
		case err == nil:
			accepted++
		case errors.Is(err, errHarnessProblemLimit):
			refused++
		default:
			t.Errorf("unexpected quota result: %v", err)
		}
	}
	if accepted != 1 || refused != 1 || len(log.bodies) != 6 {
		t.Fatalf("accepted %d refused %d writes %d", accepted, refused, len(log.bodies))
	}
	store = newThreadStoreOn(log, nil, nil)
	if err := file(t.Context(), 7, "missing compiler"); !errors.Is(err, errHarnessProblemLimit) {
		t.Fatalf("quota after restart: %v", err)
	}
}

// A partial history is useful for listing, but cannot authorize another problem filing.
type harnessProblemIncompleteLog struct{ *threadTestLog }

// Supply a partial sync without changing the stored versions.
func (self *harnessProblemIncompleteLog) read(ctx context.Context, settings *ThreadSettings) (map[Id]*ThreadVersion, error, error) {
	versions, _, err := self.threadTestLog.read(ctx, settings)
	return versions, ErrThreadVaultUnavailable, err
}

// A close with its original filing missing proves neither the submitted text nor the full quota.
func TestHarnessProblemOrphanClosureRefusesReplay(t *testing.T) {
	store, _ := newThreadTestStore(nil)
	run := NewId()
	thread := &Thread{Kind: ThreadKindProblem, Source: ThreadSource{Kind: ThreadSourceRun, RunId: &run}, Where: ThreadWhere{Fingerprint: bytes.Repeat([]byte{1}, 32)}}
	closed := thread.Clone()
	closed.Close = &ThreadClose{By: ThreadCloserPerson, AtMillis: store.Now().UnixMilli(), Evidence: ThreadEvidenceFinished}
	versions := map[Id]*ThreadVersion{NewId(): {Thread: closed}}
	if replay, err := store.problemReplayWithLock(versions, thread); !errors.Is(err, ErrThreadVaultUnavailable) || replay != nil {
		t.Fatalf("orphan closure accepted: %+v %v", replay, err)
	}
}

// Unknown quota never becomes a new allowance.
func TestHarnessProblemIncompleteHistoryRefusesWrite(t *testing.T) {
	_, log := newThreadTestStore(nil)
	store := newThreadStoreOn(&harnessProblemIncompleteLog{threadTestLog: log}, nil, nil)
	run := NewId()
	_, err := store.File(t.Context(), &ThreadFileArgs{Source: RecordSourceObserved, Agent: true, Thread: &Thread{
		Kind: ThreadKindProblem, Title: "Tool missing", Why: "Build stopped",
		Source: ThreadSource{Kind: ThreadSourceRun, RunId: &run},
		Where:  ThreadWhere{Fingerprint: bytes.Repeat([]byte{1}, 32)},
	}})
	if !errors.Is(err, ErrThreadVaultUnavailable) || len(log.bodies) != 0 {
		t.Fatalf("partial history: %v, writes %d", err, len(log.bodies))
	}
}

// Default tool projections expose the filing tool at both strengths in both profiles. Explicit
// tool lists never acquire a write. A worker lacking that permission still reports in its result.
func TestHarnessProblemRespectsExplicitCeilings(t *testing.T) {
	settings := DefaultHarnessSettings()
	tools := map[string]*HarnessToolSpec{HarnessToolReportProblem: harnessToolSpecs[HarnessToolReportProblem], HarnessToolThreadFile: harnessToolSpecs[HarnessToolThreadFile]}
	world := newHarnessTestWorld(t, nil, tools, nil)
	for _, strength := range []HarnessStrength{HarnessStrengthStrong, HarnessStrengthWeak} {
		for _, profile := range []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave} {
			for _, ceiling := range [][]string{nil, {HarnessToolThreadFile}, {HarnessToolThreadFile, HarnessToolReportProblem}} {
				set, err := newHarnessStrengthToolSet(settings, world.harness.tools, strength, false, profile, ceiling, "core", 100000)
				if err != nil {
					t.Fatal(err)
				}
				_, _, admitted := set.tool(HarnessToolReportProblem)
				expected := len(ceiling) == 0 || slices.Contains(ceiling, HarnessToolReportProblem)
				prompt := harnessStrengthSkillText(strength, "core")
				if admitted != expected || !strings.Contains(prompt, "use report_problem when available") || !strings.Contains(prompt, "Otherwise explain it in your result.") {
					t.Fatalf("report ceiling %v, %s %s: %t", ceiling, strength, profile, admitted)
				}
			}
		}
	}
}

// The normal host uses the spool's current epoch. Opening another view of
// that epoch preserves protected replay. A real unlock changes the markers,
// so the original arguments can no longer be proven.
func TestHarnessProblemReplayAfterUnlock(t *testing.T) {
	instance, _, spool := newTestSpool(t, testSpoolSettings())
	spoolTestTexts(t, spool, "epoch one")
	record := &SidecarRecord{writer: &recordWriter{spool: spool}}
	store, err := NewThreadStore(record, DefaultThreadSettings(), RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	run := NewId()
	raw := &Thread{
		Kind: ThreadKindProblem, Title: "Missing ur_sk_" + strings.Repeat("ab", 16),
		Source: ThreadSource{Kind: ThreadSourceRun, RunId: &run},
		Where:  ThreadWhere{Fingerprint: bytes.Repeat([]byte{1}, 32)},
	}
	first := raw.Clone()
	store.redactWords(first)
	if !strings.Contains(first.Title, "[REDACTED:") {
		t.Fatal("the first epoch did not protect a secret")
	}
	versions := map[Id]*ThreadVersion{NewId(): {Thread: first}}
	view, err := NewThreadStore(record, DefaultThreadSettings(), RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	current := raw.Clone()
	view.redactWords(current)
	if replay, err := view.problemReplayWithLock(versions, current); err != nil || replay == nil {
		t.Fatalf("same epoch replay failed: %v", err)
	}
	lockTestInstance(t, instance)
	unlockTestInstance(t, instance)
	spoolTestTexts(t, spool, "epoch two")
	current = raw.Clone()
	view.redactWords(current)
	if current.Title == first.Title || !strings.Contains(current.Title, "[REDACTED:") {
		t.Fatal("the new epoch did not rotate the marker")
	}
	if replay, err := view.problemReplayWithLock(versions, current); !errors.Is(err, ErrThreadInvalid) || replay != nil {
		t.Fatal("accepted incomparable protected arguments")
	}
}
