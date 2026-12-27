//go:build !ios_extension && !sidecar_http

// A template run's delivery in its place: after the checks, over the run's own checkout, the person asked only once
// that is closed, and the next run going on from what this one recorded.
package sidecar

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The private workspace of a run whose guest answers its repository's objects.
type templateDeliverTestWorkspace struct {
	templatePrivateWorkspace
	repository *templateTestRepository
	taken      map[string]string
}

var _ templateDeliveryWorkspace = (*templateDeliverTestWorkspace)(nil)

// The guest's objects.
func (self *templateDeliverTestWorkspace) deliveryObjects(settings *ProgramTemplateDeliverySettings) *templateObjects {
	return &templateObjects{guest: self.repository, settings: settings}
}

// Keeps the tree it was given.
func (self *templateDeliverTestWorkspace) takeUp(tree map[string]string) error {
	self.taken = tree
	return nil
}

// One weekly run over world's repository and host, and the workspace it had.
func (self *templateTestDelivery) scheduled(t *testing.T, mode string) (*ProgramTemplateRunResult, *templateDeliverTestWorkspace) {
	t.Helper()
	run, tools := testTemplateRepair(mode)
	for i := range run.checks {
		run.checks[i].Language = "Go"
	}
	run.template.Checks = run.checks
	selected := run.template.Selection
	selected.ScheduleId = NewId()
	program := &Program{Id: NewId(), Name: "Guardrails", Template: run.template, Agents: []ProgramAgent{{}}}
	start := &ProgramScheduledStart{RunId: NewId(), ApprovalId: NewId(), Version: &ProgramVersion{Program: program, EntryId: NewId()}, Approval: run.approval}
	scope := ProgramTemplateRunScope{RunnerId: NewId(), ProgramId: program.Id, EntryId: start.Version.EntryId, RunId: start.RunId, ApprovalId: start.ApprovalId,
		ScheduleId: selected.ScheduleId, Repository: selected.Repository, Base: self.base, Model: selected.Model}
	run.approval.Schedule = ProgramStandingSchedule{ScheduleId: scope.ScheduleId, RunnerSidecarId: scope.RunnerId}
	work := &templateDeliverTestWorkspace{repository: self.repository, templatePrivateWorkspace: templatePrivateWorkspace{templateTestRunWork: tools,
		scope: scope, base: ProgramTemplateRunBase{Scope: scope, Files: maps.Clone(self.files)}}}
	repo := &ProgramTemplateRepository{Files: maps.Clone(self.files), RunnerId: scope.RunnerId, Model: scope.Model, Base: scope.Base,
		OpenChecks: func(ctx context.Context, got ProgramTemplateRunScope) (ProgramTemplateRunWorkspace, error) {
			return work, ctx.Err()
		}}
	start.delivery = self.run()
	start.delivery.words = templateDeliveryWords{name: program.Name, version: run.template.Version, sha256: run.template.Sha256, why: run.template.Why}
	asked := len(self.host.asked)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	err := run.settings.runTemplateWorkspace(ctx, start, repo, &ProgramTemplatePreview{ToolPins: run.pins, Checks: run.checks},
		func(ctx context.Context) error { return ctx.Err() }, func(ctx context.Context, changes []templateObservation) (Id, error) { return NewId(), nil })
	if err != nil || !work.closed || len(self.host.asked) != asked {
		t.Fatalf("the run ends %v, its checkout closed %v, %d asked while it was open", err, work.closed, len(self.host.asked)-asked)
	}
	// the work's own end is no end of the wait
	cancel()
	if err := start.finishTemplate(t.Context()); err != nil {
		t.Fatal(err)
	}
	raw, err := start.result.encode(run.settings)
	if err != nil {
		t.Fatal(err)
	}
	recorded := programTemplateRunResult(raw, run.settings)
	if recorded == nil {
		t.Fatalf("no record holds %s", raw)
	}
	self.last = recorded.Delivery
	return recorded, work
}

// A run delivers what its checks passed in one pull request, brings that up to date once main moved with no agent and
// no second one, and asks nobody where nothing is new.
func TestTemplateRunDeliversWhatItsChecksPassed(t *testing.T) {
	world := newTemplateTestDelivery(t)
	world.files = map[string]string{"api/user.go": "old", ".golangci.yml": "errcheck: on"}
	world.base = world.repository.commit(t, world.files)
	first, work := world.scheduled(t, "clean")
	if first.Words != "Guardrails: 1 fixed, 0 left; checks pass; pull request 1 is ready for review" || first.Delivery == nil || first.Delivery.Pull != "1" ||
		len(first.Delivery.Findings) != 1 || work.review == nil || first.Delivery.status().Ci != "passing" {
		t.Fatalf("the first run records %+v with %+v", first, first.Delivery)
	}
	if held, _ := world.repository.read(t, first.Delivery.Head); !maps.Equal(held, map[string]string{"api/user.go": "fixed", ".golangci.yml": "errcheck: on"}) {
		t.Fatalf("the branch holds %v", held)
	}
	if body := world.host.asked[0].proposal.Body; !strings.Contains(body, "- lint: passed\n- suite: passed\n") {
		t.Fatalf("the description is %s", body)
	}
	// main moved on: the same pull request is brought up to date, with no agent and no second one
	world.advance(t, map[string]string{"README.md": "newer"})
	second, work := world.scheduled(t, "clean")
	if second.Delivery.Pull != "1" || len(world.host.pulls) != 1 || len(world.host.asked) != 2 || len(work.requests) != 0 || work.taken["api/user.go"] != "fixed" ||
		work.taken["README.md"] != "newer" || second.Delivery.Base != world.base || !strings.Contains(second.Words, "brought its pull request up to date with main") {
		t.Fatalf("the second run records %+v with %+v", second, second.Delivery)
	}
	// nothing new: nobody is asked, and the record still says where the pull request is
	third, work := world.scheduled(t, "clean")
	if len(world.host.asked) != 2 || len(work.requests) != 0 || third.Delivery.Pull != "1" || third.Delivery.Head != second.Delivery.Head || third.State != ProgramTemplateRunQuiet {
		t.Fatalf("the third run records %+v with %+v", third, third.Delivery)
	}
	// each finding it fixes has its id in the check health
	if id := third.Delivery.Findings[0].Id; id == nil || work.review == nil {
		t.Fatalf("the delivery names %+v", third.Delivery.Findings)
	}
	// another's commit on it: no check runs, and the run says why
	pull := world.host.pulls["1"]
	pull.Head = world.repository.commit(t, world.files, pull.Head)
	world.host.pulls["1"] = pull
	fourth, work := world.scheduled(t, "clean")
	if fourth.State != ProgramTemplateRunHeld || work.checks != 0 || work.review != nil || len(world.host.asked) != 2 ||
		!strings.Contains(fourth.Words, "pull request 1 has commits that aren't the program's") {
		t.Fatalf("the fourth run records %+v after %d checks", fourth, work.checks)
	}
}

// The run that finds its pull request merged records that once, tells the check health, and starts anew.
func TestTemplateRunRecordsHowItsPullRequestEnded(t *testing.T) {
	for _, merged := range []bool{true, false} {
		world := newTemplateTestDelivery(t)
		world.files = map[string]string{"api/user.go": "old", ".golangci.yml": "errcheck: on"}
		world.base = world.repository.commit(t, world.files)
		first, _ := world.scheduled(t, "clean")
		id := *first.Delivery.Findings[0].Id
		other := NewId()
		health := &templateHealthRecord{Rules: []templateRuleHealth{{Rule: "Go/lint", Findings: []templateHealthFinding{{Id: id, Fixed: true}, {Id: other, Fixed: true}, {Id: NewId()}}}}}
		pull := world.host.pulls["1"]
		pull.Closed, pull.Merged = true, merged
		world.host.pulls["1"] = pull
		delivery := world.run()
		if taken, held, err := delivery.start(t.Context(), world.files, func(string) bool { return false }); err != nil || taken != nil || held != nil || delivery.prior != nil {
			t.Fatalf("after its end the run starts from %v, %+v, %v", taken, held, err)
		}
		if changes := delivery.outcomes(health); len(changes) != 1 || changes[0] != (templateObservation{Rule: "Go/lint", FindingId: id, Fixed: true, Closed: true, Merged: merged}) {
			t.Fatalf("the check health learns %+v", changes)
		}
		second, _ := world.scheduled(t, "clean")
		if second.Ended == nil || *second.Ended != (ProgramTemplateEndedPull{Branch: first.Delivery.Branch, Pull: "1", Merged: merged}) || second.Delivery.Pull != "2" {
			t.Fatalf("the run after records %+v with %+v", second, second.Delivery)
		}
	}
	// a quiet run's record of the end is where the search for an open one stops
	settings := DefaultProgramSettings()
	record := func(result *ProgramTemplateRunResult, previous Id) *programScheduleVersion {
		raw, err := result.encode(settings)
		if err != nil {
			t.Fatal(err)
		}
		body := &protocol.ProgramScheduleBody{LastResultJson: raw}
		if previous != (Id{}) {
			body.Replaces = previous.Bytes()
		}
		return &programScheduleVersion{entryId: NewId(), body: body}
	}
	delivery := &ProgramTemplateRunDelivery{State: ProgramTemplateDeliveryDraft, Repository: "acme/api", Branch: "ur/guardrails/20261214", Head: "aa", Pull: "1", PullHead: "aa"}
	open := record(&ProgramTemplateRunResult{State: ProgramTemplateRunPassed, Words: "w", Delivery: delivery}, Id{})
	stopped := record(&ProgramTemplateRunResult{State: ProgramTemplateRunStopped, Words: "w"}, open.entryId)
	ended := record(&ProgramTemplateRunResult{State: ProgramTemplateRunQuiet, Words: "w", Ended: &ProgramTemplateEndedPull{Branch: delivery.Branch, Pull: "1"}}, stopped.entryId)
	history := &programScheduleHistory{entries: map[Id]*programScheduleVersion{open.entryId: open, stopped.entryId: stopped, ended.entryId: ended}}
	if held := history.templateDelivered(stopped, settings); held == nil || held.Pull != "1" {
		t.Fatalf("a run that ended early hides the open pull request: %+v", held)
	}
	if held := history.templateDelivered(ended, settings); held != nil {
		t.Fatalf("a merged pull request is still open: %+v", held)
	}
}

// A full pull request gets no more, and a run told so starts no agent.
func TestTemplateRunStopsAtItsPullRequestsRoom(t *testing.T) {
	run, work := testTemplateRepair("clean")
	run.room = &templateRunRoom{findings: 0, lines: 40}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	result, err := run.run(ctx)
	if err != nil || len(work.requests) != 0 || result.tree != nil || result.left != 1 || len(result.observations) != 0 {
		t.Fatalf("with no room the run comes to %+v, %v after %d attempts", result, err, len(work.requests))
	}
	run, work = testTemplateRepair("clean")
	run.room, run.start = &templateRunRoom{findings: 3, lines: 40}, run.guard.base
	if result, err = run.run(ctx); err != nil || len(result.delivered) != 1 || result.delivered[0].Rule != "errcheck" || !maps.Equal(work.requests[0].Start, run.guard.base) {
		t.Fatalf("with room the run comes to %+v, %v", result, err)
	}
	if err := templateEditRoom(map[string]string{"a": "1\n2\n"}, map[string]string{"a": "3\n4\n"}, 3); err == nil || err.Error() != "refused: more than 3 changed lines" {
		t.Fatalf("four lines in the room of three: %v", err)
	}
}

// The guest's wrapper holds every later check to the branch it starts from, whose checks' own files are the base's.
func TestTemplateRunTakesUpOnlyWhatLeavesItsChecksAlone(t *testing.T) {
	base := map[string]string{"api/user.go": "old", ".golangci.yml": "errcheck: on"}
	for name, tree := range map[string]map[string]string{
		"a changed check": {"api/user.go": "fixed", ".golangci.yml": "errcheck: off"},
		"a new check":     {"api/user.go": "fixed", ".golangci.yml": "errcheck: on", ".github/workflows/ci.yml": "x"},
		"a check gone":    {"api/user.go": "fixed"},
		"nothing":         {},
	} {
		work := &programTemplateRun{guard: &templateGuard{base: maps.Clone(base)}}
		if err := work.takeUp(tree); err == nil || !maps.Equal(work.guard.base, base) {
			t.Fatalf("%s was taken up: %v", name, err)
		}
	}
	work := &programTemplateRun{guard: &templateGuard{base: maps.Clone(base)}}
	if err := work.takeUp(map[string]string{"api/user.go": "fixed", ".golangci.yml": "errcheck: on"}); err != nil || work.guard.base["api/user.go"] != "fixed" {
		t.Fatalf("an ordinary branch: %v", err)
	}
	work.attempts = 1
	if err := work.takeUp(base); err == nil {
		t.Fatal("a branch was taken up after the first attempt")
	}
}

// A record too long for its bytes gives up the tools' words and never the pull request the next run goes on from.
func TestTemplateDeliveryStaysInALongRecord(t *testing.T) {
	settings := DefaultProgramSettings()
	settings.TemplateResultMaxByteCount = 2600
	delivery := &ProgramTemplateRunDelivery{State: ProgramTemplateDeliveryDraft, Repository: "acme/api", Branch: "ur/guardrails/20261214", Head: "aa", Base: "bb",
		Pull: "7", PullHead: "aa", Title: "Guardrails: 9 fixes"}
	for range 9 {
		delivery.Findings = append(delivery.Findings, ProgramTemplateDeliveredFinding{Check: "errcheck", Rule: "errcheck", Place: "api/user.go:1", Text: strings.Repeat("w", 160)})
	}
	result := &ProgramTemplateRunResult{State: ProgramTemplateRunPassed, Words: "done", Delivery: delivery,
		Notes: slices.Repeat([]ProgramTemplateRunNote{{Kind: ProgramTemplateNoteQuestion, Text: strings.Repeat("q", 200)}}, 12)}
	raw, err := result.encode(settings)
	if err != nil {
		t.Fatal(err)
	}
	read := programTemplateRunResult(raw, settings)
	if read == nil || read.Delivery == nil || read.Delivery.Pull != "7" || len(read.Delivery.Findings) != 9 || read.Delivery.Findings[0].Text != "" || len(read.Notes) == 12 {
		t.Fatalf("the record holds %s", raw)
	}
	if delivery.Findings[0].Text == "" || len(result.Notes) != 12 {
		t.Fatal("encoding changed the run's own result")
	}
	delivery.Branch = "main"
	if raw, err = result.encode(settings); err != nil || programTemplateRunResult(raw, settings) != nil {
		t.Fatalf("a delivery on main was read back: %v", err)
	}
}

// What the runner keeps of a run says at every step what may have left it: nothing is asked for that could not be kept,
// and the pull request stands there before the wait for its CI.
func TestTemplateRunKeepsWhereItsDeliveryStands(t *testing.T) {
	prepared := func() (*templateTestDelivery, *ProgramScheduledStart) {
		world := newTemplateTestDelivery(t)
		delivery := world.run()
		if _, _, err := delivery.start(t.Context(), world.files, func(string) bool { return false }); err != nil {
			t.Fatal(err)
		}
		candidate := maps.Clone(world.files)
		candidate["api/user.go"] = "fixed\n"
		kept, err := delivery.keep(t.Context(), candidate, []ProgramTemplateDeliveredFinding{templateTestFinding("api/user.go:1")})
		if err != nil {
			t.Fatal(err)
		}
		return world, &ProgramScheduledStart{delivery: delivery, result: &ProgramTemplateRunResult{State: ProgramTemplateRunPassed, Words: "Guardrails: 1 fixed, 0 left; checks pass", Delivery: kept}}
	}
	world, start := prepared()
	full := errors.New("the synthetic disk is full")
	start.keeps = func(outcome string, result *ProgramTemplateRunResult) error { return full }
	if err := start.finishTemplate(t.Context()); !errors.Is(err, full) || len(world.host.asked) != 0 || start.result.Delivery.State != ProgramTemplateDeliveryKept {
		t.Fatalf("with nowhere to keep it the run asks %d times and delivers %+v, %v", len(world.host.asked), start.result.Delivery, err)
	}

	world, start = prepared()
	kept := []*ProgramTemplateRunResult{}
	start.keeps = func(outcome string, result *ProgramTemplateRunResult) error {
		copied := result.clone()
		if kept = append(kept, &copied); outcome != ProgramScheduleStopped {
			t.Errorf("a run cut off here would end %q", outcome)
		}
		return nil
	}
	world.host.checks = []func() (int, bool, bool, error){func() (int, bool, bool, error) {
		// in the wait for its CI
		if len(kept) != 2 || kept[1].Delivery.Pull != "1" || kept[1].Delivery.State != ProgramTemplateDeliveryDraft || kept[1].Delivery.Request == nil ||
			kept[1].Words != "Guardrails: 1 fixed, 0 left; checks pass; pull request 1 is a draft; its enclave stopped before the run ended" {
			t.Errorf("while CI goes on the runner keeps %d, the last %+v", len(kept), kept[len(kept)-1])
		}
		return 0, false, true, nil
	}}
	if err := start.finishTemplate(t.Context()); err != nil || start.result.Delivery.State != ProgramTemplateDeliveryReady {
		t.Fatalf("the run delivers %+v, %v", start.result.Delivery, err)
	}
	if first := kept[0].Delivery; first.Reason != ProgramTemplateDeliveryUncertain || first.Pull != "" || first.Head != start.result.Delivery.Head || len(first.Unpushed) != 1 {
		t.Fatalf("before its person was asked the runner kept %+v", first)
	}
	if last := kept[len(kept)-1]; last.Delivery.State != ProgramTemplateDeliveryReady || start.result.Words != "Guardrails: 1 fixed, 0 left; checks pass; pull request 1 is ready for review" {
		t.Fatalf("at the end it keeps %+v, and the run says %q", last.Delivery, start.result.Words)
	}
}

// The update of an open pull request that its person declined is left: the next run goes on from what the host has, asks
// nothing for the declined commits, and proposes no declined change to a check again.
func TestTemplateRunLeavesADeclinedUpdate(t *testing.T) {
	head, next := strings.Repeat("ab", 20), strings.Repeat("cd", 20)
	quarantine := func(place string) ProgramTemplateDeliveredFinding {
		return ProgramTemplateDeliveredFinding{Check: "Go", Place: place, Change: ProgramTemplateChangeQuarantine}
	}
	opened := &ProgramTemplateRunDelivery{State: ProgramTemplateDeliveryReady, Repository: "acme/api", Branch: "ur/ci-gate/20261214", Head: head, Base: head, Pull: "4", PullHead: head,
		Title: "CI gate: 1 fix", Findings: []ProgramTemplateDeliveredFinding{quarantine("api.TestOne")}}
	declined := opened.clone()
	declined.Head, declined.Unpushed, declined.Reason = next, []string{next}, ProgramTemplateDeliveryDeclined
	declined.Findings = append(declined.Findings, quarantine("api.TestTwo"))
	world := newTemplateTestHistory()
	world.run(t, &ProgramTemplateRunResult{State: ProgramTemplateRunPassed, Words: "w", Delivery: opened, Changes: opened})
	world.run(t, &ProgramTemplateRunResult{State: ProgramTemplateRunPassed, Words: "w", Delivery: declined, Changes: declined})
	for name, prior := range map[string]*ProgramTemplateRunDelivery{
		"fix": world.history.templateDelivered(world.head, world.settings),
		"changes": func() *ProgramTemplateRunDelivery {
			open, refused := world.history.templateProposed(world.head, world.settings)
			one, two := quarantine("api.TestOne"), quarantine("api.TestTwo")
			if !refused[two.changeKey()] || refused[one.changeKey()] {
				t.Errorf("the declined proposals are %v", refused)
			}
			return open
		}(),
	} {
		if prior == nil || prior.Head != head || len(prior.Unpushed) != 0 || prior.Reason != "" || len(prior.Findings) != 1 {
			t.Errorf("the %s goes on from %+v", name, prior)
		}
	}
	if words := declined.words(); words != "you declined the update of pull request 4" {
		t.Fatalf("the run says %q", words)
	}
	// its open pull request stays the person's work, and says nothing of another tap
	store, _ := newThreadTestStore(newTemplateTestDelivery(t).clock)
	if thread := world.threads(t, store)["CI gate: 1 fix"]; thread == nil || thread.Thread.State != ThreadStateFinishing || thread.Thread.Next != "Review the pull request" {
		t.Fatalf("its thread is %+v", thread)
	}
}

// A run's workspace, and the objects its delivery reads.
type templateTestWorkspace struct {
	*programTemplateRun
	objects *templateObjects
}

// The objects the test set.
func (self *templateTestWorkspace) deliveryObjects(*ProgramTemplateDeliverySettings) *templateObjects {
	return self.objects
}

// A run whose checkout has no objects, as a personal repository's has none, starts from the default branch. One that has
// them reads its open branch under the run's own guard.
func TestTemplateRunBeginsWithoutObjects(t *testing.T) {
	world := newTemplateTestDelivery(t)
	for name, objects := range map[string]*templateObjects{"none": nil, "some": world.repository.reader()} {
		run := &templateRun{settings: DefaultProgramSettings(), guard: templateGuard{base: maps.Clone(world.files)}}
		delivery := world.run()
		delivery.host, delivery.connection = nil, Id{}
		held, err := delivery.begin(t.Context(), run, &templateTestWorkspace{programTemplateRun: &programTemplateRun{guard: &run.guard}, objects: objects})
		if err != nil || held != nil || run.start != nil || run.room == nil || run.leaves == nil || delivery.objects != objects {
			t.Fatalf("with %s the run begins as %+v, %v", name, held, err)
		}
		if objects != nil && objects.guard != &run.guard {
			t.Fatal("its open branch is read under another guard")
		}
	}
}
