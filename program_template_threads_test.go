//go:build !ios_extension && !sidecar_http

// The threads a template's runs leave their person, over a schedule's own history and a store in memory.
package sidecar

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// One schedule's history, a claim and an end each run, as its runner writes them.
type templateTestHistory struct {
	settings *ProgramSettings
	schedule Id
	program  Id
	runner   Id
	head     *programScheduleVersion
	history  *programScheduleHistory
}

// That history before its first run.
func newTemplateTestHistory() *templateTestHistory {
	self := &templateTestHistory{settings: DefaultProgramSettings(), schedule: NewId(), program: NewId(), runner: NewId()}
	self.history = &programScheduleHistory{heads: map[Id]*programScheduleVersion{}, entries: map[Id]*programScheduleVersion{}}
	return self
}

// Writes run's claim, or its end with outcome and the result raw.
func (self *templateTestHistory) add(run Id, outcome string, raw []byte) {
	body := &protocol.ProgramScheduleBody{ScheduleId: self.schedule.Bytes(), ProgramId: self.program.Bytes(), RunnerSidecarId: self.runner.Bytes(),
		LastRunId: run.Bytes(), LastOutcome: outcome, LastResultJson: raw}
	if self.head != nil {
		body.Replaces = self.head.entryId.Bytes()
	}
	self.head = &programScheduleVersion{entryId: NewId(), body: body, writer: self.runner}
	self.history.heads[self.schedule], self.history.entries[self.head.entryId] = self.head, self.head
}

// A run from its claim to its end with result, and its id.
func (self *templateTestHistory) run(t *testing.T, result *ProgramTemplateRunResult) Id {
	t.Helper()
	run := NewId()
	self.add(run, ProgramScheduleRunning, nil)
	raw, err := result.encode(self.settings)
	if err != nil {
		t.Fatal(err)
	}
	if programTemplateRunResult(raw, self.settings) == nil {
		t.Fatalf("no record holds %s", raw)
	}
	self.add(run, ProgramScheduleCompleted, raw)
	return run
}

// Brings store up to the history and answers its threads by title.
func (self *templateTestHistory) threads(t *testing.T, store *ThreadStore) map[string]*ThreadVersion {
	t.Helper()
	for i := range 2 {
		wrote, err := store.reconcileTemplates(t.Context(), self.history.templateRuns(self.settings), func() bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		if i == 1 && wrote {
			t.Fatal("a second look at the same runs wrote again")
		}
	}
	versions, err := store.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	named := map[string]*ThreadVersion{}
	for _, version := range versions {
		if named[version.Thread.Title] != nil {
			t.Fatalf("two threads say %q", version.Thread.Title)
		}
		named[version.Thread.Title] = version
	}
	return named
}

// What a run says of a finding its agent left for the person, at line.
func templateTestQuestion(line string) ProgramTemplateRunNote {
	return ProgramTemplateRunNote{Kind: ProgramTemplateNoteQuestion, Rule: "SA4006", Place: "api/user.go:42", Text: "Suppress SA4006 at api/user.go:42?",
		Reason: "the value is read by reflection", Line: templateLineDigest(line)}
}

// A finding the agent left is one question that follows its line. Only a run that read every check closes it, and one
// the person dropped stays dropped.
func TestTemplateThreadsAskAboutWhatTheAgentLeft(t *testing.T) {
	clock := newTemplateTestDelivery(t).clock
	store, _ := newThreadTestStore(clock)
	world := newTemplateTestHistory()
	left := &ProgramTemplateRunResult{State: ProgramTemplateRunQuiet, Words: "w", Left: 1, Notes: []ProgramTemplateRunNote{templateTestQuestion("\tvalue := parse()")}}
	run := world.run(t, left)
	title := "Suppress SA4006 at api/user.go:42?"
	asked := world.threads(t, store)[title]
	if asked == nil || asked.Thread.Kind != ThreadKindQuestion || asked.Thread.What != ThreadWhatFinding || asked.Thread.WaitsOn != ThreadWaitsOnPerson ||
		asked.Thread.Why != "The agent says: the value is read by reflection" || *asked.Thread.Source.RunId != run || *asked.Thread.Source.SidecarId != world.runner {
		t.Fatalf("the question is %+v", asked)
	}
	// a week later the line moved: the same thread, at its new place
	moved := templateTestQuestion("value := parse()  ")
	moved.Place, moved.Text = "api/user.go:57", "words nobody shows"
	world.run(t, &ProgramTemplateRunResult{State: ProgramTemplateRunPassed, Words: "w", Notes: []ProgramTemplateRunNote{moved}})
	threads := world.threads(t, store)
	if again := threads["Suppress SA4006 at api/user.go:57?"]; len(threads) != 1 || again == nil || again.Thread.Id != asked.Thread.Id || again.Thread.OpenedMillis != asked.Thread.OpenedMillis {
		t.Fatalf("the moved finding is %+v", threads)
	}
	// a run that stopped or failed knows nothing of it, and one that read every check does
	world.run(t, &ProgramTemplateRunResult{State: ProgramTemplateRunFailed, Words: "w"})
	if still := world.threads(t, store)["Suppress SA4006 at api/user.go:57?"]; still.Thread.State != ThreadStateOpen {
		t.Fatalf("a failed run closed it: %+v", still.Thread)
	}
	world.run(t, &ProgramTemplateRunResult{State: ProgramTemplateRunQuiet, Words: "w"})
	if gone := world.threads(t, store)["Suppress SA4006 at api/user.go:57?"]; gone.Thread.State != ThreadStateFinished || gone.Thread.Close.Evidence != ThreadEvidenceCleared {
		t.Fatalf("a finding that is gone is %+v", gone.Thread)
	}
	// it comes back, the person drops it, and it stays dropped
	world.run(t, left)
	back := world.threads(t, store)[title]
	if back.Thread.State != ThreadStateOpen {
		t.Fatalf("a finding that came back is %+v", back.Thread)
	}
	if _, err := store.Close(t.Context(), back.Thread.Id, ThreadStateDropped, &ThreadClose{By: ThreadCloserPerson, AtMillis: clock.Now().UnixMilli(), Evidence: ThreadEvidenceDropped}, RecordSourceApprover); err != nil {
		t.Fatal(err)
	}
	world.run(t, left)
	if dropped := world.threads(t, store)[title]; dropped.Thread.State != ThreadStateDropped {
		t.Fatalf("what the person dropped is %+v", dropped.Thread)
	}
	// a note that names no line of the repository's asks nobody
	unbound := templateTestQuestion("")
	world = newTemplateTestHistory()
	store, _ = newThreadTestStore(clock)
	world.run(t, &ProgramTemplateRunResult{State: ProgramTemplateRunQuiet, Words: "w", Notes: []ProgramTemplateRunNote{unbound}})
	if threads := world.threads(t, store); len(threads) != 0 {
		t.Fatalf("a question about no line opened %+v", threads)
	}
}

// A run's notes are what it said of some findings. One it left without a word still stands, so its question stays its
// person's, and only the record's own list of what stands ends it (§41.8, §41.11).
func TestTemplateThreadsKeepAQuestionWhoseFindingStands(t *testing.T) {
	clock := newTemplateTestDelivery(t).clock
	const title = "Suppress SA4006 at api/user.go:42?"
	note := templateTestQuestion("\tvalue := parse()")
	owner := ProgramTemplateRunNote{Kind: ProgramTemplateNoteOwner, Rule: "deadcode", Place: "api/user.go:9", Text: "deadcode finds no use of total. Remove it?", Line: templateLineDigest("func total() {}")}
	stands, other := templateStandingKey(note.Rule, "api/user.go", note.Line), templateStandingKey("SA4006", "api/user.go", templateLineDigest("other := parse()"))
	asks := &ProgramTemplateRunResult{State: ProgramTemplateRunQuiet, Words: "w", Left: 2, Notes: []ProgramTemplateRunNote{note, owner},
		Standing: []string{stands, templateStandingKey(owner.Rule, "api/user.go", owner.Line)}}
	for name, row := range map[string]struct {
		result *ProgramTemplateRunResult
		open   []string
	}{
		"left without a word":     {result: &ProgramTemplateRunResult{State: ProgramTemplateRunPassed, Fixed: 2, Left: 1, Standing: []string{stands}}, open: []string{title}},
		"its check paused":        {result: &ProgramTemplateRunResult{State: ProgramTemplateRunQuiet, Checks: []ProgramTemplateRunCheck{{Name: "staticcheck", State: "paused"}}, Standing: []string{stands}}, open: []string{title}},
		"the owner's stands":      {result: &ProgramTemplateRunResult{State: ProgramTemplateRunPassed, Left: 1, Standing: asks.Standing[1:]}, open: []string{owner.Text}},
		"another one left":        {result: &ProgramTemplateRunResult{State: ProgramTemplateRunPassed, Fixed: 1, Left: 1, Standing: []string{other}}},
		"none left":               {result: &ProgramTemplateRunResult{State: ProgramTemplateRunPassed, Fixed: 1, Standing: []string{}}},
		"unknown, one left":       {result: &ProgramTemplateRunResult{State: ProgramTemplateRunPassed, Fixed: 2, Left: 1}, open: []string{title, owner.Text}},
		"unknown, a check paused": {result: &ProgramTemplateRunResult{State: ProgramTemplateRunQuiet, Checks: []ProgramTemplateRunCheck{{Name: "staticcheck", State: "paused"}}}, open: []string{title, owner.Text}},
		"unknown, none left":      {result: &ProgramTemplateRunResult{State: ProgramTemplateRunQuiet}},
	} {
		store, _ := newThreadTestStore(clock)
		world := newTemplateTestHistory()
		world.run(t, asks)
		if threads := world.threads(t, store); len(threads) != 2 || threads[title] == nil || threads[owner.Text] == nil {
			t.Fatalf("%s: the first run asks %+v", name, threads)
		}
		row.result.Words = "w"
		world.run(t, row.result)
		for asked, version := range world.threads(t, store) {
			held := version.Thread
			if slices.Contains(row.open, asked) != (held.State == ThreadStateOpen) || held.State != ThreadStateOpen && (held.State != ThreadStateFinished || held.Close.Evidence != ThreadEvidenceCleared) {
				t.Errorf("%s: %q is %+v", name, asked, held)
			}
		}
	}
}

// A run knows each finding its reports have by what its question would be known by, explained or not, and one that
// nothing could prove a fix of as the base had it.
func TestTemplateStandingNamesEveryFinding(t *testing.T) {
	run, _ := testTemplateRepair("clean")
	run.checks = []ProgramTemplateCheck{{Tool: "golangci-lint", Reader: "golangci"}}
	finding := `{"FromLinter":"staticcheck","Text":"SA4006: this value is never used","Pos":{"Filename":"api/user.go","Line":2}}`
	reports := []*templateMachineReport{{findings: []string{finding}}}
	run.guard.base = map[string]string{"api/user.go": "package api\n\tvalue := parse()\n"}
	notes, _ := templateQuestions(run.checks, reports, nil, "SA4006 api/user.go:2: the value is read by reflection", 100)
	templateNoteLines(notes, run.guard.base)
	if len(notes) != 1 {
		t.Fatalf("the reply asks %+v", notes)
	}
	asked, _ := notes[0].asked()
	if keys := run.standing(reports, run.guard.base, nil); len(keys) != 1 || (&ProgramTemplateRunResult{Standing: keys}).cleared(asked) {
		t.Fatalf("%q lacks the finding asked about", keys)
	}
	work := map[string]string{"api/user.go": "package api\n\tother := parse()\n"}
	if keys := run.standing(reports, work, nil); len(keys) != 1 || !(&ProgramTemplateRunResult{Standing: keys}).cleared(asked) {
		t.Fatalf("%q has the finding of a line that is gone", keys)
	}
	if keys := run.standing(reports, work, map[templateRowFinding]string{{row: 0, finding: finding}: "no suite shows it"}); (&ProgramTemplateRunResult{Standing: keys}).cleared(asked) {
		t.Fatalf("%q lacks a finding nothing proved fixed", keys)
	}
	if keys := run.standing([]*templateMachineReport{{}}, work, nil); keys == nil || len(keys) != 0 {
		t.Fatalf("nothing left is %#v", keys)
	}
	run.settings.TemplateResultStandingMaxCount = 0
	if keys := run.standing(reports, work, nil); keys != nil {
		t.Fatalf("%q is more than the settings name", keys)
	}
}

// A check that can't run is one problem however often it breaks. Its person alone closes it, a later break opens it
// again, and a crash that does not reproduce waits with its counts.
func TestTemplateThreadsTellWhatIsBroken(t *testing.T) {
	clock := newTemplateTestDelivery(t).clock
	store, _ := newThreadTestStore(clock)
	world := newTemplateTestHistory()
	words := "Tests can't run: uv isn't installed in build1"
	broken := &ProgramTemplateRunResult{State: ProgramTemplateRunBroken, Words: words}
	run := world.run(t, broken)
	problem := world.threads(t, store)[words]
	if problem == nil || problem.Thread.Kind != ThreadKindProblem || problem.Thread.Where.Message != world.program.String() || !harnessThreadViewOf(problem).Blocks {
		t.Fatalf("the broken run left %+v", problem)
	}
	world.run(t, broken)
	if again := world.threads(t, store)[words]; again.Thread.Id != problem.Thread.Id || len(again.ProblemRunIds) != 2 || again.ProblemRunIds[1] != run {
		t.Fatalf("a second week's is %+v", again)
	}
	// only the person closes it, and a later run that breaks opens it again
	world.run(t, &ProgramTemplateRunResult{State: ProgramTemplateRunQuiet, Words: "w"})
	if held := world.threads(t, store)[words]; held.Thread.State != ThreadStateOpen {
		t.Fatalf("a clean run closed the problem: %+v", held.Thread)
	}
	if _, err := store.Close(t.Context(), problem.Thread.Id, ThreadStateFinished, &ThreadClose{By: ThreadCloserPerson, AtMillis: clock.Now().UnixMilli(), Evidence: ThreadEvidenceFinished, Text: "Fixed"}, RecordSourceApprover); err != nil {
		t.Fatal(err)
	}
	if held := world.threads(t, store)[words]; held.Thread.State != ThreadStateFinished {
		t.Fatalf("the fixed problem is %+v", held.Thread)
	}
	world.run(t, broken)
	if held := world.threads(t, store)[words]; held.Thread.State != ThreadStateOpen || len(held.ProblemRunIds) != 3 {
		t.Fatalf("broken again: %+v", held)
	}
	// a crash that doesn't reproduce waits with its counts
	flaky := func(text string) *ProgramTemplateRunResult {
		return &ProgramTemplateRunResult{State: ProgramTemplateRunQuiet, Words: "w", Notes: []ProgramTemplateRunNote{{Kind: ProgramTemplateNoteFlaky, Rule: "FuzzParse", Place: "parser", Text: text}}}
	}
	world.run(t, flaky("Flaky crash in parser: 1 of 3, 4 hits"))
	first := world.threads(t, store)["Flaky crash in parser: 1 of 3, 4 hits"]
	world.run(t, flaky("Flaky crash in parser: 1 of 3, 9 hits"))
	threads := world.threads(t, store)
	if next := threads["Flaky crash in parser: 1 of 3, 9 hits"]; first == nil || next == nil || next.Thread.Id != first.Thread.Id || threads["Flaky crash in parser: 1 of 3, 4 hits"] != nil || harnessThreadViewOf(next).Blocks {
		t.Fatalf("the flaky crash is %+v, then %+v", first, threads)
	}
}

// A kept branch's thread follows it through draft, review and merge. One closed without a merge waits for its person's
// word, and a declined branch opens none.
func TestTemplateThreadsFollowTheBranch(t *testing.T) {
	clock := newTemplateTestDelivery(t).clock
	store, _ := newThreadTestStore(clock)
	world := newTemplateTestHistory()
	head := strings.Repeat("ab", 20)
	delivery := func(change func(delivery *ProgramTemplateRunDelivery)) *ProgramTemplateRunResult {
		held := &ProgramTemplateRunDelivery{State: ProgramTemplateDeliveryKept, Reason: ProgramTemplateDeliveryUnanswered, Repository: "acme/api",
			Branch: "ur/guardrails/20261214", Head: head, Unpushed: []string{head}, Title: "Guardrails: 2 fixes"}
		if change != nil {
			change(held)
		}
		return &ProgramTemplateRunResult{State: ProgramTemplateRunPassed, Words: "w", Delivery: held}
	}
	open := func(held *ProgramTemplateRunDelivery) {
		held.State, held.Reason, held.Pull, held.PullHead, held.Unpushed = ProgramTemplateDeliveryDraft, "", "12", head, nil
	}
	title := "Guardrails: 2 fixes"
	world.run(t, delivery(nil))
	kept := world.threads(t, store)[title]
	if kept == nil || kept.Thread.What != ThreadWhatChildBranch || kept.Thread.Where.Branch != "ur/guardrails/20261214" || kept.Thread.Where.Repository != "ur://acme/api" ||
		kept.Thread.Where.Count != 1 || kept.Thread.WaitsOn != ThreadWaitsOnPerson {
		t.Fatalf("the kept branch is %+v", kept)
	}
	world.run(t, delivery(func(held *ProgramTemplateRunDelivery) { open(held); held.Ci = ProgramTemplateCiUnfinished }))
	draft := world.threads(t, store)[title]
	if draft.Thread.Id != kept.Thread.Id || draft.Thread.What != ThreadWhatPullRequest || draft.Thread.Where.PullRequest != "#12" || draft.Thread.WaitsOn != ThreadWaitsOnCi {
		t.Fatalf("its draft is %+v", draft.Thread)
	}
	world.run(t, delivery(func(held *ProgramTemplateRunDelivery) { open(held); held.State = ProgramTemplateDeliveryReady }))
	if ready := world.threads(t, store)[title]; ready.Thread.State != ThreadStateFinishing || ready.Thread.WaitsOn != ThreadWaitsOnReviewer {
		t.Fatalf("ready for review it is %+v", ready.Thread)
	}
	// a run with nothing to say of it leaves it, and the one that finds it merged closes it
	world.run(t, &ProgramTemplateRunResult{State: ProgramTemplateRunStopped, Words: "w"})
	if held := world.threads(t, store)[title]; held.Thread.State != ThreadStateFinishing {
		t.Fatalf("a stopped run moved it: %+v", held.Thread)
	}
	world.run(t, &ProgramTemplateRunResult{State: ProgramTemplateRunQuiet, Words: "w", Ended: &ProgramTemplateEndedPull{Branch: "ur/guardrails/20261214", Pull: "12", Merged: true}})
	if merged := world.threads(t, store)[title]; merged.Thread.State != ThreadStateFinished || merged.Thread.Close.Evidence != ThreadEvidenceMergedPullRequest {
		t.Fatalf("merged it is %+v", merged.Thread)
	}
	// closed without a merge it waits for the person's word, and a declined branch opens none
	store, _ = newThreadTestStore(clock)
	world = newTemplateTestHistory()
	world.run(t, delivery(open))
	world.threads(t, store)
	world.run(t, &ProgramTemplateRunResult{State: ProgramTemplateRunQuiet, Words: "w", Ended: &ProgramTemplateEndedPull{Branch: "ur/guardrails/20261214", Pull: "12"}})
	if closed := world.threads(t, store)[title]; closed.Thread.State != ThreadStateGoneUnmerged || closed.Thread.WaitsOn != ThreadWaitsOnPerson {
		t.Fatalf("closed it is %+v", closed.Thread)
	}
	store, _ = newThreadTestStore(clock)
	world = newTemplateTestHistory()
	world.run(t, delivery(func(held *ProgramTemplateRunDelivery) { held.Reason = ProgramTemplateDeliveryDeclined }))
	if threads := world.threads(t, store); len(threads) != 0 {
		t.Fatalf("a declined branch opened %+v", threads)
	}
}

// Two devices that read the same run each write a first version: one thread, which the person can still answer. A yes on
// one device and a no on another stay marked, so that neither is taken for the person's answer.
func TestTemplateThreadsOfTwoDevicesAreOne(t *testing.T) {
	first := &ThreadVersion{Thread: &Thread{Id: NewId(), State: ThreadStateOpen}, EntryId: NewId(), TimeMillis: 5}
	second := &ThreadVersion{Thread: first.Thread.Clone(), EntryId: NewId(), TimeMillis: 6}
	answered := func(text string) *Thread {
		thread := first.Thread.Clone()
		thread.State = ThreadStateFinished
		thread.Close = &ThreadClose{By: ThreadCloserPerson, AtMillis: 7, Evidence: ThreadEvidenceAnswer, Text: text}
		return thread
	}
	answer := &ThreadVersion{Thread: answered(templateAnswerYes), EntryId: NewId(), TimeMillis: 4, Replaces: &first.EntryId}
	other := &ThreadVersion{Thread: answered(templateAnswerNo), EntryId: NewId(), TimeMillis: 7, Replaces: &first.EntryId}
	newest := func(list ...*ThreadVersion) *ThreadVersion {
		versions := map[Id]*ThreadVersion{}
		for _, version := range list {
			copied := *version
			versions[version.EntryId] = &copied
		}
		return threadNewestVersions(versions)[first.Thread.Id]
	}
	for range 20 {
		if held := newest(first, second); held.EntryId != second.EntryId || held.Forked {
			t.Fatalf("two filings are %+v", held)
		}
		if held := newest(first, second, answer); held.EntryId != answer.EntryId || held.Forked {
			t.Fatalf("answered, two filings are %+v", held)
		}
		if held := newest(first, second, answer, other); held.EntryId != other.EntryId || !held.Forked {
			t.Fatalf("two decisions on one version are %+v", held)
		}
	}
}

// The runner takes a yes only as the person's own device signed it, for the finding the thread was made about.
func TestTemplateAnswersAreThePersonsOwn(t *testing.T) {
	clock := newTemplateTestDelivery(t).clock
	store, log := newThreadTestStore(clock)
	world := newTemplateTestHistory()
	world.run(t, &ProgramTemplateRunResult{State: ProgramTemplateRunQuiet, Words: "w", Left: 1, Notes: []ProgramTemplateRunNote{templateTestQuestion("value := parse()")}})
	asked := world.threads(t, store)["Suppress SA4006 at api/user.go:42?"]
	read := func(approved func(version *ThreadVersion) bool, schedule Id, change func(thread *Thread)) []templateAnsweredFinding {
		versions, _, err := log.read(t.Context(), DefaultThreadSettings())
		if err != nil {
			t.Fatal(err)
		}
		signed := map[Id]bool{}
		for id, version := range versions {
			signed[id] = approved(version)
			if change != nil && version.Thread.State == ThreadStateFinished {
				change(version.Thread)
			}
		}
		return templateAnswers(versions, signed, schedule)
	}
	always := func(*ThreadVersion) bool { return true }
	if answers := read(always, world.schedule, nil); len(answers) != 0 {
		t.Fatalf("an open question is an answer: %+v", answers)
	}
	clock.Advance(time.Minute)
	if _, err := store.Close(t.Context(), asked.Thread.Id, ThreadStateFinished, &ThreadClose{By: ThreadCloserPerson, AtMillis: clock.Now().UnixMilli(), Evidence: ThreadEvidenceAnswer, Text: templateAnswerYes}, RecordSourceApprover); err != nil {
		t.Fatal(err)
	}
	answers := read(always, world.schedule, nil)
	if len(answers) != 1 || answers[0].Rule != "SA4006" || answers[0].File != "api/user.go" || answers[0].Line != 42 || answers[0].Reason != "the value is read by reflection" || answers[0].Thread != asked.Thread.Id {
		t.Fatalf("the yes reads as %+v", answers)
	}
	if answers := read(func(version *ThreadVersion) bool { return version.Thread.State != ThreadStateFinished }, world.schedule, nil); len(answers) != 0 {
		t.Fatalf("a yes the person didn't sign is one: %+v", answers)
	}
	if answers := read(always, NewId(), nil); len(answers) != 0 {
		t.Fatalf("another program's yes is one: %+v", answers)
	}
	for name, change := range map[string]func(thread *Thread){
		"a no":         func(thread *Thread) { thread.Close.Text = templateAnswerNo },
		"another rule": func(thread *Thread) { thread.Where.Message = "SA1000 api/user.go:42" },
		"another file": func(thread *Thread) {
			thread.Where.Message, thread.Where.Paths = "SA4006 api/item.go:42", []string{"api/item.go"}
		},
		"another line":    func(thread *Thread) { thread.Where.Fingerprint = slices.Repeat([]byte{7}, 32) },
		"an agent's word": func(thread *Thread) { thread.Close.By = ThreadCloserAgent },
		"no words":        func(thread *Thread) { thread.Why = "" },
	} {
		if answers := read(always, world.schedule, change); len(answers) != 0 {
			t.Fatalf("%s reads as %+v", name, answers)
		}
	}
}

// A sweep's question to the code's owner stays one thread while its line moves. Their yes to "Remove it?" is their word
// on that line, and a yes to any other question, a no and a suppression's yes are none.
func TestTemplateOwnersYesIsTheirWordToRemove(t *testing.T) {
	const line = "func unusedTotal() {}"
	note := func(place, text string) ProgramTemplateRunNote {
		return ProgramTemplateRunNote{Kind: ProgramTemplateNoteOwner, Rule: "deadcode", Place: place, Text: text, Line: templateLineDigest(line)}
	}
	item := &templateSweepItem{symbol: "unusedTotal", file: "cart/cart.go", line: 5}
	remove := item.question("deadcode")
	entered := &templateSweepItem{symbol: "unusedTotal", file: "cart/cart.go", line: 5, entry: "a linker directive enters it"}
	for _, row := range []struct {
		name, text, answer string
		said               bool
	}{
		{name: "her yes", text: remove, answer: templateAnswerYes, said: true},
		{name: "her no", text: remove, answer: templateAnswerNo, said: false},
		{name: "a yes that it is used", text: entered.question("deadcode"), answer: templateAnswerYes, said: false},
	} {
		clock := newTemplateTestDelivery(t).clock
		store, log := newThreadTestStore(clock)
		world := newTemplateTestHistory()
		world.run(t, &ProgramTemplateRunResult{State: ProgramTemplateRunQuiet, Words: "w", Left: 1, Notes: []ProgramTemplateRunNote{note("cart/cart.go:9", row.text)}})
		first := world.threads(t, store)[row.text]
		world.run(t, &ProgramTemplateRunResult{State: ProgramTemplateRunQuiet, Words: "w", Left: 1, Notes: []ProgramTemplateRunNote{note("cart/cart.go:5", row.text)}})
		threads := world.threads(t, store)
		asked := threads[row.text]
		if len(threads) != 1 || first == nil || asked == nil || asked.Thread.Id != first.Thread.Id || !slices.Equal(asked.Thread.Where.Paths, []string{"cart/cart.go"}) {
			t.Fatalf("%s: the question is %+v", row.name, threads)
		}
		clock.Advance(time.Minute)
		if _, err := store.Close(t.Context(), asked.Thread.Id, ThreadStateFinished, &ThreadClose{By: ThreadCloserPerson, AtMillis: clock.Now().UnixMilli(), Evidence: ThreadEvidenceAnswer, Text: row.answer}, RecordSourceApprover); err != nil {
			t.Fatal(err)
		}
		versions, _, err := log.read(t.Context(), DefaultThreadSettings())
		if err != nil {
			t.Fatal(err)
		}
		signed := map[Id]bool{}
		for id := range versions {
			signed[id] = true
		}
		run := &templateRun{answers: templateAnswers(versions, signed, world.schedule), guard: templateGuard{base: map[string]string{"cart/cart.go": "package cart\n\n\n\n" + line + "\n"}}}
		if run.ownerSaid("deadcode", item) != row.said {
			t.Errorf("%s: the run reads %+v", row.name, run.answers)
		}
		// another finder's finding, and a line that changed since, are not what they were asked about
		run.guard.base["cart/cart.go"] = "package cart\n\n\n\nfunc unusedTotal() int { return 1 }\n"
		if run.ownerSaid("deadcode", item) || run.ownerSaid("staticcheck", item) {
			t.Errorf("%s: a changed line is still theirs to remove", row.name)
		}
	}
}

// A branch the program goes on with no more says so, and stays the person's to end.
func TestTemplateThreadsSayWhatBecameOfAKeptBranch(t *testing.T) {
	clock := newTemplateTestDelivery(t).clock
	head := strings.Repeat("ab", 20)
	kept := func(branch, title, reason string) *ProgramTemplateRunResult {
		return &ProgramTemplateRunResult{State: ProgramTemplateRunPassed, Words: "w", Delivery: &ProgramTemplateRunDelivery{State: ProgramTemplateDeliveryKept, Reason: reason,
			Repository: "acme/api", Branch: branch, Head: head, Unpushed: []string{head}, Title: title}}
	}
	for name, c := range map[string]struct {
		next *ProgramTemplateRunResult
		want string
	}{
		"declined": {next: kept("ur/guardrails/20261214", "Guardrails: 2 fixes", ProgramTemplateDeliveryDeclined), want: "You declined it: merge the kept branch yourself, or drop it"},
		"given up": {next: kept("ur/guardrails/20261221", "Guardrails: 3 fixes", ProgramTemplateDeliveryUnanswered), want: "The program started over: merge the kept branch yourself, or drop it"},
	} {
		store, _ := newThreadTestStore(clock)
		world := newTemplateTestHistory()
		world.run(t, kept("ur/guardrails/20261214", "Guardrails: 2 fixes", ProgramTemplateDeliveryUnanswered))
		if thread := world.threads(t, store)["Guardrails: 2 fixes"]; thread.Thread.Next != "The next run asks for your tap again" {
			t.Fatalf("%s: at first it says %q", name, thread.Thread.Next)
		}
		world.run(t, c.next)
		if thread := world.threads(t, store)["Guardrails: 2 fixes"]; thread.Thread.Next != c.want || !thread.Thread.State.Counted() || thread.Thread.Where.Branch != "ur/guardrails/20261214" {
			t.Fatalf("%s: then it is %+v", name, thread.Thread)
		}
	}
}

// A thread whose file's name holds a value the person hides isn't filed, and the ones after it are.
func TestTemplateThreadsGoOnPastOneThatIsHidden(t *testing.T) {
	list := newTestRedactionList(t, nil, 65)
	if _, err := list.Redact([]byte("orchard")); err != nil {
		t.Fatal(err)
	}
	store, _ := newThreadTestStore(newTemplateTestDelivery(t).clock)
	store.history = func() (*RedactionList, error) { return list, nil }
	world := newTemplateTestHistory()
	hidden := templateTestQuestion("\tvalue := parse()")
	hidden.Place, hidden.Text = "orchard/user.go:7", "Suppress SA4006 at orchard/user.go:7?"
	world.run(t, &ProgramTemplateRunResult{State: ProgramTemplateRunQuiet, Words: "w", Left: 2,
		Notes: []ProgramTemplateRunNote{hidden, templateTestQuestion("\tother := parse()")}})
	threads := world.threads(t, store)
	if len(threads) != 1 || threads["Suppress SA4006 at api/user.go:42?"] == nil {
		t.Fatalf("beside a hidden one stand %+v", threads)
	}
}

// Each run writes a thread once. What another build of the person's made of the same run stands until the next one, though
// this build words it otherwise: each would answer the other's version at every look. A place an older build hid is still
// put right, and a finish the person began isn't undone by a second look.
func TestTemplateThreadIsWrittenOnceFromEachRun(t *testing.T) {
	store, _ := newThreadTestStore(newTemplateTestDelivery(t).clock)
	world := newTemplateTestHistory()
	head := strings.Repeat("ab", 20)
	kept := &ProgramTemplateRunResult{State: ProgramTemplateRunPassed, Words: "w", Notes: []ProgramTemplateRunNote{templateTestQuestion("value := parse()")},
		Delivery: &ProgramTemplateRunDelivery{State: ProgramTemplateDeliveryKept, Reason: ProgramTemplateDeliveryUnanswered, Repository: "acme/api",
			Branch: "ur/guardrails/20261214", Head: head, Unpushed: []string{head}, Title: "Guardrails: 2 fixes"}}
	world.run(t, kept)
	const branch, question = "Guardrails: 2 fixes", "Suppress SA4006 at api/user.go:42?"
	next := world.threads(t, store)[branch].Thread.Next
	change := func(title string, change func(thread *Thread)) {
		t.Helper()
		held := world.threads(t, store)[title]
		thread := held.Thread.Clone()
		change(thread)
		if _, err := store.Put(t.Context(), &ThreadPutArgs{Thread: thread, Replaces: held, Source: RecordSourceObserved}); err != nil {
			t.Fatal(err)
		}
	}
	// an older build kept the place with a marker in it, by which no yes finds the finding
	change(question, func(thread *Thread) { thread.Where.Message = "SA4006 [REDACTED:pii-name]:42" })
	if held := world.threads(t, store)[question].Thread; held.askedFinding() == nil {
		t.Errorf("a hidden place stays %q", held.Where.Message)
	}
	for name, by := range map[string]func(thread *Thread){
		"another build's words": func(thread *Thread) { thread.Next = "Another build says this otherwise" },
		"a finish that began":   func(thread *Thread) { thread.State = ThreadStateFinishing },
	} {
		change(branch, by)
		want := world.threads(t, store)[branch].Thread
		if want.Next == next && want.State == ThreadStateOpen {
			t.Errorf("%s: a second look at the same run writes the thread again", name)
		}
		world.run(t, kept)
		if held := world.threads(t, store)[branch].Thread; held.Next != next || held.State != ThreadStateOpen {
			t.Errorf("%s: after the next run it is %+v", name, held)
		}
	}
}
