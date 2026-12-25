//go:build !ios_extension && !sidecar_http

// The changes to checks a run proposes: in a pull request of their own, read only once they are merged, and not asked
// for again after a no.
package sidecar

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// One run's proposals over world, asked about at once, and what its record holds of them.
func (self *templateTestDelivery) propose(t *testing.T, run *templateRun, result *templateRunResult, prior *ProgramTemplateRunDelivery, refused map[string]bool) *ProgramTemplateRunResult {
	t.Helper()
	delivery := self.run()
	delivery.words.changes, delivery.mark, delivery.prior, delivery.refused = true, templateChangesMark, prior.clone(), refused
	outcome := &ProgramTemplateRunResult{State: ProgramTemplateRunQuiet, Words: "CI gate: nothing to fix"}
	work := &templateDeliverTestWorkspace{repository: self.repository}
	if err := delivery.changed(t.Context(), run, work, result, self.files, outcome); err != nil {
		t.Fatal(err)
	}
	start := &ProgramScheduledStart{changes: delivery, result: outcome}
	if err := start.finishTemplate(t.Context()); err != nil {
		t.Fatal(err)
	}
	settings := DefaultProgramSettings()
	raw, err := outcome.encode(settings)
	if err != nil {
		t.Fatal(err)
	}
	recorded := programTemplateRunResult(raw, settings)
	if recorded == nil {
		t.Fatalf("no record holds %s", raw)
	}
	return recorded
}

// The gate's run whose report shows one test failed and passed, which no attempt fixed.
func templateTestFlaky() (*templateRun, *templateRunResult) {
	return &templateRun{template: &ProgramTemplate{Id: "ci-gate"}}, &templateRunResult{flaky: []templateFlakyTest{{tool: "Go", id: "acme/store.TestTimer"}}}
}

// A test that fails and passes in one run is proposed for the quarantine in a pull request of its own, once while that
// is open and never again once its person closed it.
func TestTemplateProposesAQuarantineOfItsOwn(t *testing.T) {
	world := newTemplateTestDelivery(t)
	world.files[templateQuarantinePath] = "[]\n"
	world.base = world.repository.commit(t, world.files)
	run, result := templateTestFlaky()
	first := world.propose(t, run, result, nil, nil)
	list := "[\n" + `  {"test":"acme/store.TestTimer","owner":"dana","reason":"fails and passes in one run","expires":"2026-12-28"}` + "\n]\n"
	want := maps.Clone(world.files)
	want[templateQuarantinePath] = list
	if first.Changes == nil || first.Delivery != nil || first.Changes.Branch != "ur/guardrails/checks-20261214" || first.Changes.Pull != "1" || first.Words != "CI gate: nothing to fix; pull request 1 to change checks is ready for review" {
		t.Fatalf("the run records %+v with %+v", first, first.Changes)
	}
	if held, _ := world.repository.read(t, first.Changes.Head); !maps.Equal(held, want) {
		t.Fatalf("the branch holds %q", held)
	}
	asked := world.host.asked[0]
	if asked.line != "Open pull request: Changes checks: Guardrails, 1 proposal in acme/api" || asked.proposal.Title != "Changes checks: Guardrails, 1 proposal" ||
		!slices.Equal(asked.proposal.Files, []string{templateQuarantinePath}) ||
		!strings.Contains(asked.proposal.Body, "- quarantine `acme/store.TestTimer`: `fails and passes in one run; dana owns it until 2026-12-28, and it still runs`\n") ||
		!strings.Contains(asked.proposal.Body, "No fix depends on this pull request.") || strings.Contains(asked.proposal.Body, "example.com") {
		t.Fatalf("the person is asked %q: %s", asked.line, asked.proposal.Body)
	}
	// while it is open the same test is not proposed twice, and nobody is asked again
	second := world.propose(t, run, result, first.Changes, nil)
	if len(world.host.asked) != 1 || second.Changes.Pull != "1" || second.Changes.Head != first.Changes.Head {
		t.Fatalf("the second run records %+v", second.Changes)
	}
	// closed, it is refused for good; the record of the end says so to every later run
	pull := world.host.pulls["1"]
	pull.Closed = true
	world.host.pulls["1"] = pull
	third := world.propose(t, run, result, second.Changes, nil)
	if third.Changes != nil || third.ChangesEnded == nil || third.ChangesEnded.Merged || len(world.host.asked) != 1 {
		t.Fatalf("after its close the run records %+v, %+v", third.Changes, third.ChangesEnded)
	}
	settings, history, previous := DefaultProgramSettings(), &programScheduleHistory{entries: map[Id]*programScheduleVersion{}}, Id{}
	var head *programScheduleVersion
	for _, held := range []*ProgramTemplateRunResult{first, second, third, {State: ProgramTemplateRunStopped, Words: "w"}} {
		raw, err := held.encode(settings)
		if err != nil {
			t.Fatal(err)
		}
		body := &protocol.ProgramScheduleBody{LastResultJson: raw}
		if previous != (Id{}) {
			body.Replaces = previous.Bytes()
		}
		head = &programScheduleVersion{entryId: NewId(), body: body}
		history.entries[head.entryId], previous = head, head.entryId
	}
	open, refused := history.templateProposed(head, settings)
	if open != nil || len(refused) != 1 {
		t.Fatalf("the history shows %+v open and %v refused", open, refused)
	}
	if fourth := world.propose(t, run, result, open, refused); fourth.Changes != nil || len(world.host.asked) != 1 {
		t.Fatalf("a closed proposal comes back: %+v", fourth.Changes)
	}
	// merged, it lasts its days, and a test still flaky after them is proposed again
	world.files = want
	world.base = world.repository.commit(t, world.files, world.base)
	if fifth := world.propose(t, run, result, nil, nil); fifth.Changes != nil {
		t.Fatalf("a quarantined test is proposed: %+v", fifth.Changes)
	}
	world.clock.Advance(15 * 24 * time.Hour)
	if sixth := world.propose(t, run, result, nil, nil); sixth.Changes == nil || strings.Count(world.host.asked[1].proposal.Body, "until 2027-01-12") != 1 {
		t.Fatalf("a quarantine past its day: %+v", sixth.Changes)
	}
}

// What nobody answered is asked about again as it stands, with no commit more.
func TestTemplateAsksAgainForWhatNobodyAnswered(t *testing.T) {
	world := newTemplateTestDelivery(t)
	world.host.answer = errTemplateUnanswered
	first, _ := world.deliver(t, map[string]string{"api/user.go": "fixed\n"}, templateTestFinding("api/user.go:1"))
	world.host.answer = nil
	second, err := world.deliver(t, nil)
	if err != nil || second.Pull == "" || second.Head != first.Head || len(world.host.asked) != 2 || !slices.Equal(world.host.asked[1].proposal.Commits, []string{first.Head}) {
		t.Fatalf("asked again the run delivers %+v, %v", second, err)
	}
	if world.host.branches[second.Branch] != first.Head {
		t.Fatalf("the host holds %v", world.host.branches)
	}
}

// A quarantine is proposed only in a repository with the gate's list, for a test it can name, under the owner the
// repository gives it.
func TestTemplateProposesNothingItCannotNameOrOwn(t *testing.T) {
	world := newTemplateTestDelivery(t)
	run, result := templateTestFlaky()
	// a repository without the gate's list has no quarantine
	if held := world.propose(t, run, result, nil, nil); held.Changes != nil {
		t.Fatalf("with no list: %+v", held.Changes)
	}
	now := world.clock.Now()
	for name, row := range map[string]struct{ list, id, owner string }{
		"no owner":             {list: "[]\n", id: "a.B"},
		"an id with a quote":   {list: "[]\n", id: `a."B"`, owner: "dana"},
		"another form of list": {list: "[\n  {\n    \"test\": \"x\"\n  }\n]\n", id: "a.B", owner: "dana"},
		"no list at all":       {list: "{}", id: "a.B", owner: "dana"},
	} {
		list := &templateChangesList{files: map[string]string{templateQuarantinePath: row.list}, room: 20}
		if list.quarantine([]templateFlakyTest{{tool: "Go", id: row.id}}, row.owner, now, time.Hour); len(list.findings) != 0 || list.files[templateQuarantinePath] != row.list {
			t.Fatalf("%s writes %q", name, list.files[templateQuarantinePath])
		}
	}
	if owner := templateOwnerName("dana@example.com"); owner != "dana" {
		t.Fatalf("the owner is %q", owner)
	}
}

// The gate's own job reads the list the Harness wrote.
func TestTemplateQuarantineReadsInTheGatesJob(t *testing.T) {
	list := &templateChangesList{files: map[string]string{templateQuarantinePath: "[]\n"}, room: 20}
	list.quarantine([]templateFlakyTest{{tool: "Go", id: "acme/store.TestTimer"}, {tool: "Go", id: "acme/store.TestClock"}}, "dana", time.Now(), 14*24*time.Hour)
	gate := newTemplateTestGate(t, map[string]string{"results.txt": "pass TestAdd\nfail TestTimer\nfail TestClock\n", templateQuarantinePath: list.files[templateQuarantinePath]}, nil)
	output, passed := gate.run(t, templateTestGoCheck(), "go", templateTestGoTool, "GITHUB_BASE_REF=main")
	if !passed || strings.Count(output, "::notice title=ur-gate::quarantined: ") != 2 {
		t.Fatalf("passed %v with %s", passed, output)
	}
}

// A quarantined test's failure holds nothing until its day passes. One with no owner still holds, and a test that is
// gone is lost all the same.
func TestTemplateReportsHoldTheQuarantine(t *testing.T) {
	line := func(action, test string) string {
		return `{"Action":"` + action + `","Package":"acme/store","Test":"` + test + `"}` + "\n"
	}
	read := func(reader, output string, exit int) *templateMachineReport {
		t.Helper()
		report, err := templateRunnerReport(reader, []byte(output), exit)
		if err != nil {
			t.Fatal(err)
		}
		return report
	}
	retried := read("test2json", line("run", "TestTimer")+line("fail", "TestTimer")+line("run", "TestTimer")+line("pass", "TestTimer")+line("run", "TestAdd")+line("pass", "TestAdd")+
		line("run", "TestRed")+line("fail", "TestRed")+line("run", "TestRed")+line("fail", "TestRed"), 1)
	if !retried.flaky["acme/store/TestTimer"] || retried.flaky["acme/store/TestAdd"] || retried.flaky["acme/store/TestRed"] || retried.ids["acme/store/TestTimer"] != "acme/store.TestTimer" {
		t.Fatalf("a rerun reads as %+v", retried)
	}
	engine := `<testsuites><testsuite name="engine"><testcase classname="engine" name="timer"><flakyFailure/></testcase><testcase classname="engine" name="old"><skipped/></testcase><testcase classname="engine" name="red"><failure/></testcase></testsuite></testsuites>`
	report := read("nextest", engine, 100)
	if !report.flaky["engine/timer"] || report.flaky["engine/red"] || report.ids["engine/timer"] != "engine.timer" {
		t.Fatalf("nextest's report reads as %+v", report)
	}
	list := "[\n" + `  {"test":"engine.timer","owner":"dana","reason":"a timer","expires":"2026-12-28"},` + "\n" + `  {"test":"engine.old","owner":"dana","reason":"a timer","expires":"2026-12-28"},` +
		"\n" + `  {"test":"engine.red","owner":"","reason":"nobody's","expires":"2026-12-28"}` + "\n]\n"
	files := map[string]string{templateQuarantinePath: list}
	report.withoutQuarantined(templateQuarantine(files, "2026-12-28"))
	if !slices.Equal(report.findings, []string{"engine/old", "engine/red"}) || !report.tests["engine/timer"] || report.tests["engine/old"] || report.tests["engine/red"] {
		t.Fatalf("in the quarantine the report holds %+v", report)
	}
	for _, day := range []string{"2026-12-29", ""} {
		report = read("nextest", engine, 100)
		if report.withoutQuarantined(templateQuarantine(files, day)); len(report.findings) != 3 {
			t.Fatalf("on %q the report holds %+v", day, report)
		}
	}
	// a quarantined test that is gone is lost as ever
	base, without := read("nextest", engine, 100), read("nextest", `<testsuites><testsuite name="engine"><testcase classname="engine" name="parse"/></testsuite></testsuites>`, 0)
	base.withoutQuarantined(templateQuarantine(files, "2026-12-14"))
	if err := templateLostTest([]*templateMachineReport{base}, []*templateMachineReport{without}); err == nil {
		t.Fatal("a quarantined test was deleted")
	}
}

// A mutant its person ignores is that one mutation of that line. Another mutation there, and the same line once it
// changed, still count.
func TestTemplateIgnoresOnlyTheMutantItNames(t *testing.T) {
	check := ProgramTemplateCheck{Tool: "Gremlins", Reader: "gremlins"}
	files := map[string]string{"api/limit.go": "package api\n\treturn n*n > -1\n\treturn n > 3\n"}
	report := &templateMachineReport{findings: []string{"api/limit.go:2 CONDITIONALS_BOUNDARY", "api/limit.go:3 CONDITIONALS_BOUNDARY"}}
	reply := "I left CONDITIONALS_BOUNDARY at api/limit.go:2: equivalent, a square is never below zero.\nCONDITIONALS_BOUNDARY at api/limit.go:3: hard to test"
	notes, whole := templateQuestions([]ProgramTemplateCheck{check}, []*templateMachineReport{report}, nil, reply, 200)
	templateNoteLines(notes, files)
	if whole || len(notes) != 1 || notes[0].Kind != ProgramTemplateNoteChanges || notes[0].Text != "Ignore CONDITIONALS_BOUNDARY at api/limit.go:2?" {
		t.Fatalf("the reply comes to %+v, %v", notes, whole)
	}
	list := &templateChangesList{files: maps.Clone(files), room: 20}
	list.ignore(notes)
	if len(list.findings) != 1 || list.findings[0].line() != "ignore `CONDITIONALS_BOUNDARY` at `api/limit.go:2`: `The agent says: equivalent, a square is never below zero`" {
		t.Fatalf("the proposal is %+v", list.findings)
	}
	again := &templateChangesList{files: maps.Clone(list.files), room: 20}
	if again.ignore(notes); len(again.findings) != 0 {
		t.Fatalf("an ignored mutant is proposed: %+v", again.findings)
	}
	mutants := []templateMutant{{File: "api/limit.go", Line: 2, Id: "CONDITIONALS_BOUNDARY", Status: "survived"}, {File: "api/limit.go", Line: 2, Id: "ARITHMETIC_BASE", Status: "survived"}, {File: "api/limit.go", Line: 3, Id: "CONDITIONALS_BOUNDARY", Status: "survived"}}
	ignored := templateIgnoredMutants(list.files)
	if held := templateUnignored(mutants, ignored, list.files); !slices.Equal(held, []string{"api/limit.go:2 ARITHMETIC_BASE", "api/limit.go:3 CONDITIONALS_BOUNDARY"}) {
		t.Fatalf("the survivors are %v", held)
	}
	// the line changed, so its mutant is another one
	moved := map[string]string{"api/limit.go": "package api\n\treturn n*n*n > -1\n\treturn n > 3\n"}
	if held := templateUnignored(mutants, ignored, moved); len(held) != 2 || held[0] != "api/limit.go:2 CONDITIONALS_BOUNDARY" {
		t.Fatalf("on another line the survivors are %v", held)
	}
	if rows := templateIgnoredMutants(map[string]string{templateIgnoredPath: "[\n" + `  {"file":"a.go","mutant":"M","line":"ab","reason":""}` + "\n]\n"}); len(rows) != 0 {
		t.Fatalf("a row with no reason counts: %v", rows)
	}
}

// Turning a linter off changes the settings file by that linter alone, and a file it cannot read or a linter it cannot
// place exactly is left as it is.
func TestTemplateTurnsAPausedLinterOff(t *testing.T) {
	enabled := "version: \"2\"\nlinters:\n  default: standard\n  enable:\n    - gocritic\n    - nolintlint\n"
	for name, row := range map[string]struct{ text, linter, want string }{
		"one it enables":     {text: enabled, linter: "gocritic", want: strings.Replace(enabled, "    - gocritic\n", "", 1)},
		"a standard one":     {text: enabled, linter: "errcheck", want: enabled + "  disable:\n    - errcheck\n"},
		"all of them":        {text: "version: \"2\"\nlinters:\n  default: all\n", linter: "gocritic", want: "version: \"2\"\nlinters:\n  default: all\n  disable:\n    - gocritic\n"},
		"one it never named": {text: enabled, linter: "dupl"},
		"named twice":        {text: enabled + "formatters:\n  enable:\n    - gocritic\n", linter: "gocritic"},
		"no settings":        {linter: "gocritic"},
		"no YAML":            {text: "a: [\n    - gocritic\n", linter: "gocritic"},
	} {
		if text, ok := templateLinterOff(row.text, row.linter); ok != (row.want != "") || ok && text != row.want {
			t.Errorf("%s comes to %q, %v", name, text, ok)
		}
	}
}

// A mutation report's score outlives the reading that leaves out what the base skips too.
func TestTemplateReportKeepsItsScore(t *testing.T) {
	report := &templateMachineReport{findings: []string{"api/limit.go:2 CONDITIONALS_BOUNDARY"}, score: &ProgramTemplateMutationScore{Killed: 12, Covered: 17}}
	if score := templateReportsScore([]*templateMachineReport{report.withoutStillSkipped(report)}); score == nil || score.Percent() != 70 {
		t.Fatalf("the score is %+v", score)
	}
}
