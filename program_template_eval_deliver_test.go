//go:build !ios_extension && !sidecar_http

// What an evaluation proposes, on a branch and in a pull request of its own (DESIGN-COMPUTE §41.12, §41.19), and what a
// schedule's versions keep of its reports.
package sidecar

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// One run's proposals over world, asked about at once, and what its record holds of them.
func (self *templateTestDelivery) proposeRules(t *testing.T, proposals []templateEvalProposal, prior *ProgramTemplateRunDelivery, refused map[string]bool) *ProgramTemplateRunResult {
	t.Helper()
	settings, delivery := DefaultProgramSettings(), self.run()
	delivery.words.name, delivery.words.changes, delivery.prefix, delivery.prior, delivery.refused = "Eval suite", true, "ur/evals/", prior.clone(), refused
	outcome := &ProgramTemplateRunResult{State: ProgramTemplateRunPassed, Words: "Eval suite: AGENTS.md#Style was measured"}
	if err := delivery.measured(t.Context(), &templateDeliverTestWorkspace{repository: self.repository}, proposals, self.files, settings, outcome); err != nil {
		t.Fatal(err)
	}
	start := &ProgramScheduledStart{changes: delivery, result: outcome}
	if err := start.finishTemplate(t.Context()); err != nil {
		t.Fatal(err)
	}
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

// A rule's removal is one pull request of the program's, with the report in it. It is asked for once, and not again after
// a close while the rule reads the same.
func TestTemplateProposesARuleOfItsOwnReport(t *testing.T) {
	world := newTemplateTestDelivery(t)
	world.files["AGENTS.md"], world.files["web/AGENTS.md"] = "# Build\nmake\n# Style\nTabs.\n", "Use two spaces.\n"
	world.base = world.repository.commit(t, world.files)
	choice := func(name string) *templateEvalRule {
		rule, why := templateEvalRuleOf(world.files, name, 1<<16)
		if rule == nil {
			t.Fatal(why)
		}
		return rule
	}
	words := "no detectable difference: it may help or hurt by up to 9 points, and it costs 11% more per solved task"
	proposals := []templateEvalProposal{{rule: choice("AGENTS.md#Style"), change: ProgramTemplateChangeRemove, words: words, report: "{\"verdict\": \"costs more for nothing\"}"},
		{rule: choice("web/AGENTS.md"), change: ProgramTemplateChangeDraft, scope: "how the agents work", text: "Use two spaces, never tabs.\n", words: "helps on how the agents work", report: "{\"verdict\": \"helps\"}"}}
	first := world.proposeRules(t, proposals, nil, nil)
	if first.Changes == nil || first.Delivery != nil || first.Changes.Branch != "ur/evals/rules-20261214" || first.Changes.Pull != "1" || first.Changes.Title != "Eval suite: 2 changes to rules" || len(first.Changes.Findings) != 2 {
		t.Fatalf("the run records %+v with %+v", first, first.Changes)
	}
	held, _ := world.repository.read(t, first.Changes.Head)
	if held["AGENTS.md"] != "# Build\nmake\n" || held["web/AGENTS.md"] != "Use two spaces, never tabs.\n" || len(held) != len(world.files) {
		t.Fatalf("the branch holds %q", held)
	}
	proposal := world.host.asked[0].proposal
	if !slices.Equal(proposal.Files, []string{"AGENTS.md", "web/AGENTS.md"}) {
		t.Fatalf("the pull request changes %q", proposal.Files)
	}
	for _, text := range []string{"- remove `AGENTS.md#Style`", words, "- edit `web/AGENTS.md` for how the agents work", "## Report\n\n```json\n{\"verdict\": \"costs more for nothing\"}\n```", "ur/evals/reports"} {
		if !strings.Contains(proposal.Body, text) {
			t.Errorf("the description lacks %q: %s", text, proposal.Body)
		}
	}
	// the open one already has both
	second := world.proposeRules(t, proposals, first.Changes, nil)
	if len(world.host.asked) != 1 || second.Changes == nil || second.Changes.Head != first.Changes.Head {
		t.Fatalf("the second run records %+v after %d requests", second.Changes, len(world.host.asked))
	}
	pull := world.host.pulls["1"]
	pull.Closed = true
	world.host.pulls["1"] = pull
	third := world.proposeRules(t, nil, second.Changes, nil)
	if third.Changes != nil || third.ChangesEnded == nil || third.ChangesEnded.Merged {
		t.Fatalf("after its close the run records %+v, %+v", third.Changes, third.ChangesEnded)
	}
	refused := map[string]bool{}
	for i := range second.Changes.Findings {
		refused[second.Changes.Findings[i].changeKey()] = true
	}
	if fourth := world.proposeRules(t, proposals, nil, refused); fourth.Changes != nil || len(world.host.asked) != 1 {
		t.Fatalf("a closed proposal comes back: %+v", fourth.Changes)
	}
	// another text of the rule is another question
	world.clock.Advance(7 * 24 * time.Hour)
	world.files["AGENTS.md"] = "# Build\nmake\n# Style\nTabs, always.\n"
	world.base = world.repository.commit(t, world.files, world.base)
	long := strings.Repeat("x", DefaultProgramTemplateEvalSettings().QuoteMaxByteCount+1)
	fifth := world.proposeRules(t, []templateEvalProposal{{rule: choice("AGENTS.md#Style"), change: ProgramTemplateChangeRemove, words: words, report: long}}, nil, refused)
	if fifth.Changes == nil || fifth.Changes.Title != "Eval suite: 1 change to a rule" || len(world.host.asked) != 2 {
		t.Fatalf("the edited rule's removal is %+v", fifth.Changes)
	}
	// a report too long for the description is said to be, not dropped
	if body := world.host.asked[1].proposal.Body; strings.Contains(body, "xxx") || !strings.Contains(body, "Too long to be shown here: the reports of 1 of these changes.") {
		t.Errorf("a long report's description says %s", body)
	}
	if body := (&templateDeliveryWords{name: "Eval suite", changes: true, evals: true, sealed: true}).body(fifth.Changes.Findings, nil, DefaultProgramTemplateDeliverySettings()); strings.Contains(body, "ur/evals/reports") || !strings.Contains(body, "kept in the agents' enclave that measured them") {
		t.Errorf("a hosted repository's description says %s", body)
	}
	// a rule that main changed since it was measured is left alone
	stale := templateEvalProposal{rule: &templateEvalRule{path: "web/AGENTS.md", text: "Use four spaces.\n"}, change: ProgramTemplateChangeRemove, words: words}
	if sixth := world.proposeRules(t, []templateEvalProposal{stale}, nil, nil); sixth.Changes != nil || len(world.host.asked) != 2 {
		t.Fatalf("a rule no longer there is changed: %+v", sixth.Changes)
	}
	// no person's own work is one
	if templateOwnBranch("ur/evals") || !templateOwnBranch(templateEvalBranch) {
		t.Fatal("the reports' branch isn't the program's own")
	}
}

// The newest reports of a schedule's versions stand through a run that has none, and a record with one that no runner
// writes is no record.
func TestProgramTemplateEvalReportsStand(t *testing.T) {
	settings := DefaultProgramSettings()
	report := ProgramTemplateEvalRef{Rule: "AGENTS.md", RuleSha256: ProgramSha256{1}, Model: "example", CliVersion: "1.4", Settings: ProgramSha256{2}, Runs: 3, AtMillis: 1, Verdict: "hurts", Words: "hurts: -5 points",
		Commit: strings.Repeat("ab", 20), File: templateEvalFolder + "AGENTS-md-01020304.json", Sha256: ProgramSha256{3}}
	newer := report
	newer.Rule, newer.AtMillis, newer.Verdict, newer.Words = "web/AGENTS.md", 9, "helps", "helps: +9 points"
	history, previous := &programScheduleHistory{entries: map[Id]*programScheduleVersion{}}, Id{}
	var head *programScheduleVersion
	for _, result := range []*ProgramTemplateRunResult{{State: ProgramTemplateRunPassed, Words: "w", Reports: []ProgramTemplateEvalRef{report}},
		{State: ProgramTemplateRunPassed, Words: "w", Reports: []ProgramTemplateEvalRef{report, newer}}, {State: ProgramTemplateRunStopped, Words: "w"}} {
		raw, err := result.encode(settings)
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
	reports := history.templateReports(head, settings)
	if !slices.Equal(reports, []ProgramTemplateEvalRef{report, newer}) {
		t.Fatalf("the reports are %+v", reports)
	}
	// without a rule the one that asks something of the person comes first
	if asked := templateEvalAsked(reports, "", nil); asked == nil || asked.Rule != "AGENTS.md" {
		t.Fatalf("the page opens on %+v", asked)
	}
	if asked := templateEvalAsked(reports, "web/AGENTS.md", nil); asked == nil || asked.AtMillis != 9 || templateEvalAsked(reports, "other", nil) != nil {
		t.Fatalf("a rule's report is %+v", asked)
	}
	// a draft that waits in the open pull request asks too, until that is closed
	open := &ProgramTemplateRunDelivery{Pull: "7", Findings: []ProgramTemplateDeliveredFinding{{Change: ProgramTemplateChangeDraft, Place: templateEvalPlace(newer.Rule, newer.RuleSha256)}}}
	if asked := templateEvalAsked(reports, "", open); asked == nil || asked.Rule != newer.Rule {
		t.Fatalf("the page opens on %+v beside its open draft", asked)
	}
	if asked := templateEvalAsked(reports, "", &ProgramTemplateRunDelivery{Findings: open.Findings}); asked == nil || asked.Rule != "AGENTS.md" {
		t.Fatalf("the page opens on %+v without a pull request", asked)
	}
	for name, change := range map[string]func(*ProgramTemplateEvalRef){
		"a file elsewhere": func(ref *ProgramTemplateEvalRef) { ref.File = "AGENTS.md" },
		"a way out":        func(ref *ProgramTemplateEvalRef) { ref.File = templateEvalFolder + "../../../AGENTS.md" },
		"no commit":        func(ref *ProgramTemplateEvalRef) { ref.Commit = "main" },
		"no hash":          func(ref *ProgramTemplateEvalRef) { ref.Sha256 = ProgramSha256{} },
		"another verdict":  func(ref *ProgramTemplateEvalRef) { ref.Verdict = "great" },
		"two runs":         func(ref *ProgramTemplateEvalRef) { ref.Runs = 2 },
	} {
		changed := report
		if change(&changed); changed.valid() {
			t.Errorf("%s passes", name)
		}
	}
}

// A run's price is its tokens at the model's own, most of them from the cache, and never nothing. A model of the
// person's own device is compared by its power, which no budget pays.
func TestProgramTemplateEvalPrice(t *testing.T) {
	settings := DefaultProgramTemplateEvalSettings()
	entry := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
	entry.Remote.InputNanoUsdPerMillion, entry.Remote.CachedInputNanoUsdPerMillion, entry.Remote.OutputNanoUsdPerMillion = 500_000_000, 50_000_000, 2_000_000_000
	price, rates, each := settings.price(entry)
	// 60,000 fresh at 500, 240,000 cached at 50 and 10,000 out at 2,000 nano-USD
	if price.NanoUsd != (PickerClasses{Fresh: 500, Write: 500, Read: 50, Output: 2000}) || each != 30_000_000+12_000_000+20_000_000 || rates.ReferenceNanoUsd <= 0 {
		t.Fatalf("a run is priced %d at %+v", each, price)
	}
	if price, _, each := settings.price(&InferCatalogEntry{Provider: "local", Kind: InferCatalogKindLocal}); price != (PickerPrice{NanoUsd: PickerClasses{Fresh: 6, Write: 6, Read: 1, Output: 94}}) || each != 360_000+240_000+940_000 {
		t.Fatalf("a local run is priced %d at %+v", each, price)
	}
}
