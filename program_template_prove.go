//go:build !ios_extension && !sidecar_http

// The evidence a run collects of its own finished work (DESIGN-COMPUTE §41.15 to §41.17, §41.29). Each piece is one of
// the run's own rows, by its pin, in its sandbox, within its limits and through its reader, on a tree made here of the
// base and the finished work. The Harness counts what those reports say. Nothing the agent or the enclave says of the
// work enters it, and what no report shows is missing.
package sidecar

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// A workspace that runs a row on a tree it makes of the finished pair. programTemplateRun is the product's, and one
// without these measures for itself, in FinishEvidence.
type templateProofWorkspace interface {
	templateOwnEvidence
	prove(ctx context.Context, base, candidate map[string]string, proof templateProof, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error)
	// Why no fix of the template's can be proved where the run is, "" where one can.
	unproved() string
}

var _ templateProofWorkspace = (*programTemplateRun)(nil)

// How many inputs a property's library says it tried, and how many of them it threw away.
type templateDrawn struct {
	generated uint64
	discarded uint64
}

var (
	// One phase of Hypothesis's statistics.
	templateDrawnCounts = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`\b(\d{1,9}) passing examples, (\d{1,9}) failing examples, (\d{1,9}) invalid examples`)
	})
	templateFalsified = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`Falsifying (explicit )?example: (\w+)\(`)
	})
)

// The inputs each property of a pytest report was run on, by the name its test has there. Hypothesis's plugin adds
// them to the report as its own statistics in base64, each under its test's node id. Of two for one test neither
// counts.
func (self *templateTestSuite) drawn() map[string]templateDrawn {
	drawn := map[string]templateDrawn{}
	add := func(name string, counts templateDrawn) {
		if _, again := drawn[name]; again {
			counts = templateDrawn{}
		}
		drawn[name] = counts
	}
	for i := range self.Suites {
		for name, counts := range self.Suites[i].drawn() {
			add(name, counts)
		}
	}
	for _, property := range self.Properties {
		id, ok := strings.CutPrefix(property.Name, "hypothesis-statistics-")
		if !ok {
			continue
		}
		counts := templateDrawn{}
		text, err := base64.StdEncoding.DecodeString(strings.TrimSpace(property.Value))
		if err == nil {
			for _, phase := range templateDrawnCounts().FindAllStringSubmatch(string(text), -1) {
				for i, count := range phase[1:] {
					number, _ := strconv.ParseUint(count, 10, 64)
					counts.generated += number
					if i == 2 {
						counts.discarded += number
					}
				}
			}
		}
		add(templatePytestName(id), counts)
	}
	return drawn
}

// The name a pytest report gives the test of a node id: "tests/test_a.py::TestB::test_c[1]" is
// "tests.test_a.TestB/test_c[1]".
func templatePytestName(id string) string {
	id, parameters, given := strings.Cut(id, "[")
	parts := strings.Split(id, "::")
	parts[0] = strings.TrimSuffix(strings.ReplaceAll(parts[0], "/", "."), ".py")
	last := len(parts) - 1
	name := strings.Join(parts[:last], ".") + "/" + parts[last]
	if given {
		name += "[" + parameters
	}
	return name
}

// Whether the report says that inputs were what failed this test, and whether they were ones its file keeps.
func (self *templateMachineReport) falsified(name string) (bool, bool) {
	if self == nil || self.tests[name] || self.skips[name] {
		return false, false
	}
	function := name[strings.LastIndex(name, "/")+1:]
	function, _, _ = strings.Cut(function, "[")
	for _, match := range templateFalsified().FindAllStringSubmatch(self.said[name], -1) {
		if match[2] == function {
			return true, match[1] != ""
		}
	}
	return false, false
}

// Whether a row's report counts the inputs its properties drew and threw away. The other languages' libraries count
// them for themselves alone, so what nobody can read there proves no property.
func templateCountsDraws(check ProgramTemplateCheck) bool {
	return check.Tool == "Hypothesis"
}

// The workspace that lets the run collect its own evidence, nil where the template asks for none of it.
func (self *templateRun) prover() templateProofWorkspace {
	if !slices.Contains([]string{"ci-gate", "mutation", "properties"}, self.template.Id) {
		return nil
	}
	work, _ := self.work.(templateProofWorkspace)
	return work
}

// One finding of one row.
type templateRowFinding struct {
	row     int
	finding string
}

// The findings no evidence here could ever prove a fix of, each with what is missing. The agent isn't asked for them,
// and they stand whatever the work does to them.
func (self *templateRun) unprovable(found []*templateMachineReport, skipped map[string]bool) map[templateRowFinding]string {
	work := self.prover()
	if work == nil {
		return nil
	}
	nowhere := work.unproved()
	missing := map[templateRowFinding]string{}
	for i, report := range found {
		check := self.checks[i]
		active, _ := report.withoutPaused(check, skipped)
		mutants := templateMutantPlaces(report.mutants)
		for _, finding := range active.findings {
			why := nowhere
			switch {
			case why != "" || check.Reader == templateFuzzReader:
			case self.template.Id == "mutation":
				why = self.unprovableMutant(check, mutants[finding])
			case self.template.Id == "properties":
				input, _ := report.falsified(finding)
				if _, counted := report.drawn[finding]; !counted && !input {
					why = check.Tool + " doesn't report how many inputs it tried and discarded"
					if templateCountsDraws(check) {
						why = "it is no property, so nothing generated its inputs"
					}
				}
			}
			if why != "" {
				missing[templateRowFinding{row: i, finding: finding}] = why
			}
		}
	}
	return missing
}

// Why no test could be proved to see this mutant, "" where one can.
func (self *templateRun) unprovableMutant(check ProgramTemplateCheck, mutant *templateMutant) string {
	if mutant == nil {
		return check.Tool + " doesn't report its mutant"
	}
	if _, ok := mutant.seed(self.guard.base[mutant.File]); !ok {
		return check.Tool + " doesn't report what the mutant changed"
	}
	if templateTestDeclaration()[check.Language] == nil || len(self.suitesOf(check.Language)) == 0 {
		return "no suite here shows which " + check.Language + " test sees it"
	}
	return ""
}

// The notes of what can't be proved, one for each reason.
func (self *templateRun) unprovableNotes(findings []string, missing map[int]string) []ProgramTemplateRunNote {
	reasons, at := []string{}, map[string][]int{}
	for i := range findings {
		if why := missing[i]; why != "" {
			if at[why] == nil {
				reasons = append(reasons, why)
			}
			at[why] = append(at[why], i)
		}
	}
	var notes []ProgramTemplateRunNote
	for _, why := range reasons {
		rule, place, _ := strings.Cut(findings[at[why][0]], " ")
		note := ProgramTemplateRunNote{Kind: ProgramTemplateNoteUnmeasured, Rule: rule, Place: templateResultText(place, self.settings.TemplateResultTextMaxCharCount),
			Text: "No fix of it can be proved here: " + why}
		if count := len(at[why]); count != 1 {
			note.Text = fmt.Sprintf("No fix of %d findings can be proved here: %s", count, why)
		}
		notes = append(notes, note)
	}
	return notes
}

// The survivors by the finding each is.
func templateMutantPlaces(mutants []templateMutant) map[string]*templateMutant {
	places := map[string]*templateMutant{}
	for i := range mutants {
		mutant := &mutants[i]
		if finding := fmt.Sprintf("%s:%d %s", mutant.File, mutant.Line, mutant.Id); mutant.Status == "survived" && places[finding] == nil {
			places[finding] = mutant
		}
	}
	return places
}

// report with the findings of this row put back that nothing can prove a fix of, whatever the work did to them. The
// counts, the record and the pull request then claim only what was proved.
func (self *templateMachineReport) standing(row int, base *templateMachineReport, missing map[templateRowFinding]string) *templateMachineReport {
	report := *self
	report.findings = slices.Clone(self.findings)
	// one that only moved by some lines still stands, and isn't put back beside itself
	gone, _ := templateGoneFindings(base.findings, self.findings)
	for i, finding := range base.findings {
		if gone[i] && missing[templateRowFinding{row: row, finding: finding}] != "" {
			report.findings = append(report.findings, finding)
		}
	}
	return &report
}

// The rows that run one language's whole suite.
func (self *templateRun) suitesOf(language string) []int {
	var rows []int
	for i, check := range self.checks {
		if check.Whole && check.Language == language {
			rows = append(rows, i)
		}
	}
	return rows
}

// What the finished work fixed: the findings of the template's own rows that are gone, a fuzz row's left out, whose
// crashes have their replays.
func (self *templateRun) fixedFindings(found, counted []*templateMachineReport, skipped map[string]bool) []templateRowFinding {
	var fixed []templateRowFinding
	for i, check := range self.checks {
		if check.Reader == templateFuzzReader {
			continue
		}
		before, _ := found[i].withoutPaused(check, skipped)
		after, _ := counted[i].withoutPaused(check, skipped)
		gone, _ := templateGoneFindings(before.findings, after.findings)
		for j, finding := range before.findings {
			if gone[j] {
				fixed = append(fixed, templateRowFinding{row: i, finding: finding})
			}
		}
	}
	return fixed
}

// One attempt's finished work, as its evidence is collected.
type templateProofs struct {
	run  *templateRun
	work templateProofWorkspace
	// The finished work, and each row's report on the base and on it.
	tree            map[string]string
	base, candidate []*templateMachineReport
}

// One row's report on one tree of the pair, nil where it came to nothing that can be read: it ended past its time or
// wrote no report. An error is the run's own end, never a verdict.
func (self *templateProofs) report(ctx context.Context, row int, proof templateProof) (*templateMachineReport, error) {
	run := self.run
	check := run.checks[row]
	late := false
	output, exit, err := run.timedRow(ctx, check, 0, func(ctx context.Context, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
		output, exit, err := self.work.prove(ctx, run.guard.base, self.tree, proof, check, pin, env)
		late = ctx.Err() != nil
		return output, exit, err
	})
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case late, errors.Is(err, errTemplateReport):
		return nil, nil
	case err != nil:
		return nil, err
	}
	report, err := templateRunnerReport(check.Reader, output, exit)
	if err != nil {
		return nil, nil
	}
	return report, nil
}

// How often a test must pass, by the evidence's own form.
const templateProofPasses = len(ProgramTemplateMutantTest{}.Passes)

// Which of these tests pass each of the five times on one tree. A test that fails ends it, since nothing after that
// changes what is said of the work. The answer then holds the ones that failed alone, for nobody measured the others to
// the end, and a run after it counts as failed.
func (self *templateProofs) five(ctx context.Context, rows []int, proof templateProof, names map[int][]string) (map[string][templateProofPasses]bool, error) {
	passes := map[string][templateProofPasses]bool{}
	for _, row := range rows {
		for _, name := range names[row] {
			passes[name] = [templateProofPasses]bool{}
		}
	}
	for turn := range templateProofPasses {
		stands, failed := true, map[string]bool{}
		for _, row := range rows {
			if len(names[row]) == 0 {
				continue
			}
			report, err := self.report(ctx, row, proof)
			if err != nil {
				return nil, err
			}
			for _, name := range names[row] {
				// a name two rows report has to pass in both
				failed[name] = failed[name] || report == nil || !report.tests[name]
				runs := passes[name]
				runs[turn] = !failed[name]
				passes[name] = runs
				stands = stands && runs[turn]
			}
		}
		if !stands {
			maps.DeleteFunc(passes, func(_ string, runs [templateProofPasses]bool) bool { return runs[turn] })
			break
		}
	}
	return passes, nil
}

// The tests of the finished work that are new or whose own text changed, by row.
func (self *templateProofs) changedTests(rows []int) map[int][]string {
	names := map[int][]string{}
	for _, row := range rows {
		language := self.run.checks[row].Language
		before, after := templateTestTexts(language, self.run.guard.base), templateTestTexts(language, self.tree)
		stood := map[string]bool{}
		for i := range before {
			stood[before[i].file+"\x00"+before[i].name+"\x00"+before[i].key(language)] = true
		}
		after = slices.DeleteFunc(after, func(test templateTestText) bool { return stood[test.file+"\x00"+test.name+"\x00"+test.key(language)] })
		for _, name := range slices.Sorted(maps.Keys(self.candidate[row].tests)) {
			_, old := self.base[row].tests[name]
			if self.candidate[row].tests[name] && (!old || slices.ContainsFunc(after, func(test templateTestText) bool { return test.named(language, name) })) {
				names[row] = append(names[row], name)
			}
		}
	}
	return names
}

// The evidence of the mutation template (§41.16): for each finding the work fixed, a test that passes five times on
// the base's code and fails once that finding's mutant is back in it. Each new test answers for a mutant of its own.
func (self *templateProofs) mutants(ctx context.Context, fixed []templateRowFinding) ([]ProgramTemplateMutantTest, error) {
	var evidence []ProgramTemplateMutantTest
	languages := map[string][]templateRowFinding{}
	for _, finding := range fixed {
		language := self.run.checks[finding.row].Language
		languages[language] = append(languages[language], finding)
	}
	for _, language := range slices.Sorted(maps.Keys(languages)) {
		tests, err := self.mutantsOf(ctx, language, languages[language])
		if err != nil {
			return nil, err
		}
		evidence = append(evidence, tests...)
	}
	return evidence, nil
}

// See mutants, for the findings of one language.
func (self *templateProofs) mutantsOf(ctx context.Context, language string, fixed []templateRowFinding) ([]ProgramTemplateMutantTest, error) {
	run := self.run
	rows := run.suitesOf(language)
	names := self.changedTests(rows)
	passes, err := self.five(ctx, rows, templateProof{}, names)
	if err != nil {
		return nil, err
	}
	evidence := make([]ProgramTemplateMutantTest, len(fixed))
	for i, finding := range fixed {
		if mutant := templateMutantPlaces(self.base[finding.row].mutants)[finding.finding]; mutant != nil {
			evidence[i].Mutant = fmt.Sprintf("%s at %s:%d", mutant.Id, mutant.File, mutant.Line)
		}
		evidence[i].CoverageDelta = templateCoveredMutants(self.candidate[finding.row].mutants) - templateCoveredMutants(self.base[finding.row].mutants)
	}
	for _, name := range slices.Sorted(maps.Keys(passes)) {
		if runs := passes[name]; slices.Contains(runs[:], false) {
			// no mutant can add to a test that doesn't hold on the code as it is
			for i := range evidence {
				evidence[i].Test, evidence[i].Built, evidence[i].Passes = name, runs[0] || !self.missing(rows, name), runs
			}
			return evidence, nil
		}
	}
	// which tests see each mutant
	seen := make([][]string, len(fixed))
	for i, finding := range fixed {
		mutant := templateMutantPlaces(self.base[finding.row].mutants)[finding.finding]
		if mutant == nil {
			continue
		}
		seed, ok := mutant.seed(run.guard.base[mutant.File])
		if !ok {
			continue
		}
		if evidence[i].Equivalent = seed.equivalent(language, run.guard.base[mutant.File]); evidence[i].Equivalent {
			continue
		}
		// a Rust file's own tests are finished ones, and may have moved its code
		if moved, ok := seed.moved(run.guard.base[mutant.File], self.tree[mutant.File]); ok {
			seed = moved
		}
		for _, row := range rows {
			if len(names[row]) == 0 {
				continue
			}
			report, err := self.report(ctx, row, templateProof{seed: &seed})
			if err != nil {
				return nil, err
			}
			if report == nil {
				continue
			}
			for _, name := range names[row] {
				if passed, ran := report.tests[name]; ran && !passed && !report.skips[name] {
					seen[i] = append(seen[i], name)
				}
			}
		}
	}
	added := map[string]bool{}
	for _, name := range templateNewTests(self.base, self.candidate) {
		added[name] = true
	}
	texts, copies := templateTestTexts(language, self.tree), map[string]int{}
	for i := range texts {
		copies[texts[i].key(language)]++
	}
	for i, name := range templateMutantTests(seen, added) {
		if name == "" {
			continue
		}
		evidence[i].Test, evidence[i].Built, evidence[i].Passes, evidence[i].FailedOnMutant = name, true, passes[name], true
		evidence[i].Asserts, evidence[i].Duplicate = templateTestSays(language, texts, copies, name)
	}
	return evidence, nil
}

// Whether no row's report on the finished work holds the test.
func (self *templateProofs) missing(rows []int, name string) bool {
	return !slices.ContainsFunc(rows, func(row int) bool {
		_, ok := self.candidate[row].tests[name]
		return ok
	})
}

// How many mutants the suite reaches at all.
func templateCoveredMutants(mutants []templateMutant) int {
	count := 0
	for _, mutant := range mutants {
		if mutant.Status == "killed" || mutant.Status == "survived" {
			count++
		}
	}
	return count
}

// The test that answers for each mutant, "" for one no test sees. Each added test gets a mutant of its own first, as
// far as there is one for it, and the rest take any test that sees them.
func templateMutantTests(seen [][]string, added map[string]bool) []string {
	tests := make([]string, len(seen))
	var assign func(name string, tried map[int]bool) bool
	assign = func(name string, tried map[int]bool) bool {
		for i := range seen {
			if tried[i] || !slices.Contains(seen[i], name) {
				continue
			}
			tried[i] = true
			if tests[i] == "" || assign(tests[i], tried) {
				tests[i] = name
				return true
			}
		}
		return false
	}
	for _, name := range slices.Sorted(maps.Keys(added)) {
		assign(name, map[int]bool{})
	}
	for i := range tests {
		if tests[i] == "" && len(seen[i]) != 0 {
			tests[i] = seen[i][0]
		}
	}
	return tests
}

// Whether a test's own text asserts something, and whether another test says the same, by how many have each text's
// key. One whose text can't be found asserts nothing.
func templateTestSays(language string, texts []templateTestText, copies map[string]int, name string) (bool, bool) {
	found, asserts, duplicate := false, true, false
	for i := range texts {
		if texts[i].named(language, name) {
			found, asserts, duplicate = true, asserts && texts[i].asserts(language), duplicate || 1 < copies[texts[i].key(language)]
		}
	}
	return found && asserts, duplicate
}

// The evidence of the properties (§41.17): what each one's library counted on the finished work, whether it sees a
// fault in the code it calls, and whether the input its fix keeps fails on the base's code. added are the new ones
// that hold on that code, which keep none.
func (self *templateProofs) properties(ctx context.Context, tests []templateRowFinding, added []string) ([]ProgramTemplatePropertyEvidence, error) {
	run := self.run
	evidence := make([]ProgramTemplatePropertyEvidence, len(tests))
	old := map[int]*templateMachineReport{}
	texts := map[int]*templateTestText{}
	for i, test := range tests {
		language := run.checks[test.row].Language
		drawn := self.candidate[test.row].drawn[test.finding]
		evidence[i] = ProgramTemplatePropertyEvidence{Test: test.finding, Quiet: slices.Contains(added, test.finding), Generated: drawn.generated, Discarded: drawn.discarded}
		own := templateTestTexts(language, self.tree)
		if at := slices.IndexFunc(own, func(text templateTestText) bool { return text.named(language, test.finding) }); 0 <= at {
			texts[i] = &own[at]
		}
		if evidence[i].Quiet || texts[i] == nil {
			continue
		}
		if file := texts[i].file; self.tree[file] != run.guard.base[file] && strings.Contains(templateCodeOnly(language, texts[i].above), "@example(") {
			evidence[i].Regression = file
		}
		if evidence[i].Regression == "" {
			continue
		}
		if _, ran := old[test.row]; !ran {
			report, err := self.report(ctx, test.row, templateProof{})
			if err != nil {
				return nil, err
			}
			old[test.row] = report
		}
		_, evidence[i].Replays = old[test.row].falsified(test.finding)
	}
	tried := map[templateRowSeed]bool{}
	for i, test := range tests {
		if texts[i] == nil || evidence[i].short(self.tree) != "" {
			// a fault it noticed wouldn't make it count
			continue
		}
		check := run.checks[test.row]
		names := map[string]bool{}
		for _, word := range templateWord().FindAllString(templateCodeOnly(check.Language, texts[i].body), -1) {
			names[word] = true
		}
		for _, seed := range templateSlipSeeds(check.Language, self.tree, names, run.settings.TemplateSeedMaxCount) {
			if evidence[i].SeededMutantCaught {
				break
			}
			if key := (templateRowSeed{row: test.row, seed: seed}); tried[key] {
				continue
			} else {
				tried[key] = true
			}
			report, err := self.report(ctx, test.row, templateProof{finished: true, seed: &seed})
			if err != nil {
				return nil, err
			}
			for j, other := range tests {
				if input, _ := report.falsified(other.finding); other.row == test.row && input {
					evidence[j].SeededMutantCaught = true
				}
			}
		}
	}
	return evidence, nil
}

// One fault under one row.
type templateRowSeed struct {
	row  int
	seed templateSeed
}

// The five runs of the gate's own (§41.15): every test that is new, that changed or that the work mended, on the
// finished work. What a worker says of them is dropped.
func (self *templateProofs) gate(ctx context.Context, fixed []templateRowFinding) (map[string][5]bool, error) {
	var rows []int
	for i, check := range self.run.checks {
		if check.Whole {
			rows = append(rows, i)
		}
	}
	names := self.changedTests(rows)
	for _, test := range fixed {
		if _, ran := self.candidate[test.row].tests[test.finding]; ran && !slices.Contains(names[test.row], test.finding) {
			names[test.row] = append(names[test.row], test.finding)
		}
	}
	return self.five(ctx, rows, templateProof{finished: true}, names)
}

// The template's own evidence for the finished work, by which check decides. crashes are the runner's replays. fixed
// are the findings the work claims, and in a run that had none, tests are the properties it adds.
func (self *templateRun) proved(ctx context.Context, work templateProofWorkspace, proofs *templateProofs, fixed []templateRowFinding, proposed bool, added []string) (ProgramTemplateFinishEvidence, error) {
	evidence, err := ProgramTemplateFinishEvidence{}, error(nil)
	switch self.template.Id {
	case "ci-gate":
		// the host's part, which only a finished run of the repository's CI shows
		if evidence, err = self.work.FinishEvidence(ctx, maps.Clone(self.guard.base), maps.Clone(proofs.tree)); err != nil || evidence.Ci == nil {
			return evidence, err
		}
		own := *evidence.Ci
		own.ChangedTests, err = proofs.gate(ctx, fixed)
		return ProgramTemplateFinishEvidence{Ci: &own}, err
	case "mutation":
		evidence.Mutants, err = proofs.mutants(ctx, fixed)
	case "properties":
		if proposed {
			fixed = nil
			for _, name := range templateNewTests(proofs.base, proofs.candidate) {
				row := -1
				for i, report := range proofs.candidate {
					if _, ran := report.tests[name]; ran && (row < 0 || report.drawn[name] != (templateDrawn{})) {
						row = i
					}
				}
				fixed = append(fixed, templateRowFinding{row: row, finding: name})
			}
		}
		evidence.Properties, err = proofs.properties(ctx, fixed, added)
	}
	if err != nil {
		return ProgramTemplateFinishEvidence{}, err
	}
	return evidence, work.ownEvidence(ctx, self.guard.base, proofs.tree)
}

// See templateProofWorkspace. The pair is held as FinishEvidence holds it, and the row is one the release approved.
func (self *programTemplateRun) prove(ctx context.Context, base, candidate map[string]string, proof templateProof, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
	if !self.witnessed || !check.Whole {
		return nil, 0, ErrProgramStandingNotCovered
	}
	if err := self.pair(ctx, base, candidate); err != nil {
		return nil, 0, err
	}
	if err := self.command(ctx, check, pin, env); err != nil {
		return nil, 0, err
	}
	tree, err := templateProofTree(self.guard.base, self.candidate, proof)
	if err != nil {
		return nil, 0, err
	}
	data, exit, err := self.private.CheckTree(ctx, self.guard.checked(tree, check), templateGuestCheck(check), pin, maps.Clone(env))
	return self.output(ctx, data, exit, err)
}

// See templateProofWorkspace. A guest that can't have a template's evidence says so before an agent is paid for work.
func (self *programTemplateRun) unproved() string {
	if guest, ok := self.private.(interface{ unproved() string }); ok {
		return guest.unproved()
	}
	return ""
}
