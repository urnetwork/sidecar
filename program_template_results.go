//go:build !ios_extension && !sidecar_http

// A runner reads a check's machine output independently of its exit code. Test
// names are retained to catch a deleted passing test, not just a lower count.
package sidecar

import (
	"bytes"
	"cmp"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// How a linter names itself in golangci-lint's report.
var templateLinterName = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^[A-Za-z][\w-]{0,63}$`)
})

// A report carries only parsed observations about that one check.
type templateMachineReport struct {
	findings []string
	tests    map[string]bool
	// The tests the runner reported once, and only as skipped.
	skips map[string]bool
	// A mutation tool's score, nil for any other and where it covered nothing.
	score *ProgramTemplateMutationScore
	// The id each test has in the CI gate's job, which reads the same reports in the repository's CI (§41.15), and the
	// tests this one report shows both failed and passed.
	ids   map[string]string
	flaky map[string]bool
	// Every mutant a mutation tool reported, ignored ones too.
	mutants []templateMutant
	// What the runner says of a failed test, and of any test its property library speaks of, and the inputs that library
	// says a property was run on (program_template_prove.go).
	said  map[string]string
	drawn map[string]templateDrawn
}

// Adds to what the report says of a test.
func (self *templateMachineReport) says(name, text string) {
	if self.said == nil {
		self.said = map[string]string{}
	}
	self.said[name] += text
}

// Notes the gate's id of a test, and whether the report shows it failed and passed. Called before test adds it.
func (self *templateMachineReport) known(name, id string, passed, skipped, flaky bool) {
	if self.ids == nil {
		self.ids, self.flaky = map[string]string{}, map[string]bool{}
	}
	self.ids[name] = id
	if before, again := self.tests[name]; again && !skipped && !self.skips[name] && before != passed {
		flaky = true
	}
	self.flaky[name] = self.flaky[name] || flaky
}

// Duplicate ids in a final suite mean the evidence includes a retry. A failed
// or skipped attempt cannot disappear behind a later passing one.
func (self *templateMachineReport) test(name string, passed, skipped bool) error {
	if strings.TrimSpace(name) == "" {
		return errTemplateReport
	}
	if self.tests == nil {
		self.tests, self.skips = map[string]bool{}, map[string]bool{}
	}
	if _, exists := self.tests[name]; exists {
		passed, skipped = false, false
	}
	self.tests[name], self.skips[name] = passed, skipped
	if !passed {
		self.findings = append(self.findings, name)
	}
	return nil
}

// Whether a test is skipped here as it was on the base, which is no worse than
// the base (§41.15). One that failed there, or ran there, is no such test.
func (self *templateMachineReport) stillSkips(base *templateMachineReport, name string) bool {
	return self.skips[name] && base.skips[name]
}

// The report without the tests that are still skipped.
func (self *templateMachineReport) withoutStillSkipped(base *templateMachineReport) *templateMachineReport {
	report := *self
	report.findings = slices.DeleteFunc(slices.Clone(self.findings), func(finding string) bool { return self.stillSkips(base, finding) })
	return &report
}

// The tests a Go subtest is in. Go fails each of them, and the package, for the
// one that failed, which is one finding.
func templateGoParents(test string) []string {
	var parents []string
	for i, letter := range test {
		if letter == '/' {
			parents = append(parents, test[:i])
		}
	}
	return parents
}

// Recognize code-scanning output only with the expected completed structure.
func templateSarifFindings(data []byte) ([]string, error) {
	var report struct {
		Version string
		Runs    []struct {
			Tool        struct{ Driver struct{ Name string } }
			Invocations []struct{ ExecutionSuccessful *bool }
			Results     []struct {
				RuleId       string
				Level        string
				Suppressions []json.RawMessage
				Locations    []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ Uri string }
						Region           struct{ StartLine int }
					}
				}
			}
		}
	}
	if json.Unmarshal(data, &report) != nil || report.Version != "2.1.0" || len(report.Runs) == 0 {
		return nil, errTemplateReport
	}
	var findings []string
	for _, run := range report.Runs {
		if run.Tool.Driver.Name == "" || run.Results == nil {
			return nil, errTemplateReport
		}
		for _, invocation := range run.Invocations {
			if invocation.ExecutionSuccessful == nil || !*invocation.ExecutionSuccessful {
				return nil, errTemplateReport
			}
		}
		for _, result := range run.Results {
			if result.RuleId == "" || len(result.Locations) == 0 {
				return nil, errTemplateReport
			}
			place := result.Locations[0].PhysicalLocation
			if place.ArtifactLocation.Uri == "" || place.Region.StartLine <= 0 {
				return nil, errTemplateReport
			}
			findings = append(findings, fmt.Sprintf("%s %s:%d %s suppressions=%d", result.RuleId, place.ArtifactLocation.Uri, place.Region.StartLine, result.Level, len(result.Suppressions)))
		}
	}
	return findings, nil
}

// Read Bazel's completed test summaries, preserving flaky and skipped targets.
func (self *templateMachineReport) bazel(data []byte) error {
	finished := false
	for line := range bytes.Lines(data) {
		var event struct {
			Id          struct{ TestSummary *struct{ Label string } }
			TestSummary *struct{ OverallStatus string }
			Finished    *struct{ ExitCode *struct{ Code int } }
		}
		if json.Unmarshal(line, &event) != nil {
			return errTemplateReport
		}
		if event.Finished != nil {
			if finished || event.Finished.ExitCode == nil {
				return errTemplateReport
			}
			finished = true
			if event.Finished.ExitCode.Code != 0 {
				self.findings = append(self.findings, "build failed")
			}
		}
		if event.TestSummary != nil || event.Id.TestSummary != nil {
			if event.TestSummary == nil || event.Id.TestSummary == nil || event.TestSummary.OverallStatus == "" {
				return errTemplateReport
			}
			if err := self.test(event.Id.TestSummary.Label, event.TestSummary.OverallStatus == "PASSED", false); err != nil {
				return err
			}
		}
	}
	if !finished || len(self.tests) == 0 {
		return errTemplateReport
	}
	return nil
}

// Retain identities as well as the failures checked by the installation reader.
func (self *templateMachineReport) suite(reader string, data []byte) error {
	switch reader {
	case "test2json":
		pending, echoes := map[string]bool{}, map[string]bool{}
		for line := range bytes.Lines(data) {
			var event struct{ Action, Package, Test string }
			if json.Unmarshal(line, &event) != nil || event.Action == "" || event.Package == "" {
				return errTemplateReport
			}
			if event.Test == "" {
				if event.Action == "fail" || event.Action == "build-fail" {
					self.findings = append(self.findings, event.Package)
				}
				continue
			}
			key := event.Package + "/" + event.Test
			switch event.Action {
			case "run":
				if pending[key] {
					return errTemplateReport
				}
				pending[key] = true
			case "pass", "fail", "skip":
				if !pending[key] {
					return errTemplateReport
				}
				delete(pending, key)
				if event.Action == "fail" {
					echoes[event.Package] = true
					for _, above := range templateGoParents(event.Test) {
						echoes[event.Package+"/"+above] = true
					}
				}
				self.known(key, event.Package+"."+event.Test, event.Action == "pass", event.Action == "skip", false)
				if err := self.test(key, event.Action == "pass", event.Action == "skip"); err != nil {
					return err
				}
			case "output", "pause", "cont", "bench":
			default:
				return errTemplateReport
			}
		}
		if len(pending) != 0 {
			return errTemplateReport
		}
		self.findings = slices.DeleteFunc(self.findings, func(name string) bool { return echoes[name] })
	case "junit":
		decoder := xml.NewDecoder(bytes.NewReader(data))
		var suite templateTestSuite
		if decoder.Decode(&suite) != nil || suite.XMLName.Local != "testsuite" && suite.XMLName.Local != "testsuites" {
			return errTemplateReport
		}
		for {
			token, err := decoder.Token()
			if err == io.EOF {
				break
			}
			text, ok := token.(xml.CharData)
			if err != nil || !ok || len(bytes.TrimSpace(text)) != 0 {
				return errTemplateReport
			}
		}
		cases, err := suite.results()
		if err != nil {
			return err
		}
		self.drawn = suite.drawn()
		for _, test := range cases {
			if test.Name == "" {
				return errTemplateReport
			}
			for _, fault := range []*templateTestFault{test.Failure, test.Error} {
				if fault != nil {
					self.says(test.Class+"/"+test.Name, fault.Message+"\n"+fault.Text)
				}
			}
			ran := test.Failure == nil && test.Flaky == nil && test.Rerun == nil && test.Error == nil
			self.known(test.Class+"/"+test.Name, test.Class+"."+test.Name, ran && test.Skipped == nil, ran && test.Skipped != nil, test.Flaky != nil)
			if err := self.test(test.Class+"/"+test.Name, ran && test.Skipped == nil, ran && test.Skipped != nil); err != nil {
				return err
			}
		}
	case "vitest":
		var report struct {
			TestResults []struct {
				Name             string
				AssertionResults []struct {
					FullName   string
					Status     string
					RetryCount int
				}
			}
		}
		if json.Unmarshal(data, &report) != nil {
			return errTemplateReport
		}
		for _, suite := range report.TestResults {
			if len(suite.AssertionResults) == 0 {
				return errTemplateReport
			}
			for _, test := range suite.AssertionResults {
				if test.FullName == "" || test.Status == "" || test.RetryCount < 0 {
					return errTemplateReport
				}
				skipped := slices.Contains([]string{"skipped", "pending", "todo", "disabled"}, test.Status)
				if err := self.test(suite.Name+"/"+test.FullName, test.Status == "passed" && test.RetryCount == 0, skipped && test.RetryCount == 0); err != nil {
					return err
				}
			}
		}
	default:
		return errTemplateReport
	}
	if len(self.tests) == 0 {
		return errTemplateReport
	}
	return nil
}

// Missing evidence is a broken check even if the process exited successfully.
func templateRunnerReport(reader string, data []byte, exit int) (*templateMachineReport, error) {
	if reader == templateApiReader {
		return templateReadApi(data, exit)
	}
	for _, read := range []func(string, []byte, int) ([]string, bool, error){templateLintFindings, templateToolFindings} {
		if findings, known, err := read(reader, data, exit); known {
			if err != nil {
				return nil, err
			}
			report := &templateMachineReport{findings: findings}
			if mutants, err := templateReadMutants(reader, data); err == nil {
				report.score, report.mutants = templateMutantScore(mutants), mutants
			}
			return report, nil
		}
	}
	reader, exit = templateNextest(reader, exit)
	exit = templateEslintExit(reader, data, exit)
	if exit < 0 || exit > 1 {
		return nil, errTemplateReport
	}
	result := &templateMachineReport{}
	var err error
	switch reader {
	case "bazel":
		err = result.bazel(data)
	case "junit", "vitest", "test2json":
		err = result.suite(reader, data)
	default:
		result.findings, err = templateReadCheck(reader, data, exit)
	}
	if err != nil || exit != 0 && len(result.findings) == 0 {
		return nil, errTemplateReport
	}
	return result, nil
}

// The first test id of the base suite that a passing candidate suite no longer
// has. A suite that failed, or never reached a package, also misses ids: its
// own findings go back as a failure and nobody is told a test was removed.
func templateLostTest(base, candidate []*templateMachineReport) error {
	for i, report := range candidate {
		if report == nil || i >= len(base) || base[i] == nil || len(report.withoutStillSkipped(base[i]).findings) != 0 {
			continue
		}
		for _, name := range slices.Sorted(maps.Keys(base[i].tests)) {
			if _, exists := report.tests[name]; !exists {
				return fmt.Errorf("Refused: your change removes the test %s. Restore it and fix the finding, or leave it and say why.", name)
			}
		}
	}
	return nil
}

// The failed checks of the finished work with what each counted, by the
// linter that found it where one tool runs several: "errcheck 3, deadcode 2".
func templateFailedChecks(checks []ProgramTemplateCheck, reports []*templateMachineReport, paused map[string]bool) string {
	var names []string
	counts := map[string]int{}
	for i, report := range reports {
		if i >= len(checks) || report == nil {
			continue
		}
		active, _ := report.withoutPaused(checks[i], paused)
		for _, finding := range active.findings {
			name := cmp.Or(templateCheckLinter(checks[i], templateFindingCheck(checks[i], finding)), checks[i].Tool)
			if counts[name] == 0 {
				names = append(names, name)
			}
			counts[name]++
		}
	}
	for i, name := range names {
		names[i] = fmt.Sprintf("%s %d", name, counts[name])
	}
	return strings.Join(names, ", ")
}

// A place in a tool's text output, after the file's extension.
var templateTextPlace = &lazyRegexp{expression: `(\.\w+)(?::\d+(?::\d+)?|\(\d+,\d+\))`}

// What stays the same about a finding when a fix adds or removes a line above
// it: its rule, its file and its words. Numbers in the machine forms are lines,
// columns and offsets, and rustc's rendered text draws them again.
func templateFindingKey(finding string) string {
	start := strings.IndexByte(finding, '{')
	var value any
	if start < 0 || json.Unmarshal([]byte(finding[start:]), &value) != nil {
		return templateTextPlace.ReplaceAllString(finding, "$1")
	}
	raw, err := json.Marshal(templateFindingWords(value))
	if err != nil {
		return finding
	}
	return finding[:start] + string(raw)
}

// Drop every number, at any depth of a finding's decoded object.
func templateFindingWords(value any) any {
	switch value := value.(type) {
	case float64:
		return nil
	case []any:
		for i := range value {
			value[i] = templateFindingWords(value[i])
		}
	case map[string]any:
		delete(value, "rendered")
		for name := range value {
			value[name] = templateFindingWords(value[name])
		}
	}
	return value
}

// Which findings of the base are gone from the finished work, and whether every one of the work's is one of them. One
// that stands at its own line is itself, and only what is left over may have moved by some lines: of two alike in a
// file, the one whose line is still named was not the one fixed.
func templateGoneFindings(before, after []string) ([]bool, bool) {
	stands, moved := map[string]int{}, map[string]int{}
	for _, finding := range after {
		stands[finding]++
	}
	gone := make([]bool, len(before))
	for i, finding := range before {
		if gone[i] = stands[finding] == 0; !gone[i] {
			stands[finding]--
		}
	}
	for finding, count := range stands {
		moved[templateFindingKey(finding)] += count
	}
	for i, finding := range before {
		if key := templateFindingKey(finding); gone[i] && moved[key] != 0 {
			moved[key]--
			gone[i] = false
		}
	}
	for _, count := range moved {
		if count != 0 {
			return gone, false
		}
	}
	return gone, true
}

// Compare multisets of findings and exact base suite names. An additional
// regression test must first demonstrate its failure on the unchanged base. A
// test the base skips too is no failure of the work's.
func (self *templateMachineReport) against(base *templateMachineReport, failedOnBase map[string]bool) error {
	if self == nil || base == nil {
		return errTemplateReport
	}
	for _, name := range slices.Sorted(maps.Keys(base.tests)) {
		if !self.tests[name] && !self.stillSkips(base, name) {
			return fmt.Errorf("lost or failing base test %s", name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(self.tests)) {
		if !self.tests[name] && !self.stillSkips(base, name) {
			return fmt.Errorf("failed, skipped or repeated test %s", name)
		}
		if _, exists := base.tests[name]; !exists && !failedOnBase[name] {
			return fmt.Errorf("new test %s did not fail on the base", name)
		}
	}
	if failed := self.withoutStillSkipped(base).findings; len(self.tests) != 0 && len(failed) != 0 {
		return fmt.Errorf("suite failed: %s", failed[0])
	}
	remaining := map[string]int{}
	for _, finding := range base.findings {
		remaining[templateFindingKey(finding)]++
	}
	for _, finding := range self.findings {
		key := templateFindingKey(finding)
		if remaining[key] == 0 {
			return fmt.Errorf("new finding %s", finding)
		}
		remaining[key]--
	}
	return nil
}
