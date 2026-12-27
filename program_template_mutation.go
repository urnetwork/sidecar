//go:build !ios_extension && !sidecar_http

// Mutation results are compared by identity on covered, changed lines. A
// surviving mutant can be a note without becoming a passing test (§41.16).
package sidecar

import (
	"bytes"
	"cmp"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
)

// The same normal form for the pinned mutation-report and PIT readers.
type templateMutant struct {
	File   string
	Line   int
	Id     string
	Status string
	// What the tool wrote there, by which its fault is put back (program_template_seed.go).
	Edit templateMutantEdit
}

// Read a complete mutation report. Missing fields and unknown outcomes cannot
// become a clean run. PIT emits XML, StrykerJS the mutation testing report, and
// Gremlins and cargo-mutants JSON of their own, empty where a change has no line
// to mutate.
func templateReadMutants(reader string, data []byte) ([]templateMutant, error) {
	var mutants []templateMutant
	switch reader {
	case "pit":
		var report struct {
			XMLName   xml.Name `xml:"mutations"`
			Mutations []struct {
				Status  string `xml:"status,attr"`
				File    string `xml:"sourceFile"`
				Line    int    `xml:"lineNumber"`
				Mutator string `xml:"mutator"`
			} `xml:"mutation"`
		}
		decoder := xml.NewDecoder(bytes.NewReader(data))
		if decoder.Decode(&report) != nil {
			return nil, errTemplateReport
		}
		for {
			token, err := decoder.Token()
			if err == io.EOF {
				break
			}
			if text, ok := token.(xml.CharData); err != nil || !ok || len(bytes.TrimSpace(text)) != 0 {
				return nil, errTemplateReport
			}
		}
		for _, item := range report.Mutations {
			mutants = append(mutants, templateMutant{File: item.File, Line: item.Line, Id: item.Mutator, Status: item.Status})
		}
	case "mutation":
		var report struct {
			SchemaVersion string
			Files         map[string]struct {
				Mutants []struct {
					Id          string
					MutatorName string
					Status      string
					Replacement string
					Location    struct{ Start, End struct{ Line, Column int } }
				}
			}
		}
		if json.Unmarshal(data, &report) != nil || report.SchemaVersion == "" || len(report.Files) == 0 {
			return nil, errTemplateReport
		}
		for _, file := range slices.Sorted(maps.Keys(report.Files)) {
			if report.Files[file].Mutants == nil {
				return nil, errTemplateReport
			}
			for _, item := range report.Files[file].Mutants {
				// its id only counts the mutants of one run
				mutant := templateMutant{File: file, Line: item.Location.Start.Line, Id: cmp.Or(item.MutatorName, item.Id), Status: item.Status}
				if start, end := item.Location.Start, item.Location.End; item.Replacement != "" && item.Replacement != item.MutatorName {
					// a report may hold the mutator's name there in place of the code
					mutant.Edit = templateMutantEdit{Form: templateEditUtf16, Line: start.Line, Column: start.Column, EndLine: end.Line, EndColumn: end.Column, Text: item.Replacement}
				}
				mutants = append(mutants, mutant)
			}
		}
	case "gremlins":
		var err error
		if mutants, err = templateGremlinsMutants(data); err != nil {
			return nil, err
		}
	case "cargo-mutants":
		var err error
		if mutants, err = templateCargoMutants(data); err != nil {
			return nil, err
		}
	case "cosmic-ray":
		var err error
		if mutants, err = templateCosmicMutants(data); err != nil {
			return nil, err
		}
	default:
		return nil, errTemplateReport
	}
	for i, mutant := range mutants {
		if !templatePath(mutant.File) || mutant.Line <= 0 || mutant.Id == "" || !programPlainText(mutant.Id, false) {
			return nil, errTemplateReport
		}
		switch strings.ToLower(strings.NewReplacer(" ", "", "_", "").Replace(mutant.Status)) {
		case "killed", "caughtmutant", "timedout", "timeout":
			// a mutant that never ends was seen by its tests
			mutants[i].Status = "killed"
		case "survived", "lived", "missedmutant":
			mutants[i].Status = "survived"
		case "nocoverage", "notcovered":
			mutants[i].Status = "uncovered"
		case "ignored", "skipped", "notviable", "nonviable", "unviable", "compileerror", "runtimeerror":
			mutants[i].Status = "untested"
		default:
			return nil, errTemplateReport
		}
	}
	if len(mutants) == 0 && reader != "gremlins" && reader != "cargo-mutants" {
		return nil, errTemplateReport
	}
	return mutants, nil
}

// The survivors, one a line at most however many mutants a tool makes there
// (§41.16). Uncovered lines cannot count as surviving covered mutants or as kills.
func templateMutantFindings(reader string, data []byte) ([]string, error) {
	mutants, err := templateReadMutants(reader, data)
	if err != nil {
		return nil, err
	}
	return templateSurvivors(mutants), nil
}

// The first survivor of each line, "api/limit.go:20 CONDITIONALS_BOUNDARY".
func templateSurvivors(mutants []templateMutant) []string {
	var findings []string
	reported := map[string]bool{}
	for _, mutant := range mutants {
		place := fmt.Sprintf("%s:%d", mutant.File, mutant.Line)
		if mutant.Status == "survived" && !reported[place] {
			reported[place] = true
			findings = append(findings, place+" "+mutant.Id)
		}
	}
	return findings
}

// The survivors that ignored doesn't name on their lines of tree.
func templateUnignored(mutants []templateMutant, ignored map[templateIgnored]bool, tree map[string]string) []string {
	return templateSurvivors(slices.DeleteFunc(slices.Clone(mutants), func(mutant templateMutant) bool {
		lines := strings.Split(tree[mutant.File], "\n")
		return mutant.Line <= len(lines) && ignored[templateIgnored{File: mutant.File, Mutant: mutant.Id, Line: templateLineDigest(lines[mutant.Line-1])}]
	}))
}

// Whether a check's reader reads mutants.
func templateReadsMutants(reader string) bool {
	return slices.Contains([]string{"pit", "mutation", "gremlins", "cargo-mutants", "cosmic-ray"}, reader)
}

// The report without the mutants the repository's own list ignores (§41.16), each on its line's exact text in tree.
// Another mutant that survives on the same line takes its place.
func (self *templateMachineReport) withoutIgnored(reader string, data []byte, ignored map[templateIgnored]bool, tree map[string]string) error {
	if len(ignored) == 0 || !templateReadsMutants(reader) {
		return nil
	}
	mutants, err := templateReadMutants(reader, data)
	if err != nil {
		return err
	}
	self.findings = templateUnignored(mutants, ignored, tree)
	return nil
}

// An independently executed candidate regression test. Coverage change is
// reported even when it is zero. No equivalent mutant may acquire a test.
type ProgramTemplateMutantTest struct {
	// Its name in the suite's report.
	Test string
	// The mutant it fails on, "CONDITIONALS_BOUNDARY at api/limit.go:4", for its pull request to name.
	Mutant         string
	Built          bool
	Passes         [5]bool
	FailedOnMutant bool
	Asserts        bool
	Duplicate      bool
	Equivalent     bool
	CoverageDelta  int
}

// The first filter the test fails, "" for one that counts. All five unchanged runs must pass, not merely the last one.
func (self ProgramTemplateMutantTest) refused() string {
	mutant := cmp.Or(self.Mutant, "its mutant")
	switch {
	case self.Equivalent:
		return mutant + " changes nothing a test could see"
	case self.Test == "":
		return "no test of the work fails on " + mutant
	case !self.Built:
		return self.Test + " doesn't run on the unchanged code"
	case slices.Contains(self.Passes[:], false):
		return self.Test + " didn't pass five runs on the unchanged code"
	case !self.FailedOnMutant:
		return self.Test + " doesn't fail on " + mutant
	case !self.Asserts:
		return self.Test + " asserts nothing"
	case self.Duplicate:
		return self.Test + " says what another test says"
	}
	return ""
}

// The candidate's tests that the base suite lacks, sorted.
func templateNewTests(base, candidate []*templateMachineReport) []string {
	names := map[string]bool{}
	for i, report := range candidate {
		if report == nil || i >= len(base) || base[i] == nil {
			continue
		}
		for name := range report.tests {
			if _, exists := base[i].tests[name]; !exists {
				names[name] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(names))
}

// A test for a surviving mutant passes on unchanged code (§41.16), so what
// proves it is the mutant it fails on, never a failure on the base. A property
// that found nothing has the fault it catches (§41.17) for the same reason.
func (self ProgramTemplateFinishEvidence) checkNewTests(id string, names []string) error {
	for _, name := range names {
		if id == "properties" {
			if !slices.ContainsFunc(self.Properties, func(property ProgramTemplatePropertyEvidence) bool { return property.Test == name }) {
				return fmt.Errorf("new test %s is no property that counts: nothing shows what it discards or the fault it catches", name)
			}
			continue
		}
		if !slices.ContainsFunc(self.Mutants, func(test ProgramTemplateMutantTest) bool { return test.Test == name }) {
			return fmt.Errorf("new test %s has no mutant it fails on", name)
		}
	}
	return nil
}

// Keep the exact weekly score as counts to avoid rounding down a regression.
type ProgramTemplateMutationScore struct {
	Killed  uint32 `json:"killed"`
	Covered uint32 `json:"covered"`
}

// The whole percent shown, never rounded up: 100 only where every covered mutant was caught.
func (self ProgramTemplateMutationScore) Percent() int {
	if self.Covered == 0 {
		return 0
	}
	return int(uint64(self.Killed) * 100 / uint64(self.Covered))
}

// A comparison requires at least one covered mutant in each run.
func (self ProgramTemplateMutationScore) keeps(previous ProgramTemplateMutationScore) bool {
	return self.Covered != 0 && previous.Covered != 0 && self.Killed <= self.Covered && previous.Killed <= previous.Covered &&
		uint64(self.Killed)*uint64(previous.Covered) >= uint64(previous.Killed)*uint64(self.Covered)
}
