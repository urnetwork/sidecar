//go:build !ios_extension && !sidecar_http

// A runner reads a check's machine output independently of its exit code. Test
// names are retained to catch a deleted passing test, not just a lower count.
package sidecar

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
)

// A report carries only parsed observations about that one check.
type templateMachineReport struct {
	findings []string
	tests    map[string]bool
}

// Duplicate ids in a final suite mean the evidence includes a retry. A failed
// or skipped attempt cannot disappear behind a later passing one.
func (self *templateMachineReport) test(name string, passed bool) error {
	if strings.TrimSpace(name) == "" {
		return errTemplateReport
	}
	if self.tests == nil {
		self.tests = map[string]bool{}
	}
	if _, exists := self.tests[name]; exists {
		passed = false
	}
	self.tests[name] = passed
	if !passed {
		self.findings = append(self.findings, name)
	}
	return nil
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
			if err := self.test(event.Id.TestSummary.Label, event.TestSummary.OverallStatus == "PASSED"); err != nil {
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
		pending := map[string]bool{}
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
				if err := self.test(key, event.Action == "pass"); err != nil {
					return err
				}
			case "pause", "cont", "output", "bench":
			default:
				return errTemplateReport
			}
		}
		if len(pending) != 0 {
			return errTemplateReport
		}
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
		for _, test := range cases {
			if test.Name == "" {
				return errTemplateReport
			}
			if err := self.test(test.Class+"/"+test.Name, test.Failure == nil && test.Flaky == nil && test.Rerun == nil && test.Error == nil && test.Skipped == nil); err != nil {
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
				if err := self.test(suite.Name+"/"+test.FullName, test.Status == "passed" && test.RetryCount == 0); err != nil {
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
	if findings, known, err := templateToolFindings(reader, data, exit); known {
		if err != nil {
			return nil, err
		}
		return &templateMachineReport{findings: findings}, nil
	}
	if exit < 0 || exit > 1 {
		return nil, errTemplateReport
	}
	result := &templateMachineReport{}
	var err error
	switch reader {
	case "sarif":
		result.findings, err = templateSarifFindings(data)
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

// Compare multisets of findings and exact base suite names. An additional
// regression test must first demonstrate its failure on the unchanged base.
func (self *templateMachineReport) against(base *templateMachineReport, failedOnBase map[string]bool) error {
	if self == nil || base == nil {
		return errTemplateReport
	}
	for _, name := range slices.Sorted(maps.Keys(base.tests)) {
		if !self.tests[name] {
			return fmt.Errorf("lost or failing base test %s", name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(self.tests)) {
		if !self.tests[name] {
			return fmt.Errorf("failed, skipped or repeated test %s", name)
		}
		if _, exists := base.tests[name]; !exists && !failedOnBase[name] {
			return fmt.Errorf("new test %s did not fail on the base", name)
		}
	}
	if len(self.tests) != 0 && len(self.findings) != 0 {
		return fmt.Errorf("suite failed: %s", self.findings[0])
	}
	remaining := map[string]int{}
	for _, finding := range base.findings {
		remaining[finding]++
	}
	for _, finding := range self.findings {
		if remaining[finding] == 0 {
			return fmt.Errorf("new finding %s", finding)
		}
		remaining[finding]--
	}
	return nil
}
