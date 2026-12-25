//go:build !ios_extension && !sidecar_http

// The first run records actual machine findings even for tools which return success.
// Unknown readers, missing envelopes and unusable results stop before delivery.

package sidecar

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strings"
)

// A report which cannot establish a baseline never establishes success.
var errTemplateReport = errors.New("check broken or output unreadable")

// A check whose output its reader can't parse, which says nothing about the
// work: the run ends as broken instead of failing it (§41.10).
type templateBrokenCheck struct {
	tool string
}

// Names the tool.
func (self *templateBrokenCheck) Error() string {
	return fmt.Sprintf("Check broken: %s's output can't be read", self.tool)
}

// Every one is errTemplateReport.
func (self *templateBrokenCheck) Unwrap() error {
	return errTemplateReport
}

// A check whose command the enclave lacks. Nothing was read or changed, so the
// run names what to install and where instead of failing the work.
type templateMissingCommand struct {
	command string
	runner  string
	tests   bool
}

// Names what can't run, the command it lacks and where to install it.
func (self *templateMissingCommand) Error() string {
	what := "Checks"
	if self.tests {
		what = "Tests"
	}
	return fmt.Sprintf("%s can't run: %s isn't installed in %s", what, self.command, self.runner)
}

// Every one is exec.ErrNotFound.
func (self *templateMissingCommand) Unwrap() error {
	return exec.ErrNotFound
}

// The error of a check that never started, for the person.
func templateCommandError(err error, check ProgramTemplateCheck, runner string) error {
	var missing *exec.Error
	if errors.As(err, &missing) && errors.Is(missing, exec.ErrNotFound) && runner != "" {
		return &templateMissingCommand{command: missing.Name, runner: runner, tests: check.Whole}
	}
	return err
}

// One finding for each unreachable function deadcode lists under its package.
// A module with none prints null, which is a completed report. Without -json
// or on a crash there is no such array to read.
func templateDeadFunctions(data []byte) ([]string, error) {
	var packages []struct {
		Path  string
		Funcs []struct {
			Name     string
			Position struct {
				File string
				Line int
			}
		}
	}
	if json.Unmarshal(data, &packages) != nil {
		return nil, errTemplateReport
	}
	var findings []string
	for _, pkg := range packages {
		if pkg.Path == "" || len(pkg.Funcs) == 0 {
			return nil, errTemplateReport
		}
		for _, function := range pkg.Funcs {
			if function.Name == "" || function.Position.File == "" || function.Position.Line <= 0 {
				return nil, errTemplateReport
			}
			raw, err := json.Marshal(struct {
				File    string
				Line    int
				Package string
				Text    string
			}{File: function.Position.File, Line: function.Position.Line, Package: pkg.Path, Text: "unreachable func: " + function.Name})
			if err != nil {
				return nil, errTemplateReport
			}
			findings = append(findings, string(raw))
		}
	}
	return findings, nil
}

// Individual test results, including retried failures, retained by the runner's junit export.
type templateTestCase struct {
	Name    string             `xml:"name,attr"`
	Class   string             `xml:"classname,attr"`
	Failure *templateTestFault `xml:"failure"`
	Error   *templateTestFault `xml:"error"`
	Flaky   *struct{}          `xml:"flakyFailure"`
	Rerun   *struct{}          `xml:"rerunFailure"`
	Skipped *struct{}          `xml:"skipped"`
}

// What a runner wrote of one failure.
type templateTestFault struct {
	Message string `xml:"message,attr"`
	Text    string `xml:",chardata"`
}

// A single test report or test suite. A counters-only report or a truncated set
// of cases cannot stand in for the tests which actually ran.
type templateTestSuite struct {
	XMLName  xml.Name
	Cases    []templateTestCase  `xml:"testcase"`
	Suites   []templateTestSuite `xml:"testsuite"`
	Count    *int                `xml:"tests,attr"`
	Failures int                 `xml:"failures,attr"`
	Errors   int                 `xml:"errors,attr"`
	Skipped  int                 `xml:"skipped,attr"`
	// What a plugin of the runner's adds to its report.
	Properties []struct {
		Name  string `xml:"name,attr"`
		Value string `xml:"value,attr"`
	} `xml:"properties>property"`
}

// Match all declared suite counts against the observed individual outcomes.
func (self *templateTestSuite) results() ([]templateTestCase, error) {
	cases := self.Cases
	for _, child := range self.Suites {
		nested, err := child.results()
		if err != nil {
			return nil, err
		}
		cases = append(cases, nested...)
	}
	if self.Count != nil && *self.Count != len(cases) {
		return nil, errTemplateReport
	}
	failures, errors, skips := 0, 0, 0
	for _, c := range cases {
		if c.Failure != nil {
			failures++
		}
		if c.Error != nil {
			errors++
		}
		if c.Skipped != nil {
			skips++
		}
	}
	if self.Failures < 0 || self.Errors < 0 || self.Skipped < 0 || self.Failures > failures || self.Errors > errors || self.Skipped > skips {
		return nil, errTemplateReport
	}
	return cases, nil
}

// Counts a flaky pass as failure even on a clean exit. A testless run cannot establish a gate.
func templateTestReport(reader string, output []byte) ([]string, error) {
	var findings []string
	collected := map[string]bool{}
	switch reader {
	case "test2json":
		running, echoes := map[string]bool{}, map[string]bool{}
		for line := range bytes.Lines(output) {
			var event struct{ Action, Package, Test string }
			if json.Unmarshal(line, &event) != nil || event.Action == "" {
				return nil, errTemplateReport
			}
			name := event.Package + "/" + event.Test
			if event.Action == "run" && event.Test != "" {
				running[name] = true
			}
			if event.Action == "fail" || event.Action == "pass" || event.Action == "skip" {
				delete(running, name)
			}
			if event.Action == "fail" && event.Test != "" {
				echoes[event.Package+"/"] = true
				for _, above := range templateGoParents(event.Test) {
					echoes[event.Package+"/"+above] = true
				}
			}
			switch event.Action {
			case "fail", "skip", "build-fail":
				if event.Action != "skip" || event.Test != "" {
					// a package that skips has no tests: nothing in it was skipped
					findings = append(findings, name)
				}
			case "pass":
				if event.Test != "" {
					collected[name] = true
				}
			}
		}
		if len(running) != 0 {
			return nil, errTemplateReport
		}
		findings = slices.DeleteFunc(findings, func(name string) bool { return echoes[name] })
	case "junit":
		decoder := xml.NewDecoder(bytes.NewReader(output))
		var report templateTestSuite
		if decoder.Decode(&report) != nil || report.XMLName.Local != "testsuite" && report.XMLName.Local != "testsuites" {
			return nil, errTemplateReport
		}
		for {
			token, err := decoder.Token()
			if err == io.EOF {
				break
			}
			text, ok := token.(xml.CharData)
			if err != nil || !ok || len(bytes.TrimSpace(text)) != 0 {
				return nil, errTemplateReport
			}
		}
		cases, err := report.results()
		if err != nil {
			return nil, err
		}
		for _, test := range cases {
			if test.Name == "" {
				return nil, errTemplateReport
			}
			name := test.Class + "/" + test.Name
			collected[name] = true
			if test.Failure != nil || test.Flaky != nil || test.Rerun != nil || test.Error != nil || test.Skipped != nil {
				findings = append(findings, name)
			}
		}
	case "vitest":
		var report struct {
			TestResults []struct {
				AssertionResults []struct {
					FullName, Status string
					RetryCount       int
				}
			}
		}
		if json.Unmarshal(output, &report) != nil {
			return nil, errTemplateReport
		}
		for _, suite := range report.TestResults {
			for _, assertion := range suite.AssertionResults {
				if assertion.FullName == "" {
					return nil, errTemplateReport
				}
				collected[assertion.FullName] = true
				if assertion.Status != "passed" || assertion.RetryCount != 0 {
					findings = append(findings, assertion.FullName)
				}
			}
		}
	}
	if len(collected) == 0 {
		return nil, errTemplateReport
	}
	return findings, nil
}

// nextest writes its report as junit, and ends with 100 where a test failed or
// was flaky. Any other code of its own is a run that did not finish.
func templateNextest(reader string, exit int) (string, int) {
	if reader != "nextest" {
		return reader, exit
	}
	switch exit {
	case 0:
		return "junit", 0
	case 100:
		return "junit", 1
	}
	return "junit", -1
}

// ESLint ends with 2, its report written whole, where its list of suppressions has more than the code does: a fix took
// one of them away, and only the check's own list, which no fix may change, would say so. A listed file that no longer
// parses ends so too, since none of its suppressions is met, and is then the finding it is under any other code. What
// the report holds decides, and a run that broke off writes none.
func templateEslintExit(reader string, output []byte, exit int) int {
	if reader != "eslint" || exit != 2 {
		return exit
	}
	var files []struct {
		FilePath string
		Messages []struct {
			RuleId  *string
			Fatal   bool
			Message string
		}
	}
	if json.Unmarshal(output, &files) != nil || len(files) == 0 {
		return exit
	}
	found := 0
	for _, file := range files {
		for _, message := range file.Messages {
			if message.RuleId == nil && !message.Fatal && message.Message == "" {
				// ESLint's own names its rule, or says what is wrong without one
				return exit
			}
			found = 1
		}
	}
	return found
}

// Reads only the expected structure for each tool. The service never interprets messages as instructions.
func templateReadCheck(reader string, output []byte, exit int) ([]string, error) {
	if findings, known, err := templateLintFindings(reader, output, exit); known {
		return findings, err
	}
	if findings, known, err := templateToolFindings(reader, output, exit); known {
		return findings, err
	}
	reader, exit = templateNextest(reader, exit)
	exit = templateEslintExit(reader, output, exit)
	// Exit one can denote findings. No larger code or killed process proves
	// the scan ran to completion, even when the partial output decodes.
	if exit < 0 || exit > 1 {
		return nil, errTemplateReport
	}
	var findings []string
	switch reader {
	case "test2json", "junit", "vitest":
		var err error
		findings, err = templateTestReport(reader, output)
		if err != nil {
			return nil, err
		}
	case "deadcode":
		var err error
		findings, err = templateDeadFunctions(output)
		if err != nil {
			return nil, err
		}
	case "eslint":
		var files []struct {
			FilePath string
			Messages []json.RawMessage
		}
		if json.Unmarshal(output, &files) != nil || files == nil {
			return nil, errTemplateReport
		}
		for _, file := range files {
			if file.FilePath == "" || file.Messages == nil {
				return nil, errTemplateReport
			}
			for _, message := range file.Messages {
				if !bytes.HasPrefix(message, []byte("{")) {
					return nil, errTemplateReport
				}
				findings = append(findings, file.FilePath+" "+string(message))
			}
		}
	case "paths":
		findings = templateTextFindings(output)
		if exit != 0 {
			return nil, errTemplateReport
		}
	case "format-diff":
		if findings = templateFormatFindings(output); exit != 0 && exit != 1 {
			return nil, errTemplateReport
		}
	case "json-lines", "cargo":
		completed := false
		for line := range bytes.Lines(output) {
			var event struct {
				Reason, Code, MessageText string
				Message                   json.RawMessage
				Success                   bool
			}
			if json.Unmarshal(line, &event) != nil || event.Reason == "" && event.Code == "" && len(event.Message) == 0 {
				return nil, errTemplateReport
			}
			if reader == "cargo" {
				if event.Reason == "build-finished" {
					completed = event.Success
				}
				if event.Reason != "compiler-message" {
					continue
				}
			}
			findings = append(findings, strings.TrimSpace(string(line)))
		}
		if reader == "cargo" && !completed {
			return nil, errTemplateReport
		}
	case "json", "golangci", "biome", "pyright", "violations":
		data := json.RawMessage(output)
		if reader != "json" {
			var envelope map[string]json.RawMessage
			if json.Unmarshal(data, &envelope) != nil {
				return nil, errTemplateReport
			}
			if reader == "violations" {
				if json.Unmarshal(envelope["summary"], &envelope) != nil {
					return nil, errTemplateReport
				}
			}
			field := map[string]string{"golangci": "Issues", "biome": "diagnostics", "pyright": "generalDiagnostics", "violations": "violations"}[reader]
			data = envelope[field]
			if reader == "golangci" && string(data) == "null" {
				data = json.RawMessage("[]")
			}
		}
		var items []json.RawMessage
		if json.Unmarshal(data, &items) != nil || items == nil {
			return nil, errTemplateReport
		}
		for _, item := range items {
			if !bytes.HasPrefix(item, []byte("{")) {
				return nil, errTemplateReport
			}
			findings = append(findings, string(item))
		}
	default:
		return nil, errTemplateReport
	}
	if exit != 0 && len(findings) == 0 {
		return nil, errTemplateReport
	}
	return findings, nil
}
