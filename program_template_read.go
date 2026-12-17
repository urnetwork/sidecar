//go:build !ios_extension && !sidecar_http

// The first run records actual machine findings even for tools which return success.
// Unknown readers, missing envelopes and unusable results stop before delivery.

package sidecar

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"strings"
)

// A report which cannot establish a baseline never establishes success.
var errTemplateReport = errors.New("check broken or output unreadable")

// Individual test results, including retried failures, retained by the runner's junit export.
type templateTestCase struct {
	Name    string    `xml:"name,attr"`
	Class   string    `xml:"classname,attr"`
	Failure *struct{} `xml:"failure"`
	Error   *struct{} `xml:"error"`
	Flaky   *struct{} `xml:"flakyFailure"`
	Rerun   *struct{} `xml:"rerunFailure"`
	Skipped *struct{} `xml:"skipped"`
}

// Counts a flaky pass as failure even on a clean exit. A testless run cannot establish a gate.
func templateTestReport(reader string, output []byte) ([]string, error) {
	var findings []string
	collected := map[string]bool{}
	switch reader {
	case "test2json":
		for line := range bytes.Lines(output) {
			var event struct{ Action, Package, Test string }
			if json.Unmarshal(line, &event) != nil || event.Action == "" {
				return nil, errTemplateReport
			}
			name := event.Package + "/" + event.Test
			switch event.Action {
			case "fail", "skip", "build-fail":
				findings = append(findings, name)
			case "pass":
				if event.Test != "" {
					collected[name] = true
				}
			}
		}
	case "junit":
		decoder := xml.NewDecoder(bytes.NewReader(output))
		for {
			token, err := decoder.Token()
			if err != nil {
				if err == io.EOF {
					break
				}
				return nil, errTemplateReport
			}
			start, ok := token.(xml.StartElement)
			if !ok || start.Name.Local != "testcase" {
				continue
			}
			var test templateTestCase
			if decoder.DecodeElement(&test, &start) != nil || test.Name == "" {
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

// Reads only the expected structure for each tool. The service never interprets messages as instructions.
func templateReadCheck(reader string, output []byte, exit int) ([]string, error) {
	var findings []string
	switch reader {
	case "test2json", "junit", "vitest":
		var err error
		findings, err = templateTestReport(reader, output)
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
	case "paths", "format-diff":
		for line := range strings.Lines(string(output)) {
			if text := strings.TrimSpace(line); text != "" {
				findings = append(findings, text)
			}
		}
		if exit != 0 && (reader != "format-diff" || exit != 1) {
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
