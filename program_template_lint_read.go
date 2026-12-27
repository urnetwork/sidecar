//go:build !ios_extension && !sidecar_http

// The Guardrails tools whose own output is none of the shared forms (§41.10, §41.14): what each prints when it ran to
// its end, and the code it ends with when it found something. A header or a summary is never a finding, and output with
// neither a summary nor a finding is a broken check.

package sidecar

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// The codes a completed run of each ends with. tsc ends with 1 or 2 on an error, by whether it would have emitted.
var templateLintExits = map[string][]int{"tsc": {0, 1, 2}, "import-linter": {0, 1}, "cargo-deny": {0, 1, 2, 4, 8}, "sarif": {0, 1}}

// "src/user.ts(12,5): error TS2322: Type 'string' is not assignable to type 'number'."
var templateTscLine = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^(?:.+\(\d+,\d+\): )?error TS\d+: .+`)
})

// The last line of a finished run, "Contracts: 3 kept, 1 broken."
var templateContractsLine = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^Contracts: \d+ kept, (\d+) broken\b`)
})

// Reads one of those tools; false where the reader is another's.
func templateLintFindings(reader string, data []byte, exit int) ([]string, bool, error) {
	exits, known := templateLintExits[reader]
	if !known {
		return nil, false, nil
	}
	if !slices.Contains(exits, exit) {
		return nil, true, errTemplateReport
	}
	var findings []string
	var err error
	switch reader {
	case "tsc":
		findings, err = templateTscFindings(data)
	case "import-linter":
		findings, err = templateContractFindings(data)
	case "cargo-deny":
		findings, err = templateDenyFindings(data)
	case "sarif":
		findings, err = templateSarifFindings(data)
	}
	if err != nil || exit != 0 && len(findings) == 0 {
		return nil, true, errTemplateReport
	}
	return findings, true, nil
}

// One finding for each error. An error's further lines are indented under it.
func templateTscFindings(data []byte) ([]string, error) {
	var findings []string
	for line := range strings.Lines(string(data)) {
		text := strings.TrimRight(line, "\r\n")
		switch {
		case strings.TrimSpace(text) == "":
		case templateTscLine().MatchString(text):
			findings = append(findings, text)
		case !strings.HasPrefix(text, " ") || len(findings) == 0:
			return nil, errTemplateReport
		}
	}
	return findings, nil
}

// One finding for each contract import-linter calls broken, as many as its last line counts.
func templateContractFindings(data []byte) ([]string, error) {
	var findings []string
	summary := ""
	for line := range strings.Lines(string(data)) {
		text := strings.TrimSpace(line)
		if name, broken := strings.CutSuffix(text, " BROKEN"); broken {
			findings = append(findings, "broken contract: "+strings.TrimSpace(name))
		}
		if match := templateContractsLine().FindStringSubmatch(text); match != nil {
			summary = match[1]
		}
	}
	if summary == "" || (summary == "0") != (len(findings) == 0) {
		return nil, errTemplateReport
	}
	return findings, nil
}

// One finding for each error or warning cargo-deny reports, between its log lines and its summary.
func templateDenyFindings(data []byte) ([]string, error) {
	var findings []string
	finished := false
	for line := range bytes.Lines(data) {
		var event struct {
			Type   string
			Fields struct {
				Code, Message, Severity string
			}
		}
		if json.Unmarshal(line, &event) != nil {
			return nil, errTemplateReport
		}
		switch event.Type {
		case "summary":
			finished = true
		case "diagnostic":
			if event.Fields.Message == "" || event.Fields.Severity == "" {
				return nil, errTemplateReport
			}
			if event.Fields.Severity == "error" || event.Fields.Severity == "warning" {
				findings = append(findings, strings.TrimSpace(string(line)))
			}
		case "log":
		default:
			return nil, errTemplateReport
		}
	}
	if !finished {
		return nil, errTemplateReport
	}
	return findings, nil
}
