//go:build !ios_extension && !sidecar_http

// The machine forms and exit codes of the tools whose reports are their own
// (§41.10): what each prints once it ran to its end, and the code it ends
// with when it found something. A form or a code no tool writes there is a
// broken check, never a clean one.
package sidecar

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// The codes a completed run of each tool ends with. Gremlins ends with 10 or
// 11 under its thresholds, cargo-mutants with 2 for a missed mutant and 3 for
// a mutant that only ran out of time, vulture with 3 for dead code.
var templateToolExits = map[string][]int{
	"mutation": {0, 1}, "pit": {0, 1}, "gremlins": {0, 10, 11}, "cargo-mutants": {0, 2, 3},
	"knip": {0, 1}, "vulture": {0, 3}, "shear": {0, 1}, "diff": {0, 1}, "deptry": {0, 1}, "cosmic-ray": {0},
}

// Reads one of those tools; false where the reader is another's.
func templateToolFindings(reader string, data []byte, exit int) ([]string, bool, error) {
	exits, known := templateToolExits[reader]
	if !known {
		return nil, false, nil
	}
	if !slices.Contains(exits, exit) {
		return nil, true, errTemplateReport
	}
	var findings []string
	var err error
	switch reader {
	case "knip":
		findings, err = templateKnipFindings(data)
	case "vulture":
		findings, err = templateVultureFindings(data)
	case "shear":
		// on a clean run it only says so
		if exit != 0 {
			findings = templateTextFindings(data)
		}
	case "diff":
		findings, err = templateDiffFindings(data)
	case "deptry":
		findings, err = templateDeptryFindings(data)
	default:
		findings, err = templateMutantFindings(reader, data)
	}
	// a threshold on what wasn't covered, or a mutant that timed out, leaves no survivor to list
	unlisted := reader == "gremlins" && exit == 11 || reader == "cargo-mutants" && exit == 3 || reader == "mutation" && templateUncovered(reader, data)
	if err != nil || exit != 0 && len(findings) == 0 && !unlisted {
		return nil, true, errTemplateReport
	}
	return findings, true, nil
}

// Whether a mutation report has a mutant no test reaches, which StrykerJS counts against its break.
func templateUncovered(reader string, data []byte) bool {
	mutants, err := templateReadMutants(reader, data)
	return err == nil && slices.ContainsFunc(mutants, func(mutant templateMutant) bool { return mutant.Status == "uncovered" })
}

// The files a formatter would change, each once: the list it prints, or the names its diff is of. The lines of a diff are
// no findings of their own, and Black writes the time of its run beside each name, so no two runs would print one alike.
func templateFormatFindings(data []byte) []string {
	changes, err := templateDiffFindings(data)
	if err != nil || len(changes) == 0 {
		return templateTextFindings(data)
	}
	var files []string
	for _, change := range changes {
		if file, _, _ := strings.Cut(change, "\n"); !slices.Contains(files, file) {
			files = append(files, file)
		}
	}
	return files
}

// Each line that says anything.
func templateTextFindings(data []byte) []string {
	var findings []string
	for line := range strings.Lines(string(data)) {
		if text := strings.TrimSpace(line); text != "" {
			findings = append(findings, text)
		}
	}
	return findings
}

// One finding for each name knip lists, under its file and kind, and one for
// each unused file. Its kinds are lists, or lists by their owner's name.
func templateKnipFindings(data []byte) ([]string, error) {
	var report struct {
		Files  []string
		Issues []map[string]json.RawMessage
	}
	if json.Unmarshal(data, &report) != nil || report.Issues == nil {
		return nil, errTemplateReport
	}
	var findings []string
	for _, file := range report.Files {
		if file == "" {
			return nil, errTemplateReport
		}
		findings = append(findings, file+" files")
	}
	for _, issue := range report.Issues {
		var file string
		if json.Unmarshal(issue["file"], &file) != nil || file == "" {
			return nil, errTemplateReport
		}
		for _, kind := range slices.Sorted(maps.Keys(issue)) {
			if kind == "file" || kind == "owners" {
				continue
			}
			var named map[string][]json.RawMessage
			if json.Unmarshal(issue[kind], &named) != nil {
				var items []json.RawMessage
				if json.Unmarshal(issue[kind], &items) != nil {
					return nil, errTemplateReport
				}
				named = map[string][]json.RawMessage{"": items}
			}
			for _, owner := range slices.Sorted(maps.Keys(named)) {
				for _, item := range named[owner] {
					finding := strings.TrimSpace(fmt.Sprintf("%s %s %s", file, kind, owner))
					findings = append(findings, finding+" "+string(item))
				}
			}
		}
	}
	return findings, nil
}

// One finding for each dependency deptry's report names, "pyproject.toml DEP002 'attrs' defined as a dependency but not
// used in the codebase". A report of none is an empty list.
func templateDeptryFindings(data []byte) ([]string, error) {
	var items []struct {
		Error    struct{ Code, Message string }
		Module   string
		Location struct {
			File string
			Line int
		}
	}
	if json.Unmarshal(data, &items) != nil || items == nil {
		return nil, errTemplateReport
	}
	var findings []string
	for _, item := range items {
		if item.Error.Code == "" || item.Error.Message == "" || item.Location.File == "" {
			return nil, errTemplateReport
		}
		place := item.Location.File
		if 0 < item.Location.Line {
			place += fmt.Sprintf(":%d", item.Location.Line)
		}
		findings = append(findings, place+" "+item.Error.Code+" "+item.Error.Message)
	}
	return findings, nil
}

// "encode.py:12: unused function 'legacy' (60% confidence)".
var templateVultureLine = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^[^:]+\.py:[1-9][0-9]*: (unused|unreachable|redundant|unsatisfiable) .+`)
})

// Every line vulture prints is a finding. Its own errors take another form.
func templateVultureFindings(data []byte) ([]string, error) {
	findings := templateTextFindings(data)
	for _, finding := range findings {
		if !templateVultureLine().MatchString(finding) {
			return nil, errTemplateReport
		}
	}
	return findings, nil
}

// A hunk's header, with how many lines of the old file and the new it spans.
var templateHunkHeader = &lazyRegexp{expression: `^@@ -[0-9]+(?:,([0-9]+))? \+[0-9]+(?:,([0-9]+))? @@`}

// One finding for each hunk of a rewrite a codemod would make, by its file and
// the lines it takes away and puts in, so the same rewrite is the same finding
// wherever it moves.
func templateDiffFindings(data []byte) ([]string, error) {
	var findings []string
	file := ""
	removed, added := 0, 0
	for line := range strings.Lines(string(data)) {
		line = strings.TrimRight(line, "\r\n")
		if 0 < removed || 0 < added {
			switch {
			case strings.HasPrefix(line, "-"):
				removed--
				findings[len(findings)-1] += "\n" + line
			case strings.HasPrefix(line, "+"):
				added--
				findings[len(findings)-1] += "\n" + line
			case line == "" || strings.HasPrefix(line, " "):
				removed--
				added--
			case !strings.HasPrefix(line, `\`):
				return nil, errTemplateReport
			}
			if removed < 0 || added < 0 {
				return nil, errTemplateReport
			}
			continue
		}
		if name, ok := strings.CutPrefix(line, "+++ "); ok {
			file, _, _ = strings.Cut(name, "\t")
			file = strings.TrimSuffix(strings.TrimPrefix(file, "b/"), " (new)")
			continue
		}
		header := templateHunkHeader.FindStringSubmatch(line)
		if header == nil {
			// what names the next file: diff's command, the old name, git's own lines
			if strings.HasPrefix(line, "@@") || strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "--- ") || strings.HasPrefix(line, "+") {
				return nil, errTemplateReport
			}
			continue
		}
		if file == "" {
			return nil, errTemplateReport
		}
		counts := [2]int{1, 1}
		for i := range counts {
			if header[i+1] != "" {
				count, err := strconv.Atoi(header[i+1])
				if err != nil {
					return nil, errTemplateReport
				}
				counts[i] = count
			}
		}
		removed, added = counts[0], counts[1]
		findings = append(findings, file)
	}
	if 0 < removed || 0 < added {
		return nil, errTemplateReport
	}
	return findings, nil
}

// Gremlins' own report: its files, each with its mutations.
func templateGremlinsMutants(data []byte) ([]templateMutant, error) {
	var report struct {
		Files []struct {
			FileName  string `json:"file_name"`
			Mutations []struct {
				Type   string `json:"type"`
				Status string `json:"status"`
				Line   int    `json:"line"`
				Column int    `json:"column"`
			} `json:"mutations"`
		} `json:"files"`
		MutantsTotal *int `json:"mutants_total"`
	}
	if json.Unmarshal(data, &report) != nil || report.MutantsTotal == nil {
		return nil, errTemplateReport
	}
	var mutants []templateMutant
	for _, file := range report.Files {
		for _, mutation := range file.Mutations {
			mutants = append(mutants, templateMutant{File: file.FileName, Line: mutation.Line, Id: mutation.Type, Status: mutation.Status,
				Edit: templateMutantEdit{Form: templateEditOperator, Line: mutation.Line, Column: mutation.Column}})
		}
	}
	return mutants, nil
}

// cargo-mutants' outcomes.json. Without its baseline's success no outcome says
// anything of a test.
func templateCargoMutants(data []byte) ([]templateMutant, error) {
	var report struct {
		Outcomes []struct {
			Scenario json.RawMessage `json:"scenario"`
			Summary  string          `json:"summary"`
		} `json:"outcomes"`
	}
	if json.Unmarshal(data, &report) != nil {
		return nil, errTemplateReport
	}
	baseline := false
	var mutants []templateMutant
	for _, outcome := range report.Outcomes {
		if bytes.Equal(outcome.Scenario, []byte(`"Baseline"`)) {
			if baseline || outcome.Summary != "Success" {
				return nil, errTemplateReport
			}
			baseline = true
			continue
		}
		var scenario struct {
			Mutant struct {
				Name string `json:"name"`
				File string `json:"file"`
				Span struct {
					Start struct {
						Line   int `json:"line"`
						Column int `json:"column"`
					} `json:"start"`
					End struct {
						Line   int `json:"line"`
						Column int `json:"column"`
					} `json:"end"`
				} `json:"span"`
				Replacement *string `json:"replacement"`
			}
		}
		if json.Unmarshal(outcome.Scenario, &scenario) != nil {
			return nil, errTemplateReport
		}
		mutant := scenario.Mutant
		// its name begins with its place, which moves
		_, name, ok := strings.Cut(mutant.Name, ": ")
		if !ok {
			return nil, errTemplateReport
		}
		read := templateMutant{File: mutant.File, Line: mutant.Span.Start.Line, Id: name, Status: outcome.Summary}
		if start, end := mutant.Span.Start, mutant.Span.End; mutant.Replacement != nil {
			read.Edit = templateMutantEdit{Form: templateEditRange, Line: start.Line, Column: start.Column, EndLine: end.Line, EndColumn: end.Column, Text: *mutant.Replacement}
		}
		mutants = append(mutants, read)
	}
	if !baseline {
		return nil, errTemplateReport
	}
	return mutants, nil
}

// Cosmic Ray's session as it dumps it, a line for each mutant with its result. One with no result yet means the session
// never ran to its end. A mutant the filter left out was not asked for, and one no test could load says nothing.
func templateCosmicMutants(data []byte) ([]templateMutant, error) {
	var mutants []templateMutant
	for line := range bytes.Lines(data) {
		var pair []json.RawMessage
		var item struct {
			Mutations []struct {
				ModulePath   string `json:"module_path"`
				OperatorName string `json:"operator_name"`
				Occurrence   int    `json:"occurrence"`
				StartPos     []int  `json:"start_pos"`
			} `json:"mutations"`
		}
		var result *struct {
			WorkerOutcome string `json:"worker_outcome"`
			TestOutcome   string `json:"test_outcome"`
			Diff          string `json:"diff"`
		}
		if json.Unmarshal(line, &pair) != nil || len(pair) != 2 || json.Unmarshal(pair[0], &item) != nil || json.Unmarshal(pair[1], &result) != nil || result == nil || len(item.Mutations) == 0 || len(item.Mutations[0].StartPos) == 0 {
			return nil, errTemplateReport
		}
		status := result.TestOutcome
		switch result.WorkerOutcome {
		case "normal":
			if status != "killed" && status != "survived" && status != "incompetent" {
				return nil, errTemplateReport
			}
			if status == "incompetent" {
				status = "skipped"
			}
		case "skipped", "no-test":
			status = "skipped"
		default:
			return nil, errTemplateReport
		}
		mutation := item.Mutations[0]
		mutants = append(mutants, templateMutant{File: mutation.ModulePath, Line: mutation.StartPos[0], Id: mutation.OperatorName, Status: status,
			Edit: templateMutantEdit{Form: templateEditDiff, Text: result.Diff}})
	}
	return mutants, nil
}
