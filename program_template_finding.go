//go:build !ios_extension && !sidecar_http

// A finding's rule and place, read from the tool's own output (DESIGN-COMPUTE §41.10), and the findings a run's agent
// left for the person, each with the agent's reason (§41.11).
package sidecar

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// "api/user.go:42", "src/user.ts(12,5)": the file and line most compilers and linters print.
var templatePlacePattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`([\w@.+-][\w@.+/-]*\.\w+)[:(](\d+)`)
})

// "SA4006", "TS2322", "F841": a rule's code in a tool's words.
var templateRulePattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`\b[A-Z]{1,8}\d{2,5}\b`)
})

// Where each tool's JSON keeps a finding's rule, file and line, the first that is there taken. File and Line are the
// runner's own words for a function deadcode found.
var (
	templateRulePaths = []string{"rule", "ruleId", "rule_id", "code.value", "code.code", "code", "message.code.code", "check_name", "category", "fields.code", "FromLinter"}
	templateFilePaths = []string{"Pos.Filename", "location.path.file", "location.file", "location.path", "Position.File", "message.spans.0.file_name", "spans.0.file_name", "filename", "file", "path", "File"}
	templateLinePaths = []string{"Pos.Line", "location.line", "location.row", "location.start.line", "Position.Line", "message.spans.0.line_start", "spans.0.line_start", "line", "start_line", "Line"}
)

// The value at a dotted path of a tool's JSON, nil where any step is missing.
func templateJsonAt(value any, at string) any {
	for _, name := range strings.Split(at, ".") {
		switch held := value.(type) {
		case map[string]any:
			value = held[name]
		case []any:
			index, err := strconv.Atoi(name)
			if err != nil || index < 0 || index >= len(held) {
				return nil
			}
			value = held[index]
		default:
			return nil
		}
	}
	return value
}

// The rule and the place a finding names, "api/user.go:42", each "" where the tool gives none. A rule the output
// doesn't give is its check's name.
func templateFindingPlace(check ProgramTemplateCheck, finding string) (string, string) {
	if place, mutant, ok := strings.Cut(finding, " "); ok && templateReadsMutants(check.Reader) {
		return templateRuleText(check, finding, mutant), HarnessSanitizeLine(place)
	}
	rule, file, line := "", "", 0
	text := finding
	if start := strings.IndexByte(finding, '{'); start >= 0 {
		var value any
		if json.Unmarshal([]byte(finding[start:]), &value) == nil {
			// ESLint's file stands before its message's JSON
			file = strings.TrimSpace(finding[:start])
			for _, at := range templateRulePaths {
				if name, ok := templateJsonAt(value, at).(string); ok && name != "" && rule == "" {
					rule = name
				}
			}
			for _, at := range templateFilePaths {
				if name, ok := templateJsonAt(value, at).(string); ok && name != "" && file == "" {
					file = name
				}
			}
			for _, at := range templateLinePaths {
				if number, ok := templateJsonAt(value, at).(float64); ok && number >= 1 && line == 0 {
					line = int(number)
				}
			}
			if number, ok := templateJsonAt(value, "range.start.line").(float64); ok && line == 0 {
				// the language server protocol counts lines from zero
				line = int(number) + 1
			}
			text, _ = templateJsonAt(value, "Text").(string)
			if rule == templateFindingName(check, finding) || rule == "" {
				if code := templateRulePattern().FindString(text); code != "" && strings.HasPrefix(text, code) {
					rule = code
				}
			}
			if match := templatePlacePattern().FindStringSubmatch(text); match != nil && file == "" {
				file = match[1]
				line, _ = strconv.Atoi(match[2])
			}
			return templateRuleText(check, finding, rule), templatePlaceText(file, line)
		}
	}
	if match := templatePlacePattern().FindStringSubmatch(text); match != nil {
		file = match[1]
		line, _ = strconv.Atoi(match[2])
	}
	return templateRuleText(check, finding, templateRulePattern().FindString(text)), templatePlaceText(file, line)
}

// The rule in one line, the finding's linter or tool where it names none.
func templateRuleText(check ProgramTemplateCheck, finding, rule string) string {
	return cmp.Or(HarnessSanitizeLine(rule), templateFindingName(check, finding))
}

// "file:line", the file alone without a line.
func templatePlaceText(file string, line int) string {
	file = HarnessSanitizeLine(file)
	if file == "" || line <= 0 {
		return file
	}
	return fmt.Sprintf("%s:%d", file, line)
}

// The findings still there which the agent's reply names by rule and place on one line with a reason, each a question
// for the person (§41.11). A finding it passes over, a reason without a finding and a line that names neither whole
// are none: the agent's words ask nothing by themselves. True where every finding left is explained.
func templateQuestions(checks []ProgramTemplateCheck, reports []*templateMachineReport, skipped map[string]bool, reply string, limit int) ([]ProgramTemplateRunNote, bool) {
	var notes []ProgramTemplateRunNote
	lines := strings.Split(strings.NewReplacer("`", "", "*", "", "\r", "").Replace(reply), "\n")
	seen, whole := map[string]bool{}, true
	for i, report := range reports {
		if i >= len(checks) || report == nil {
			continue
		}
		active, _ := report.withoutPaused(checks[i], skipped)
		for _, finding := range active.findings {
			rule, place := templateFindingPlace(checks[i], finding)
			reason := ""
			if place != "" {
				reason = templateReplyReason(lines, rule, place)
			}
			if reason == "" {
				whole = false
				continue
			}
			note := ProgramTemplateRunNote{Kind: ProgramTemplateNoteQuestion, Rule: rule, Place: place, Text: "Suppress " + rule + " at " + place + "?", Reason: templateResultText(reason, limit)}
			if templateReadsMutants(checks[i].Reader) {
				if !strings.Contains(strings.ToLower(reason), "equivalent") {
					// only an equivalent mutant may go without its test, whatever else is said of it (§41.16)
					whole = false
					continue
				}
				note.Kind, note.Text = ProgramTemplateNoteChanges, "Ignore "+rule+" at "+place+"?"
			}
			if key := rule + " " + place; !seen[key] {
				seen[key] = true
				notes = append(notes, note)
			}
		}
	}
	return notes, whole && len(notes) != 0
}

// The reason a reply's line gives after the rule and the place it names, "" where none does.
func templateReplyReason(lines []string, rule, place string) string {
	for _, line := range lines {
		ruleAt, placeAt := templateWordIndex(line, rule), templateWordIndex(line, place)
		if ruleAt < 0 || placeAt < 0 {
			continue
		}
		after := strings.TrimSpace(line[max(ruleAt+len(rule), placeAt+len(place)):])
		if reason := strings.TrimSpace(strings.TrimLeft(after, ":,.;)]-–— ")); reason != "" {
			return reason
		}
	}
	return ""
}

// Where line names word whole, so that "api/user.go:4" is never read in "api/user.go:42"; -1 where it doesn't.
func templateWordIndex(line, word string) int {
	part := func(b byte) bool {
		return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
	}
	for from := 0; word != ""; {
		at := strings.Index(line[from:], word)
		if at < 0 {
			return -1
		}
		at += from
		end := at + len(word)
		if (at == 0 || !part(line[at-1]) && line[at-1] != '/') && (end == len(line) || !part(line[end])) {
			return at
		}
		from = at + 1
	}
	return -1
}

// Binds each question to the text of the line it is about, so an answer covers that line and no other. A place whose
// line can't be read stays unbound, and its question asks nobody.
func templateNoteLines(notes []ProgramTemplateRunNote, tree map[string]string) {
	for i := range notes {
		file, line, ok := templatePlaceOf(notes[i].Place)
		if lines := strings.Split(tree[file], "\n"); ok && line <= len(lines) {
			notes[i].Line = templateLineDigest(lines[line-1])
		}
	}
}

// What a run's result knows a finding by: its rule, its file and the digest of its line, which are what a question about
// it covers (§41.11). Eight bytes in hex: it only tells one finding of a schedule's from another.
func templateStandingKey(rule, file, digest string) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%d\x00%s%d\x00%s%s", len(rule), rule, len(file), file, digest))
	return hex.EncodeToString(sum[:8])
}

// The keys of every finding of these reports of tree, the paused and the unexplained among them, by the names a note has
// for it: its rule's, and in a sweep its finder's. nil for more than the settings name. A row and finding that missing
// has stands as the base had it, since nothing could show a fix.
func (self *templateRun) standing(reports []*templateMachineReport, tree map[string]string, missing map[templateRowFinding]string) []string {
	keys, limit := []string{}, self.settings.TemplateResultTextMaxCharCount
	add := func(rule, place string, tree map[string]string) {
		file, line, ok := templatePlaceOf(place)
		lines := strings.Split(tree[file], "\n")
		if !ok || len(lines) < line {
			return
		}
		if digest := templateLineDigest(lines[line-1]); digest != "" {
			keys = append(keys, templateStandingKey(templateResultText(rule, limit), templateResultText(file, limit), digest))
		}
	}
	for i, report := range reports {
		if report == nil {
			continue
		}
		for _, finding := range report.findings {
			trees := []map[string]string{tree}
			if missing[templateRowFinding{row: i, finding: finding}] != "" {
				trees = append(trees, self.guard.base)
			}
			for _, tree := range trees {
				rule, place := templateFindingPlace(self.checks[i], finding)
				add(rule, place, tree)
				if self.template.Id == "dead-code" {
					item := templateSweepItemOf(self.checks[i], finding, tree)
					rule, _, _ := strings.Cut(self.checks[i].Tool, " ")
					add(rule, templatePlaceText(item.file, item.line), tree)
				}
			}
		}
	}
	slices.Sort(keys)
	if keys = slices.Compact(keys); self.settings.TemplateResultStandingMaxCount < len(keys) {
		return nil
	}
	return keys
}

// The SHA-256, in hex, of a line without its indent and its end, "" for one that is only space.
func templateLineDigest(line string) string {
	line = strings.TrimSpace(line)
	if line == "" {
		return ""
	}
	digest := sha256.Sum256([]byte(line))
	return hex.EncodeToString(digest[:])
}
