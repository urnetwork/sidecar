//go:build !ios_extension && !sidecar_http

// What the eval suite measures (DESIGN-COMPUTE §41.19): each rule file and each skill of the repository, whole, or the
// parts the person named in .ur/evals/plan, a file of the repository that is reviewed like any other:
//
//	rule AGENTS.md            the whole file
//	rule AGENTS.md#Testing    the part under that heading, to the next heading of its level
//	task 3f2a…                a commit of the person's own choice beside the mined ones, held to the same proof
//	rewordings 2              two rewordings of each rule in place of one
//
// A plan with no rule line measures every rule. A rule's text is repository data: a model reads it, and nothing here
// follows it.
package sidecar

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
)

const (
	// The person's own choice of what is measured.
	templateEvalPlanPath = ".ur/evals/plan"
	// The most rewordings of one rule.
	templateEvalMaxRewordings = 2
)

// One rule or skill, or one part of it.
type templateEvalRule struct {
	path string
	// The heading a person named, "" for the whole file.
	section string
	text    string
	// What the file holds around the part.
	before, after string
}

// What a repository asks to have measured.
type templateEvalChoice struct {
	rules      []templateEvalRule
	tasks      map[string]bool
	rewordings int
	// What was asked and can't be measured, for the run's result.
	left []string
}

// "AGENTS.md", "AGENTS.md#Testing".
func (self *templateEvalRule) name() string {
	if self.section == "" {
		return self.path
	}
	return self.path + "#" + self.section
}

// The rule file with other text in the rule's place, and whether the file still stands. No rule at all is no file.
func (self *templateEvalRule) with(text string) (string, bool) {
	if self.section == "" {
		return text, text != ""
	}
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	whole := self.before + text + self.after
	return whole, strings.TrimSpace(whole) != ""
}

// Whether agents read a file of that name as a rule or a skill.
func templateEvalRuleFile(name string) bool {
	switch path.Base(name) {
	case "AGENTS.md", "CLAUDE.md", "SKILL.md":
		return true
	}
	return strings.HasPrefix(name, ".cursor/rules/") || name == ".github/copilot-instructions.md"
}

// The rules of a tree at the default branch's tip, whole or as its plan names them.
func templateEvalRules(files map[string]string, settings *ProgramSettings) *templateEvalChoice {
	choice := &templateEvalChoice{tasks: map[string]bool{}, rewordings: 1}
	asked := []string{}
	for _, line := range strings.Split(files[templateEvalPlanPath], "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		verb, value, _ := strings.Cut(line, " ")
		value = strings.TrimSpace(value)
		switch {
		case verb == "rule" && value != "":
			asked = append(asked, value)
		case verb == "task" && value != "":
			choice.tasks[strings.ToLower(value)] = true
		case verb == "rewordings" && value == "1":
		case verb == "rewordings" && value == "2":
			choice.rewordings = templateEvalMaxRewordings
		default:
			choice.left = append(choice.left, fmt.Sprintf("%s: no such line as %q", templateEvalPlanPath, templateDeliveryLine(line, 80)))
		}
	}
	if len(asked) == 0 {
		asked = slices.DeleteFunc(slices.Sorted(maps.Keys(files)), func(name string) bool { return !templateEvalRuleFile(name) })
	}
	limit := settings.templateEval().RuleMaxCount
	seen := map[string]bool{}
	for _, name := range asked {
		if seen[name] {
			continue
		}
		seen[name] = true
		rule, why := templateEvalRuleOf(files, name, settings.EvalDraftByteCount)
		if rule != nil && (!programPlainText(rule.name(), false) || HarnessSanitizeLine(rule.name()) != rule.name()) {
			// its name stands in the run's record and in what the person is asked
			rule, why = nil, "a name with characters that don't show"
		}
		switch {
		case why != "":
			choice.left = append(choice.left, templateDeliveryLine(name, 200)+": "+why)
		case rule == nil:
			// a link to another rule, which is measured there
		case limit <= len(choice.rules):
			choice.left = append(choice.left, fmt.Sprintf("%s: past the %d rules one program measures", templateDeliveryLine(name, 200), limit))
		default:
			choice.rules = append(choice.rules, *rule)
		}
	}
	return choice
}

// One rule by its name, nil for a link to another file, or why it can't be measured.
func templateEvalRuleOf(files map[string]string, name string, limit int) (*templateEvalRule, string) {
	file, section, _ := strings.Cut(name, "#")
	text, stands := files[file]
	if !stands || !templatePath(file) {
		return nil, "no such file"
	}
	if !templateEvalRuleFile(file) {
		return nil, "not a rule file or a skill"
	}
	// the text of a link is its target
	if target := path.Join(path.Dir(file), strings.TrimSpace(text)); section == "" && !strings.Contains(strings.TrimSpace(text), "\n") && target != file {
		if _, linked := files[target]; linked && templateEvalRuleFile(target) {
			return nil, ""
		}
	}
	rule := &templateEvalRule{path: file, section: strings.TrimSpace(section), text: text}
	if rule.section != "" {
		var found bool
		if rule.before, rule.text, rule.after, found = templateEvalSection(text, rule.section); !found {
			return nil, "no such heading, or more than one"
		}
	}
	if !programEvalDraftText(rule.text, limit) {
		return nil, fmt.Sprintf("empty, not text, or more than %d bytes", limit)
	}
	return rule, ""
}

// The level of a Markdown heading line and its words, 0 for any other line.
func templateEvalHeading(line string) (int, string) {
	level := len(line) - len(strings.TrimLeft(line, "#"))
	if level == 0 || 6 < level || len(line) == level || line[level] != ' ' && line[level] != '\t' {
		return 0, ""
	}
	return level, strings.TrimSpace(strings.TrimRight(strings.TrimSpace(line[level:]), "#"))
}

// Splits a file at the one heading of those words, from its line to the next of its level or above. A line inside a
// fenced block is no heading.
func templateEvalSection(text, heading string) (string, string, string, bool) {
	start, end, at, level, fence := -1, len(text), 0, 0, ""
	for _, line := range strings.SplitAfter(text, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case fence != "":
			if strings.HasPrefix(trimmed, fence) {
				fence = ""
			}
		case strings.HasPrefix(trimmed, "```"), strings.HasPrefix(trimmed, "~~~"):
			fence = trimmed[:3]
		default:
			found, words := templateEvalHeading(strings.TrimRight(line, "\r\n"))
			switch {
			case found == 0:
			case words == heading && 0 <= start:
				return "", "", "", false
			case words == heading:
				start, level = at, found
			case 0 <= start && end == len(text) && found <= level:
				end = at
			}
		}
		at += len(line)
	}
	if start < 0 {
		return "", "", "", false
	}
	return text[:start], text[start:end], text[end:], true
}

// A file name for a rule's report: its own name's words and the start of its hash, so two rules never share one.
func (self *templateEvalRule) file() string {
	words := strings.Map(func(r rune) rune {
		if 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' || r == '-' {
			return r
		}
		return '-'
	}, self.name())
	digest := sha256.Sum256([]byte(self.name()))
	return cmp.Or(strings.Trim(words[:min(len(words), 60)], "-"), "rule") + "-" + hex.EncodeToString(digest[:4]) + ".json"
}
