// The release's static audit inputs and findings (§42.19). These checks only parse source files and
// shipped text. An auditor receives no workspace, run, customer text, provider handle or edit handle.

package harnessbench

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// An entry for the release notes. The audit is repeatable from the committed files and the paired
// comparisons used to decide the findings. A finding by itself never changes a setting.
type ReleaseAudit struct {
	Files           map[string][sha256.Size]byte
	WeakPromptWords int
	CommandWords    int
	Findings        []AuditFinding
}

// Findings may be external hypotheses about a measurable component, or a static text diagnostic.
// A decision is present only for a completed paired comparison.
type AuditFinding struct {
	Source   string           `json:"source"`
	Note     string           `json:"note"`
	Setting  string           `json:"setting,omitempty"`
	Decision *SettingDecision `json:"decision,omitempty"`
}

// The same scan covers both strengths. Ordinary lower-case permission words are not emphasis.
var effortText = regexp.MustCompile(`\b(?:IMPORTANT|MUST|(?i:think harder|be thorough|take care|check (?:your work )?again|(?:show|write out|explain|reveal) your reasoning))\b`)

// Only literal model-facing wording is examined. Whitespace and wrapped lines cannot hide a phrase.
func (self *ReleaseAudit) scanText(name, text string) {
	words := strings.Fields(text)
	for _, phrase := range effortText.FindAllString(strings.Join(words, " "), -1) {
		self.Findings = append(self.Findings, AuditFinding{Source: name, Note: "effort instruction: " + phrase})
	}
}

// The same scan over text as a model reads it, a rendered prompt or a tool's description.
func ScanModelText(name, text string) []AuditFinding {
	report := &ReleaseAudit{}
	report.scanText(name, text)
	return report.Findings
}

// Fold adjacent strings and raw literals without evaluating calls, loading packages or running code.
func literalText(expr ast.Expr) (string, bool) {
	switch value := expr.(type) {
	case *ast.BasicLit:
		if value.Kind == token.STRING {
			text, err := strconv.Unquote(value.Value)
			return text, err == nil
		}
	case *ast.BinaryExpr:
		if value.Op == token.ADD {
			left, a := literalText(value.X)
			right, b := literalText(value.Y)
			return left + right, a && b
		}
	case *ast.ParenExpr:
		return literalText(value.X)
	}
	return "", false
}

// Scan source literals, including tool descriptions, reminders and both profile builds, and count
// the prompt that precedes the independently scanned skill.
func (self *ReleaseAudit) scanSource(name string, data []byte) error {
	positions := token.NewFileSet()
	file, err := parser.ParseFile(positions, name, data, parser.SkipObjectResolution)
	if err != nil {
		return err
	}
	ast.Inspect(file, func(node ast.Node) bool {
		if value, ok := node.(*ast.ValueSpec); ok && len(value.Names) == 1 && len(value.Values) == 1 {
			text, _ := literalText(value.Values[0])
			count := len(strings.Fields(text))
			switch value.Names[0].Name {
			case "harnessWeakPrompt":
				self.WeakPromptWords = count
				weakPromptBudget := defaultScoreSettings().WeakPromptWordCount
				if count > weakPromptBudget {
					self.Findings = append(self.Findings, AuditFinding{Source: name, Note: fmt.Sprintf("weak prompt exceeds %d words by %d", weakPromptBudget, count-weakPromptBudget)})
				}
			case "harnessUrDescription":
				self.CommandWords = count
			}
		}
		if expr, ok := node.(ast.Expr); ok {
			if text, literal := literalText(expr); literal {
				self.scanText(fmt.Sprintf("%s:%d", name, positions.Position(expr.Pos()).Line), text)
				return false
			}
		}
		return true
	})
	return nil
}

// What a file outside the Harness's own names holds when it gives a model a tool, whose description the model reads: the
// Harness's tools, and those ur's MCP server gives a harness of the person's own.
var toolRegistrations = []struct {
	pattern string
	text    []byte
}{{pattern: "*.go", text: []byte("HarnessToolSpec{")}, {pattern: "mcp/*.go", text: []byte("McpToolSpec[")}}

// Reads one regular file of the release and scans it.
func (self *ReleaseAudit) scanFile(source fs.FS, name string) error {
	info, err := fs.Stat(source, name)
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("missing release file %s", name)
	}
	data, err := fs.ReadFile(source, name)
	if err != nil {
		return err
	}
	self.Files[name] = sha256.Sum256(data)
	if strings.HasSuffix(name, ".go") {
		return self.scanSource(name, data)
	}
	self.scanText(name, string(data))
	return nil
}

// The release's source snapshot, never a user's run or workspace. Only regular files in the release
// inventory are read: the Harness, its model adapters and its agents by name, every other file that
// registers a tool, ur's MCP server's among them, and the skills. A missing category is an incomplete audit, not an empty list of findings.
func AuditRelease(source fs.FS) (*ReleaseAudit, error) {
	report := &ReleaseAudit{Files: map[string][sha256.Size]byte{}}
	shipped := func(pattern string) ([]string, error) {
		names, err := fs.Glob(source, pattern)
		return slices.DeleteFunc(names, func(name string) bool { return strings.HasSuffix(name, "_test.go") }), err
	}
	for _, pattern := range []string{"harness_*.go", "infer_*.go", "agents_*.go", "skill/*/SKILL.md"} {
		names, err := shipped(pattern)
		if err != nil {
			return nil, err
		}
		if len(names) == 0 {
			return nil, fmt.Errorf("missing release audit files: %s", pattern)
		}
		for _, name := range names {
			if err := report.scanFile(source, name); err != nil {
				return nil, err
			}
		}
	}
	for _, tools := range toolRegistrations {
		names, err := shipped(tools.pattern)
		if err != nil {
			return nil, err
		}
		if len(names) == 0 {
			return nil, fmt.Errorf("missing release audit files: %s", tools.pattern)
		}
		for _, name := range names {
			if _, scanned := report.Files[name]; scanned {
				continue
			}
			data, err := fs.ReadFile(source, name)
			if err != nil {
				return nil, err
			}
			if bytes.Contains(data, tools.text) {
				if err := report.scanFile(source, name); err != nil {
					return nil, err
				}
			}
		}
	}
	if report.WeakPromptWords == 0 || report.CommandWords == 0 {
		return nil, fmt.Errorf("missing measured prompt or command text")
	}
	return report, nil
}

// The report as a release keeps it (§42.19): which release, the weak prompt's count beside its budget, each file
// read by its digest, and the findings with what the bench decided of them.
type ReleaseAuditReport struct {
	Release             string            `json:"release"`
	WeakPromptWords     int               `json:"weak_prompt_words"`
	WeakPromptWordLimit int               `json:"weak_prompt_word_limit"`
	CommandWords        int               `json:"ur_description_words"`
	Files               map[string]string `json:"files"`
	Findings            []AuditFinding    `json:"findings"`
}

// The audit of release as it is kept.
func (self *ReleaseAudit) Report(release string) ReleaseAuditReport {
	report := ReleaseAuditReport{Release: release, WeakPromptWords: self.WeakPromptWords, WeakPromptWordLimit: defaultScoreSettings().WeakPromptWordCount,
		CommandWords: self.CommandWords, Files: map[string]string{}, Findings: append([]AuditFinding{}, self.Findings...)}
	for name, digest := range self.Files {
		report.Files[name] = hex.EncodeToString(digest[:])
	}
	return report
}

// Audits source and writes the report to path, where the release keeps it. Findings are for the release notes and the
// bench, so they are no error.
func KeepReleaseAudit(source fs.FS, release string, path string) (*ReleaseAudit, error) {
	if !hasPin(release) {
		return nil, errors.New("the audit's report names its release")
	}
	audit, err := AuditRelease(source)
	if err != nil {
		return nil, err
	}
	encoded, err := json.MarshalIndent(audit.Report(release), "", "  ")
	if err != nil {
		return nil, err
	}
	return audit, os.WriteFile(path, append(encoded, '\n'), 0o644)
}

// Test a release finding or removal proposal in the same runner as any other measured switch. The
// release report records the finding and the decision together. Policy publication remains separate.
func (self *ReleaseAudit) CompareFinding(ctx context.Context, model *ModelCalibration, finding AuditFinding, current bool, runner SettingRunner) error {
	if !hasPin(finding.Source) || !hasPin(finding.Note) || finding.Decision != nil {
		return fmt.Errorf("expected an undecided release audit finding")
	}
	decision, err := model.MeasureSetting(ctx, finding.Setting, current, runner)
	if err != nil {
		return err
	}
	finding.Decision = decision
	self.Findings = append(self.Findings, finding)
	return nil
}
