//go:build !js && !ios && !android && !sdk_mobile_bind

// A harness that runs `ur mcp` is a connected harness in everything a person or an agent reads, `ur`'s output, the
// approval cards, the skills and every tool's description among them (DESIGN-MCP.md §51.13; CO-153, D-AG-19;
// AGENT-21 step 1). The design keeps "attached session" until a fold renames it, so comments may say it; a string
// literal in `ur` (cli/), this package or the root package, and a skill's text, may not.

package mcp

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The words no person or agent reads.
var attachedSessionWords = regexp.MustCompile(`(?i)\battached\s+(sessions?|harness(es)?)\b`)

// The title a reviewed task's canonical action stores. Approvals signed over it exist, and it is compared, never shown:
// the card's own sentence says connected harness (approvalComputeRenderer).
const attachedSessionSignedTitle = "Task for an attached session"

// Files whose literals no one reads: the wait register repeats Appendix K word for word, and a wait shows its own words.
var attachedSessionQuietFiles = []string{"harness_wait_register.go"}

// The string literals of the Go files in dir, tests aside, that say "attached session".
func attachedSessionLiterals(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	hits := []string{}
	files := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || slices.Contains(attachedSessionQuietFiles, name) {
			continue
		}
		path := filepath.Join(dir, name)
		file, err := parser.ParseFile(files, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			literal, ok := node.(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				return true
			}
			value, err := strconv.Unquote(literal.Value)
			if err == nil && value != attachedSessionSignedTitle && attachedSessionWords.MatchString(value) {
				hits = append(hits, files.Position(literal.Pos()).String())
			}
			return true
		})
	}
	return hits
}

// AGENT-21 step 1, over all that `ur` and the Harness say and every skill they hand an agent.
func TestNoUserFacingAttachedSession(t *testing.T) {
	for _, dir := range []string{".", filepath.Join("..", "cli"), ".."} {
		if hits := attachedSessionLiterals(t, dir); len(hits) != 0 {
			t.Errorf(`say "connected harness", never "attached session": %v`, hits)
		}
	}
	skills, err := filepath.Glob(filepath.Join("..", "skill", "*", "*.md"))
	if err != nil || len(skills) == 0 {
		t.Fatalf("no skill to read: %v", err)
	}
	for _, path := range skills {
		text, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if words := attachedSessionWords.Find(text); words != nil {
			t.Errorf(`%s says %q: say "connected harness"`, path, words)
		}
	}
	if !attachedSessionWords.MatchString("an Attached session") || attachedSessionWords.MatchString("attached sessionless") ||
		!attachedSessionWords.MatchString("an attached harness's session") {
		t.Error("the pattern is wrong")
	}
}
