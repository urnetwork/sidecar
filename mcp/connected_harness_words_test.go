//go:build !js && !ios && !android && !sdk_mobile_bind

// A harness that runs `ur mcp` is a connected harness in everything a person reads, `ur`'s output and every tool's
// description among them (DESIGN-MCP.md §51.13; CO-153, D-AG-19; AGENT-21 step 1). The design keeps "attached
// session" until a fold renames it, so comments may say it; a string literal in `ur` (cli/) or this package may not.

package mcp

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var attachedSessionWords = regexp.MustCompile(`(?i)\battached\s+sessions?\b`)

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
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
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
			if err == nil && attachedSessionWords.MatchString(value) {
				hits = append(hits, files.Position(literal.Pos()).String())
			}
			return true
		})
	}
	return hits
}

func TestNoUserFacingAttachedSession(t *testing.T) {
	for _, dir := range []string{".", filepath.Join("..", "cli")} {
		if hits := attachedSessionLiterals(t, dir); len(hits) != 0 {
			t.Errorf(`say "connected harness", never "attached session": %v`, hits)
		}
	}
	if !attachedSessionWords.MatchString("an Attached session") || attachedSessionWords.MatchString("attached sessionless") {
		t.Error("the pattern is wrong")
	}
}
