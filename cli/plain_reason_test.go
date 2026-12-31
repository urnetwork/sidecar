package cli

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// No text of ur holds a number of the project's papers: a person can look none of them up. Every string of the
// package's own files is read, but for struct tags and imports.
func TestUrTextsHoldNoPaperNumbers(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) < 50 {
		t.Fatalf("the package's files: %d, %v", len(files), err)
	}
	// wider than what ur strips from an error: any form of a mark is a fault here
	mark := regexp.MustCompile(`§|\bQ[A-Z]?-[A-Z0-9]|\bD-[A-Z]+-[0-9]|\b(?:CO|R|S|T|K)-[A-Z]*-?[0-9]+\b|\b(?:DESIGN|SCHEMA)(?:-[A-Z]+)*\.md\b`)
	// Windows' own names of accounts, as "S-1-3-0", are no paper numbers
	account := regexp.MustCompile(`\bS-1-[0-9]+(?:-[0-9]+)+\b`)
	read := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") || file == "plain_reason.go" {
			continue
		}
		set := token.NewFileSet()
		parsed, err := parser.ParseFile(set, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(parsed, func(node ast.Node) bool {
			switch node := node.(type) {
			case *ast.ImportSpec:
				return false
			case *ast.Field:
				node.Tag = nil
			case *ast.BasicLit:
				if node.Kind != token.STRING {
					return true
				}
				text, err := strconv.Unquote(node.Value)
				if err != nil {
					t.Fatal(err)
				}
				read++
				if found := mark.FindString(account.ReplaceAllString(text, "")); found != "" {
					t.Errorf("%s: %q holds %s", set.Position(node.Pos()), text, found)
				}
			}
			return true
		})
	}
	if read < 1000 {
		t.Errorf("read %d texts", read)
	}
}

// An error from the core loses its paper numbers, and nothing else, before ur prints it.
func TestUrPlainReason(t *testing.T) {
	for _, c := range []struct{ reason, plain string }{
		{reason: "a standing publish needs a Pro or Team document (§8.5)", plain: "a standing publish needs a Pro or Team document"},
		{reason: "a network: label (D-DNS-2): line 3", plain: "a network: label: line 3"},
		{reason: "not readable yet (CACL's view, §16.4): make the grant", plain: "not readable yet (CACL's view): make the grant"},
		{reason: "a repo of its own (a repo per prefix, D-ACL-11)", plain: "a repo of its own (a repo per prefix)"},
		{reason: "a committer removing itself (RFC 9420 §12.2)", plain: "a committer removing itself"},
		{reason: "a listener (DESIGN-COMPUTE §26.6)", plain: "a listener"},
		{reason: "inline records, which format 1 carries only in their locators (QD-735)", plain: "inline records, which format 1 carries only in their locators"},
		{reason: "no repository notes (old, and Q-1)", plain: "no repository notes (old, and Q-1)"},
		{reason: "no file a (1).txt", plain: "no file a (1).txt"},
		{reason: "nothing changed: daemon rpc -32002: the person said no", plain: "nothing changed: the person said no"},
	} {
		if plain := urPlainReason(c.reason); plain != c.plain {
			t.Errorf("%q\n is %q\nnot %q", c.reason, plain, c.plain)
		}
	}
	cli, _, stderr := newTestUrCli("")
	if code := cli.commandExit("acl", errors.New("a raw link with no pin (§13.7)")); code == urExitOk || !strings.HasSuffix(strings.SplitN(stderr.String(), "\n", 2)[0], "ur acl: a raw link with no pin") {
		t.Errorf("exit %d, printed %q", code, stderr.String())
	}
}
