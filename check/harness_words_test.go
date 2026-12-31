//go:build sidecar_check

// A harness is strong or weak, and no text the release shows a person or a model calls it by the names it had before
// (DESIGN-COMPUTE §42.1, HSTR-2). The apps' own strings are localizations', whose gen/harness-strength.test.mjs holds
// them to the same words.

package check

import (
	"fmt"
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

// A strength's former names, as words of a text.
var harnessFormerNames = regexp.MustCompile(`(?i)\b(guided|lean)\b`)

// The uses of a former name in one text. The other use of either word is the guided review of a DMARC policy, and a
// reader of records and policies from before the rename knows each name as the whole value of a member.
func harnessFormerNameFindings(site string, text string) []string {
	if value := strings.Trim(text, `"`); value == "guided" || value == "lean" || strings.Contains(text, "policy") || strings.Contains(text, "DMARC") {
		return nil
	}
	findings := []string{}
	for _, place := range harnessFormerNames.FindAllStringIndex(text, -1) {
		findings = append(findings, fmt.Sprintf("%s says %q: ...%s...", site, text[place[0]:place[1]], text[max(0, place[0]-60):min(len(text), place[1]+60)]))
	}
	return findings
}

// The findings in a file's string literals, and how many literals it has. A path of an import and the tag of a member
// are no text.
func harnessTextFindings(path string, fileSet *token.FileSet, syntax *ast.File) ([]string, int) {
	return literalTextFindings(path, fileSet, syntax, harnessFormerNameFindings)
}

// What find says of a file's string literals, and how many literals it has.
func literalTextFindings(path string, fileSet *token.FileSet, syntax *ast.File, find func(site string, text string) []string) ([]string, int) {
	findings, count := []string{}, 0
	tags := map[*ast.BasicLit]bool{}
	ast.Inspect(syntax, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.ImportSpec:
			return false
		case *ast.Field:
			tags[node.Tag] = true
		case *ast.BasicLit:
			if node.Kind != token.STRING || tags[node] {
				return true
			}
			if text, err := strconv.Unquote(node.Value); err == nil {
				count++
				findings = append(findings, find(fmt.Sprintf("%s:%d", path, fileSet.Position(node.Pos()).Line), text)...)
			}
		}
		return true
	})
	return findings, count
}

// The texts a file embeds, by their paths.
func embeddedTexts(path string, syntax *ast.File) (map[string]string, error) {
	texts := map[string]string{}
	for _, group := range syntax.Comments {
		for _, comment := range group.List {
			patterns, ok := strings.CutPrefix(comment.Text, "//go:embed ")
			if !ok {
				continue
			}
			for _, pattern := range strings.Fields(patterns) {
				files, err := filepath.Glob(filepath.Join(filepath.Dir(path), strings.TrimPrefix(strings.Trim(pattern, "\"`"), "all:")))
				if err != nil {
					return nil, err
				}
				for _, file := range files {
					if !slices.Contains([]string{".md", ".txt", ".html"}, filepath.Ext(file)) {
						continue
					}
					text, err := os.ReadFile(file)
					if err != nil {
						return nil, err
					}
					texts[file] = string(text)
				}
			}
		}
	}
	return texts, nil
}

// Every text of the release's own packages, the console's, the terminal's help and the prompts among them.
func TestHarnessStrengthHasNoFormerName(t *testing.T) {
	repository, err := thisCheckout()
	if err != nil {
		t.Fatal(err)
	}
	findings, count := []string{}, 0
	for _, file := range repository.sourceFiles(t) {
		if first, _, _ := strings.Cut(file.packageName, "/"); file.isTest || first == "sidecartest" {
			continue
		}
		found, texts := harnessTextFindings(repository.displayPath(file.path), file.fileSet, file.syntax)
		embedded, err := embeddedTexts(file.path, file.syntax)
		if err != nil {
			t.Fatal(err)
		}
		for path, text := range embedded {
			if repository.displayPath(path) == "bash/rg_types.txt" {
				// ripgrep's own name of the Lean language's files, which rg --type takes
				text = strings.Replace(text, "\nlean: *.lean\n", "\n", 1)
			}
			found = append(found, harnessFormerNameFindings(repository.displayPath(path), text)...)
		}
		findings, count = append(findings, found...), count+texts+len(embedded)
	}
	slices.Sort(findings)
	failFindings(t, "harness words", findings)
	if count < 10_000 {
		t.Errorf("read %d texts of the release's, too few to be all of them", count)
	}
}

// A text that names a strength by a former name is found; the policy's review, an old record's value, a tag and an
// import are not.
func TestHarnessWordsCatchPlantedFormerName(t *testing.T) {
	const path = "harness_seed.go"
	source := `package sidecar
import _ "example.com/guided"
type seed struct { Mode string ` + "`json:\"lean,omitempty\"`" + ` }
var old, review = "lean", "a guided change of your DMARC policy"
var shown = "Runs in a Guided harness."
var prompt = ` + "`This run is\nlean.`" + `
`
	files := token.NewFileSet()
	syntax, err := parser.ParseFile(files, path, source, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	findings, count := harnessTextFindings(path, files, syntax)
	if count != 4 || len(findings) != 2 || !strings.HasPrefix(findings[0], path+`:5 says "Guided"`) || !strings.HasPrefix(findings[1], path+`:6 says "lean"`) {
		t.Fatalf("of %d texts found %q", count, findings)
	}
}
