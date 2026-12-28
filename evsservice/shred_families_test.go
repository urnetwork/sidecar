// §11.12's step 5 deletes a repo's objects family by family, by name: a family added to the store and left out there
// would keep what a person deleted for good, and nothing else would show it. So every key family the source names is
// held to a step of the shred, or to why it needs none.

package evsservice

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

	"github.com/urnetwork/sidecar"
)

// The string constants of a Go file that a key family's prefix looks like, by name.
func keyFamilyConstants(t *testing.T, path string) map[string]string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	prefix := regexp.MustCompile(`^[a-z][a-z0-9-]*/$`)
	families := map[string]string{}
	for _, declaration := range file.Decls {
		general, ok := declaration.(*ast.GenDecl)
		if !ok || general.Tok != token.CONST && general.Tok != token.VAR {
			continue
		}
		for _, spec := range general.Specs {
			value := spec.(*ast.ValueSpec)
			for i, expression := range value.Values {
				literal, ok := expression.(*ast.BasicLit)
				if !ok || literal.Kind != token.STRING || len(value.Names) <= i {
					continue
				}
				if text, err := strconv.Unquote(literal.Value); err == nil && prefix.MatchString(text) {
					families[value.Names[i].Name] = text
				}
			}
		}
	}
	return families
}

func TestShredNamesEveryKeyFamily(t *testing.T) {
	handled := map[string]string{
		repoKeyPrefix:  "step 7 leaves it as the tombstone",
		batchKeyPrefix: "holds many repos' records, and goes whole within 26 h of its minute",
		slotKeyPrefix:  "step 2",
		dropsKeyPrefix: "step 5, by its one key",
		// a hold's folder of what the shred set aside (held.go; owner decision 1284)
		heldKeyPrefix:     "the pass that finds no hold over the repo takes the folder",
		heldRecordKeyPart: "names an object within a hold's folder, and goes with it",
	}
	for _, family := range append(append([]string{}, evsShredMetadataFamilies...), evsShredSegmentFamilies...) {
		handled[family] = "step 5"
	}
	// the families evs names itself, and those the root names for it
	paths := []string{filepath.Join("..", "evs_store_export_keys.go")}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if name := entry.Name(); strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") {
			paths = append(paths, name)
		}
	}
	found := map[string]bool{}
	for _, path := range paths {
		for name, family := range keyFamilyConstants(t, path) {
			found[family] = true
			if handled[family] == "" {
				t.Errorf("%s: %s = %q is no family of the shred: a deleted repo's objects under it would stay", path, name, family)
			}
		}
	}
	// the search sees what it is meant to
	for _, family := range []string{headKeyPrefix, segmentKeyPrefix, reseedImportKeyPrefix, heldKeyPrefix, sidecar.EvsMovedRefreshKeyPrefix} {
		if !found[family] {
			t.Errorf("the source shows no constant of %q", family)
		}
	}
}
