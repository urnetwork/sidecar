package expand

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// valuekind_string.go is upstream's, made by stringer: each kind of environ.go has its own name in it, and nothing else.
func TestValueKindNamesAreTheirSources(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "environ.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, declaration := range file.Decls {
		constants, ok := declaration.(*ast.GenDecl)
		if !ok || constants.Tok != token.CONST {
			continue
		}
		if kind, ok := constants.Specs[0].(*ast.ValueSpec).Type.(*ast.Ident); !ok || kind.Name != "ValueKind" {
			continue
		}
		for i, spec := range constants.Specs {
			// one with a value of its own is a second name for another
			if constant := spec.(*ast.ValueSpec); i == 0 || len(constant.Values) == 0 {
				names = append(names, constant.Names[0].Name)
			}
		}
	}
	if len(names) == 0 {
		t.Fatal("environ.go has no kinds")
	}
	for i, name := range names {
		if said := ValueKind(i).String(); said != name {
			t.Errorf("kind %d is %s and says %s", i, name, said)
		}
	}
	if said := ValueKind(len(names)).String(); said != "ValueKind(6)" {
		t.Errorf("a kind that isn't there says %s", said)
	}
}
