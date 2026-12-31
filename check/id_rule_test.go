//go:build sidecar_check

// The rule of one reader for an id (owner decision 1740): an id of 16 bytes comes in as 32 hex digits or with dashes, in
// either case, and sidecar.ParseId alone reads it. A function of its own that takes hex apart and makes an id of it, or
// that holds a text to an id's length, reads one of the two and refuses the other, or counts one id twice.
//
// What we write ourselves, a file's name, a record or signed bytes, has the one text of 32 digits, and ParseIdDigits reads
// that. Each other place is listed in the settings with its reason, and one that matches nothing any more fails too, so the
// list only shrinks.

package check

import (
	"go/ast"
	"go/token"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// One listed function that takes an id's text apart itself.
type idReaderException struct {
	why string
}

// The packages that the rule leaves out: the tests' own helpers and this one.
func idRulePackage(packageName string) bool {
	first, _, _ := strings.Cut(packageName, "/")
	return first != "check" && first != "sidecartest"
}

// The key an exception is listed under: the file as from the checkout, then the function, as "id.go ParseId".
func idReaderExceptionKey(packageName string, fileName string, functionName string) string {
	if packageName != "." {
		fileName = path.Join(packageName, fileName)
	}
	return fileName + " " + functionName
}

type idReader struct {
	key  string
	site string
	// what it does by hand
	does string
}

// The expression as its source reads, for comparing two of one function.
func idRuleText(expression ast.Expr) string {
	switch node := expression.(type) {
	case *ast.Ident:
		return node.Name
	case *ast.SelectorExpr:
		return idRuleText(node.X) + "." + node.Sel.Name
	case *ast.ParenExpr:
		return idRuleText(node.X)
	case *ast.SliceExpr:
		if node.Low == nil && node.High == nil {
			return idRuleText(node.X)
		}
	case *ast.CallExpr:
		if len(node.Args) == 1 {
			return idRuleText(node.Fun) + "(" + idRuleText(node.Args[0]) + ")"
		}
	}
	return ""
}

// The name a call is of, without its package: "" for one of a method of a value that is no package.
func idRuleCall(expression ast.Expr) (name string, args []ast.Expr) {
	call, ok := expression.(*ast.CallExpr)
	if !ok {
		return "", nil
	}
	switch function := call.Fun.(type) {
	case *ast.Ident:
		return function.Name, call.Args
	case *ast.SelectorExpr:
		if packageIdent, ok := function.X.(*ast.Ident); ok {
			if packageIdent.Name == "sidecar" || packageIdent.Name == "connect" {
				return function.Sel.Name, call.Args
			}
			return packageIdent.Name + "." + function.Sel.Name, call.Args
		}
	}
	return "", nil
}

// Whether expression is the type of an id.
func idRuleType(expression ast.Expr) bool {
	return slices.Contains([]string{"Id", "sidecar.Id", "connect.Id"}, idRuleText(expression))
}

// Whether expression is an id's count of bytes: 16, len(Id{}) or one of the constants that say so.
func idRuleSize(expression ast.Expr, sizeNames map[string]bool) bool {
	switch node := expression.(type) {
	case *ast.BasicLit:
		return node.Kind == token.INT && node.Value == "16"
	case *ast.Ident:
		return sizeNames[node.Name]
	case *ast.SelectorExpr:
		return sizeNames[node.Sel.Name]
	case *ast.CallExpr:
		if name, args := idRuleCall(node); name == "len" && len(args) == 1 {
			literal, ok := args[0].(*ast.CompositeLit)
			return ok && literal.Type != nil && idRuleType(literal.Type)
		}
	}
	return false
}

// Whether expression is the length of an id's text, worked out from its bytes.
func idRuleTextSize(expression ast.Expr, sizeNames map[string]bool) bool {
	switch node := expression.(type) {
	case *ast.ParenExpr:
		return idRuleTextSize(node.X, sizeNames)
	case *ast.BinaryExpr:
		two := func(side ast.Expr) bool {
			literal, ok := side.(*ast.BasicLit)
			return ok && literal.Value == "2"
		}
		return node.Op == token.MUL && (two(node.X) && idRuleSize(node.Y, sizeNames) || two(node.Y) && idRuleSize(node.X, sizeNames))
	case *ast.CallExpr:
		name, args := idRuleCall(node)
		return name == "hex.EncodedLen" && len(args) == 1 && idRuleSize(args[0], sizeNames)
	}
	return false
}

// The constants of the checkout that are an id's count of bytes: named for an id, and 16 or len(Id{}).
func (self *repository) idSizeNames(t testing.TB) map[string]bool {
	t.Helper()
	names := map[string]bool{}
	for _, file := range self.sourceFiles(t) {
		ast.Inspect(file.syntax, func(node ast.Node) bool {
			spec, ok := node.(*ast.ValueSpec)
			if !ok {
				return true
			}
			for i, name := range spec.Names {
				if i < len(spec.Values) && strings.Contains(name.Name, "Id") && idRuleSize(spec.Values[i], nil) {
					names[name.Name] = true
				}
			}
			return true
		})
	}
	return names
}

// What function does by hand with an id's text, "" for nothing.
func idReaderDoes(function *ast.FuncDecl, sizeNames map[string]bool) (does string, at token.Pos) {
	// the texts it takes as hex, and the names that it gives the bytes
	hexTexts, hexBytes := map[string]bool{}, map[string]bool{}
	decoded := func(expression ast.Expr) (ast.Expr, bool) {
		name, args := idRuleCall(expression)
		if name != "hex.DecodeString" || len(args) != 1 {
			return nil, false
		}
		// a text that went through the reader has the one form
		if through, _ := idRuleCall(args[0]); through == "ToolIdDigits" {
			return nil, false
		}
		return args[0], true
	}
	ids := map[string]bool{}
	declare := func(names []*ast.Ident, kind ast.Expr) {
		for _, name := range names {
			if kind != nil && idRuleType(kind) {
				ids[name.Name] = true
			}
		}
	}
	if function.Type.Results != nil {
		for _, field := range function.Type.Results.List {
			declare(field.Names, field.Type)
		}
	}
	ast.Inspect(function.Body, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.ValueSpec:
			declare(node.Names, node.Type)
		case *ast.AssignStmt:
			if len(node.Rhs) == 1 && 0 < len(node.Lhs) {
				if text, ok := decoded(node.Rhs[0]); ok {
					hexBytes[idRuleText(node.Lhs[0])] = true
					hexTexts[idRuleText(text)] = true
				}
				if literal, ok := node.Rhs[0].(*ast.CompositeLit); ok && literal.Type != nil && idRuleType(literal.Type) {
					ids[idRuleText(node.Lhs[0])] = true
				}
			}
		case *ast.CallExpr:
			switch name, args := idRuleCall(node); {
			case name == "hex.DecodeString" && len(args) == 1:
				if text, ok := decoded(node); ok {
					hexTexts[idRuleText(text)] = true
				}
			case name == "ParseId" && len(args) == 1:
				hexTexts[idRuleText(args[0])] = true
			case name == "strings.Trim" && len(args) == 2:
				if literal, ok := args[1].(*ast.BasicLit); ok && strings.HasPrefix(literal.Value, `"0123456789abcdef`) {
					hexTexts[idRuleText(args[0])] = true
				}
			}
		}
		return true
	})
	delete(hexBytes, "")
	delete(hexTexts, "")
	find := func(what string, node ast.Node) {
		if does == "" {
			does, at = what, node.Pos()
		}
	}
	ast.Inspect(function.Body, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.CallExpr:
			name, args := idRuleCall(node)
			switch {
			case (name == "Id" || name == "IdFromBytes" || name == "RequireIdFromBytes") && len(args) == 1 && hexBytes[idRuleText(args[0])]:
				find("makes an id of hex", node)
			case name == "hex.Decode" && len(args) == 2 && ids[idRuleText(args[0])]:
				find("makes an id of hex", node)
			case strings.Contains(strings.ToLower(name), "hex") && !strings.HasPrefix(name, "hex.") &&
				slices.ContainsFunc(args, func(arg ast.Expr) bool { return idRuleSize(arg, sizeNames) }):
				find("asks a reader of hex for an id's 16 bytes", node)
			}
		case *ast.BinaryExpr:
			if !slices.Contains([]token.Token{token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ}, node.Op) {
				return true
			}
			for _, sides := range [][2]ast.Expr{{node.X, node.Y}, {node.Y, node.X}} {
				name, args := idRuleCall(sides[0])
				if name != "len" || len(args) != 1 {
					continue
				}
				literal, _ := sides[1].(*ast.BasicLit)
				switch of := idRuleText(args[0]); {
				case hexBytes[of] && idRuleSize(sides[1], sizeNames):
					find("holds hex to an id's 16 bytes", node)
				case idRuleTextSize(sides[1], sizeNames), hexTexts[of] && literal != nil && (literal.Value == "32" || literal.Value == "36"):
					find("holds a text to an id's length", node)
				}
			}
		case *ast.BasicLit:
			if node.Kind != token.STRING {
				return true
			}
			if text, err := strconv.Unquote(node.Value); err == nil && (strings.Contains(text, "0-9a-f]{32}") || strings.Contains(text, "0-9a-f]{8}-")) {
				find("matches an id's text", node)
			}
		}
		return true
	})
	return does, at
}

// Each function that takes an id's text apart itself, listed or not.
func (self *repository) idReaders(t testing.TB) []idReader {
	t.Helper()
	sizeNames := self.idSizeNames(t)
	readers := []idReader{}
	for _, file := range self.sourceFiles(t) {
		if file.isTest || !idRulePackage(file.packageName) {
			continue
		}
		for _, declaration := range file.syntax.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok || function.Body == nil {
				continue
			}
			if does, at := idReaderDoes(function, sizeNames); does != "" {
				readers = append(readers, idReader{
					key:  idReaderExceptionKey(file.packageName, filepath.Base(file.path), function.Name.Name),
					site: findingf("%s:%d", self.displayPath(file.path), file.fileSet.Position(at).Line),
					does: does,
				})
			}
		}
	}
	return readers
}

// A function that takes an id's text apart and that no exception lists.
func (self *repository) idReaderFindings(t testing.TB) []string {
	t.Helper()
	findings := []string{}
	for _, reader := range self.idReaders(t) {
		if _, listed := self.settings.idReaderExceptions[reader.key]; listed {
			continue
		}
		_, name, _ := strings.Cut(reader.key, " ")
		findings = append(findings, findingf("%s: %s %s itself: read an id that somebody gives with sidecar.ParseId, and one that we wrote with sidecar.ParseIdDigits", reader.site, name, reader.does))
	}
	return findings
}

// Each listed exception still matches a function in this checkout and says why, so the list only shrinks.
func TestIdReaderExceptionsAllStillMatch(t *testing.T) {
	repository := openThisCheckout(t)
	matched := map[string]bool{}
	for _, reader := range repository.idReaders(t) {
		matched[reader.key] = true
	}
	for key, exception := range repository.settings.idReaderExceptions {
		if !matched[key] {
			t.Errorf("the id rule's exception %q matches nothing: remove it", key)
		}
		if exception.why == "" {
			t.Errorf("the id rule's exception %q has no reason", key)
		}
	}
}
