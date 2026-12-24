// Finds what can be taken out of smtpproof's sources and writes them again with a switch at each: every
// mutation of one run is compiled into one test binary, and SMTPPROOF_MUTANT turns one on. The edits only
// insert text, so a line of the copy is the same line of the source.

package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// What a mutation takes away.
const (
	// A constraint's assertion.
	kindAssert = "assertion"
	// A wire the circuit computes, which is 0 instead.
	kindWire = "wire"
	// A public wire or a template position the edge assigns, left at its zero.
	kindPublic = "public value"
	// A refusal: its condition never holds.
	kindRefusal = "refusal"
	// A refusal that passes another check's error on: the error is dropped.
	kindPassedOn = "error passed on"
	// One alternative of a refusal's condition.
	kindAlternative = "alternative"
	// A refusal's bound, one further out.
	kindBound = "bound"
	// An update of the gate's state.
	kindState = "state"
)

// The sources by what they are, in the report's order. A file a changed set of circuits adds belongs here.
var mutatedGroups = []struct {
	name  string
	files []string
}{
	{name: "circuit", files: []string{"circuit_part.go", "circuit_message.go", "circuit_replies.go", "circuit_scan.go", "circuit_keys.go", "circuit_commit.go", "circuit_bits.go", "circuit_sha256.go", "circuit_cipher.go"}},
	{name: "edge", files: []string{"edge.go", "verifier.go", "backend.go", "commit.go", "settings.go"}},
	{name: "TLS parsing", files: []string{"tls_wire.go", "tls_keys.go"}},
	{name: "relation", files: []string{"relation.go"}},
	{name: "key set", files: []string{"setup.go", "setup_keys.go", "setup_cache.go", "setup_fetch.go"}},
	{name: "sender", files: []string{"prover.go", "tls_client.go"}},
}

// One mutation.
type mutant struct {
	Id       int    `json:"id"`
	Group    string `json:"group"`
	Kind     string `json:"kind"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Function string `json:"function"`
	// What is taken away, on one line.
	Text string `json:"text"`
}

// Text inserted around the octets start to end of a file.
type edit struct {
	start  int
	end    int
	before string
	after  string
	order  int
}

// A source file being read for mutations.
type instrumenter struct {
	group    string
	name     string
	source   []byte
	files    *token.FileSet
	function string
	edits    []*edit
	mutants  *[]*mutant
}

func (self *instrumenter) offset(position token.Pos) int {
	return self.files.Position(position).Offset
}

func (self *instrumenter) text(node ast.Node) string {
	return string(self.source[self.offset(node.Pos()):self.offset(node.End())])
}

// Records a mutation and the text its switch puts around node.
func (self *instrumenter) add(kind string, node ast.Node, before string, after string) {
	id := len(*self.mutants) + 1
	text := strings.Join(strings.Fields(self.text(node)), " ")
	if 160 < len(text) {
		text = text[:157] + "..."
	}
	*self.mutants = append(*self.mutants, &mutant{
		Id: id, Group: self.group, Kind: kind, File: self.name, Line: self.files.Position(node.Pos()).Line,
		Function: self.function, Text: text,
	})
	number := fmt.Sprint(id)
	self.edits = append(self.edits, &edit{
		start: self.offset(node.Pos()), end: self.offset(node.End()), order: id,
		before: strings.ReplaceAll(before, "#", number), after: strings.ReplaceAll(after, "#", number),
	})
}

// The name a call calls, without what it is called on.
func calledName(call *ast.CallExpr) string {
	switch function := call.Fun.(type) {
	case *ast.Ident:
		return function.Name
	case *ast.SelectorExpr:
		return function.Sel.Name
	}
	return ""
}

// Whether a statement list ends by refusing: by returning an error, or false from a form's check.
func refuses(statements []ast.Stmt) bool {
	if len(statements) == 0 {
		return false
	}
	result, ok := statements[len(statements)-1].(*ast.ReturnStmt)
	if !ok || len(result.Results) == 0 {
		return false
	}
	switch last := result.Results[len(result.Results)-1].(type) {
	case *ast.Ident:
		return last.Name == "err" || last.Name == "false" || strings.HasPrefix(last.Name, "err")
	case *ast.CallExpr:
		return true
	case *ast.SelectorExpr:
		return strings.HasPrefix(last.Sel.Name, "Err")
	case *ast.UnaryExpr:
		return last.Op == token.AND
	}
	return false
}

// A refusal's condition: the whole of it, each alternative of an or, and each bound it compares with.
func (self *instrumenter) condition(condition ast.Expr) {
	if comparison, ok := condition.(*ast.BinaryExpr); ok && comparison.Op == token.NEQ && self.text(comparison.X) == "err" && self.text(comparison.Y) == "nil" {
		self.add(kindPassedOn, condition, "(mutantOff(#) && (", "))")
		return
	}
	self.add(kindRefusal, condition, "(mutantOff(#) && (", "))")
	var walk func(node ast.Expr)
	walk = func(node ast.Expr) {
		switch node := node.(type) {
		case *ast.ParenExpr:
			walk(node.X)
		case *ast.UnaryExpr:
			// under a not an alternative taken away refuses more, which is no hole
		case *ast.BinaryExpr:
			switch node.Op {
			case token.LOR:
				for _, side := range []ast.Expr{node.X, node.Y} {
					if inner, ok := side.(*ast.BinaryExpr); !ok || inner.Op != token.LOR {
						self.add(kindAlternative, side, "(mutantOff(#) && (", "))")
					}
					walk(side)
				}
			case token.LAND:
				walk(node.X)
				walk(node.Y)
			case token.LSS:
				self.add(kindBound, node, "(", " && (mutantOff(#) || "+self.text(node.X)+"+1 < "+self.text(node.Y)+"))")
			case token.LEQ:
				self.add(kindBound, node, "(", " && (mutantOff(#) || "+self.text(node.X)+" < "+self.text(node.Y)+"))")
			}
		}
	}
	walk(condition)
}

// The assertions a circuit makes by a call that returns nothing.
func isAssertion(name string) bool {
	return strings.HasPrefix(name, "Assert") || strings.HasPrefix(name, "assert") || strings.HasPrefix(name, "check")
}

// Whether an expression may be one wire. The switch itself leaves any other value alone, by its type.
func mayBeWire(expression ast.Expr) bool {
	switch expression := expression.(type) {
	case *ast.CallExpr:
		return !slices.Contains([]string{"make", "append", "len", "min", "max", "new", "copy"}, calledName(expression))
	case *ast.Ident, *ast.IndexExpr:
		return true
	}
	return false
}

func (self *instrumenter) circuitFunction(function *ast.FuncDecl) {
	assigning := strings.HasPrefix(self.function, "assign") || self.function == "partAssignment"
	// an if's or a for's own statement is no statement a switch can go around
	headers := map[ast.Stmt]bool{}
	ast.Inspect(function.Body, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.ForStmt:
			headers[node.Init], headers[node.Post] = true, true
		case *ast.ExprStmt:
			if call, ok := node.X.(*ast.CallExpr); ok && isAssertion(calledName(call)) {
				self.add(kindAssert, node, "if mutantOff(#) { ", " }")
			}
		case *ast.AssignStmt:
			if headers[node] || strings.HasPrefix(self.function, "zero") {
				return true
			}
			if assigning {
				if _, local := node.Lhs[0].(*ast.Ident); !local && len(node.Lhs) == 1 && node.Tok == token.ASSIGN {
					self.add(kindPublic, node, "if mutantOff(#) { ", " }")
				}
				return true
			}
			if len(node.Lhs) == 1 && len(node.Rhs) == 1 && (node.Tok == token.ASSIGN || node.Tok == token.DEFINE) && mayBeWire(node.Rhs[0]) {
				self.add(kindWire, node.Rhs[0], "mutantWire(#, ", ")")
			}
		case *ast.IfStmt:
			headers[node.Init] = true
			if refuses(node.Body.List) {
				self.condition(node.Cond)
			}
		}
		return true
	})
}

func (self *instrumenter) checkFunction(function *ast.FuncDecl, state bool) {
	ast.Inspect(function.Body, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.IfStmt:
			if refuses(node.Body.List) {
				self.condition(node.Cond)
			}
		case *ast.SwitchStmt:
			if node.Tag != nil {
				return true
			}
			for _, statement := range node.Body.List {
				clause := statement.(*ast.CaseClause)
				if len(clause.List) == 1 && refuses(clause.Body) {
					self.condition(clause.List[0])
				}
			}
		case *ast.AssignStmt:
			if !state || len(node.Lhs) != 1 {
				return true
			}
			if target, ok := node.Lhs[0].(*ast.SelectorExpr); ok {
				if owner, ok := target.X.(*ast.Ident); ok && owner.Name == "self" {
					self.add(kindState, node, "if mutantOff(#) { ", " }")
				}
			}
		}
		return true
	})
}

// The source with every edit's text put in, an outer edit's around an inner one's.
func (self *instrumenter) apply() []byte {
	type insertion struct {
		offset int
		opens  bool
		length int
		order  int
		text   string
	}
	insertions := []*insertion{}
	for _, edit := range self.edits {
		insertions = append(insertions,
			&insertion{offset: edit.start, opens: true, length: edit.end - edit.start, order: edit.order, text: edit.before},
			&insertion{offset: edit.end, length: edit.end - edit.start, order: edit.order, text: edit.after})
	}
	slices.SortStableFunc(insertions, func(a *insertion, b *insertion) int {
		switch {
		case a.offset != b.offset:
			return a.offset - b.offset
		case a.opens != b.opens:
			// what ends here closes before what starts here opens
			if a.opens {
				return 1
			}
			return -1
		case a.opens && a.length != b.length:
			return b.length - a.length
		case a.opens:
			return a.order - b.order
		case a.length != b.length:
			return a.length - b.length
		}
		return b.order - a.order
	})
	var out bytes.Buffer
	at := 0
	for _, insertion := range insertions {
		out.Write(self.source[at:insertion.offset])
		out.WriteString(insertion.text)
		at = insertion.offset
	}
	out.Write(self.source[at:])
	return out.Bytes()
}

// Reads every group's files in module and writes their copies into directory. Returns the mutations and
// each source's copy, by path, as go build's -overlay takes them.
func instrument(module string, directory string) ([]*mutant, map[string]string, error) {
	mutants := []*mutant{}
	copies := map[string]string{}
	for _, group := range mutatedGroups {
		for _, name := range group.files {
			path := filepath.Join(module, name)
			source, err := os.ReadFile(path)
			if err != nil {
				return nil, nil, err
			}
			files := token.NewFileSet()
			parsed, err := parser.ParseFile(files, path, source, parser.ParseComments)
			if err != nil {
				return nil, nil, err
			}
			instrumenter := &instrumenter{group: group.name, name: name, source: source, files: files, mutants: &mutants}
			for _, declaration := range parsed.Decls {
				function, ok := declaration.(*ast.FuncDecl)
				if !ok || function.Body == nil || function.Name.Name == "init" {
					continue
				}
				instrumenter.function = function.Name.Name
				if group.name == "circuit" {
					instrumenter.circuitFunction(function)
				} else {
					instrumenter.checkFunction(function, name == "edge.go")
				}
			}
			copied := filepath.Join(directory, name)
			if err := os.WriteFile(copied, instrumenter.apply(), 0o644); err != nil {
				return nil, nil, err
			}
			copies[path] = copied
		}
	}
	runtime := filepath.Join(directory, "mutate_switch.go")
	if err := os.WriteFile(runtime, []byte(switchSource), 0o644); err != nil {
		return nil, nil, err
	}
	copies[filepath.Join(module, "mutate_switch.go")] = runtime
	return mutants, copies, nil
}

// The switch the copies call. It is in the test binary alone, never in the tree. SMTPPROOF_MUTANT names the
// mutation that is on; SMTPPROOF_REACHED names a file that takes the id of every mutation a run comes to.
const switchSource = `package smtpproof

import (
	"fmt"
	"os"
	"strconv"
	"sync"

	"github.com/consensys/gnark/frontend"
)

var mutantSwitch = func() *mutantSwitches {
	self := &mutantSwitches{}
	self.on, _ = strconv.Atoi(os.Getenv("SMTPPROOF_MUTANT"))
	if path := os.Getenv("SMTPPROOF_REACHED"); path != "" {
		file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			panic(err)
		}
		self.reached = file
	}
	return self
}()

type mutantSwitches struct {
	on      int
	reached *os.File
	seen    sync.Map
}

func (self *mutantSwitches) reach(id int) {
	if self.reached == nil {
		return
	}
	if _, seen := self.seen.LoadOrStore(id, true); !seen {
		fmt.Fprintln(self.reached, id)
	}
}

func mutantOff(id int) bool {
	mutantSwitch.reach(id)
	return id != mutantSwitch.on
}

// 0 in place of a wire while the mutation is on. A value that is no wire stays, and does not count as
// reached.
func mutantWire[T any](id int, value T) T {
	var zero T
	wire, ok := any(&zero).(*frontend.Variable)
	if !ok {
		return value
	}
	mutantSwitch.reach(id)
	if id != mutantSwitch.on {
		return value
	}
	*wire = 0
	return zero
}
`
