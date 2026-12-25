// Finds what can be taken out of smtpproof's sources and writes them again with a switch at each: every
// mutation of one run is compiled into one test binary, and SMTPPROOF_MUTANT turns one on. The edits only
// insert text, so a line of the copy is the same line of the source.

package main

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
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
	// One term of an F2 circuit's XOR, left out.
	kindTerm = "term"
	// A public bit of an F2 circuit, the other bit.
	kindConstant = "constant"
	// One field of a transcript's hash, empty.
	kindTranscript = "transcript field"
	// A call of the proof system that returns nothing, not made.
	kindCall = "call"
)

// The package the F2 circuits are written against (plan/PROOF-V2.md section 1).
const f2Path = "github.com/urnetwork/sidecar/zk/f2"

// A transcript's hash is a call whose first argument is a label that begins so (plan/PROOF-V2.md section 4).
const transcriptLabelPrefix = `"urnetwork `

// A group of sources, in the report's order.
type mutatedGroup struct {
	name string
	// The folder, from smtpproof's own; empty is smtpproof's.
	dir string
	// The files. Nil is every source of the folder that this build compiles, or with importing, every one of
	// smtpproof's that imports it and that no other group names.
	files     []string
	importing string
	// The proof system's code, where a call that returns nothing can be left out.
	calls bool
}

// The sources by what they are, in the report's order. A file a changed set of circuits adds belongs here, or
// is found by its folder or its import: the new proof's packages are listed whole, so their files need no entry.
var mutatedGroups = []*mutatedGroup{
	{name: "circuit", files: []string{"circuit_part.go", "circuit_message.go", "circuit_replies.go", "circuit_scan.go", "circuit_keys.go", "circuit_commit.go", "circuit_bits.go", "circuit_sha256.go", "circuit_cipher.go"}},
	{name: "F2 gadgets", dir: "../zk/f2"},
	{name: "part circuits", importing: f2Path},
	{name: "proof system", dir: "../zk/vole", calls: true},
	{name: "edge", files: []string{"edge.go", "verifier.go", "backend.go", "commit.go", "settings.go"}},
	{name: "TLS parsing", files: []string{"tls_wire.go", "tls_keys.go"}},
	{name: "relation", files: []string{"relation.go"}},
	{name: "key set", files: []string{"setup.go", "setup_keys.go", "setup_cache.go", "setup_fetch.go"}},
	{name: "sender", files: []string{"prover.go", "tls_client.go"}},
}

// The group's files in module, each as its folder takes it. A folder that isn't there yet has none, and a
// named file that isn't there is an error.
func (self *mutatedGroup) list(module string) ([]string, error) {
	if self.files != nil {
		return self.files, nil
	}
	dir := filepath.Join(module, self.dir)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	named := map[string]bool{}
	for _, group := range mutatedGroups {
		if group.dir == self.dir {
			for _, name := range group.files {
				named[name] = true
			}
		}
	}
	files := []string{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || named[name] || name == switchFileName {
			continue
		}
		// a file of another platform or of the test hooks' build isn't in the test binary
		if matched, err := build.Default.MatchFile(dir, name); err != nil || !matched {
			continue
		}
		if self.importing != "" {
			parsed, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, name), nil, parser.ImportsOnly)
			if err != nil {
				return nil, err
			}
			if !slices.ContainsFunc(parsed.Imports, func(spec *ast.ImportSpec) bool { return spec.Path.Value == strconv.Quote(self.importing) }) {
				continue
			}
		}
		files = append(files, name)
	}
	return files, nil
}

// How the report names a file of the group.
func (self *mutatedGroup) display(name string) string {
	return path.Join(strings.TrimPrefix(filepath.ToSlash(self.dir), "../"), name)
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
	group string
	// The file as the report names it.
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
		// an error of the package's own, as ErrRefused is inside its package
		return last.Name == "err" || last.Name == "false" || strings.HasPrefix(last.Name, "err") || strings.HasPrefix(last.Name, "Err")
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

// Whether a function is F2 circuit code: it takes the Builder the circuits are written against.
func takesBuilder(function *ast.FuncDecl) bool {
	for _, field := range function.Type.Params.List {
		switch builder := field.Type.(type) {
		case *ast.Ident:
			// in package f2 itself
			if builder.Name == "Builder" {
				return true
			}
		case *ast.SelectorExpr:
			if owner, ok := builder.X.(*ast.Ident); ok && owner.Name == "f2" && builder.Sel.Name == "Builder" {
				return true
			}
		}
	}
	return false
}

// An F2 circuit: each assertion, each term of a XOR, each public bit and each wire it computes. Its structure
// is the statement's alone (plan/PROOF-V2.md section 1), so a public bit changed is another circuit, which
// the prover and the verifier then share: only a test that knows the true circuit's answer notices.
func (self *instrumenter) f2CircuitFunction(function *ast.FuncDecl) {
	headers := map[ast.Stmt]bool{}
	ast.Inspect(function.Body, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.ForStmt:
			headers[node.Init], headers[node.Post] = true, true
		case *ast.ExprStmt:
			if call, ok := node.X.(*ast.CallExpr); ok && isAssertion(calledName(call)) {
				self.add(kindAssert, node, "if mutantOff(#) { ", " }")
			}
		case *ast.CallExpr:
			switch name := calledName(node); {
			case (name == "Xor" || name == "XorAll") && 2 <= len(node.Args) && !node.Ellipsis.IsValid():
				for _, term := range node.Args {
					self.add(kindTerm, term, "mutantWire(#, ", ")")
				}
			case name == "Constant" && len(node.Args) == 1:
				// Builder.Constant takes a uint64, whatever the argument's own type
				self.add(kindConstant, node.Args[0], "mutantBit(#, uint64(", "))")
			}
		case *ast.AssignStmt:
			if headers[node] {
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

// The methods that put one field into a transcript (zk/vole's transcript.go).
var transcriptFieldMethods = []string{"field", "uint32Field"}

// Each field of each transcript hash in a function: an argument after a label of the proof's own, or what a
// transcript's method adds. A literal is left as it is, since its type comes from the call.
func (self *instrumenter) transcripts(function *ast.FuncDecl) {
	ast.Inspect(function.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok || call.Ellipsis.IsValid() {
			return true
		}
		if _, method := call.Fun.(*ast.SelectorExpr); method && len(call.Args) == 1 && slices.Contains(transcriptFieldMethods, calledName(call)) {
			// not where the methods themselves are written, which every field passes through
			if !slices.Contains(transcriptFieldMethods, self.function) {
				self.add(kindTranscript, call.Args[0], "mutantField(#, ", ")")
			}
			return true
		}
		if len(call.Args) < 2 {
			return true
		}
		label, ok := call.Args[0].(*ast.BasicLit)
		if !ok || label.Kind != token.STRING || !strings.HasPrefix(label.Value, transcriptLabelPrefix) {
			return true
		}
		for _, field := range call.Args[1:] {
			if _, literal := field.(*ast.BasicLit); !literal {
				self.add(kindTranscript, field, "mutantField(#, ", ")")
			}
		}
		return true
	})
}

// The calls in a function that return nothing and are statements of their own: an accumulation, a check
// that panics, an update. Those that only start or end a goroutine's work, or give up, stay.
func (self *instrumenter) calls(function *ast.FuncDecl) {
	ast.Inspect(function.Body, func(node ast.Node) bool {
		statement, ok := node.(*ast.ExprStmt)
		if !ok {
			return true
		}
		call, ok := statement.X.(*ast.CallExpr)
		if !ok || slices.Contains([]string{"panic", "close", "Wait", "Done", "Add", "Unlock", "Lock", "RUnlock", "RLock", "Go", "Put", "clear", "copy"}, calledName(call)) {
			return true
		}
		self.add(kindCall, statement, "if mutantOff(#) { ", " }")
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
// each source's copy, by path, as go build's -overlay takes them, with a switch file in each package.
func instrument(module string, directory string) ([]*mutant, map[string]string, error) {
	mutants := []*mutant{}
	copies := map[string]string{}
	// the package name of each folder with a mutated file
	packages := map[string]string{}
	for _, group := range mutatedGroups {
		names, err := group.list(module)
		if err != nil {
			return nil, nil, err
		}
		for _, name := range names {
			path := filepath.Join(module, group.dir, name)
			source, err := os.ReadFile(path)
			if err != nil {
				return nil, nil, err
			}
			files := token.NewFileSet()
			parsed, err := parser.ParseFile(files, path, source, parser.ParseComments)
			if err != nil {
				return nil, nil, err
			}
			packages[group.dir] = parsed.Name.Name
			instrumenter := &instrumenter{group: group.name, name: group.display(name), source: source, files: files, mutants: &mutants}
			for _, declaration := range parsed.Decls {
				function, ok := declaration.(*ast.FuncDecl)
				if !ok || function.Body == nil || function.Name.Name == "init" {
					continue
				}
				instrumenter.function = function.Name.Name
				switch {
				case group.name == "circuit":
					instrumenter.circuitFunction(function)
				case takesBuilder(function):
					instrumenter.f2CircuitFunction(function)
				default:
					instrumenter.checkFunction(function, name == "edge.go")
					instrumenter.transcripts(function)
					if group.calls {
						instrumenter.calls(function)
					}
				}
			}
			copied := filepath.Join(directory, copyFolder(group.dir), name)
			if err := os.MkdirAll(filepath.Dir(copied), 0o755); err != nil {
				return nil, nil, err
			}
			if err := os.WriteFile(copied, instrumenter.apply(), 0o644); err != nil {
				return nil, nil, err
			}
			copies[path] = copied
		}
	}
	_, f2Err := os.Stat(filepath.Join(module, "../zk/f2"))
	for dir, name := range packages {
		runtime := filepath.Join(directory, copyFolder(dir), switchFileName)
		if err := os.WriteFile(runtime, []byte(switchSource(name, f2Err == nil)), 0o644); err != nil {
			return nil, nil, err
		}
		copies[filepath.Join(module, dir, switchFileName)] = runtime
	}
	return mutants, copies, nil
}

// Where a folder's copies go in the measurement's sources: smtpproof's in the top, another's in a folder of
// its own path.
func copyFolder(dir string) string {
	return strings.ReplaceAll(strings.TrimPrefix(filepath.ToSlash(dir), "../"), "/", "_")
}

// The switch file each mutated package gets, beside its sources.
const switchFileName = "mutate_switch.go"

// The switch the copies of a package call. It is in the test binary alone, never in the tree. SMTPPROOF_MUTANT
// names the mutation that is on; SMTPPROOF_REACHED names a file that takes the id of every mutation a run comes
// to. A wire taken away is the zero of its kind: gnark's 0, or the F2 wire that is the constant 0 to the prover
// and the verifier alike.
func switchSource(name string, withF2 bool) string {
	imports := []string{`"fmt"`, `"os"`, `"strconv"`, `"sync"`}
	zeros := []string{}
	switch {
	case name == "f2":
		zeros = append(zeros, "case *Wire:\n\t\t*wire = Wire{}")
	case withF2:
		imports = append(imports, strconv.Quote(f2Path))
		zeros = append(zeros, "case *f2.Wire:\n\t\t*wire = f2.Wire{}")
	}
	if name == "smtpproof" {
		imports = append(imports, `"github.com/consensys/gnark/frontend"`)
		zeros = append(zeros, "case *frontend.Variable:\n\t\t*wire = 0")
	}
	return strings.NewReplacer("PACKAGE", name, "IMPORTS", strings.Join(imports, "\n\t"), "ZEROS", strings.Join(zeros, "\n\t")).Replace(switchTemplate)
}

const switchTemplate = `package PACKAGE

import (
	IMPORTS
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

// The zero wire in place of a wire while the mutation is on. A value that is no wire stays, and does not count
// as reached.
func mutantWire[T any](id int, value T) T {
	var zero T
	switch wire := any(&zero).(type) {
	ZEROS
	default:
		return value
	}
	mutantSwitch.reach(id)
	if id != mutantSwitch.on {
		return value
	}
	return zero
}

// The other bit while the mutation is on.
func mutantBit(id int, bit uint64) uint64 {
	if mutantOff(id) {
		return bit
	}
	return bit ^ 1
}

// The empty value of a transcript's field while the mutation is on.
func mutantField[T any](id int, value T) T {
	if mutantOff(id) {
		return value
	}
	var zero T
	return zero
}
`
