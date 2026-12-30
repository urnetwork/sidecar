// testtrim makes a test build of a large package small: it writes an overlay for the go command that leaves out each test
// file that the wanted ones don't need. The root package has 4,700 test files, whose build takes gigabytes and half an hour.
//
//	testtrim <package folder> <overlay.json> <test file or pattern of Test names>...
//	go test -c -vet=off -overlay <overlay.json> -o <program> <package folder>
//
// Kept are the wanted files, and from there each file that declares a name which a kept one uses, or a method that one
// calls or that an interface of the package may ask of a kept type. So is a file whose init sets up the package itself and
// names nothing of the tests', or gives a value to a variable of a kept file: no name tells of it, and a test would hang or
// fail without it. Build tags count for nothing: a file is needed or not whatever it says it is built for. A file too few is
// told by the build, which then lacks a name. What was left out is counted, and named with its tests in
// <overlay.json>.left-out: a test that isn't in the program didn't run, and has not passed.
//
// Without -vet=off the go command reads the whole package a second time. No file of the package is changed.
//
// exit: 0 the overlay is written; 1 it isn't, as where a wanted name fits no test; 64 usage
//
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout io.Writer, stderr io.Writer) int {
	if len(args) < 3 {
		fmt.Fprintln(stderr, "testtrim <package folder> <overlay.json> <test file or pattern of Test names>...")
		return 64
	}
	said, err := trim(args[0], args[1], args[2:])
	if err != nil {
		fmt.Fprintf(stderr, "testtrim: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, said)
	return 0
}

// A test file of the package.
type testFile struct {
	path      string
	byteCount int64
	// Its tests, the names that it uses and doesn't declare, and those that it calls or reads of something.
	tests, uses, selects map[string]bool
	hasTestMain          bool
	// What the init functions name, by a selector or without, and what they give a value to. Nil where there is none.
	inits, initSets map[string]bool
	// It is of the package's second one, <name>_test, which has what the first one's test files export by a selector.
	isOutside bool
}

func (self *testFile) name() string { return filepath.Base(self.path) }

type testMethod struct {
	name string
	file *testFile
}

// A name of one of the two packages that a folder's tests are of.
type testName struct {
	name      string
	isOutside bool
}

type testPackage struct {
	files []*testFile
	// The files that declare a name, and the methods by their type's, which may be one of the package itself.
	declaring map[testName][]*testFile
	methods   map[testName][]*testMethod
	// The names of the methods that the package's interfaces have, its tests' among them.
	isAsked map[string]bool

	kept  map[*testFile]bool
	queue []*testFile
}

// Writes the overlay and the list of what it leaves out, and answers with their counts.
func trim(folder string, overlay string, wanted []string) (said string, err error) {
	folder, err = filepath.Abs(folder)
	if err != nil {
		return "", err
	}
	// the go command knows the package by the one or the other
	linked, err := filepath.EvalSymlinks(folder)
	if err != nil {
		return "", err
	}
	tests, err := readTestPackage(folder)
	if err != nil {
		return "", err
	}
	if err := tests.want(wanted); err != nil {
		return "", err
	}
	tests.follow()
	replace, left := map[string]string{}, &strings.Builder{}
	leftCount, testCount, byteCount, keptByteCount := 0, 0, int64(0), int64(0)
	for _, file := range tests.files {
		if byteCount += file.byteCount; tests.kept[file] {
			keptByteCount += file.byteCount
			continue
		}
		replace[file.path], replace[filepath.Join(linked, file.name())] = "", ""
		leftCount += 1
		testCount += len(file.tests)
		fmt.Fprintf(left, "%s: %s\n", file.name(), strings.Join(slices.Sorted(maps.Keys(file.tests)), " "))
	}
	encoded, err := json.MarshalIndent(map[string]any{"Replace": replace}, "", " ")
	if err != nil {
		return "", err
	}
	said = fmt.Sprintf("left out: %d test files with %d tests, by name in %s", leftCount, testCount, overlay+".left-out")
	err = errors.Join(os.WriteFile(overlay, encoded, 0o644), os.WriteFile(overlay+".left-out", []byte("# "+said+"\n"+left.String()), 0o644))
	return fmt.Sprintf("%s\nkept: %d of %d, %d of %d KB", said, len(tests.kept), len(tests.files), keptByteCount/1024, byteCount/1024), err
}

func readTestPackage(folder string) (*testPackage, error) {
	paths, err := filepath.Glob(filepath.Join(folder, "*.go"))
	if err != nil {
		return nil, err
	}
	tests := &testPackage{declaring: map[testName][]*testFile{}, methods: map[testName][]*testMethod{}, isAsked: map[string]bool{}, kept: map[*testFile]bool{}}
	for _, path := range paths {
		if err := tests.read(path); err != nil {
			return nil, err
		}
	}
	return tests, nil
}

func (self *testPackage) read(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	parsed, err := parser.ParseFile(token.NewFileSet(), path, data, 0)
	if err != nil {
		return err
	}
	ast.Inspect(parsed, func(node ast.Node) bool {
		if of, ok := node.(*ast.InterfaceType); ok {
			for _, method := range of.Methods.List {
				for _, name := range method.Names {
					self.isAsked[name.Name] = true
				}
			}
		}
		return true
	})
	if !strings.HasSuffix(path, "_test.go") {
		return nil
	}
	file := &testFile{path: path, isOutside: strings.HasSuffix(parsed.Name.Name, "_test"), byteCount: int64(len(data)), tests: map[string]bool{}, uses: map[string]bool{}, selects: map[string]bool{}}
	self.files = append(self.files, file)
	for _, declared := range parsed.Decls {
		switch declared := declared.(type) {
		case *ast.FuncDecl:
			name := declared.Name.Name
			switch {
			case declared.Recv != nil:
				if owner := receiverName(declared.Recv.List[0].Type); owner != "" {
					of := testName{name: owner, isOutside: file.isOutside}
					self.methods[of] = append(self.methods[of], &testMethod{name: name, file: file})
				}
				continue
			case name == "init":
				file.readInit(declared)
				continue
			case name == "TestMain":
				file.hasTestMain = true
			case strings.HasPrefix(name, "Test"):
				file.tests[name] = true
			}
			self.declare(name, file)
		case *ast.GenDecl:
			for _, spec := range declared.Specs {
				switch spec := spec.(type) {
				case *ast.TypeSpec:
					self.declare(spec.Name.Name, file)
				case *ast.ValueSpec:
					for _, name := range spec.Names {
						self.declare(name.Name, file)
					}
				}
			}
		}
	}
	ast.Inspect(parsed, func(node ast.Node) bool {
		if selector, ok := node.(*ast.SelectorExpr); ok {
			file.selects[selector.Sel.Name] = true
		}
		return true
	})
	for _, name := range parsed.Unresolved {
		file.uses[name.Name] = true
	}
	return nil
}

func (self *testFile) readInit(declared *ast.FuncDecl) {
	if self.inits == nil {
		self.inits, self.initSets = map[string]bool{}, map[string]bool{}
	}
	ast.Inspect(declared.Body, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.Ident:
			self.inits[node.Name] = true
		case *ast.AssignStmt:
			for _, set := range node.Lhs {
				switch set := set.(type) {
				case *ast.Ident:
					self.initSets[set.Name] = true
				case *ast.SelectorExpr:
					self.initSets[set.Sel.Name] = true
				}
			}
		}
		return true
	})
}

func (self *testPackage) declare(name string, file *testFile) {
	of := testName{name: name, isOutside: file.isOutside}
	self.declaring[of] = append(self.declaring[of], file)
}

func receiverName(receiver ast.Expr) string {
	for {
		switch of := receiver.(type) {
		case *ast.StarExpr:
			receiver = of.X
		case *ast.IndexExpr:
			receiver = of.X
		case *ast.IndexListExpr:
			receiver = of.X
		case *ast.Ident:
			return of.Name
		default:
			return ""
		}
	}
}

func (self *testPackage) keep(file *testFile) {
	if !self.kept[file] {
		self.kept[file] = true
		self.queue = append(self.queue, file)
	}
}

// Keeps the files that were asked for, by their name or by a test in them. One that fits nothing is an error, or a test
// would be left out unseen.
func (self *testPackage) want(wanted []string) error {
	for _, want := range wanted {
		isFile, found := strings.HasSuffix(want, ".go"), false
		pattern, err := regexp.Compile(want)
		if err != nil {
			return err
		}
		for _, file := range self.files {
			fits := isFile && file.name() == filepath.Base(want)
			for test := range file.tests {
				fits = fits || !isFile && pattern.MatchString(test)
			}
			if fits {
				self.keep(file)
				found = true
			}
		}
		if !found {
			return fmt.Errorf("no test file or test fits %q", want)
		}
	}
	for _, file := range self.files {
		if file.hasTestMain {
			self.keep(file)
		}
	}
	return nil
}

// Keeps what the kept files need, until nothing more is.
func (self *testPackage) follow() {
	for self.followNames() || self.followMethods() || self.followInits() {
	}
}

func (self *testPackage) followInits() bool {
	hasMore := false
	for _, file := range self.files {
		if file.inits == nil || self.kept[file] {
			continue
		}
		isForTests, isAsked := false, false
		for name := range file.inits {
			for _, isOutside := range []bool{false, true} {
				declaring := self.declaring[testName{name: name, isOutside: isOutside}]
				isForTests = isForTests || len(declaring) != 0
				isAsked = isAsked || file.initSets[name] && slices.ContainsFunc(declaring, func(other *testFile) bool { return self.kept[other] })
			}
		}
		if !isForTests || isAsked {
			self.keep(file)
			hasMore = true
		}
	}
	return hasMore
}

func (self *testPackage) followNames() bool {
	hasMore := 0 < len(self.queue)
	for 0 < len(self.queue) {
		file := self.queue[0]
		self.queue = self.queue[1:]
		names := []testName{}
		for name := range file.uses {
			names = append(names, testName{name: name, isOutside: file.isOutside})
		}
		for name := range file.selects {
			if file.isOutside {
				names = append(names, testName{name: name})
			}
		}
		for _, name := range names {
			for _, other := range self.declaring[name] {
				self.keep(other)
			}
		}
	}
	return hasMore
}

// A method may stand in another file than its type, and its type in no test file. One of a kept type is needed too where an
// interface asks for its name, though nothing calls it.
func (self *testPackage) followMethods() bool {
	hasMore := false
	for owner, methods := range self.methods {
		declaring := self.declaring[owner]
		isKept := slices.ContainsFunc(declaring, func(file *testFile) bool { return self.kept[file] })
		if len(declaring) != 0 && !isKept {
			continue
		}
		for _, method := range methods {
			if !self.kept[method.file] && (isKept && self.isAsked[method.name] || self.isCalled(method.name)) {
				self.keep(method.file)
				hasMore = true
			}
		}
	}
	return hasMore
}

// Whether a kept file calls a method of this name.
func (self *testPackage) isCalled(name string) bool {
	for file := range self.kept {
		if file.selects[name] {
			return true
		}
	}
	return false
}
