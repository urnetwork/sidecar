package main

import (
	"go/format"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The table of rules is what a changed set of circuits is held to, so it may not fall behind SPEC.md or the
// tests.
func TestEveryRuleHasItsTests(t *testing.T) {
	problems, err := checkRules("..")
	if err != nil {
		t.Fatal(err)
	}
	for _, problem := range problems {
		t.Error(problem)
	}
}

const testCircuitSource = `package smtpproof

func define(api frontend.API, wires []frontend.Variable) {
	api.AssertIsBoolean(wires[0])
	sum := api.Add(wires[0], wires[1])
	api.AssertIsEqual(sum, 1)
}
`

const testGateSource = `package smtpproof

func (self *gate) check(octets []byte) error {
	if len(octets) < 4 || octets[0] != 1 {
		return errors.New("refused")
	}
	if err := next(octets); err != nil {
		return err
	}
	self.seen = true
	return nil
}
`

// Each kind of mutation is found once in a small source, and the copy keeps its lines.
func TestInstrumentFindsEachKind(t *testing.T) {
	module, out := t.TempDir(), t.TempDir()
	sources := map[string]string{"circuit_part.go": testCircuitSource, "edge.go": testGateSource}
	for _, group := range mutatedGroups {
		for _, name := range group.files {
			source := "package smtpproof\n"
			if content := sources[name]; content != "" {
				source = content
			}
			if err := os.WriteFile(filepath.Join(module, name), []byte(source), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	mutants, copies, err := instrument(module, out)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, mutant := range mutants {
		if sources[mutant.File] == "" || mutant.Function == "" || mutant.Line == 0 || mutant.Text == "" {
			t.Errorf("%+v", mutant)
		}
		kinds[mutant.Kind] += 1
	}
	for kind, count := range map[string]int{kindAssert: 2, kindWire: 1, kindRefusal: 1, kindPassedOn: 1, kindAlternative: 2, kindBound: 1, kindState: 1} {
		if kinds[kind] != count {
			t.Errorf("%s: %d mutations, want %d", kind, kinds[kind], count)
		}
	}
	for name, source := range sources {
		content, err := os.ReadFile(copies[filepath.Join(module, name)])
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(content), "\n") != strings.Count(source, "\n") {
			t.Errorf("the copy's lines moved:\n%s", content)
		}
	}
}

const testF2Source = `package f2

func And(builder Builder, a Wire, b Wire) Wire {
	c := builder.Input(a.Bit & b.Bit)
	builder.AssertProduct(a, b, c)
	return Xor(c, builder.Constant(1))
}
`

const testVoleSource = `package vole

func challenge(chall1 []byte, constraints int) []byte {
	return newTranscript(labelChall2).field(chall1[:]).uint32Field(uint32(constraints)).sum()
}

func verify(proof []byte, statement []byte) error {
	sum := hash("urnetwork vole 1 chall1", statement, proof, 1)
	accumulate(sum)
	if len(proof) < 32 {
		return ErrMalformed
	}
	return nil
}
`

const testPartSource = `package smtpproof

import "github.com/urnetwork/sidecar/zk/f2"

func definePart(builder f2.Builder, statement []byte) {
	f2.AssertBit(builder, builder.Input(1), uint64(statement[0]&1))
}
`

// The new proof's packages, found by their folders and by the import, each with its kinds and its own switch.
func TestInstrumentFindsTheF2Kinds(t *testing.T) {
	root, out := t.TempDir(), t.TempDir()
	module := filepath.Join(root, "smtpproof")
	sources := map[string]string{
		filepath.Join(root, "zk", "f2", "wire.go"):      testF2Source,
		filepath.Join(root, "zk", "f2", "wire_test.go"): "package f2\n",
		filepath.Join(root, "zk", "vole", "verify.go"):  testVoleSource,
		filepath.Join(module, "part_circuit.go"):        testPartSource,
		filepath.Join(module, "part_circuit_test.go"):   "package smtpproof\n",
		filepath.Join(module, "not_a_circuit.go"):       "package smtpproof\n",
	}
	for _, group := range mutatedGroups {
		for _, name := range group.files {
			sources[filepath.Join(module, name)] = "package smtpproof\n"
		}
	}
	for path, source := range sources {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mutants, copies, err := instrument(module, out)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	files := map[string]string{}
	for _, mutant := range mutants {
		kinds[mutant.Group+" "+mutant.Kind] += 1
		files[mutant.File] = mutant.Group
	}
	want := map[string]int{
		"F2 gadgets wire": 1, "F2 gadgets assertion": 1, "F2 gadgets term": 2, "F2 gadgets constant": 1,
		"part circuits assertion":       1,
		"proof system transcript field": 4, "proof system call": 1, "proof system refusal": 1, "proof system bound": 1,
	}
	if !maps.Equal(kinds, want) {
		t.Errorf("mutations by group and kind %v, want %v", kinds, want)
	}
	if !maps.Equal(files, map[string]string{"zk/f2/wire.go": "F2 gadgets", "zk/vole/verify.go": "proof system", "part_circuit.go": "part circuits"}) {
		t.Errorf("files %v", files)
	}
	for dir, name := range map[string]string{filepath.Join(root, "zk", "f2"): "f2", filepath.Join(root, "zk", "vole"): "vole", module: "smtpproof"} {
		copied := copies[filepath.Join(dir, switchFileName)]
		if copied == "" {
			t.Errorf("%s: no switch", name)
			continue
		}
		content, err := os.ReadFile(copied)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := format.Source(content); err != nil || !strings.HasPrefix(string(content), "package "+name+"\n") {
			t.Errorf("%s's switch: %v\n%s", name, err, content)
		}
	}
	for path, source := range sources {
		copied, found := copies[path]
		if strings.HasSuffix(path, "_test.go") || filepath.Base(path) == "not_a_circuit.go" {
			if found {
				t.Errorf("%s was copied", path)
			}
			continue
		}
		if !found {
			continue
		}
		content, err := os.ReadFile(copied)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(content), "\n") != strings.Count(source, "\n") {
			t.Errorf("the copy's lines moved:\n%s", content)
		}
		if _, err := format.Source(content); err != nil {
			t.Errorf("%s: %v\n%s", path, err, content)
		}
	}
}
