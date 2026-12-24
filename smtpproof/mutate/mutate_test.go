package main

import (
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
