// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A package whose tests need each other's files by a function, a type, a method of a test's type, called or for an
// interface, one of the package's, and by what is set up before any test: the package, and a variable of theirs.
func newTestPackage(t *testing.T) string {
	t.Helper()
	folder := t.TempDir()
	for name, text := range map[string]string{
		"go.mod":         "module shed\n\ngo 1.24\n",
		"shed.go":        "package shed\n\ntype Shed struct{ lamps int }\n\ntype Tallier interface{ Tally() int }\n\nvar isLit bool\n\nfunc Light() { isLit = true }\n",
		"light_test.go":  "package shed\n\nfunc init() { Light() }\n",
		"given_test.go":  "package shed_test\n\nimport \"shed\"\n\nfunc init() { shed.OilForTest = func() int { return 3 } }\n",
		"note_test.go":   "package shed\n\nfunc init() { note(twine) }\n\nfunc note(string) {}\n\nconst twine = \"red\"\n",
		"lamp_test.go":   "package shed\n\nimport \"testing\"\n\nfunc TestLamp(t *testing.T) {\n\tif newWorld().shed.count() != 2 || !isLit || OilForTest() != 3 {\n\t\tt.Error(\"no lamps\")\n\t}\n}\n",
		"world_test.go":  "package shed\n\ntype world struct{ shed *Shed }\n\nvar _ Tallier = (*world)(nil)\n\nfunc newWorld() *world {\n\tself := &world{}\n\tself.fill()\n\treturn self\n}\n",
		"fill_test.go":   "package shed\n\nfunc (self *world) fill() { self.shed = &Shed{lamps: 2} }\n",
		"tally_test.go":  "package shed\n\nfunc (self *world) Tally() int { return 2 }\n",
		"count_test.go":  "package shed\n\nfunc (self *Shed) count() int { return self.lamps }\n",
		"export_test.go": "package shed\n\nvar LampsForTest = 2\n\nvar OilForTest func() int\n",
		"out_test.go":    "package shed_test\n\nimport (\n\t\"testing\"\n\n\t\"shed\"\n)\n\nfunc TestOut(t *testing.T) {\n\tif shed.LampsForTest != 2 {\n\t\tt.Error(\"no lamps\")\n\t}\n}\n",
		"rope_test.go":   "package shed\n\nimport \"testing\"\n\nfunc TestRope(t *testing.T) { t.Error(\"not wanted\") }\n\nfunc TestTwine(t *testing.T) {}\n",
		"ladder_test.go": "package shed\n\nfunc (self *ladder) count() int { return 3 }\n\ntype ladder struct{}\n",
	} {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return folder
}

// The overlay leaves out what the wanted test doesn't need and nothing that it does, so that the go command builds and runs
// it, and what was left out is told by count and by name.
func TestTrimKeepsWhatATestNeeds(t *testing.T) {
	for _, wanted := range [][]string{{"lamp_test.go", "out_test.go"}, {"^Test(Lamp|Out)$"}} {
		folder := newTestPackage(t)
		overlay := filepath.Join(t.TempDir(), "overlay.json")
		stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
		if status := run(append([]string{folder, overlay}, wanted...), stdout, stderr); status != 0 || !strings.HasPrefix(stdout.String(), "left out: 3 test files with 2 tests, ") {
			t.Fatalf("%d %s%s", status, stdout, stderr)
		}
		data, err := os.ReadFile(overlay)
		if err != nil {
			t.Fatal(err)
		}
		written := struct{ Replace map[string]string }{}
		if err := json.Unmarshal(data, &written); err != nil {
			t.Fatal(err)
		}
		names := []string{}
		for path, with := range written.Replace {
			if with != "" {
				t.Errorf("%s is replaced by %s", path, with)
			}
			if name := filepath.Base(path); !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
		if slices.Sort(names); !slices.Equal(names, []string{"ladder_test.go", "note_test.go", "rope_test.go"}) {
			t.Errorf("%s: left out %v", wanted, names)
		}
		left, err := os.ReadFile(overlay + ".left-out")
		if err != nil || !strings.HasSuffix(string(left), "\nladder_test.go: \nnote_test.go: \nrope_test.go: TestRope TestTwine\n") {
			t.Errorf("the list: %s, %v", left, err)
		}
		command := exec.CommandContext(t.Context(), "go", "test", "-vet=off", "-overlay", overlay, "-v", ".")
		command.Dir, command.Env = folder, append(os.Environ(), "GOFLAGS=-mod=mod", "GOWORK=off")
		if said, err := command.CombinedOutput(); err != nil || !strings.Contains(string(said), "--- PASS: TestLamp") || !strings.Contains(string(said), "--- PASS: TestOut") || strings.Contains(string(said), "TestTwine") {
			t.Errorf("%s: %v\n%s", wanted, err, said)
		}
	}
}

// A name that fits no test is said, and writes nothing.
func TestTrimSaysWhatFitsNoTest(t *testing.T) {
	folder, overlay := newTestPackage(t), filepath.Join(t.TempDir(), "overlay.json")
	for _, wanted := range []string{"lamps_test.go", "^TestLamps$"} {
		stderr := &bytes.Buffer{}
		if status := run([]string{folder, overlay, "TestLamp", wanted}, &bytes.Buffer{}, stderr); status != 1 || !strings.Contains(stderr.String(), "no test file or test fits") {
			t.Errorf("%s: %d %s", wanted, status, stderr)
		}
		if _, err := os.Stat(overlay); !os.IsNotExist(err) {
			t.Errorf("%s: an overlay is written: %v", wanted, err)
		}
	}
	if status := run([]string{folder}, &bytes.Buffer{}, &bytes.Buffer{}); status != 64 {
		t.Errorf("usage: %d", status)
	}
}
