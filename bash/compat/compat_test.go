package compat

import (
	"flag"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/bash"
)

var updateOurs = flag.Bool("update-ours", false, "record what ur bash answers for the cases that are marked as different")

const casesFolder = "../testdata/compat"

func testAnswer(t *testing.T, script string) *Answer {
	t.Helper()
	files, err := Tree(t.Context(), casesFolder)
	if err != nil {
		t.Fatal(err)
	}
	before, err := Snapshot(t.Context(), files, "/evs", "/tmp")
	if err != nil {
		t.Fatal(err)
	}
	answer := Run(t.Context(), files, StartFolder, script)
	if err := Unlock(t.Context(), files, "/tmp"); err != nil {
		t.Fatal(err)
	}
	after, err := Snapshot(t.Context(), files, "/evs", "/tmp")
	if err != nil {
		t.Fatal(err)
	}
	answer.Changes = Changes(before, after)
	return answer
}

func testFamilies(t *testing.T) []*Family {
	t.Helper()
	families, err := ReadFamilies(casesFolder)
	if err != nil {
		t.Fatal(err)
	}
	return families
}

// Every case does here what it did with real bash and the real commands: the same output, words of failure, status and
// changed files. One that has to be different does what was recorded for it, and says why.
func TestCommandsDoAsTheRealOnes(t *testing.T) {
	for _, family := range testFamilies(t) {
		scriptEntries, err := family.Entries()
		if err != nil {
			t.Fatal(err)
		}
		for _, one := range family.Cases {
			entry := scriptEntries[one.Script]
			if entry == nil || entry.Real == nil {
				t.Errorf("%s: %s\nhas no answer yet: go run ./tools/bashcompat", family.Path, one.Script)
				continue
			}
			ours := testAnswer(t, one.Script)
			difference := Difference(entry.Real, ours)
			for tried := 1; one.Differs == "" && difference != "" && tried < TryCount(one.Script); tried += 1 {
				t.Logf("again, since it goes by moments: %s\n%s", one.Script, difference)
				ours = testAnswer(t, one.Script)
				difference = Difference(entry.Real, ours)
			}
			switch {
			case one.Differs == "" && difference != "":
				t.Errorf("%s, %s\n%s\n%s", one.Command, one.Class, one.Script, difference)
			case one.Differs != "" && difference == "":
				t.Errorf("%s, %s\n%s\nis marked as different, and isn't: %s", one.Command, one.Class, one.Script, one.Differs)
			case one.Differs != "" && *updateOurs:
				entry.Ours = ours
			case one.Differs != "" && entry.Ours == nil:
				t.Errorf("%s, %s\n%s\nis different, and ours isn't recorded: go test ./bash/compat -update-ours", one.Command, one.Class, one.Script)
			case one.Differs != "":
				if moved := Difference(entry.Ours, ours); moved != "" {
					t.Errorf("%s, %s\n%s\nno longer does what was recorded for ours: %s", one.Command, one.Class, one.Script, moved)
				}
			}
		}
		if *updateOurs {
			if err := family.WriteEntries(scriptEntries); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// What bash itself does, beside the commands: each has cases as a command has.
var languageParts = []string{"arithmetic", "arrays", "case", "cd", "expansion", "for", "functions", "here-documents", "if", "pipes", "quoting", "read", "redirections", "set", "status", "test", "trap", "while"}

// Every command of ur bash, and every part of the language, has normal, empty, error and corner cases, or says why not.
func TestEveryCommandHasCasesOfEachClass(t *testing.T) {
	commandClasses := map[string]map[string]int{}
	for _, family := range testFamilies(t) {
		for _, one := range family.Cases {
			for name := range strings.SplitSeq(one.Command, " ") {
				if commandClasses[name] == nil {
					commandClasses[name] = map[string]int{}
				}
				commandClasses[name][one.Class]++
			}
		}
		for command, classes := range family.None {
			for name := range strings.SplitSeq(command, " ") {
				if commandClasses[name] == nil {
					commandClasses[name] = map[string]int{}
				}
				for class := range classes {
					commandClasses[name][class]++
				}
			}
		}
	}
	// one whose name holds a space is the shell's own, which no script means
	wanted := slices.DeleteFunc(slices.Concat(bash.CommandNames(), languageParts), func(name string) bool { return strings.Contains(name, " ") })
	for _, name := range wanted {
		for _, class := range Classes {
			if commandClasses[name][class] == 0 {
				t.Errorf("%s has no %s case", name, class)
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(commandClasses)) {
		if !slices.Contains(wanted, name) {
			t.Errorf("%s is no command of ur bash", name)
		}
	}
}
