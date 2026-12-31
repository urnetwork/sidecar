package compat

import (
	"bytes"
	"errors"
	"flag"
	"os/exec"
	"strings"
	"testing"
)

var recordMac = flag.Bool("record-mac", false, "record what this Mac's /bin/date answers, and what ours does for the cases that are marked as different")

const macCasesFolder = "../testdata/mac"

// What the Mac's own commands answer, without the usage that follows a failure.
func recordMacAnswer(t *testing.T, script string) *Answer {
	t.Helper()
	command := exec.CommandContext(t.Context(), "/bin/bash", "-c", script)
	command.Env, command.Dir = []string{"PATH=/bin:/usr/bin", "LC_ALL=C", "TZ=UTC"}, t.TempDir()
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	command.Stdout, command.Stderr = stdout, stderr
	if err := command.Run(); err != nil && !errors.As(err, new(*exec.ExitError)) {
		t.Fatal(err)
	}
	said := strings.Builder{}
	for line := range strings.Lines(stderr.String()) {
		if !strings.HasPrefix(line, "usage: ") && !strings.HasPrefix(line, "            [") {
			said.WriteString(line)
		}
	}
	return &Answer{Stdout: Text(stdout.Bytes()), Stderr: said.String(), Status: command.ProcessState.ExitCode()}
}

// The forms of a Mac's date answer what a Mac answers: the same output and status, and the same warnings. The words of a
// failure are our own.
func TestDateDoesAsAMacs(t *testing.T) {
	families, err := ReadFamilies(macCasesFolder)
	if err != nil {
		t.Fatal(err)
	}
	files, err := Tree(t.Context(), casesFolder)
	if err != nil {
		t.Fatal(err)
	}
	difference := func(real *Answer, ours *Answer) string {
		compared := *ours
		if ours.Status != 0 {
			compared.Stderr = real.Stderr
		}
		return Difference(real, &compared)
	}
	for _, family := range families {
		scriptEntries, err := family.Entries()
		if err != nil {
			t.Fatal(err)
		}
		for _, one := range family.Cases {
			ours := Run(t.Context(), files, StartFolder, one.Script)
			if *recordMac {
				scriptEntries[one.Script] = &Entry{Script: one.Script, Real: recordMacAnswer(t, one.Script)}
				if one.Differs != "" {
					scriptEntries[one.Script].Ours = ours
				}
			}
			entry := scriptEntries[one.Script]
			if entry == nil || one.Differs != "" && entry.Ours == nil {
				t.Errorf("%s: %s\nhas no answer yet: on a Mac, go test ./bash/compat -run TestDateDoesAsAMacs -record-mac", family.Path, one.Script)
				continue
			}
			found := difference(entry.Real, ours)
			switch {
			case one.Differs == "" && found != "":
				t.Errorf("%s\n%s", one.Script, found)
			case one.Differs != "" && found == "":
				t.Errorf("%s\nis marked as different, and isn't: %s", one.Script, one.Differs)
			case one.Differs != "":
				if moved := Difference(entry.Ours, ours); moved != "" {
					t.Errorf("%s\nno longer does what was recorded for ours: %s", one.Script, moved)
				}
			}
		}
		if *recordMac {
			if err := family.WriteEntries(scriptEntries); err != nil {
				t.Fatal(err)
			}
		}
	}
}
