//go:build !ios_extension

package sidecar

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

// The marks of an agent's programs in an environment as the system gives it, each by its whole name and with a value.
func TestEnvironmentMark(t *testing.T) {
	read := func(entries ...string) string { return environmentMark([]byte(strings.Join(entries, "\x00") + "\x00")) }
	for _, mark := range agentMarks {
		if read("HOME=/home/synthetic", mark.variable+"=synthetic", "PATH=/usr/bin") != mark.variable || read(mark.variable+"=1") != mark.variable {
			t.Errorf("%s of %s is no mark", mark.variable, mark.harness)
		}
		for _, other := range []string{mark.variable + "=", mark.variable, mark.variable + "_MORE=1", "X" + mark.variable + "=1", "NOTE=" + mark.variable + "=1"} {
			if read(other) != "" {
				t.Errorf("%s is a mark", other)
			}
		}
	}
	// a harness's editor extension sets it in a person's terminal too
	if read("CLAUDECODE=1", "TERM_PROGRAM=vscode") != "" {
		t.Error("CLAUDECODE is a mark")
	}
	if read() != "" || environmentMark(nil) != "" {
		t.Error("an empty environment is marked")
	}
	if environmentMark([]byte("A=1\x00"+AgentMarkEnvironment)) != agentMarkVariable {
		t.Error("a last entry without its NUL is passed over")
	}

	environment := []string{"HOME=/home/synthetic", "NOTE=UR_AGENT=1"}
	all := slices.Clone(environment)
	for _, mark := range agentMarks {
		all = append(all, mark.variable+"=1")
		t.Setenv(mark.variable, "1")
	}
	if left := EnvironmentWithoutAgentMarks(all); !slices.Equal(left, environment) || len(all) != len(environment)+len(agentMarks) {
		t.Errorf("left of the environment: %q", left)
	}
	if err := DropAgentMarks(); err != nil {
		t.Fatal(err)
	}
	if mark := environmentMark([]byte(strings.Join(os.Environ(), "\x00"))); mark != "" {
		t.Errorf("this process still has %s", mark)
	}
}

// Whose program a process's name says it is: a harness's, but for a node or a ur that an agent started itself.
func TestAgentProgramNamed(t *testing.T) {
	for _, each := range []struct {
		name   string
		marked bool
		named  bool
	}{
		{name: "claude", marked: false, named: true},
		{name: "claude", marked: true, named: true},
		{name: "codex-x86_64-un", marked: false, named: true},
		{name: "cursor-agent", marked: false, named: true},
		{name: "node", marked: false, named: true},
		{name: "node", marked: true, named: false},
		{name: agentNodeMainThread, marked: false, named: true},
		{name: agentNodeMainThread, marked: true, named: false},
		{name: "ur", marked: false, named: true},
		{name: "ur", marked: true, named: false},
		{name: "claudette", marked: false, named: false},
		{name: "urd", marked: false, named: false},
		{name: "bash", marked: false, named: false},
		{name: "", marked: false, named: false},
	} {
		if named := agentProgramNamed(each.name, each.marked); named != each.named {
			t.Errorf("%q, marked %t, is a harness's program: %t", each.name, each.marked, named)
		}
	}
}

// Whoever starts the tests, make or test.sh takes every mark out of their environment first. A release's root module
// has neither file.
func TestAgentMarksAreTakenFromTheTests(t *testing.T) {
	variables := []string{}
	for _, mark := range agentMarks {
		variables = append(variables, mark.variable)
	}
	for name, line := range map[string]string{"Makefile": "\nunexport ", "test.sh": "\nunset "} {
		content, err := os.ReadFile(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if line += strings.Join(variables, " ") + "\n"; !strings.Contains(string(content), line) {
			t.Errorf("%s has no line %q", name, strings.TrimSpace(line))
		}
	}
}
