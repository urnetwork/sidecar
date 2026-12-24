//go:build race

// A data race in a rule's child process, planted, which only the race detector sees (rules_processes.go).

package fault

import (
	"errors"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
)

func init() {
	ruleChildTestBuilders["race in its child's memory"] = func(net *Net) *Schedule {
		if os.Getenv(ruleChildEnvironment) != "" {
			writeInARace()
		}
		return raceSchedule(&toyWriter{}, &toyWriter{})
	}
}

// Two goroutines writing one variable, neither after the other.
func writeInARace() {
	count := 0
	var group sync.WaitGroup
	for range 2 {
		group.Go(func() {
			count += 1
		})
	}
	group.Wait()
}

// The runs of a child that raced all pass, and the report fails with the race detector's own report, under the run that
// raced.
func TestADataRaceInAChildProcessFailsTheReport(t *testing.T) {
	children := checkToyRules(t, "race in its child's memory", t.TempDir(), 2, nil)
	if len(children.Failures) != 0 || len(children.Errors) == 0 {
		t.Fatalf("%d failures and %d errors: %s", len(children.Failures), len(children.Errors), children)
	}
	text := errors.Join(children.Errors...).Error()
	raced := regexp.MustCompile("(?s)" + ruleChildRunText + `toy-race[^\n]* seed \d+\n[= \n]*` + ruleChildRaceText + ".*writeInARace")
	if !raced.MatchString(text) || !strings.Contains(text, "exit status") {
		t.Errorf("no race under its run: %s", text)
	}
}
