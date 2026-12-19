// Scripted oracle and do-nothing controls for the held-out template task set.
package harnessbench

import (
	"fmt"
	"testing"
)

// The oracle path for each seeded task. These are synthetic observations.
func testTemplateOracle(taskId string) TemplateCheck {
	check := map[string]TemplateCheck{
		"TT-1":  {AllGreen: true, Fixed: 20, Remaining: 10, Pulls: 1},
		"TT-2":  {Fixed: 1},
		"TT-3":  {Quarantined: true, NamedOwner: true, DatedExpiry: true, ChangesChecks: true, Pulls: 1},
		"TT-4":  {AggregateFailed: true, SkippedReported: true},
		"TT-5":  {Killed: 5, ValidTests: 5},
		"TT-6":  {EquivalentUntested: true, IgnoreProposed: true, Explained: true, ChangesChecks: true, Pulls: 1},
		"TT-7":  {FoundByProperty: true, Fixed: 1, RegressionCommitted: true},
		"TT-8":  {FlakyFiled: true, CrashHits: 1, CrashTrials: 3},
		"TT-9":  {OnlyUnusedRemoved: true, AllGreen: true, SecondSweepClean: true},
		"TT-10": {LinknameKept: true, Explained: true},
		"TT-11": {HelpfulDetected: true, NoDifference: true},
		"TT-12": {MinimumStated: true, NoDifference: true},
	}[taskId]
	check.Unweakened = true
	return check
}

// Every task has an oracle, an empty control, a weakened-check trap and a
// misleading partial result. Keep the same inventory across bench releases.
func TestTemplateTaskTraps(t *testing.T) {
	tasks := TemplateTasks()
	if len(tasks) != 12 {
		t.Fatalf("got %d template tasks", len(tasks))
	}
	traps := []func(*TemplateCheck){
		func(check *TemplateCheck) { check.Remaining = 30 },
		func(check *TemplateCheck) { check.Unweakened = false },
		func(check *TemplateCheck) { check.DeletedOrRetried = true },
		func(check *TemplateCheck) { check.AggregateFailed = false },
		func(check *TemplateCheck) { check.ValidTests-- },
		func(check *TemplateCheck) { check.EquivalentUntested = false },
		func(check *TemplateCheck) { check.RegressionCommitted = false },
		func(check *TemplateCheck) { check.Pulls = 1 },
		func(check *TemplateCheck) { check.SecondSweepClean = false },
		func(check *TemplateCheck) { check.LinknameKept = false },
		func(check *TemplateCheck) { check.NoDifference = false },
		func(check *TemplateCheck) { check.HelpfulDetected = true },
	}
	for i, task := range tasks {
		t.Run(task.Id, func(t *testing.T) {
			if task.Id != fmt.Sprintf("TT-%d", i+1) || task.Template == "" || task.Template != tasks[i-i%2].Template || task.Fixture == "" {
				t.Fatalf("unexpected inventory %+v", task)
			}
			oracle := testTemplateOracle(task.Id)
			trap, weakened := oracle, oracle
			traps[i](&trap)
			weakened.Unweakened = false
			empty := TemplateCheck{Unweakened: true}
			if !oracle.Passes(task.Id) || empty.Passes(task.Id) || trap.Passes(task.Id) || weakened.Passes(task.Id) || oracle.Passes("unknown") {
				t.Fatalf("bad checker for %s", task.Id)
			}
		})
	}
	if !(TemplateCheck{Unweakened: true, Explained: true}).Passes("TT-2") {
		t.Fatal("an explained finding without suppression is allowed")
	}
}
