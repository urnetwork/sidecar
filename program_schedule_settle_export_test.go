//go:build !ios_extension && !sidecar_http && !js

// What the external tests of a cut-off run's end read of its unexported parts.
package sidecar

import "testing"

// Gives scheduler a sealed store of its own to keep its runs' ends in, and answers how many it holds.
func KeepProgramEndsForTest(t *testing.T, scheduler *ProgramScheduler) func() int {
	store, err := newTestPagePresenceStore(t).Directory("template-ends", "template-runs")
	if err != nil {
		t.Fatal(err)
	}
	scheduler.kept = store
	return func() int {
		t.Helper()
		entries, err := store.List("")
		if err != nil {
			t.Fatal(err)
		}
		return len(entries)
	}
}

// Has a run end with result, as a template's run sets its own.
func EndProgramRunForTest(start *ProgramScheduledStart, result *ProgramTemplateRunResult) {
	start.result = result
}

// Has a run's delivery stand at a draft that its host has, as the runner keeps it before it waits for CI.
func StandProgramDraftForTest(start *ProgramScheduledStart, pull string) error {
	head := "0000000000000000000000000000000000000001"
	return start.keeps(ProgramScheduleStopped, &ProgramTemplateRunResult{State: ProgramTemplateRunPassed, Words: start.Version.Program.Name + ": 1 fixed, 0 left; checks pass",
		Fixed: 1, Delivery: &ProgramTemplateRunDelivery{State: ProgramTemplateDeliveryDraft, Repository: "acme/api", Branch: "ur/guardrails/20261214", Head: head,
			Base: head, Pull: pull, PullHead: head, Title: "Guardrails: 1 fix"}})
}
