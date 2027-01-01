//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows && !sidecar_testhooks && !ur_enclave

package sidecar_test

import (
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The members of the Harness's answers whose own meaning keeps another form.
var harnessToolForms = map[string]string{
	"calendar_add proposals.start": "an event keeps the zone it is in",
	"calendar_list text":           "an event keeps the zone it is in, and the uid that its calendar gave it",
	"calendar_add proposals.end":   "an event keeps the zone it is in",
	"jj text":                      "a commit's time is written as jj itself writes it",
}

// The tools that no made-up data here gives an answer, each with its reason.
var harnessUnansweredTools = map[string]string{
	sidecar.HarnessToolContinue:   "the id of the run that the enclave begins, and nothing else",
	"enclave_list":                "a name, a machine, a provider and a state, and none of these things",
	"enclave_create":              "one sentence that names nothing",
	"enclave_start":               "one sentence that names nothing",
	"enclave_stop":                "one sentence that names nothing",
	"enclave_delete":              "one sentence that names nothing",
	sidecar.HarnessToolMemoryNote: "one sentence that names nothing",
	"ssh_exec":                    "what the command printed, as it printed it",
	sidecar.HarnessToolUrBash:     "what the script printed, each command of which package urbash's tests hold to its own form",
	sidecar.HarnessToolRg:         "what it finds in the network is evs_rg's answer, which the test over MCP has",
	"harness_models":              "over MCP it answers the same, where that package's test has an answer",
	"harness_run":                 "over MCP it answers the same, where that package's test has an answer",
	"harness_run_wait":            "over MCP it answers the same, where that package's test has an answer",
	"harness_run_steer":           "over MCP it answers the same, where that package's test has an answer",
	"harness_run_stop":            "over MCP it answers the same, where that package's test has an answer",
}

// SKL-20. Every tool that is registered for the Harness answers here at least once, over the made-up data of its own tests,
// and each answer is held to the one written form of each thing in it. So a new tool that has no answer here fails, and so
// does one that writes a repository, a file, an id, a time, a size or an address in another way.
func TestEveryHarnessToolAnswersInTheOneForm(t *testing.T) {
	names, answers := sidecar.HarnessToolAnswersForTest(t, TestConnectionRequestOnlyPersonAnswers, TestEnclaveServiceCallMarksPrivate, TestCalendarListModelFields)
	forms := sidecartest.NewToolForms(harnessToolForms)
	answered := map[string]bool{}
	for _, answer := range answers {
		answered[answer.Tool] = true
		for _, issue := range forms.Issues(answer.Tool, answer.Text) {
			t.Error(issue)
		}
	}
	registered := map[string]bool{}
	for _, name := range names {
		registered[name] = true
		if _, excepted := harnessUnansweredTools[name]; answered[name] == excepted {
			t.Errorf("%s: answered %t, though excepted %t. A tool needs a test among testHarnessAnsweringTests that calls it", name, answered[name], excepted)
		}
	}
	for name := range harnessUnansweredTools {
		if !registered[name] {
			t.Errorf("%s is no tool", name)
		}
	}
	if unused := forms.Unused(); len(unused) != 0 {
		t.Errorf("no answer needs these exceptions: %q", unused)
	}
}
