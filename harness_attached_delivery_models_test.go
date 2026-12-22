//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"slices"
	"strings"
	"testing"
)

// Never advertise an alternate model when the control channel cannot
// restore the previous settings or the route cannot select a model.
func TestAttachedDeliveryModelCoverage(t *testing.T) {
	relay := &AttachedHarnessRelay{Binary: "codex", Version: "0.172.0"}
	hook := &AttachedHarnessHook{Model: "original", Effort: "medium", Models: []AttachedHarnessModel{{Id: "strong", Efforts: []string{"ultra", "max", "medium"}}}}
	checkCurrent := func(path string) {
		t.Helper()
		models := attachedDeliveryModels(relay, hook, path)
		if len(models) != 1 || models[0].Id != "original" || models[0].By != "current" || !slices.Equal(models[0].Efforts, []string{"medium"}) {
			t.Fatalf("%s claimed an alternate", path)
		}
	}
	checkCurrent("app-server")
	hook.RestoreModel = true
	checkCurrent("queue")
	checkCurrent("hook")
	model := attachedDeliveryModels(relay, hook, "app-server")[0]
	if model.By != "turn" || model.Id != "strong" || !slices.Equal(model.Efforts, []string{"medium", "max", "ultra"}) {
		t.Fatal(model)
	}
	for _, entry := range []AttachedHarnessModel{
		{Id: "changed", Efforts: []string{"unknown"}},
		{Id: "two words", Efforts: []string{"max"}},
		{Id: "duplicate", Efforts: []string{"medium", "medium"}},
	} {
		hook.Models = []AttachedHarnessModel{entry}
		checkCurrent("app-server")
	}
	relay.Binary = "agy"
	hook.Models = []AttachedHarnessModel{{Id: "unavailable", Efforts: []string{"max"}}}
	checkCurrent("sidecar")
	checkCurrent("pull")
	relay.Binary = "grok"
	relay.Version = "2.0.0"
	checkCurrent("monitor")
	relay.Version = "1.0.97"
	model = attachedDeliveryModels(relay, hook, "monitor")[0]
	if model.By != "subagent" || !slices.Equal(model.Efforts, []string{"medium"}) {
		t.Fatal(model)
	}
}

// A Claude task specifies the full selected model, keeps its effort and
// cannot discard the task's original taint framing.
func TestAttachedClaudeFirstWords(t *testing.T) {
	session := testAttachedSession()
	task := &AgentAttachedRun{Model: "harness/claude/claude-opus-5-5", Effort: "max"}
	original := HarnessUntrustedText("reader", "read the test fixture")
	got := attachedDeliveryText(session, task, original)
	if !strings.HasPrefix(got, "Use the Agent tool to run this task with claude-opus-5-5 at max effort in a subagent.\n\n") || !strings.HasSuffix(got, original) {
		t.Fatal(got)
	}
}
