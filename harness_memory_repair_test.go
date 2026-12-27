//go:build !ios_extension && !sidecar_http && !js

// The checked repair comes from the failure, subsequent mutations and final verification.
package sidecar

import (
	"crypto/rand"
	"strings"
	"testing"
)

// A flaky pass and an uncorrected failure supply no lesson. The second successful run counts once
// even if the transaction retries or the original test failure differed only in spacing.
func TestHarnessMemoryRepairChecks(t *testing.T) {
	task := harnessPersonMessage{id: "prompt", text: "Fix the import cycle."}
	pass := harnessOutcome{status: "passed", detail: "tests pass"}
	history := harnessRepairHistory{}
	history.changed("before.go")
	history.failed = "test failed on import cycle"
	run := NewId()
	limit := DefaultHarnessSettings().MemoryEvidenceByteCount
	if _, ok := history.entry(run, task, pass, limit); ok {
		t.Fatal("accepted a pass without an edit after the failed check")
	}
	history.changed("imports.go")
	if _, ok := history.entry(run, task, harnessOutcome{status: "failed", detail: "still failing"}, limit); ok {
		t.Fatal("accepted failed repair")
	}
	first, ok := history.entry(run, task, pass, limit)
	if !ok || first.Why != history.failed || first.PassedCheck != pass.detail || !strings.Contains(first.How, "imports.go") || !strings.Contains(first.recallText(), "seen once") {
		t.Fatalf("first occurrence %#v", first)
	}
	history.failed = " TEST failed on  import cycle "
	second, _ := history.entry(NewId(), task, pass, limit)
	joined := harnessJoinRepairs([]HarnessMemoryEntry{second, second, first}, 2)
	if len(joined) != 1 || len(joined[0].RepairSources) != 2 || joined[0].RepairSources[1].Run != run || !strings.Contains(joined[0].recallText(), "seen twice") {
		t.Fatalf("coalesced evidence %#v", joined)
	}
	if len(second.RepairSources) != 1 {
		t.Fatal("grouping changed the original receipt")
	}
	history.changed("a.go")
	many, _ := history.entry(NewId(), task, pass, limit)
	if !many.Ambiguous || !strings.Contains(many.How, "several changes") || !strings.Contains(many.How, "can't tell which one mattered") || len(harnessJoinRepairs([]HarnessMemoryEntry{many, many}, 2)) != 2 {
		t.Fatalf("attribution for several edits %#v", many)
	}
}

// Passing and failing checks are both untrusted. Even a secret that crosses the cut must be
// redacted before a recall string can be rendered from the stored note.
func TestHarnessMemoryRepairRedaction(t *testing.T) {
	redactor, err := NewRedactor(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := &harnessMemoryStore{redactor: redactor}
	text, start, end := expandRedactTestText(t, "check «ghp_{alnum:36}» passed", 3)
	note := HarnessMemoryEntry{Kind: harnessMemoryRepair, Text: "Repair imports", Why: text, How: text, PassedCheck: text, RepairSources: []HarnessRepairSource{{Run: NewId(), Source: "request"}}}
	if err := store.redact(&note); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(note.recallText(), text[start:end]) {
		t.Fatal("the repair retained the credential")
	}
	note.boundRepair(start+10, store.cut)
	if strings.Contains(note.recallText(), text[start:start+10]) {
		t.Fatal("cut a secret before redaction")
	}
}

// Both a direct ur result and a background job wake carry the resolved native
// operation. The launch text and failed attempts are never evidence of a fix.
func TestHarnessMemoryRepairCompletedMutation(t *testing.T) {
	agent := &harnessAgent{}
	agent.memory.repair.failed = "check failed"
	launch := &HarnessPiToolCall{Id: "save", Name: harnessToolUr, Arguments: []byte(`{"command":"write draft.go"}`)}
	agent.recordOutcome(&harnessCallResult{toolCall: launch, text: "Wrote draft.go"})
	agent.recordOutcome(&harnessCallResult{toolCall: launch, isError: true, writtenPath: "draft.go"})
	if len(agent.memory.repair.edits) != 0 || len(agent.amplifier.files) != 0 {
		t.Fatal("a launch or failed write was credited with a repair")
	}
	agent.recordOutcome(&harnessCallResult{toolCall: launch, writtenPath: "draft.go"})
	if len(agent.memory.repair.edits) != 1 || agent.memory.repair.edits[0] != "draft.go" || !agent.amplifier.files["draft.go"] {
		t.Fatal("the native completion did not feed repair and file verification together")
	}
}
