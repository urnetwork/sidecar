package main

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/picker"
)

// Navigation never submits the waiting draft. A disabled row cannot issue a
// choice and the host's own model remains labeled even on a short terminal.
func TestUrHarnessConsolePicker(t *testing.T) {
	pill := urHarnessConsoleChoiceId{subject: "model", choice: "open"}
	lifetime := &urHarnessConsoleInputLifetime{}
	input := &urHarnessConsoleInputView{lifetime: lifetime, frame: urHarnessConsoleFrame{draft: "keep this"}, focus: urHarnessFocusTakeover,
		pills: []urHarnessConsoleChoice{{id: pill}}, activePill: pill}
	listing := &sidecar.InferModelsListing{Recommended: "local-fixture-off", Entries: []*sidecar.InferModelsEntry{
		{Name: "local-fixture-off", Provider: "local", Kind: sidecar.InferCatalogKindLocal, Signed: true, HarnessStrength: sidecar.HarnessStrengthStrong},
		{Name: "engy-fixture-high", Provider: "engy", Kind: sidecar.InferCatalogKindDirect, Signed: true, Unavailable: "policy"},
	}}
	view, err := sidecar.BuildInferPicker(listing, nil, picker.Chat, true, "")
	if err != nil {
		t.Fatal(err)
	}
	input.installPicker(view, true)
	key := func(code urHarnessConsoleKey) urHarnessConsoleIntent {
		event := &urHarnessConsoleInputEvent{lifetime: lifetime, key: code}
		lifetime.delivery = event
		return input.apply(event)
	}
	screen := input.frame.layout(urHarnessConsoleSize{columns: 120, rows: 12}, "").screen()
	if !strings.Contains(screen, "Local · free") || !strings.Contains(screen, "strong harness") {
		t.Fatalf("picker %s", screen)
	}
	if intent := key(urHarnessKeyRight); intent.target.choice != "quick_fix" || intent.kind != urHarnessIntentChoose {
		t.Fatalf("next type %+v", intent)
	}
	if intent := key(urHarnessKeyEnter); intent.target.choice != "local-fixture-off" || intent.kind != urHarnessIntentChoose {
		t.Fatalf("pick %+v", intent)
	}
	key(urHarnessKeyDown)
	if intent := key(urHarnessKeyEnter); intent.kind != urHarnessIntentNone {
		t.Fatalf("disabled row %+v", intent)
	}
	key(urHarnessKeyDown)
	if intent := key(urHarnessKeyEnter); intent.target.choice != "show_all" {
		t.Fatalf("show all %+v", intent)
	}
	key(urHarnessKeyEscape)
	if input.frame.picker != nil || input.focus != urHarnessFocusPrompt || input.frame.draft != "keep this" {
		t.Fatal("lost draft")
	}
}

// Confirmation is specific to the current row and a view large enough to
// present both disclosures. It reveals no saved draft.
func TestUrHarnessConsolePickerDisclosure(t *testing.T) {
	row := &sidecar.InferPickerRow{Id: "worker+review:expert", Name: "worker, reviewed by expert", Acknowledge: true,
		Worker: &sidecar.InferModelsEntry{Name: "worker", Signed: true, DisclosureLine: "Worker privacy"},
		Mentor: &sidecar.InferModelsEntry{Name: "expert", Signed: true, DisclosureLine: "Mentor privacy"}}
	view := &sidecar.InferPicker{Task: picker.Files, Rows: []*sidecar.InferPickerRow{row}}
	input := &urHarnessConsoleInputView{}
	input.frame.draft = "do not send"
	input.installPicker(view, false)
	input.frame.picker.confirm = row.Id
	input.pickerLayout(urHarnessConsoleSize{columns: 10, rows: 2})
	if input.frame.picker.presented {
		t.Fatal("clipped disclosure accepted")
	}
	frame := input.pickerLayout(urHarnessConsoleSize{columns: 80, rows: 16}).screen()
	if !input.frame.picker.presented || !strings.Contains(frame, "Worker privacy") || !strings.Contains(frame, "Mentor privacy") || strings.Contains(frame, "do not send") {
		t.Fatalf("wrong disclosure %q", frame)
	}
	input.pickerLayout(urHarnessConsoleSize{columns: 10, rows: 2})
	if input.frame.picker.presented {
		t.Fatal("resized disclosure retained consent")
	}
}
