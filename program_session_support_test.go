//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The programs component's support-log codes (DESIGN-COMPUTE §28.7; QD-1644, QD-1693): a new session's prompt program
// recorded or not, each event naming its run by the ring's token alone, and the canary corpus driven through the real
// record so no prompt, instruction, id or error reaches a ring or a bundle.

package sidecar_test

import (
	"bytes"
	"errors"
	"maps"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

func init() {
	registerProgramsSupportLogCanaryPart("prompt", testProgramSessionSupportLogCanary)
}

// Records three prompt programs through a real ProgramStore, the corpus's text as their prompts and instructions and
// its ids as their runs, then fails three whose store will not open with an error of canary text: three
// prompt_recorded, then three prompt_unrecorded.
func testProgramSessionSupportLogCanary(t *testing.T, log *sidecar.SupportLog) {
	t.Helper()
	texts, ids := sidecar.SupportLogCanaryStringsForTest(), sidecar.SupportLogCanaryIdsForTest()
	world := newTestRecordWorld(t)
	device := world.device(true)
	runs, err := sidecar.NewRunStore(sidecartest.NewFakeStore().Root(), sidecar.DefaultSidecarSettings().Mcp, world.clock)
	if err != nil {
		t.Fatal(err)
	}
	store, err := sidecar.NewProgramStore(testProgramRecordOver(device, runs), nil)
	if err != nil {
		t.Fatal(err)
	}
	redactor, err := sidecar.NewRedactor(bytes.NewReader(bytes.Repeat([]byte{0x57}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	redact := func() (*sidecar.Redactor, error) { return redactor, nil }
	session, err := sidecar.NewProgramSession(&sidecar.ProgramSessionArgs{
		Store: func() (*sidecar.ProgramStore, error) { return store, nil }, Redactor: redact, SupportLog: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	unopened := errors.New(texts[12])
	broken, err := sidecar.NewProgramSession(&sidecar.ProgramSessionArgs{
		Store: func() (*sidecar.ProgramStore, error) { return nil, unopened }, Redactor: redact, SupportLog: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	// prompts and instructions of printable text, which a program's name and spec take
	prompts, instructions := []string{texts[0], texts[7], texts[9]}, []string{texts[1], texts[2], texts[4]}
	starts := []*sidecar.ProgramPromptStart{}
	for i, id := range ids {
		runId, err := sidecar.IdFromBytes(id)
		if err != nil {
			t.Fatal(err)
		}
		start, err := session.CapturePromptProgram(prompts[i%len(prompts)], "planner")
		if err != nil {
			t.Fatal(err)
		}
		start.ProgramId, start.RunId, start.Trusted = sidecar.NewId(), runId, i%2 == 0
		start.Entry = sidecar.HarnessAgentSpec{Name: "planner", Model: testProgramModel, Profile: sidecar.HarnessProfileLocal,
			Instructions: instructions[i%len(instructions)]}
		starts = append(starts, start)
	}
	for i, start := range starts {
		if err := session.RecordPromptProgram(t.Context(), start); err != nil {
			t.Fatalf("canary program %d did not record: %v", i, err)
		}
	}
	for i, start := range starts {
		failed := *start
		programId, err := sidecar.IdFromBytes(ids[(i+1)%len(ids)])
		if err != nil {
			t.Fatal(err)
		}
		failed.ProgramId = programId
		if err := broken.RecordPromptProgram(t.Context(), &failed); !errors.Is(err, unopened) {
			t.Fatalf("a record whose store did not open: %v", err)
		}
	}
}

// A prompt program's record writes the programs codes with its run's token and no other field: prompt_recorded where
// its version lands, prompt_unrecorded, degraded, where none does.
func TestProgramSessionSupportLog(t *testing.T) {
	log, err := sidecar.OpenSupportLog(&sidecar.SupportLogArgs{Directory: t.TempDir(), Settings: sidecar.DefaultSupportSettings(),
		Clock: sidecartest.NewFakeClock(sidecartest.DefaultClockStart())})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(log.Close)
	testProgramSessionSupportLogCanary(t, log)
	bundle, err := log.Bundle(&sidecar.SupportLogBundleArgs{})
	if err != nil {
		t.Fatal(err)
	}
	events := []string{}
	for _, event := range bundle.Document.Events {
		switch {
		case event.Component == "support_log" && event.Code == "field_refused":
			t.Errorf("a field its code does not declare was passed: %v", event.Fields)
		case event.Component == "programs":
			events = append(events, event.Code+" "+event.Severity)
			if fields := slices.Sorted(maps.Keys(event.Fields)); !slices.Equal(fields, []string{"run"}) {
				t.Errorf("%s carries fields %v", event.Code, fields)
			}
		}
	}
	want := []string{
		"prompt_recorded info", "prompt_recorded info", "prompt_recorded info",
		"prompt_unrecorded degraded", "prompt_unrecorded degraded", "prompt_unrecorded degraded",
	}
	if !slices.Equal(events, want) {
		t.Fatalf("programs events %q, want %q", events, want)
	}
}
