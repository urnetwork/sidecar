// Checks paging the viewport's bounded stream through decoded Console gestures.

package main

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Page gestures keep the visible source position through reflow and live prefix eviction.
func TestUrHarnessConsoleViewportScrollbackTracksLiveRows(t *testing.T) {
	const (
		prefix       = "compacting the context ("
		anchorReason = "xxxxxxxx界e\u0301 anchor"
		anchorRow    = "界e\u0301 anchor)"
		retainedHead = "oldest retained "
	)
	size := urHarnessConsoleSize{columns: 32, rows: 4}
	frame := urHarnessConsoleFrame{draft: "kept", draftCursor: 2, focusedPill: "Model"}
	input := newTestUrHarnessConsoleInput(frame.draft, frame.draftCursor, 128)
	input.view.frame = frame
	input.view.focus = urHarnessFocusPills
	updates := make(chan urHarnessConsoleUpdate, 1)
	resizes := make(chan struct{}, 1)
	limit := sidecar.DefaultHarnessSettings().OutputByteCount
	// The capacity cut falls on the last continuation byte of 界.
	overflow := "界" + retainedHead + strings.Repeat("q", limit-len(retainedHead)-3)
	firstRetainedRow := retainedHead + strings.Repeat("q", size.columns-len(retainedHead))
	steps := []struct {
		row     string
		reason  string
		key     string
		columns int
	}{
		{reason: strings.Repeat("p", limit)},
		// The prefill leaves a full buffer of p's ending with a closing parenthesis and line feed.
		{row: strings.Repeat("p", (limit-2)%size.columns) + ")", reason: anchorReason},
		{row: anchorRow, reason: "tail"},
		{row: prefix + "tail)", key: testUrHarnessConsolePageUp},
		{row: anchorRow, reason: "l\x1bi\u009bv\u202ee"},
		{row: anchorRow, columns: 56},
		{row: prefix + anchorReason + ")", columns: 32},
		{row: anchorRow, key: testUrHarnessConsolePageDown},
		{row: prefix + "tail)", key: testUrHarnessConsolePageDown},
		{row: prefix + "live)", reason: "fresh"},
		{row: prefix + "fresh)", key: testUrHarnessConsolePageUp},
		{row: prefix + "live)", reason: overflow},
		{row: firstRetainedRow, key: testUrHarnessConsolePageUp},
		{row: firstRetainedRow},
	}
	drawn := 0
	terminal := &urHarnessConsoleTerminal{
		output: testUrHarnessConsoleWriter(func(text string) (int, error) {
			if drawn == len(steps) {
				t.Fatal("an update caused an extra redraw")
			}
			step := steps[drawn]
			drawn++
			layout := frame.layoutRegions(size)
			if layout.transcriptRows != 1 {
				t.Fatalf("transcript height at %+v is %d", size, layout.transcriptRows)
			}
			layout.rows[0] = step.row
			if want := layout.screen(); text != want {
				t.Fatalf("frame %d at %+v got %q, want %q", drawn, size, text, want)
			}
			switch {
			case step.reason != "":
				event := sidecar.NewHarnessEvent(sidecar.HarnessEventCompactionStart)
				if err := event.SetField("reason", step.reason); err != nil {
					t.Fatal(err)
				}
				updates <- urHarnessConsoleUpdate{event: event}
			case step.key != "":
				input.feed(step.key)
				if len(input.intents) != 1 || input.intents[0].kind != urHarnessIntentScroll {
					t.Fatalf("page gesture %q gave intents %+v", step.key, input.intents)
				}
				updates <- urHarnessConsoleUpdate{intent: input.intents[0]}
				input.intents = nil
			case step.columns != 0:
				size.columns = step.columns
				resizes <- struct{}{}
			default:
				close(updates)
			}
			return len(text), nil
		}),
		size:    func() (urHarnessConsoleSize, error) { return size, nil },
		resizes: resizes,
	}
	if err := runUrHarnessConsoleViewport(t.Context(), terminal, size, frame, updates); err != nil {
		t.Fatal(err)
	}
	if drawn != len(steps) {
		t.Fatalf("drew %d frames, want %d", drawn, len(steps))
	}
}
