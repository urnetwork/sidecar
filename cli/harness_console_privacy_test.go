// CN10 and CN11 exercise a real decoder and viewport. No private
// keyboard bytes enter a draft intent, a rendered row or the scrollback.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A preview followed by a separate confirmation. Read the transcript
// back at several widths from the retained buffer, including Page Up.
func TestUrHarnessConsoleRedactHistory(t *testing.T) {
	value := "synthetic violet"
	calls := make(chan string, 2)
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range []string{sidecar.RedactionsDaemonMethodPreview, sidecar.RedactionsDaemonMethodRedact} {
			confirm := method == sidecar.RedactionsDaemonMethodRedact
			err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: method, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				var params sidecar.RedactionsValueParams
				if json.Unmarshal(call.Params, &params) != nil || string(params.Value) != value || call.Confirmed != confirm {
					return nil, errors.New("incorrect submission")
				}
				calls <- method
				if confirm {
					return &sidecar.RedactionDecided{HistoryRewritePending: true}, nil
				}
				return &sidecar.RedactionPreview{Length: len(value), PlacesCounted: true, PlaceCount: 3, RunCount: 1}, nil
			}})
			if err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, _, _ := newTestUrCli(daemon.socketPath)
	input := newTestUrHarnessConsoleInput("", 0, 256)
	input.view.privacy = &urHarnessConsolePrivacy{ctx: t.Context(), cli: cli}
	input.feed("/redact\r" + value)
	input.checkIntents(t)
	size := urHarnessConsoleSize{columns: 96, rows: 16}
	frame := input.view.frame
	masked := frame.layoutViewport(size, "", new(urHarnessConsoleScrollback), 0).screen()
	if strings.Contains(masked, value) || !strings.Contains(masked, "••") || frame.draft != "" {
		t.Fatal("private draft visible")
	}
	held := input.view.lifetime.private.values[0]
	input.feed("\r")
	preview := input.view.frame.layoutViewport(size, "", new(urHarnessConsoleScrollback), 0).screen()
	if !strings.Contains(preview, "3 local record") || len(calls) != 1 || <-calls != sidecar.RedactionsDaemonMethodPreview {
		t.Fatal("confirmation before preview")
	}
	input.feed("\r")
	input.checkIntents(t)
	if len(calls) != 1 || <-calls != sidecar.RedactionsDaemonMethodRedact || !bytes.Equal(held, make([]byte, len(value))) {
		t.Fatal("incorrect decision or input retained")
	}
	transcript := &urHarnessConsoleTranscript{data: make([]byte, 0, 2048)}
	transcript.WriteString("earlier " + value + "\n" + strings.Repeat("later\n", 9) + value)
	if !transcript.applyRedactions(input.view.frame) || bytes.Contains(transcript.data[:cap(transcript.data)], []byte(value)) || !bytes.Contains(transcript.data, []byte("[REDACTED:")) {
		t.Fatal("stale scrollback")
	}
	scrollback := new(urHarnessConsoleScrollback)
	for _, columns := range []int{96, 27, 72} {
		size.columns = columns
		screen := input.view.frame.layoutViewport(size, string(transcript.data), scrollback, -1).screen()
		if strings.Contains(screen, value) || strings.Contains(screen, "\x1b[3J") {
			t.Fatal("stale text or scrollback purge")
		}
	}
}

// A long tainted request must be read from the warning through its last
// line. Escape parks the request without invoking either answer.
func TestUrHarnessConsoleHumanTakeover(t *testing.T) {
	value := "synthetic plum"
	input := newTestUrHarnessConsoleInput("my draft", 8, 256)
	request := &sidecar.HumanInputRequest{RequestId: sidecar.NewId(), AgentId: sidecar.NewId(), Task: "make a note", Tainted: true, Call: strings.Repeat("x", 210) + " ⟦ask:code:Demo⟧", Destination: sidecar.HumanDestination{Origin: "https://demo.example:443"}, Fields: []sidecar.HumanInputField{{Kind: "code", Label: "Demo"}}}
	owner := &urHarnessConsolePrivacy{ctx: t.Context(), human: request, otherDevice: "demo-phone"}
	if input.view.beginHuman(owner) || !strings.Contains(input.view.frame.hint, "demo-phone") {
		t.Fatal("device without presence opened a field")
	}
	var held []byte
	submitted := 0
	cancelled := 0
	owner.decline = func(sidecar.Id) { cancelled++ }
	owner.submit = func(ctx context.Context, shown *sidecar.HumanInputRequest, values [][]byte) error {
		submitted++
		held = values[0]
		if shown.RequestId != request.RequestId || string(held) != value {
			t.Fatal("wrong request or field")
		}
		return nil
	}
	if !input.view.beginHuman(owner) {
		t.Fatal("missing prompt")
	}
	input.feed(value + "\x1b")
	before := input.view.lifetime.private.values[0]
	input.decoder.expireEscape(input.decoder.escape, input.receive)
	if cancelled != 0 || submitted != 0 || input.view.frame.draft != "my draft" || !bytes.Equal(before, make([]byte, len(value))) {
		t.Fatal("escape lost the draft, retained input or answered")
	}
	if !input.view.beginHuman(owner) {
		t.Fatal("request not parked")
	}
	input.feed(value)
	size := urHarnessConsoleSize{columns: 42, rows: 8}
	for page := 0; page < 20; page++ {
		frame := input.view.frame
		visible := frame.layoutViewport(size, "", new(urHarnessConsoleScrollback), 0).screen()
		if strings.Contains(visible, value) || strings.Contains(visible, "my draft") || page == 0 && !strings.Contains(visible, "outside content") {
			t.Fatal("taint missing or private text exposed")
		}
		if int(frame.review.next.Load()) == len(frame.privateText) {
			break
		}
		input.feed("\r")
		if submitted != 0 {
			t.Fatal("submitted a partially visible call")
		}
		input.feed("\x1b[6~")
	}
	input.feed("\r")
	if submitted != 1 || cancelled != 0 || !bytes.Equal(held, make([]byte, len(value))) || input.view.frame.draft != "my draft" {
		t.Fatal("incorrect submission or private input retained")
	}
	input.checkIntents(t)
}
