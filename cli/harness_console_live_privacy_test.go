// The production screen owner must route private input before history,
// ordinary UI responses and the agent's prompt.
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

// A complete private command over the live keyboard owner, with a
// replay from the daemon after the first redraw and a terminal resize.
func TestUrHarnessConsoleLiveRedaction(t *testing.T) {
	const value = "synthetic-lilac-sample"
	calls := make(chan string, 4)
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range []string{sidecar.RedactionsDaemonMethodPreview, sidecar.RedactionsDaemonMethodRedact} {
			confirm := method == sidecar.RedactionsDaemonMethodRedact
			err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: method, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				var params sidecar.RedactionsValueParams
				if json.Unmarshal(call.Params, &params) != nil || string(params.Value) != value || call.Confirmed != confirm {
					return nil, errors.New("incorrect private control request")
				}
				calls <- method
				if confirm {
					return &sidecar.RedactionDecided{HistoryRewritePending: true}, nil
				}
				return &sidecar.RedactionPreview{PlacesCounted: true, PlaceCount: 1, RunCount: 1}, nil
			}})
			if err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, _, _ := newTestUrCli(daemon.socketPath)
	transcript := &urHarnessConsoleTranscript{data: make([]byte, 0, 4096)}
	screen := &urHarnessLiveScreen{view: &urHarnessView{cli: cli}, transcript: transcript, shortGuide: true, settings: defaultUrHarnessConsoleSettings()}
	decoder := newUrHarnessConsoleDecoder(screen.settings.draftBytes)
	defer decoder.close()
	screen.input.lifetime = decoder.lifetime
	screen.input.privacy = &urHarnessConsolePrivacy{ctx: t.Context(), cli: cli}
	feed := func(keys string) {
		decoder.feed([]byte(keys), func(event *urHarnessConsoleInputEvent) { screen.receive(t.Context(), event) })
	}
	size := urHarnessConsoleSize{columns: 100, rows: 20}
	if _, err := transcript.WriteString("earlier " + value + "\n"); err != nil {
		t.Fatal(err)
	}
	feed("/redact " + value)
	if visible := screen.layout(size).screen(); strings.Contains(visible, value) || !strings.Contains(visible, "••") {
		t.Fatal("private field or older transcript exposed")
	}
	feed("\r")
	if !strings.Contains(screen.layout(size).screen(), "Found in 1 place: 1 run.") {
		t.Fatal("preview unavailable")
	}
	feed("\r")
	if len(calls) != 2 || <-calls != sidecar.RedactionsDaemonMethodPreview || <-calls != sidecar.RedactionsDaemonMethodRedact {
		t.Fatal("expected preview then confirmed change")
	}
	for _, columns := range []int{100, 32, 120} {
		size.columns = columns
		if _, err := transcript.WriteString("replay " + value + "\n"); err != nil {
			t.Fatal(err)
		}
		visible := screen.layout(size).screen()
		if strings.Contains(visible, value) || strings.Contains(visible, "\x1b[3J") || bytes.Contains(transcript.data[:cap(transcript.data)], []byte(value)) || !bytes.Contains(transcript.data, []byte("[REDACTED:")) {
			t.Fatal("redraw retained a private copy or erased external history")
		}
	}
	list := screen.input.frame.redactions
	if draft, err := sidecar.HarnessConsoleText(list, "/redact "+value); err != nil || draft != "" {
		t.Fatal("private command was restorable")
	}
	if draft, err := sidecar.HarnessConsoleText(list, "earlier "+value); err != nil || strings.Contains(draft, value) || !strings.Contains(draft, "[REDACTED:") {
		t.Fatal("a resumed draft could restore the earlier value")
	}
}
