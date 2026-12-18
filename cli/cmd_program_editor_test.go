// The model, graph, edited diff, individual citations and binary choices stay on the terminal.
// A local test daemon records the choices. It reaches no model or external host.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Requiring acceptance again after an edit and a fresh review of a selected image.
func TestUrProgramEditorExactSelection(t *testing.T) {
	original, derived := sidecar.NewId(), sidecar.NewId()
	calls := []string{}
	const goal = "synthetic private goal"
	const model = "local-test"
	methods := []string{sidecar.DaemonMethodProgramEditor, sidecar.DaemonMethodProgramPropose, sidecar.DaemonMethodProgramDecide, sidecar.DaemonMethodProgramExportReview, sidecar.DaemonMethodProgramExport}
	handler := func(method string) func(context.Context, *sidecar.DaemonCall) (any, error) {
		return func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			calls = append(calls, method)
			wrong := errors.New("unexpected editor parameters")
			if method != methods[0] && method != methods[3] && !call.Confirmed {
				return nil, wrong
			}
			preview := &sidecar.ProgramEditorPreview{Proposal: "first", ProgramId: derived, ParentId: original, Goal: goal, Model: model, Name: "Proposed",
				Agents:    []sidecar.ProgramEditorAgent{{Name: "writer", Instructions: "synthetic proposal"}},
				Diff:      []sidecar.ProgramDiff{{Agent: "writer", Before: "old words", After: "synthetic proposal"}},
				Citations: []sidecar.ProgramEditorCitation{{Id: "keep", Agent: "writer"}, {Id: "leave", Agent: "writer"}}, Untrusted: true}
			switch method {
			case sidecar.DaemonMethodProgramEditor, sidecar.DaemonMethodProgramPropose:
				var p sidecar.DaemonProgramEditorParams
				if json.Unmarshal(call.Params, &p) != nil || p.Goal != goal || p.Program != original.String() || !p.AllowHistory {
					return nil, wrong
				}
				if method == sidecar.DaemonMethodProgramEditor {
					if p.EditorReview != "" {
						return nil, wrong
					}
					return &sidecar.ProgramEditorReview{ReviewId: "review", ProgramId: original, Goal: goal, Model: model, AllowHistory: true, DisclosureId: "test", DisclosureVersion: 7, Statement: "provider statement"}, nil
				}
				if p.EditorReview != "review" {
					return nil, wrong
				}
				return preview, nil
			case sidecar.DaemonMethodProgramDecide:
				var p sidecar.DaemonProgramDecisionParams
				if json.Unmarshal(call.Params, &p) != nil {
					return nil, wrong
				}
				preview.Agents[0].Instructions = "my draft"
				preview.Diff[0].After = "my draft"
				switch p.Decision {
				case "edit":
					if p.Proposal != "first" || p.Instructions["writer"] != "my draft" {
						return nil, wrong
					}
					preview.Proposal = "edited"
				case "accept":
					if p.Proposal != "edited" || len(p.Instructions) != 0 {
						return nil, wrong
					}
					preview.Proposal, preview.Accepted = "accepted", true
				default:
					return nil, wrong
				}
				return preview, nil
			case sidecar.DaemonMethodProgramExportReview:
				var p sidecar.DaemonProgramExportReviewParams
				if json.Unmarshal(call.Params, &p) != nil || p.Program != derived.String() || !p.History || !slices.Equal(p.Citations, []string{"keep"}) || p.Proposal != "accepted" {
					return nil, wrong
				}
				sheet := &sidecar.ProgramExportReview{ReviewId: "omitted", ProgramId: derived, Goal: goal, History: true, Name: "held", Binary: []sidecar.ProgramExportBinary{{Id: "image", Type: "image/png", Size: 14}}}
				if len(p.Binary) != 0 {
					if !call.Confirmed || !slices.Equal(p.Binary, []string{"image"}) {
						return nil, wrong
					}
					sheet.ReviewId = "final"
					sheet.Binary[0].Included = true
				}
				return sheet, nil
			case sidecar.DaemonMethodProgramExport:
				var p sidecar.DaemonProgramExportParams
				if json.Unmarshal(call.Params, &p) != nil || p.Review != "final" {
					return nil, wrong
				}
				return &sidecar.ProgramExportResult{ProgramId: derived, Path: p.Path, ByteCount: 351}, nil
			}
			return nil, wrong
		}
	}
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, name := range methods {
			if slices.Contains(nativeHostRelayedMethods, name) {
				t.Fatal("native host can invoke this method")
			}
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Handler: handler(name)}); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	tty := &testTty{lines: []string{goal, "yes", "no"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	args := []string{"ur", "program", "export", original.String(), "-o", "report.agentx", "--goal=-", "--history"}
	if code := cli.main(t.Context(), args); code != urExitOk || !slices.Equal(calls, methods[:1]) {
		t.Fatalf("declined model: %d %v %s", code, calls, stderr.String())
	}
	calls = nil
	stdout.Reset()
	tty.lines = []string{goal, "yes", "yes", "edit", "writer", "my draft", "accept", "yes", "no", "yes", "yes"}
	if code := cli.main(t.Context(), args); code != urExitOk || !slices.Equal(calls, []string{methods[0], methods[1], methods[2], methods[2], methods[3], methods[3], methods[4]}) {
		t.Fatalf("accepted model: %d %v %s", code, calls, stderr.String())
	}
	for _, text := range []string{goal, "provider statement", "old words", "synthetic proposal", "my draft", "image/png"} {
		if !strings.Contains(tty.written.String(), text) || strings.Contains(stdout.String()+stderr.String(), text) {
			t.Fatalf("private text not confined to terminal: %q", text)
		}
	}
}
