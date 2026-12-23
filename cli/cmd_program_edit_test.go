package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// ur program edit (DESIGN-COMPUTE §29.13) opens one agent's text in the person's editor, shows the edit on the terminal
// alone and saves it only after a yes there, over exactly the version read. A no, the same text, an agent the program
// has not and an editor that fails save nothing.
func TestUrProgramEditInstructions(t *testing.T) {
	if slices.Contains(nativeHostRelayedMethods, sidecar.DaemonMethodProgramInstructions) {
		t.Fatal("native-host relays the person's edit")
	}
	program, version, saved := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	edits := []*sidecar.DaemonProgramInstructionsParams{}
	reapprove := false
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range []*sidecar.DaemonMethod{
			{Name: sidecar.DaemonMethodProgramTrustReview, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return &sidecar.ProgramTrustReview{ProgramId: program, Kind: sidecar.ProgramKindPrompt, Name: "Weekly report", Version: version,
					Trusted: true, Agents: []sidecar.ProgramTrustAgent{{Name: "lead", Instructions: "PRIVATE lead text."}, {Name: "checker"}}}, nil
			}},
			{Name: sidecar.DaemonMethodProgramInstructions, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.DaemonProgramInstructionsParams{}
				if err := json.Unmarshal(call.Params, params); err != nil {
					return nil, err
				}
				if !call.Confirmed {
					return nil, sidecar.ErrProgramPersonAct
				}
				edits = append(edits, params)
				return &sidecar.ProgramInstructionsResult{ProgramId: program, Version: saved, Changed: true, Reapprove: reapprove}, nil
			}},
		} {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, _ := newTestUrCli(started.socketPath)
	tty := &testTty{}
	cli.openTty = func() (urTty, error) { return tty, nil }
	failed := errors.New("the editor failed")
	// one run of the command with what the person's editor leaves and what they type
	edit := func(agent, before, after string, editorErr error, lines ...string) (string, error) {
		t.Helper()
		stdout.Reset()
		tty.written.Reset()
		tty.lines = lines
		options := map[string]any{"<program>": program.String()}
		if agent != "" {
			options["--agent"] = agent
		}
		err := runUrProgramEditOn(t.Context(), cli, options, func(ctx context.Context, editor, path string) error {
			text, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if string(text) != before {
				t.Errorf("the editor opened %q, not %q", text, before)
			}
			if editorErr != nil {
				return editorErr
			}
			return os.WriteFile(path, []byte(after), 0o600)
		})
		if strings.Contains(stdout.String(), "PRIVATE") {
			t.Error("the instructions reached standard output")
		}
		return stdout.String(), err
	}
	for name, unsaved := range map[string]func() (string, error){
		"a no":          func() (string, error) { return edit("", "PRIVATE lead text.", "PRIVATE new text.", nil, "n") },
		"the same text": func() (string, error) { return edit("", "PRIVATE lead text.", "PRIVATE lead text.", nil) },
	} {
		if out, err := unsaved(); err != nil || out != "Nothing changed.\n" || len(edits) != 0 {
			t.Fatalf("%s: %q %v, %d edits", name, out, err, len(edits))
		}
	}
	if _, err := edit("nobody", "", "x", nil, "y"); !errors.Is(err, sidecar.ErrProgramInvalid) || !strings.Contains(err.Error(), "lead, checker") {
		t.Fatalf("an agent it has not: %v", err)
	}
	if _, err := edit("", "PRIVATE lead text.", "", failed, "y"); !errors.Is(err, failed) || len(edits) != 0 {
		t.Fatalf("a failed editor: %v, %d edits", err, len(edits))
	}

	out, err := edit("", "PRIVATE lead text.", "PRIVATE new text.", nil, "y")
	if err != nil || out != "Program "+program.String()+"'s new runs use the new instructions.\n" || len(edits) != 1 {
		t.Fatalf("the edit: %q %v, %d edits", out, err, len(edits))
	}
	if got := edits[0]; got.Program != program.String() || got.Version != version.String() || got.Agent != "lead" ||
		got.Instructions == nil || *got.Instructions != "PRIVATE new text." {
		t.Fatalf("the edit sent %+v", got)
	}
	if shown := tty.written.String(); !strings.Contains(shown, "PRIVATE new text.") || !strings.Contains(shown, "Save these as lead's instructions") {
		t.Fatalf("the terminal shows %q", shown)
	}
	// clearing another agent's text of a scheduled program says that its schedule waits
	reapprove = true
	out, err = edit("checker", "", "PRIVATE check.", nil, "y")
	if err != nil || !strings.Contains(out, "ur program schedule "+program.String()) || len(edits) != 2 || edits[1].Agent != "checker" {
		t.Fatalf("the scheduled program's edit: %q %v", out, err)
	}
}
