package main

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// ur program export prints the sheet on /dev/tty alone and writes only after a yes typed there: a no writes nothing, a
// yes sends program.export confirmed with the reviewed id and an absolute path, no terminal writes nothing, and the
// review is asked on the terminal only where the daemon refuses it unconfirmed.
func TestUrProgramExportAsksOnTty(t *testing.T) {
	for _, method := range []string{sidecar.DaemonMethodProgramExportReview, sidecar.DaemonMethodProgramExport} {
		if slices.Contains(nativeHostRelayedMethods, method) {
			t.Fatalf("native-host relays %s", method)
		}
	}
	program := sidecar.NewId()
	reviews := []bool{}
	exports := []*sidecar.DaemonProgramExportParams{}
	exportConfirmed := []bool{}
	underHarness := false
	directory := shortTestDirectory(t)
	started := startTestUrDaemon(t, directory, func(daemon *sidecar.Daemon) {
		for _, method := range []*sidecar.DaemonMethod{
			{Name: sidecar.DaemonMethodProgramExportReview, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				reviews = append(reviews, call.Confirmed)
				if underHarness && !call.Confirmed {
					return nil, sidecar.ErrProgramPersonAct
				}
				return &sidecar.ProgramExportReview{
					ReviewId: "synthetic-review", ProgramId: program, Kind: sidecar.ProgramKindPrompt, Name: "Weekly‮ report",
					Agents:  []sidecar.ProgramExportSheetAgent{{Name: "drafter", Model: "model-a"}},
					Removed: []sidecar.ProgramExportRemoved{{Rule: sidecar.SecretMatchCredential, Count: 2}}, RemovedCount: 2,
					Expires: time.Unix(1_800_000_000, 0),
				}, nil
			}},
			{Name: sidecar.DaemonMethodProgramExport, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.DaemonProgramExportParams{}
				if err := json.Unmarshal(call.Params, params); err != nil {
					return nil, err
				}
				exports = append(exports, params)
				exportConfirmed = append(exportConfirmed, call.Confirmed)
				return &sidecar.ProgramExportResult{ProgramId: program, Path: params.Path, ByteCount: 321, Sha256: "ab12"}, nil
			}},
		} {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	workDirectory := t.TempDir()
	cli.cwd = func() (string, error) { return workDirectory, nil }
	args := []string{"ur", "program", "export", program.String(), "-o", "weekly.agentx"}

	tty := &testTty{lines: []string{"n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), args); code != urExitOk || stdout.String() != "Nothing exported.\n" || len(exports) != 0 ||
		!slices.Equal(reviews, []bool{false}) {
		t.Fatalf("a no: exit %d, stdout %q, stderr %q, reviews %v, exports %d", code, stdout.String(), stderr.String(), reviews, len(exports))
	}
	shown := tty.written.String()
	for _, want := range []string{"Weekly", "drafter  model-a", "History: not included", "Removed: 2 matches", "credential 2",
		"Write this export to " + filepath.Join(workDirectory, "weekly.agentx") + "?"} {
		if !strings.Contains(shown, want) {
			t.Errorf("the terminal lacks %q: %q", want, shown)
		}
	}
	if strings.ContainsRune(shown, '‮') {
		t.Error("the sheet printed the name's direction control")
	}

	stdout.Reset()
	tty.written.Reset()
	tty.lines = []string{"y"}
	if code := cli.main(t.Context(), args); code != urExitOk || len(exports) != 1 || !slices.Equal(exportConfirmed, []bool{true}) ||
		exports[0].Review != "synthetic-review" || exports[0].Path != filepath.Join(workDirectory, "weekly.agentx") {
		t.Fatalf("a yes: exit %d, stdout %q, stderr %q, exports %+v", code, stdout.String(), stderr.String(), exports)
	}
	if out := stdout.String(); !strings.HasPrefix(out, "Exported program "+program.String()+" to ") || strings.Contains(out, "drafter") ||
		strings.Contains(out, "Removed") {
		t.Fatalf("stdout carried the sheet or no result: %q", out)
	}

	// under a harness the review itself is asked on the terminal first
	underHarness = true
	stdout.Reset()
	tty.lines = []string{"y", "n"}
	if code := cli.main(t.Context(), args); code != urExitOk || stdout.String() != "Nothing exported.\n" || len(exports) != 1 ||
		!slices.Equal(reviews, []bool{false, false, false, true}) {
		t.Fatalf("under a harness: exit %d, stdout %q, stderr %q, reviews %v", code, stdout.String(), stderr.String(), reviews)
	}

	// no terminal: nothing is written
	underHarness = false
	stdout.Reset()
	cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal in this test") }
	if code := cli.main(t.Context(), args); code == urExitOk || len(exports) != 1 {
		t.Fatalf("no terminal: exit %d, stdout %q, exports %d", code, stdout.String(), len(exports))
	}

	// no -o, and a file named where the program goes, are refused before any call
	cli.openTty = func() (urTty, error) { return tty, nil }
	calls := len(reviews)
	for _, bad := range [][]string{
		{"ur", "program", "export", program.String()},
		{"ur", "program", "export", "-o", "weekly.agentx", program.String()},
	} {
		stderr.Reset()
		if code := cli.main(t.Context(), bad); code == urExitOk || len(reviews) != calls {
			t.Errorf("%v: exit %d, stderr %q, reviews %d", bad, code, stderr.String(), len(reviews))
		}
	}
}
