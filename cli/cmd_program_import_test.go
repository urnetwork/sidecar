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

// ur program import prints the sheet on /dev/tty alone, asks for a refused agent's model there unless --model gave it,
// and imports only after a yes typed there: a no imports nothing, a yes sends program.import confirmed with the
// reviewed id and the person's model, a model the sheet does not offer is refused before any import, and the review is
// asked on the terminal only where the daemon refuses it unconfirmed.
func TestUrProgramImportReviewsOnTty(t *testing.T) {
	for _, method := range []string{sidecar.DaemonMethodProgramImportReview, sidecar.DaemonMethodProgramImport,
		sidecar.DaemonMethodProgramTrustReview, sidecar.DaemonMethodProgramTrust} {
		if slices.Contains(nativeHostRelayedMethods, method) {
			t.Fatalf("native-host relays %s", method)
		}
	}
	program := sidecar.NewId()
	reviews := []*sidecar.DaemonProgramImportReviewParams{}
	reviewConfirmed := []bool{}
	imports := []*sidecar.DaemonProgramImportParams{}
	importConfirmed := []bool{}
	underHarness := false
	directory := shortTestDirectory(t)
	started := startTestUrDaemon(t, directory, func(daemon *sidecar.Daemon) {
		for _, method := range []*sidecar.DaemonMethod{
			{Name: sidecar.DaemonMethodProgramImportReview, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.DaemonProgramImportReviewParams{}
				if err := json.Unmarshal(call.Params, params); err != nil {
					return nil, err
				}
				reviews = append(reviews, params)
				reviewConfirmed = append(reviewConfirmed, call.Confirmed)
				if underHarness && !call.Confirmed {
					return nil, sidecar.ErrProgramPersonAct
				}
				return &sidecar.ProgramImportReview{
					ReviewId: "synthetic-review", Sha256: "ab12cd", FileKind: sidecar.ProgramKindPrompt, Name: "Weekly‮ report",
					Entry: "lead",
					Agents: []sidecar.ProgramImportSheetAgent{
						{Name: "lead", Role: "Writes it", Model: "model-a", Profile: sidecar.HarnessProfileLocal,
							FileProfile: sidecar.HarnessProfileEnclave, Tools: []string{"file_read"}, DroppedTools: []string{"shell"},
							FileBudget: &sidecar.ProgramImportSheetBudget{DayNanoUsd: 6_000_000_000},
							Budget:     &sidecar.ProgramImportSheetBudget{DayNanoUsd: 5_000_000_000}, BudgetCapped: true},
						{Name: "checker", Role: "Checks it", Model: "model-refused", ModelRefused: true,
							Check: sidecar.ProgramRunRefusedModel, Profile: sidecar.HarnessProfileLocal, ProfileTools: true},
					},
					Models:   []string{"model-a", "model-b"},
					Schedule: &sidecar.ProgramImportSchedule{Trigger: "daily 09:00", Runner: "desktop", Off: true},
					History:  sidecar.ProgramImportHistory{InFile: true, ByteCount: 4096, Untrusted: true},
					Expires:  time.Unix(1_800_000_000, 0),
				}, nil
			}},
			{Name: sidecar.DaemonMethodProgramImport, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.DaemonProgramImportParams{}
				if err := json.Unmarshal(call.Params, params); err != nil {
					return nil, err
				}
				imports = append(imports, params)
				importConfirmed = append(importConfirmed, call.Confirmed)
				return &sidecar.ProgramImportResult{ProgramId: program, Kind: sidecar.ProgramKindImported, Name: "Weekly report",
					Source: "ab12cd"}, nil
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
	args := []string{"ur", "program", "import", "weekly.agentx"}

	// the model asked on the terminal, then a no
	tty := &testTty{lines: []string{"model-b", "n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), args); code != urExitOk || stdout.String() != "Nothing imported.\n" || len(imports) != 0 ||
		!slices.Equal(reviewConfirmed, []bool{false}) || reviews[0].Path != filepath.Join(workDirectory, "weekly.agentx") {
		t.Fatalf("a no: exit %d, stdout %q, stderr %q, reviews %+v, imports %d", code, stdout.String(), stderr.String(), reviews,
			len(imports))
	}
	shown := tty.written.String()
	for _, want := range []string{"Weekly", "File SHA-256: ab12cd", "lead: Writes it", "model  model-refused (refused here",
		"dropped, beyond the local profile: shell", "$5.00 a day", "capped by your ceilings", "daily 09:00 on desktop, arriving off",
		"History: 4096 bytes, untrusted, stay in the file", "Pick one of: model-a, model-b", "Import this program?"} {
		if !strings.Contains(shown, want) {
			t.Errorf("the terminal lacks %q: %q", want, shown)
		}
	}
	if strings.ContainsRune(shown, '‮') {
		t.Error("the sheet printed the name's direction control")
	}

	// --model gives the choice, and a yes imports
	stdout.Reset()
	tty.written.Reset()
	tty.lines = []string{"y"}
	if code := cli.main(t.Context(), append(slices.Clone(args), "--model=checker=model-b")); code != urExitOk || len(imports) != 1 ||
		!slices.Equal(importConfirmed, []bool{true}) || imports[0].Review != "synthetic-review" || imports[0].Models["checker"] != "model-b" {
		t.Fatalf("a yes: exit %d, stdout %q, stderr %q, imports %+v", code, stdout.String(), stderr.String(), imports)
	}
	if out := stdout.String(); !strings.HasPrefix(out, "Imported program "+program.String()+", Weekly report, untrusted") ||
		!strings.Contains(out, "ur program trust "+program.String()) || strings.Contains(out, "File SHA-256") {
		t.Fatalf("stdout carried the sheet or no result: %q", out)
	}

	// a model the sheet does not offer is refused before any import
	stdout.Reset()
	tty.lines = []string{"model-z"}
	if code := cli.main(t.Context(), args); code == urExitOk || len(imports) != 1 {
		t.Fatalf("a model not offered: exit %d, stdout %q, imports %d", code, stdout.String(), len(imports))
	}

	// under a harness the review itself is asked on the terminal first
	underHarness = true
	stdout.Reset()
	tty.lines = []string{"y", "model-a", "n"}
	if code := cli.main(t.Context(), args); code != urExitOk || stdout.String() != "Nothing imported.\n" || len(imports) != 1 ||
		!slices.Equal(reviewConfirmed[len(reviewConfirmed)-2:], []bool{false, true}) {
		t.Fatalf("under a harness: exit %d, stdout %q, stderr %q, reviews %v", code, stdout.String(), stderr.String(), reviewConfirmed)
	}

	// no terminal: nothing is imported
	underHarness = false
	stdout.Reset()
	cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal in this test") }
	if code := cli.main(t.Context(), append(slices.Clone(args), "--model=checker=model-b")); code == urExitOk || len(imports) != 1 {
		t.Fatalf("no terminal: exit %d, stdout %q, imports %d", code, stdout.String(), len(imports))
	}

	// a --model that is not <agent>=<model> is refused before any call
	cli.openTty = func() (urTty, error) { return tty, nil }
	calls := len(reviews)
	if code := cli.main(t.Context(), append(slices.Clone(args), "--model=checker")); code == urExitOk || len(reviews) != calls {
		t.Fatalf("a bad --model: exit %d, reviews %d", code, len(reviews))
	}
}

// ur program trust prints every agent's instructions on /dev/tty, each line sanitized, never on stdout, and trusts the
// version read only after a yes typed there: a no trusts nothing, a trusted program is not asked, and the review is
// asked on the terminal only where the daemon refuses it unconfirmed.
func TestUrProgramTrustPrintsInstructionsOnTty(t *testing.T) {
	program := sidecar.NewId()
	version := sidecar.NewId()
	trusted := false
	reviewConfirmed := []bool{}
	trusts := []*sidecar.DaemonProgramTrustParams{}
	trustConfirmed := []bool{}
	underHarness := false
	directory := shortTestDirectory(t)
	started := startTestUrDaemon(t, directory, func(daemon *sidecar.Daemon) {
		for _, method := range []*sidecar.DaemonMethod{
			{Name: sidecar.DaemonMethodProgramTrustReview, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				reviewConfirmed = append(reviewConfirmed, call.Confirmed)
				if underHarness && !call.Confirmed {
					return nil, sidecar.ErrProgramPersonAct
				}
				return &sidecar.ProgramTrustReview{ProgramId: program, Kind: sidecar.ProgramKindImported, Name: "Weekly report",
					Source: "ab12cd", Version: version, Trusted: trusted, Agents: []sidecar.ProgramTrustAgent{
						{Name: "lead", Role: "Writes it", Model: "model-a",
							Instructions: "Write the weekly report.\nThen launch checker.\x1b[2J‮"},
						{Name: "checker", Role: "Checks it", Model: "model-b"},
					}}, nil
			}},
			{Name: sidecar.DaemonMethodProgramTrust, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.DaemonProgramTrustParams{}
				if err := json.Unmarshal(call.Params, params); err != nil {
					return nil, err
				}
				trusts = append(trusts, params)
				trustConfirmed = append(trustConfirmed, call.Confirmed)
				return &sidecar.ProgramTrustResult{ProgramId: program, Trusted: true, Changed: true}, nil
			}},
		} {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	args := []string{"ur", "program", "trust", program.String()}

	tty := &testTty{lines: []string{"n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), args); code != urExitOk || stdout.String() != "Nothing changed.\n" || len(trusts) != 0 {
		t.Fatalf("a no: exit %d, stdout %q, stderr %q, trusts %d", code, stdout.String(), stderr.String(), len(trusts))
	}
	shown := tty.written.String()
	for _, want := range []string{"Read each agent's instructions", "== lead, Writes it, on model-a", "   Write the weekly report.",
		"   Then launch checker.", "== checker, Checks it, on model-b", "(no instructions)", "Trust program " + program.String() + "?"} {
		if !strings.Contains(shown, want) {
			t.Errorf("the terminal lacks %q: %q", want, shown)
		}
	}
	if strings.ContainsRune(shown, '‮') || strings.ContainsRune(shown, '\x1b') {
		t.Error("the instructions printed a control character")
	}

	stdout.Reset()
	tty.written.Reset()
	tty.lines = []string{"y"}
	if code := cli.main(t.Context(), args); code != urExitOk || len(trusts) != 1 || !slices.Equal(trustConfirmed, []bool{true}) ||
		trusts[0].Program != program.String() || trusts[0].Version != version.String() {
		t.Fatalf("a yes: exit %d, stdout %q, stderr %q, trusts %+v", code, stdout.String(), stderr.String(), trusts)
	}
	if out := stdout.String(); out != "Program "+program.String()+" is trusted.\n" {
		t.Fatalf("stdout: %q", out)
	}

	// under a harness the instructions are shown only after a yes on the terminal
	underHarness = true
	stdout.Reset()
	tty.lines = []string{"n"}
	if code := cli.main(t.Context(), args); code != urExitOk || stdout.String() != "Nothing changed.\n" || len(trusts) != 1 ||
		!slices.Equal(reviewConfirmed[len(reviewConfirmed)-1:], []bool{false}) {
		t.Fatalf("under a harness: exit %d, stdout %q, reviews %v", code, stdout.String(), reviewConfirmed)
	}

	// a trusted program is not asked
	underHarness = false
	trusted = true
	stdout.Reset()
	tty.lines = nil
	if code := cli.main(t.Context(), args); code != urExitOk || stdout.String() != "Program "+program.String()+" is trusted already.\n" ||
		len(trusts) != 1 {
		t.Fatalf("trusted already: exit %d, stdout %q, trusts %d", code, stdout.String(), len(trusts))
	}
}
