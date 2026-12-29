// Terminal coverage for template preview, update and install.
package cli

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The gallery works without a daemon and carries only verified release metadata.
func TestUrProgramTemplates(t *testing.T) {
	cli, stdout, stderr := newTestUrCli("")
	if code := cli.main(t.Context(), []string{"ur", "program", "templates", "--json"}); code != urExitOk {
		t.Fatalf("%d %s", code, stderr.String())
	}
	var rows []sidecar.ProgramTemplateRow
	if err := json.Unmarshal(stdout.Bytes(), &rows); err != nil || len(rows) != 6 || rows[0].Id != "guardrails" || rows[1].Version == "" {
		t.Fatalf("%s %v", stdout.String(), err)
	}
}

// A dry run never takes a tty and a no never calls Install. A yes sends exactly the preview digest.
func TestUrProgramTemplateInstall(t *testing.T) {
	installs := 0
	previews := 0
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range []string{sidecar.DaemonMethodProgramTemplatePreview, sidecar.DaemonMethodProgramTemplateInstall} {
			err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: method, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				var request sidecar.ProgramTemplateRequest
				if json.Unmarshal(call.Params, &request) != nil || request.Template != "guardrails" || !request.Update && request.Repository != "acme/service" {
					return nil, sidecar.ErrProgramInvalid
				}
				if method == sidecar.DaemonMethodProgramTemplatePreview {
					previews++
					if call.Confirmed || request.PreviewSha256 != "" {
						return nil, sidecar.ErrProgramInvalid
					}
					return &sidecar.ProgramTemplatePreview{Reviewers: map[string]sidecar.ProgramStandingReviewer{
						"helper": {Choice: "auto", Model: "review-model", Label: "A1", WorstCaseNanoUsd: 50, SameFamily: true},
					}, PreviewSha256: "synthetic-preview", CanInstall: true, Repository: "acme/service", Name: "Guardrails", Version: "1.0", Files: []sidecar.ProgramTemplateChange{{Path: ".golangci.yml", Action: "merge", Before: "old", After: "new\u202e"}}}, nil
				}
				if !call.Confirmed || request.PreviewSha256 != "synthetic-preview" {
					return nil, sidecar.ErrProgramInvalid
				}
				installs++
				return &sidecar.ProgramTemplateResult{Pending: "pending"}, nil
			}})
			if err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	args := []string{"ur", "program", "new", "--template", "guardrails", "--repo", "acme/service"}
	tty := &testTty{lines: []string{"n", "y"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	for _, dry := range [][]string{append(args, "--dry-run"), {"ur", "program", "update", "guardrails", "--dry-run"}} {
		if code := cli.main(t.Context(), dry); code != urExitOk || !strings.Contains(stdout.String(), "- old") || strings.ContainsRune(stdout.String(), '\u202e') || tty.written.Len() != 0 || installs != 0 {
			t.Fatalf("%d stdout %q stderr %q", code, stdout.String(), stderr.String())
		}
		stdout.Reset()
	}
	for _, want := range []int{0, 1} {
		if code := cli.main(t.Context(), args); code != urExitOk || installs != want || !strings.Contains(tty.written.String(), ".golangci.yml") ||
			!strings.Contains(tty.written.String(), "review-model") || !strings.Contains(tty.written.String(), "Same family") || !strings.Contains(tty.written.String(), "Two checks") {
			t.Fatalf("exit %d installs %d tty %q stderr %q", code, installs, tty.written.String(), stderr.String())
		}
	}
	if previews != 4 || !strings.Contains(stdout.String(), "pending") {
		t.Fatal("approval receipt", stdout.String())
	}
}

// A skill to practice goes to the daemon with the model that drafts its tasks, and the preview prints both before anybody
// is asked. A library can't be taught beside it.
func TestUrProgramTemplatePractice(t *testing.T) {
	asked := []sidecar.ProgramTemplateRequest{}
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodProgramTemplatePreview, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			var request sidecar.ProgramTemplateRequest
			if err := json.Unmarshal(call.Params, &request); err != nil {
				return nil, err
			}
			asked = append(asked, request)
			return &sidecar.ProgramTemplatePreview{Name: "Eval suite", Drafts: &sidecar.ProgramTemplateDraftQuote{Model: "drafter", Label: "A1", ExtraNanoUsd: 600_000_000},
				Practice: &sidecar.ProgramTemplatePracticePreview{Skill: request.Practice, Path: ".agents/skills/lanterns/SKILL.md", TasksPath: ".ur/evals/tasks", Needed: 9, Drafts: 12, Sessions: 36, DraftNanoUsd: 7_200_000_000, MeasuredOn: 9, Runs: 81}}, nil
		}}); err != nil {
			t.Fatal(err)
		}
	})
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	args := []string{"ur", "program", "new", "--template=evals", "--repo=acme/service", "--drafts=drafter", "--practice=lanterns", "--dry-run"}
	if code := cli.main(t.Context(), args); code != urExitOk || len(asked) != 1 || asked[0].Practice != "lanterns" || asked[0].DraftModel != "drafter" || asked[0].Library != "" ||
		!strings.Contains(stdout.String(), "Practices the skill lanterns: drafter (A1) reads the repository") || !strings.Contains(stdout.String(), "Drafts 12 tasks in at most 36 sessions, for up to $7.20") {
		t.Fatalf("%d asked %+v, stdout %q stderr %q", code, asked, stdout.String(), stderr.String())
	}
	if code := cli.main(t.Context(), append(args, "--teach=widgetkit")); code == urExitOk || len(asked) != 1 {
		t.Error("a library and a skill were asked for together")
	}
}

// The file supplies its name. The review service supplies its separate provenance.
func TestUrProgramTemplateImportLabel(t *testing.T) {
	sheet := &sidecar.ProgramImportReview{FileKind: sidecar.ProgramKindTemplate, Name: "Guardrails", TemplateOrigin: "changed from Guardrails 1.0\u202e"}
	label := urProgramImportSheetText(sheet)
	if !strings.Contains(label, "changed from Guardrails 1.0") || strings.ContainsRune(label, '\u202e') {
		t.Errorf("unsafe import label %q", label)
	}
}

// A measured model's figures and line are words from the release. An unmeasured one gets neither.
func TestUrProgramTemplateMeasuredText(t *testing.T) {
	preview := &sidecar.ProgramTemplatePreview{Name: "Guardrails", CreatePriceNanoUsd: 90_000_000}
	if text := urProgramTemplateText(preview); strings.Contains(text, "In our tests") || !strings.Contains(text, "Runs in your agents' enclave, and you don't have one yet. Create remote harness, $0.09 an hour.") {
		t.Fatalf("unmeasured preview %q", text)
	}
	preview.Tests = &sidecar.ProgramTemplateTests{Summary: "In our tests, 80% of tasks finished with model-a."}
	preview.Line = &sidecar.ProgramTemplateLine{Path: "AGENTS.md", Text: "Run make lint before you finish", Summary: "In our tests, this line raised goodput by 20% with model-a."}
	text := urProgramTemplateText(preview)
	for _, want := range []string{preview.Tests.Summary, "Adds to AGENTS.md: Run make lint before you finish", preview.Line.Summary} {
		if !strings.Contains(text, want+"\n") {
			t.Errorf("%q is missing from %q", want, text)
		}
	}
}

// An install at a terminal ends with the first run's own line, so a pull request the person declined never reads as one
// that still waits for them.
func TestUrProgramTemplateEnd(t *testing.T) {
	program := sidecar.NewId()
	named := "Program " + program.String() + ", branch ur/guardrails/install\n"
	for name, one := range map[string]struct {
		result sidecar.ProgramTemplateResult
		text   string
	}{
		"pending":   {result: sidecar.ProgramTemplateResult{Pending: "request"}, text: "Waiting for approval request\n"},
		"running":   {result: sidecar.ProgramTemplateResult{Running: true}, text: "Approved. The first run is on its way: ur program show " + program.String() + "\n"},
		"parked":    {result: sidecar.ProgramTemplateResult{Parked: true}, text: "First run waiting for review. Nothing pushed.\n"},
		"declined":  {result: sidecar.ProgramTemplateResult{Parked: true, Words: "Guardrails: its pull request wasn't approved"}, text: "Guardrails: its pull request wasn't approved\n"},
		"delivered": {result: sidecar.ProgramTemplateResult{Parked: true, Pull: "8", Words: "Guardrails: installed in pull request #8"}, text: named + "Pull request #8\nGuardrails: installed in pull request #8\n"},
		"on evs":    {result: sidecar.ProgramTemplateResult{}, text: named},
	} {
		one.result.Program, one.result.Branch = program, "ur/guardrails/install"
		if text := urProgramTemplateEnd(&one.result); text != one.text {
			t.Errorf("%s ends with %q, not %q", name, text, one.text)
		}
	}
}

// An install the person approves, and the first run after it, take longer than a call may take: at the command and in the
// console alike only the connection is under CallTimeout. The daemon answers once the connection's time has passed.
func TestUrProgramTemplateInstallOutlastsTheCallTimeout(t *testing.T) {
	// the context of the newest connection, which ends as CallTimeout does
	var connecting atomic.Pointer[context.Context]
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range []*sidecar.DaemonMethod{
			{Name: sidecar.DaemonMethodProgramTemplatePreview, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return &sidecar.ProgramTemplatePreview{PreviewSha256: "synthetic-preview", CanInstall: true, Name: "Guardrails"}, nil
			}},
			{Name: sidecar.DaemonMethodProgramTemplateInstall, Confirm: true, Long: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				select {
				case <-(*connecting.Load()).Done():
					return &sidecar.ProgramTemplateResult{Pending: "review"}, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}},
		} {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	cli.settings.CallTimeout = 2 * time.Second
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y"}}, nil }
	dial := cli.dialDaemon
	cli.dialDaemon = func(ctx context.Context, socketPath string, hello *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
		connecting.Store(&ctx)
		return dial(ctx, socketPath, hello)
	}
	if code := cli.main(t.Context(), []string{"ur", "program", "new", "--template", "guardrails", "--repo", "acme/api"}); code != urExitOk || stdout.String() != "Waiting for approval review\n" {
		t.Errorf("the command: exit %d, %q, %q", code, stdout.String(), stderr.String())
	}

	view := &urHarnessView{cli: cli, network: "net", person: true}
	console, err := openUrTemplateConsole(view, "acme/api")
	if err != nil {
		t.Fatal(err)
	}
	console.preview = &sidecar.ProgramTemplatePreview{PreviewSha256: "synthetic-preview"}
	console.file(t.Context(), view)
	if console.message != "Waiting for approval review" {
		t.Errorf("the console: %q", console.message)
	}
}
