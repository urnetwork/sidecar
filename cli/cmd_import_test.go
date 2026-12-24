// The local command is independent of program import's .agentx CLI. A dry run
// never opens a terminal, and only the tty answer authorizes a Get.

package main

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A fixture daemon accepts the pinned review only, and records each approval request.
func TestUrImportReviewAndGet(t *testing.T) {
	previews := 0
	gets := 0
	commit := strings.Repeat("a", 40)
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodComputeDisclosureList, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return &sidecar.ComputeDisclosureList{Disclosures: []*sidecar.ComputeDisclosureView{{Id: "import:enclave", Version: 1, Asks: true, Covered: true}, {Id: "enclave:hippius", Version: 1, Asks: true, Covered: true}}}, nil
		}}); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{sidecar.DaemonMethodPackDetect, sidecar.DaemonMethodPackGet} {
			err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				var request sidecar.ProgramPackRequest
				if json.Unmarshal(call.Params, &request) != nil {
					return nil, sidecar.ErrProgramImportTree
				}
				if name == sidecar.DaemonMethodPackGet {
					if !call.Confirmed || request.Input != "" || request.Reference == nil || request.Reference.Fields.GetCommit() != commit || request.Offer == nil || request.Offer.Provider != "hippius" || request.Offer.PricePerHour != 120_000_000 {
						return nil, sidecar.ErrProgramImportTree
					}
					gets++
					return &sidecar.ProgramImportProgress{Phase: "ready"}, nil
				}
				values := request.Options
				if call.Confirmed || request.Input != "fixtures/folding" || !values.Items["setup"] || values.Items["hooks"] || values.Env["COLOR"] != "blue" || values.BudgetMonth != 1_500_000_000 || values.IdleStop != 45 || values.SetupMinutes != 50 || values.Repo != "none" || !slices.Equal(values.RuntimeHosts, []string{"one.example.org", "two.example.org"}) {
					return nil, sidecar.ErrProgramImportTree
				}
				previews++
				return &sidecar.ProgramPackReview{Offer: &sidecar.ProgramImportOffer{Provider: "hippius", Label: "AP", PricePerHour: 120_000_000}, Reference: &sidecar.ProgramImportReference{Name: "folding", Fields: &protocol.ImportFields{Source: "https://example.org/folding.git", Harness: "claude", Commit: commit, SetupMinutes: 50}}, Notices: []string{"note\u202e"}}, nil
			}})
			if err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	tty := &testTty{lines: []string{"n", "y"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	args := []string{"ur", "import", "fixtures/folding", "--on", "setup", "--off", "hooks", "--env", "COLOR=blue", "--budget", "1.50", "--idle", "45", "--setup-minutes", "50", "--no-repo", "--egress", "hosts:one.example.org,two.example.org"}
	if code := cli.main(t.Context(), append(args, "--dry-run")); code != urExitOk || !strings.Contains(stdout.String(), commit) || !strings.Contains(stdout.String(), "\nSetup at most 50 minutes\n") || strings.ContainsRune(stdout.String(), '\u202e') || tty.written.Len() != 0 || gets != 0 {
		t.Fatal(code, stdout.String(), stderr.String())
	}
	for _, minutes := range []string{"0", "-20", "an hour"} {
		if code := cli.main(t.Context(), []string{"ur", "import", "fixtures/folding", "--dry-run", "--setup-minutes=" + minutes}); code == urExitOk || previews != 1 {
			t.Fatal(minutes, code, previews)
		}
	}
	for _, expected := range []int{0, 1} {
		if code := cli.main(t.Context(), args); code != urExitOk || gets != expected || !strings.Contains(tty.written.String(), "Import folding into its own enclave? [y/N]") {
			t.Fatal(code, gets, tty.written.String(), stderr.String())
		}
	}
	if previews != 3 || !strings.Contains(stdout.String(), "ready") {
		t.Fatal(previews, stdout.String())
	}
}

// The review shows an hour's and a million tokens' price as they are: rounded to cents, a room of $0.024 an hour reads as
// a sixth cheaper and a small model's cached input as free (§43.13).
func TestUrImportPrices(t *testing.T) {
	text := urImportText(&sidecar.ProgramPackReview{
		Offer: &sidecar.ProgramImportOffer{Provider: "cathedral", PricePerHour: 24_000_000, ModelPrice: sidecar.ProgramImportModelPrice{
			Model: "small-model", InputNanoUsdPerMillion: 46_800_000, CachedInputNanoUsdPerMillion: 4_680_000, OutputNanoUsdPerMillion: 1_500_000_000,
		}},
		Reference: &sidecar.ProgramImportReference{Name: "folding", Fields: &protocol.ImportFields{Model: "small-model", BudgetMonth: 1_000_000_000}},
	})
	for _, want := range []string{"$0.024 per running hour", "Per million tokens $0.0468 input, $0.00468 cached input, $1.50 output", "$1.00 a month, nothing while stopped"} {
		if !strings.Contains(text, want) {
			t.Fatalf("the review doesn't say %q:\n%s", want, text)
		}
	}
}

// A missing policy or an unanswered first-use notice cannot turn a typed
// answer for the import into an acknowledgment of its reach.
func TestUrImportNotices(t *testing.T) {
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodComputeDisclosureList, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return &sidecar.ComputeDisclosureList{Disclosures: []*sidecar.ComputeDisclosureView{
				{Id: "import:enclave", Version: 1, Asks: true, Summary: "This import can read your repositories."},
			}}, nil
		}}); err != nil {
			t.Fatal(err)
		}
	})
	cli, _, _ := newTestUrCli(started.socketPath)
	tty := &testTty{lines: []string{"y"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	offer := &sidecar.ProgramImportOffer{Provider: "hippius", Label: "AP", PricePerHour: 120_000_000}
	if err := urImportNotices(t.Context(), cli, "", nil); err == nil || tty.written.Len() != 0 {
		t.Fatal("no offer")
	}
	if err := urImportNotices(t.Context(), cli, "", offer); err != errUrDisclosuresNotNow ||
		!strings.Contains(tty.written.String(), "This import can read your repositories.") {
		t.Fatal("first-use answer", err, tty.written.String())
	}
}
