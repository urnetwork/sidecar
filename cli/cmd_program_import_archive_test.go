// A received single-reference .agentx uses the existing import review,
// terminal disclosures, question and pinned Get. It has no general Import.
package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The original file pin survives the daemon and the person's decision.
// A refused model override cannot turn this into an ordinary program.
func TestUrProgramImportSharedReference(t *testing.T) {
	commit := strings.Repeat("b", 40)
	reviews, disclosures, gets := 0, 0, 0
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range []*sidecar.DaemonMethod{
			{Name: sidecar.DaemonMethodProgramImportReview, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				var request sidecar.DaemonProgramImportReviewParams
				if json.Unmarshal(call.Params, &request) != nil || request.Path != "/fixture/folding.agentx" || request.Network != "recipient" {
					return nil, sidecar.ErrProgramImportSource
				}
				reviews++
				return &sidecar.ProgramImportReview{
					FileKind: sidecar.ProgramKindImport, Name: "folding", Sha256: strings.Repeat("a", 64),
					ProgramPackReview: &sidecar.ProgramPackReview{
						Reference: &sidecar.ProgramImportReference{Name: "folding", Task: "build", Fields: &protocol.ImportFields{
							Source: "https://example.org/folding.git", Harness: "codex", Commit: commit, Model: "fixture-model",
						}},
						Offer:   &sidecar.ProgramImportOffer{Provider: "hippius", Label: "AP", PricePerHour: 120_000_000},
						Notices: []string{"check the licence\u202e"},
					},
				}, nil
			}},
			{Name: sidecar.DaemonMethodComputeDisclosureList, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				disclosures++
				return &sidecar.ComputeDisclosureList{Disclosures: []*sidecar.ComputeDisclosureView{
					{Id: "import:enclave", Version: 1, Asks: true, Covered: true},
					{Id: "enclave:hippius", Version: 1, Asks: true, Covered: true},
				}}, nil
			}},
			{Name: sidecar.DaemonMethodPackGet, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				var request sidecar.ProgramPackRequest
				if json.Unmarshal(call.Params, &request) != nil || !call.Confirmed || request.Network != "recipient" ||
					request.Input != "" || request.Ref != "" || request.Reference == nil || request.Reference.Fields.GetCommit() != commit ||
					request.Offer == nil || request.Offer.Provider != "hippius" || request.Offer.PricePerHour != 120_000_000 {
					return nil, sidecar.ErrProgramImportTree
				}
				gets++
				return &sidecar.ProgramImportProgress{Phase: "ready"}, nil
			}},
		} {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	tty := &testTty{lines: []string{"n", "y"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	args := []string{"ur", "program", "import", "/fixture/folding.agentx", "--network=recipient"}
	if code := cli.main(t.Context(), append(args, "--model=lead=other")); code == urExitOk || disclosures != 0 || tty.written.Len() != 0 || gets != 0 {
		t.Fatal("accepted an ordinary model override", code)
	}
	for _, expected := range []int{0, 1} {
		if code := cli.main(t.Context(), args); code != urExitOk || gets != expected {
			t.Fatal(code, gets, stderr.String())
		}
	}
	shown := tty.written.String()
	if reviews != 3 || disclosures != 4 || !strings.Contains(shown, commit) || !strings.Contains(shown, "check the licence") ||
		strings.ContainsRune(shown, '\u202e') || strings.Contains(shown, "Import this program?") ||
		strings.Count(shown, "Import folding into its own enclave? [y/N]") != 2 ||
		strings.Contains(stdout.String(), commit) || !strings.Contains(stdout.String(), "ready") {
		t.Fatal(reviews, disclosures, shown, stdout.String())
	}
}
