package main

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// ur program share prints the sheet on /dev/tty alone, files kind 28 only after a yes typed there, waits while it is
// pending, asking the daemon again with the same review, and prints the link on stdout once it is approved and written;
// a no files nothing.
func TestUrProgramSharePrintsLinkOnceApproved(t *testing.T) {
	for _, method := range []string{sidecar.DaemonMethodProgramShareReview, sidecar.DaemonMethodProgramShare, sidecar.DaemonMethodProgramUnshare} {
		if slices.Contains(nativeHostRelayedMethods, method) {
			t.Fatalf("native-host relays %s", method)
		}
	}
	program := sidecar.NewId()
	approval := sidecar.NewId()
	const link = "https://programs-xzc4wjqf.net.example/abcdefghijklmnopqrstuvwxyz"
	reviews := []*sidecar.DaemonProgramShareReviewParams{}
	shares := []*sidecar.DaemonProgramShareParams{}
	confirmedShares := []bool{}
	pendingLeft := 0
	directory := shortTestDirectory(t)
	started := startTestUrDaemon(t, directory, func(daemon *sidecar.Daemon) {
		for _, method := range []*sidecar.DaemonMethod{
			{Name: sidecar.DaemonMethodProgramShareReview, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.DaemonProgramShareReviewParams{}
				if err := json.Unmarshal(call.Params, params); err != nil {
					return nil, err
				}
				reviews = append(reviews, params)
				return &sidecar.ProgramShareReview{
					ReviewId: "synthetic-review", ProgramId: program, Name: "Weekly‮ report", Description: "Reviews the week.",
					Agents:  []sidecar.ProgramExportSheetAgent{{Name: "drafter", Model: "model-a"}},
					Counts:  []*sidecar.ProgramShareCount{{Category: "agents", Count: 1}},
					Removed: []sidecar.ProgramExportRemoved{}, Audience: "anyone", Link: link, ShareId: "abcdefghijklmnopqrstuvwxyz",
					AgentxSha256: "ab12", AgentxByteCount: 321, Warning: sidecar.ProgramCommunityServingNoneAlwaysOn,
					Expires: time.Unix(1_800_000_000, 0),
				}, nil
			}},
			{Name: sidecar.DaemonMethodProgramShare, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.DaemonProgramShareParams{}
				if err := json.Unmarshal(call.Params, params); err != nil {
					return nil, err
				}
				shares = append(shares, params)
				confirmedShares = append(confirmedShares, call.Confirmed)
				if 0 < pendingLeft {
					pendingLeft--
					return &sidecar.ProgramShareResult{State: sidecar.ProgramShareStatePending, ApprovalId: &approval,
						ShareId: "abcdefghijklmnopqrstuvwxyz", Link: link}, nil
				}
				entry := sidecar.NewId()
				return &sidecar.ProgramShareResult{State: sidecar.ProgramShareStateShared, ShareId: "abcdefghijklmnopqrstuvwxyz",
					Link: link, EntryId: &entry}, nil
			}},
		} {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	waits := 0
	previousWait := urProgramShareWait
	urProgramShareWait = func(ctx context.Context, timeout time.Duration) error {
		waits++
		return nil
	}
	t.Cleanup(func() { urProgramShareWait = previousWait })
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	args := []string{"ur", "program", "share", program.String()}

	tty := &testTty{lines: []string{"n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), args); code != urExitOk || stdout.String() != "Nothing shared.\n" || len(shares) != 0 {
		t.Fatalf("a no: exit %d, stdout %q, stderr %q, shares %d", code, stdout.String(), stderr.String(), len(shares))
	}
	shown := tty.written.String()
	for _, want := range []string{"Weekly", "drafter  model-a", "Holds: agents 1", "History: not included", link,
		"no device that is always on serves this share", "Share this program?"} {
		if !strings.Contains(shown, want) {
			t.Errorf("the terminal lacks %q: %q", want, shown)
		}
	}
	if strings.ContainsRune(shown, '‮') {
		t.Error("the sheet printed the name's direction control")
	}

	stdout.Reset()
	stderr.Reset()
	tty.lines = []string{"y"}
	pendingLeft = 2
	if code := cli.main(t.Context(), append(args, "--description=Folds our sheets.")); code != urExitOk {
		t.Fatalf("a yes: exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
	if len(shares) != 3 || waits != 2 || !slices.Equal(confirmedShares, []bool{true, true, true}) ||
		slices.ContainsFunc(shares, func(params *sidecar.DaemonProgramShareParams) bool { return params.Review != "synthetic-review" }) {
		t.Fatalf("the filings: %+v, %d waits", shares, waits)
	}
	if len(reviews) != 2 || reviews[0].Description != "" || reviews[1].Description != "Folds our sheets." {
		t.Fatalf("the reviews asked for: %+v", reviews)
	}
	if out := stdout.String(); out != "Shared program "+program.String()+": "+link+"\n" {
		t.Fatalf("stdout: %q", out)
	}
	if !strings.Contains(stderr.String(), "Waiting for approval "+approval.String()) || strings.Count(stderr.String(), "Waiting") != 1 {
		t.Fatalf("stderr: %q", stderr.String())
	}
}

// ur program unshare sends one share, or --all of a program's, as the person's act, and prints what it revoked.
func TestUrProgramUnshareRevokes(t *testing.T) {
	program := sidecar.NewId()
	unshares := []*sidecar.DaemonProgramUnshareParams{}
	directory := shortTestDirectory(t)
	started := startTestUrDaemon(t, directory, func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodProgramUnshare,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.DaemonProgramUnshareParams{}
				if err := json.Unmarshal(call.Params, params); err != nil {
					return nil, err
				}
				unshares = append(unshares, params)
				if params.All {
					return &sidecar.ProgramUnshareResult{Revoked: []string{}}, nil
				}
				return &sidecar.ProgramUnshareResult{Revoked: []string{params.Share}}, nil
			}}); err != nil {
			t.Fatal(err)
		}
	})
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	if code := cli.main(t.Context(), []string{"ur", "program", "unshare", "abcdefghijklmnopqrstuvwxyz"}); code != urExitOk ||
		stdout.String() != "Revoked share abcdefghijklmnopqrstuvwxyz.\n" {
		t.Fatalf("one share: exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	if code := cli.main(t.Context(), []string{"ur", "program", "unshare", "--all=" + program.String()}); code != urExitOk ||
		stdout.String() != "No active share to revoke.\n" {
		t.Fatalf("all: exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
	if len(unshares) != 2 || unshares[0].Share != "abcdefghijklmnopqrstuvwxyz" || unshares[0].All ||
		unshares[1].Program != program.String() || !unshares[1].All || unshares[1].Share != "" {
		t.Fatalf("the calls: %+v", unshares)
	}
}

// A person can keep the link without being told that the page is live.
func TestUrProgramShareUnavailableHost(t *testing.T) {
	review := &sidecar.ProgramShareReview{ProgramId: sidecar.NewId(), Warning: sidecar.ProgramCommunityServingProofRequired,
		Link: "https://programs-xzc4wjqf.net.example/share"}
	shown := urProgramShareSheetText(review)
	if !strings.Contains(shown, review.Link) || !strings.Contains(shown, "link is unavailable") || strings.Contains(shown, "Served by:") {
		t.Fatal(shown)
	}
}
