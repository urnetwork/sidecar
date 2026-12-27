package cli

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
	for _, method := range []string{sidecar.DaemonMethodProgramShareReview, sidecar.DaemonMethodProgramShare, sidecar.DaemonMethodProgramUnshare,
		sidecar.DaemonMethodProgramShareNarrow} {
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
					Removed: []sidecar.ProgramExportRemoved{}, Audience: "team", Link: link, ShareId: "abcdefghijklmnopqrstuvwxyz",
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
		"Who sees the graph and the file: your network's members, signed in",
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
	if !strings.Contains(stderr.String(), "Waiting for approval "+approval.String()+": run ur approve "+approval.String()) || strings.Count(stderr.String(), "Waiting") != 1 {
		t.Fatalf("stderr: %q", stderr.String())
	}
}

// ur program share --audience=anyone asks the daemon for a share with any URnetwork account and shows what a stranger
// reads; with the history too, a yes of its own comes before the share's, and a no to either files nothing. A word that
// is no audience never reaches the daemon, and a sheet for another audience than the one picked is not shared.
func TestUrProgramShareWithAnyAccount(t *testing.T) {
	program := sidecar.NewId()
	stranger := []string{"They read the example agent's instructions", "They read its history too: 2 sessions and 3 files"}
	reviews := []*sidecar.DaemonProgramShareReviewParams{}
	shares := 0
	answered := ""
	directory := shortTestDirectory(t)
	started := startTestUrDaemon(t, directory, func(daemon *sidecar.Daemon) {
		for _, method := range []*sidecar.DaemonMethod{
			{Name: sidecar.DaemonMethodProgramShareReview, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.DaemonProgramShareReviewParams{}
				if err := json.Unmarshal(call.Params, params); err != nil {
					return nil, err
				}
				reviews = append(reviews, params)
				audience := params.Audience
				if answered != "" {
					audience = answered
				}
				return &sidecar.ProgramShareReview{
					ReviewId: "synthetic-review", ProgramId: program, Name: "Weekly report", Agents: []sidecar.ProgramExportSheetAgent{},
					Counts: []*sidecar.ProgramShareCount{}, Removed: []sidecar.ProgramExportRemoved{}, History: params.History, Audience: audience,
					StrangerLines: stranger, Link: "https://programs-xzc4wjqf.net.example/abcdefghijklmnopqrstuvwxyz",
					ShareId: "abcdefghijklmnopqrstuvwxyz", AgentxSha256: "ab12", Expires: time.Unix(1_800_000_000, 0),
				}, nil
			}},
			{Name: sidecar.DaemonMethodProgramShare, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				shares++
				entry := sidecar.NewId()
				return &sidecar.ProgramShareResult{State: sidecar.ProgramShareStateShared, ShareId: "abcdefghijklmnopqrstuvwxyz",
					Link: "https://programs-xzc4wjqf.net.example/abcdefghijklmnopqrstuvwxyz", EntryId: &entry}, nil
			}},
		} {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	const historyQuestion, shareQuestion = "Let anyone with a URnetwork account read this program's history too?", "Share this program?"
	run := func(lines []string, options ...string) (int, string) {
		stdout.Reset()
		stderr.Reset()
		tty := &testTty{lines: lines}
		cli.openTty = func() (urTty, error) { return tty, nil }
		args := append([]string{"ur", "program", "share", program.String(), "--audience=anyone"}, options...)
		return cli.main(t.Context(), args), tty.written.String()
	}

	code, shown := run([]string{"y"})
	if code != urExitOk || shares != 1 || len(reviews) != 1 || reviews[0].Audience != "anyone" {
		t.Fatalf("any account: exit %d, stderr %q, %d shares, reviews %+v", code, stderr.String(), shares, reviews)
	}
	for _, want := range append([]string{"Who sees the graph and the file: anyone signed in with a URnetwork account, in any network", shareQuestion}, stranger...) {
		if !strings.Contains(shown, want) {
			t.Errorf("the terminal lacks %q: %q", want, shown)
		}
	}
	if strings.Contains(shown, historyQuestion) {
		t.Error("asked for a history the share does not hold")
	}
	if code, _ := run([]string{"n"}); code != urExitOk || shares != 1 || stdout.String() != "Nothing shared.\n" {
		t.Errorf("a no: exit %d, %d shares, %q", code, shares, stdout.String())
	}
	// the history is asked for apart, before the share
	if code, shown := run([]string{"n"}, "--history"); code != urExitOk || shares != 1 || stdout.String() != "Nothing shared.\n" ||
		!strings.Contains(shown, historyQuestion) || strings.Contains(shown, shareQuestion) {
		t.Errorf("a no to the history: exit %d, %d shares, %q", code, shares, shown)
	}
	if code, shown := run([]string{"y", "n"}, "--history"); code != urExitOk || shares != 1 || !strings.Contains(shown, shareQuestion) {
		t.Errorf("a yes to the history and a no to the share: exit %d, %d shares, %q", code, shares, shown)
	}
	if code, _ := run([]string{"y", "y"}, "--history"); code != urExitOk || shares != 2 {
		t.Errorf("a yes to both: exit %d, stderr %q, %d shares", code, stderr.String(), shares)
	}
	shares = 1
	answered = "team"
	if code, _ := run([]string{"y"}); code == urExitOk || shares != 1 || !strings.Contains(stderr.String(), "differs from the selected audience") {
		t.Errorf("a sheet for the members: exit %d, %d shares, %q", code, shares, stderr.String())
	}
	answered = ""
	asked := len(reviews)
	stderr.Reset()
	if code := cli.main(t.Context(), []string{"ur", "program", "share", program.String(), "--audience=everyone"}); code == urExitOk || len(reviews) != asked ||
		!strings.Contains(stderr.String(), "--audience takes team") {
		t.Errorf("a word that is no audience: exit %d, %q", code, stderr.String())
	}
}

// ur program narrow sends one share as the person's act and says what it changed.
func TestUrProgramNarrow(t *testing.T) {
	const share = "abcdefghijklmnopqrstuvwxyz"
	calls := []*sidecar.DaemonProgramShareNarrowParams{}
	directory := shortTestDirectory(t)
	started := startTestUrDaemon(t, directory, func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodProgramShareNarrow,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.DaemonProgramShareNarrowParams{}
				if err := json.Unmarshal(call.Params, params); err != nil {
					return nil, err
				}
				calls = append(calls, params)
				return &sidecar.ProgramShareNarrowResult{ShareId: params.Share, Narrowed: len(calls) == 1}, nil
			}}); err != nil {
			t.Fatal(err)
		}
	})
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	for _, want := range []string{
		"Only your network's members can open share " + share + " from now on. What someone already opened or saved can't be taken back.\n",
		"Only your network's members can open share " + share + " already.\n",
	} {
		stdout.Reset()
		if code := cli.main(t.Context(), []string{"ur", "program", "narrow", share}); code != urExitOk || stdout.String() != want {
			t.Errorf("exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
		}
	}
	if len(calls) != 2 || calls[0].Share != share {
		t.Errorf("the calls: %+v", calls)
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

// ur program show says whom each link is for, and what the network's setting makes of it now.
func TestUrProgramShareWho(t *testing.T) {
	const anyone, team = sidecar.ProgramShareAudienceNameAnyone, sidecar.ProgramShareAudienceNameTeam
	for _, c := range []struct {
		audience string
		now      string
		device   string
		want     string
	}{
		{audience: team, now: team, want: "your network's members"},
		{audience: anyone, now: anyone, want: "any URnetwork account"},
		{audience: anyone, now: team, want: "any URnetwork account, held to your network's members by its setting"},
		{audience: team, want: "your network's members, closed to everyone while your network's sharing is off or unread"},
		{audience: team, device: "d1", want: "your network's members, closed to everyone since d1 changed it, which was removed. Share the program again for a new link"},
	} {
		share := &sidecar.ProgramListShare{Audience: c.audience, AudienceNow: c.now, UncheckedDevice: c.device}
		if c.device != "" {
			share.State = sidecar.ProgramStateOffUnchecked
		}
		if got := urProgramShareWho(share); got != c.want {
			t.Errorf("%q now %q reads %q", c.audience, c.now, got)
		}
	}
}
