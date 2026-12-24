// ur logout's review (§5.6): the terminal names each repo whose only copy goes with the device and offers its move and its
// export before it asks, a no signs nothing out, a review that fails ends the command, one that cannot be made is said
// and asked about, and the daemon takes no sign-out whose review no longer holds, nor one a harness runs. What a review
// holds is the root's (identity_logout_review_test.go).

package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A daemon target whose reviews a test sets. Each logout.review answers the next one, the last one again and again, and a
// sign-out that names another than the one standing is stale.
type testUrLogoutTarget struct {
	testUrDaemonTarget
	reviews   []*sidecar.SidecarLogoutReview
	names     map[sidecar.Id]string
	failure   error
	signedOut []*urLogoutParams
	pids      []int
}

func (self *testUrLogoutTarget) reviewLogout(ctx context.Context, networkId sidecar.Id) (*sidecar.SidecarLogoutReview, map[sidecar.Id]string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.failure != nil {
		return nil, nil, self.failure
	}
	review := self.reviews[0]
	if 1 < len(self.reviews) {
		self.reviews = self.reviews[1:]
	}
	return review, self.names, nil
}

func (self *testUrLogoutTarget) logout(ctx context.Context, networkId sidecar.Id, params *urLogoutParams, pid int) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.pids = append(self.pids, pid)
	if self.failure == nil && params.ReviewSha256 != self.reviews[0].ReviewSha256 {
		return sidecar.ErrSidecarLogoutReviewStale
	}
	self.signedOut = append(self.signedOut, params)
	return nil
}

// What the terminal tells and asks for each review, and which review the device then signs out by.
func TestLogoutAsksAboutWhatOnlyThisDeviceHolds(t *testing.T) {
	home, notes, vault, inbox := sidecar.NewId(), sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	nothing := &sidecar.SidecarLogoutReview{ReviewSha256: "nothing"}
	waiting := &sidecar.SidecarLogoutReview{ReviewSha256: "waiting", Queued: 2}
	only := &sidecar.SidecarLogoutReview{
		ReviewSha256: "only copies", Queued: 3,
		OnlyCopies: []sidecar.SidecarLogoutRepo{
			{RepoId: notes, Kind: protocol.RepoKind_REPO_KIND_GENERAL}, {RepoId: vault, Kind: protocol.RepoKind_REPO_KIND_TEAM_RECORD},
		},
		Inboxes: []*sidecar.InboxKeys{{RepoId: inbox, Keys: sidecar.InboxKeysNobody}},
	}
	names := map[sidecar.Id]string{notes: "field notes"}
	told := []string{
		"the only copy of 2 repo(s)", "field notes (" + notes.String() + "), general\n", vault.String() + ", team record\n",
		"ur storage migrate --network=" + home.String() + "\n", "ur storage export <dir> --network=" + home.String() + "\n", "3 change(s) written here", inbox.String(),
		"lose the only copy of the 2 repo(s) for good? [y/N] ",
	}
	const signOut = "sign this device out, remove its client and delete its keys for the network? [y/N] "
	for _, row := range []struct {
		name    string
		reviews []*sidecar.SidecarLogoutReview
		failure error
		answers []string
		// what the terminal shows, in this order, and what it does not
		told   []string
		silent []string
		// the review the device signed out by, nil for no sign-out
		by     *string
		failed string
		// how long a change may take to be sent, 0 for ur's own bound
		sendTimeout time.Duration
	}{
		{name: "nothing to lose", reviews: []*sidecar.SidecarLogoutReview{nothing}, answers: []string{"y"}, told: []string{signOut},
			silent: []string{"only copy", "change(s)", "without knowing"}, by: &nothing.ReviewSha256},
		{name: "a no to the loss", reviews: []*sidecar.SidecarLogoutReview{only}, answers: []string{"n"}, told: told, silent: []string{signOut}},
		{name: "a no to the sign-out", reviews: []*sidecar.SidecarLogoutReview{only}, answers: []string{"y", "n"}, told: append(told, signOut)},
		{name: "a yes to both", reviews: []*sidecar.SidecarLogoutReview{only}, answers: []string{"y", "y"}, told: append(told, signOut), by: &only.ReviewSha256},
		{name: "changes alone", reviews: []*sidecar.SidecarLogoutReview{waiting}, answers: []string{"y"}, told: []string{"2 change(s) written here", signOut},
			silent: []string{"only copy"}, by: &waiting.ReviewSha256},
		{name: "a review that fails", failure: errors.New("the migrations cannot be read"), failed: "the migrations cannot be read", silent: []string{"?"}},
		{name: "an unverified network", failure: sidecar.ErrSidecarActNoAuthority, answers: []string{"y", "y"},
			told: []string{"has not verified the network yet", "go on without knowing what is lost? [y/N] ", signOut}, by: new(string)},
		{name: "a no on a locked device", failure: sidecar.ErrSidecarDevicesPrecondition, answers: []string{"n"},
			told: []string{"locked or not enrolled", "go on without knowing what is lost? [y/N] "}, silent: []string{signOut}},
		{name: "a change on its way", reviews: []*sidecar.SidecarLogoutReview{nothing, waiting, waiting, nothing}, answers: []string{"y"}, told: []string{signOut},
			silent: []string{"change(s)"}, by: &nothing.ReviewSha256},
		{name: "a change that is not sent", reviews: []*sidecar.SidecarLogoutReview{nothing, waiting}, answers: []string{"y", "y"},
			told: []string{signOut, "2 change(s) written here", signOut}, by: &waiting.ReviewSha256, sendTimeout: time.Millisecond},
		{name: "a loss nobody was shown", reviews: []*sidecar.SidecarLogoutReview{nothing, only}, answers: []string{"y", "n"}, told: append([]string{signOut}, told...), sendTimeout: time.Millisecond},
		{name: "changes sent meanwhile", reviews: []*sidecar.SidecarLogoutReview{waiting, nothing}, answers: []string{"y"}, told: []string{"2 change(s) written here", signOut}, by: &nothing.ReviewSha256},
	} {
		target := &testUrLogoutTarget{reviews: row.reviews, names: names, failure: row.failure}
		daemon := startTestControlDaemon(t, target, nil)
		if err := daemon.daemon.AddSidecar(home, &sidecar.Sidecar{}); err != nil {
			t.Fatal(err)
		}
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		cli.settings.Logout.SendPollInterval = time.Millisecond
		if row.sendTimeout != 0 {
			cli.settings.Logout.SendTimeout = row.sendTimeout
		}
		tty := &testTty{lines: row.answers}
		cli.openTty = func() (urTty, error) { return tty, nil }
		code := cli.main(t.Context(), []string{"ur", "logout", "--network=" + home.String()})
		shown := tty.written.String()
		if (code == urExitOk) != (row.failed == "") || !strings.Contains(stderr.String(), row.failed) {
			t.Errorf("%s: exit %d: %s", row.name, code, stderr.String())
		}
		rest := shown
		for _, part := range row.told {
			_, after, ok := strings.Cut(rest, part)
			if !ok {
				t.Errorf("%s: %q is not told in its place:\n%s", row.name, part, shown)
				break
			}
			rest = after
		}
		for _, part := range row.silent {
			if strings.Contains(shown, part) {
				t.Errorf("%s: %q is told:\n%s", row.name, part, shown)
			}
		}
		if row.by == nil {
			if len(target.signedOut) != 0 || row.failed == "" && !strings.Contains(stdout.String(), "nothing changed") {
				t.Errorf("%s: signed out by %+v: %q", row.name, target.signedOut, stdout.String())
			}
			continue
		}
		if len(target.signedOut) != 1 || target.signedOut[0].ReviewSha256 != *row.by || !strings.Contains(stdout.String(), "logged out") {
			t.Errorf("%s: signed out by %+v, not %q: %q", row.name, target.signedOut, *row.by, stdout.String())
		}
		for _, pid := range target.pids {
			if pid != os.Getpid() {
				t.Errorf("%s: the daemon was given caller %d of %d", row.name, pid, os.Getpid())
			}
		}
	}
}

// Only a confirmed call signs out, of the one network it names.
func TestLogoutIsConfirmOnly(t *testing.T) {
	for _, method := range urLogoutMethods(&testUrLogoutTarget{}) {
		if method.Confirm != (method.Name == urMethodLogout) || !method.Network {
			t.Errorf("%s: confirm %t, network %t", method.Name, method.Confirm, method.Network)
		}
	}
}

// A Sidecar that notes how it was signed out.
type testUrLogoutSidecar struct {
	review  string
	unknown error
	calls   []string
}

func (self *testUrLogoutSidecar) LogoutReviewed(ctx context.Context, args *sidecar.SidecarLogoutArgs) error {
	if args.Origin != sidecar.SidecarActConfirmed || args.HarnessAncestor {
		return sidecar.ErrSidecarActMode
	}
	if self.unknown != nil {
		return self.unknown
	}
	if args.ReviewSha256 != self.review {
		return sidecar.ErrSidecarLogoutReviewStale
	}
	self.calls = append(self.calls, "reviewed")
	return nil
}

func (self *testUrLogoutSidecar) Logout(ctx context.Context) error {
	self.calls = append(self.calls, "unreviewed")
	return nil
}

// The daemon signs out by the review alone, and without one only while the device can make none.
func TestSignOutTakesNoReviewOnlyWhereNoneCanBeMade(t *testing.T) {
	unread := errors.New("the migrations cannot be read")
	for _, row := range []struct {
		name    string
		running *testUrLogoutSidecar
		sha256  string
		under   bool
		err     error
		call    string
	}{
		{name: "the review confirmed", running: &testUrLogoutSidecar{review: "a"}, sha256: "a", call: "reviewed"},
		{name: "another review", running: &testUrLogoutSidecar{review: "a"}, sha256: "b", err: sidecar.ErrSidecarLogoutReviewStale},
		{name: "no review named", running: &testUrLogoutSidecar{review: "a"}, err: sidecar.ErrSidecarLogoutReviewStale},
		{name: "none can be made", running: &testUrLogoutSidecar{unknown: sidecar.ErrSidecarActNoAuthority}, call: "unreviewed"},
		{name: "none can be made any more", running: &testUrLogoutSidecar{unknown: sidecar.ErrSidecarActNoAuthority}, sha256: "a", err: sidecar.ErrSidecarActNoAuthority},
		{name: "the review fails", running: &testUrLogoutSidecar{unknown: unread}, err: unread},
		{name: "a harness runs the caller", running: &testUrLogoutSidecar{review: "a"}, sha256: "a", under: true, err: errUrCallerUnderHarness},
	} {
		err := signUrOut(t.Context(), row.running, &urLogoutParams{ReviewSha256: row.sha256}, row.under)
		if !errors.Is(err, row.err) || strings.Join(row.running.calls, ",") != row.call {
			t.Errorf("%s: %v after %q", row.name, err, row.running.calls)
		}
	}
}
