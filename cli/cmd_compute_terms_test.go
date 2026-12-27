package cli

// ur compute terms (cmd_compute_terms.go; BAL-M13-03): the terms printed with who accepted what and when, the web search
// clause's whole text shown on /dev/tty and accepted only on a yes there, through the Confirm method with the version
// shown, never to a person who is no Owner or Admin nor without a terminal, and refused at the daemon under a harness;
// on a stand-in daemon's terms methods, no goldens on disk.

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A stand-in daemon's terms methods: what each was sent, confirmed or not, and what each answers.
type testUrComputeTermsStand struct {
	stateLock sync.Mutex
	calls     []string
	confirmed []bool
	params    []json.RawMessage
	replies   map[string]any
	// whether the daemon reads the caller as under a harness
	underHarness bool
}

func (self *testUrComputeTermsStand) methods() []*sidecar.DaemonMethod {
	methods := []*sidecar.DaemonMethod{}
	for _, name := range []string{sidecar.DaemonMethodComputeTerms, sidecar.DaemonMethodComputeTermsAccept} {
		methods = append(methods, &sidecar.DaemonMethod{
			Name:    name,
			Confirm: name == sidecar.DaemonMethodComputeTermsAccept,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.calls = append(self.calls, name)
				self.confirmed = append(self.confirmed, call.Confirmed)
				self.params = append(self.params, append(json.RawMessage{}, call.Params...))
				return self.replies[name], nil
			},
		})
	}
	return urComputeTermsGuardMethods(methods)
}

func (self *testUrComputeTermsStand) recorded() ([]string, []bool, []json.RawMessage) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.calls), slices.Clone(self.confirmed), slices.Clone(self.params)
}

// The clause the stand publishes, its text with an escape a terminal would act on.
const testUrComputeTermsText = "Searches run under Parallel's terms.\nNo authorization is used outside URnetwork's tools.\x1b[2J"

// A stand whose terms publish version 3 of the clause, accepted at version 2 by one member, that this person may
// accept; and whose acceptance answers version 3 accepted by another.
func newTestUrComputeTermsStand(mayAccept bool) *testUrComputeTermsStand {
	earlier := &sidecar.ComputeTermsAcceptance{Clause: sidecar.ComputeTermsClauseWebSearch, Version: 2, MemberId: sidecar.NewId(), AcceptTime: time.Date(2026, 11, 20, 9, 30, 0, 0, time.UTC)}
	compute := &sidecar.ComputeTermsAcceptance{Clause: sidecar.ComputeTermsClauseCompute, Version: 1, MemberId: earlier.MemberId, AcceptTime: time.Date(2026, 11, 2, 8, 0, 0, 0, time.UTC)}
	clause := &sidecar.ComputeTermsClause{Version: 3, Text: testUrComputeTermsText}
	now := &sidecar.ComputeTermsAcceptance{Clause: sidecar.ComputeTermsClauseWebSearch, Version: 3, MemberId: sidecar.NewId(), AcceptTime: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	return &testUrComputeTermsStand{replies: map[string]any{
		sidecar.DaemonMethodComputeTerms: &sidecar.ComputeTerms{
			TermsVersion: 1, WebSearchClause: clause, Accepted: []*sidecar.ComputeTermsAcceptance{compute, earlier},
			MayAccept: mayAccept, SearchAccepted: true,
		},
		sidecar.DaemonMethodComputeTermsAccept: &sidecar.ComputeTerms{
			TermsVersion: 1, WebSearchClause: clause, Accepted: []*sidecar.ComputeTermsAcceptance{compute, now},
			MayAccept: mayAccept, SearchAccepted: true, SearchCurrent: true,
		},
	}}
}

// A ur over a stand-in daemon serving stand's methods, its terminal answering lines; nil lines leave it with none.
func testUrComputeTermsCli(t *testing.T, stand *testUrComputeTermsStand, lines []string) (*urCli, *testUrComputeOutput, *testTty) {
	t.Helper()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range stand.methods() {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: lines}
	if lines == nil {
		cli.openTty = func() (urTty, error) { return nil, errUrNoTty }
	} else {
		cli.openTty = func() (urTty, error) { return tty, nil }
	}
	underHarness := urComputeUnderHarness
	urComputeUnderHarness = func(ctx context.Context, call *sidecar.DaemonCall) bool { return stand.underHarness }
	t.Cleanup(func() { urComputeUnderHarness = underHarness })
	return cli, &testUrComputeOutput{stdout: stdout, stderr: stderr}, tty
}

// ur compute terms prints the terms' version, who accepted each clause and when, and that the published clause is newer
// than the one accepted; --json prints the terms whole.
func TestTermsAnswerShowsWhoAndWhen(t *testing.T) {
	stand := newTestUrComputeTermsStand(true)
	cli, output, _ := testUrComputeTermsCli(t, stand, []string{})
	if code := cli.main(context.Background(), []string{"ur", "compute", "terms"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, output.stderr.String())
	}
	earlier := stand.replies[sidecar.DaemonMethodComputeTerms].(*sidecar.ComputeTerms).Accepted[1]
	for _, want := range []string{
		"terms       version 1\n",
		"accepted    web_search version 2, by member " + earlier.MemberId.String() + ", 2026-11-20T09:30:00Z\n",
		"accepted    compute version 1",
		"an earlier clause accepted; version 3 is published, and no search runs before it is accepted",
		"accept      open to this person",
	} {
		if !strings.Contains(output.stdout.String(), want) {
			t.Errorf("the output lacks %q:\n%s", want, output.stdout.String())
		}
	}
	if code := cli.main(context.Background(), []string{"ur", "compute", "terms", "--json"}); code != urExitOk {
		t.Fatal(output.stderr.String())
	}
	if !strings.Contains(output.stdout.String(), `"terms_version": 1`) || !strings.Contains(output.stdout.String(), `"search_current": false`) {
		t.Errorf("--json printed:\n%s", output.stdout.String())
	}
}

// The clause accepted reads with the service's word on whether searches are open.
func TestTermsSayWhetherSearchesAreOpen(t *testing.T) {
	for want, open := range map[string]bool{"clause version 3 accepted, and searches are open": true, "clause version 3 accepted; searches aren't open now": false} {
		stand := newTestUrComputeTermsStand(true)
		terms := *stand.replies[sidecar.DaemonMethodComputeTermsAccept].(*sidecar.ComputeTerms)
		terms.SearchOpen = open
		stand.replies[sidecar.DaemonMethodComputeTerms] = &terms
		cli, output, _ := testUrComputeTermsCli(t, stand, []string{})
		if code := cli.main(context.Background(), []string{"ur", "compute", "terms"}); code != urExitOk || !strings.Contains(output.stdout.String(), want) {
			t.Errorf("open %t: exit %d, printed:\n%s", open, code, output.stdout.String())
		}
	}
}

// The clause is accepted only on a yes typed at the terminal after its whole text, sanitized, and then through the
// Confirm method with the version shown; a no, no terminal, or a person who is no Owner or Admin sends no acceptance;
// the server's role refusal prints with the terms' own fix.
func TestTermsAcceptedOnlyByOwnerOrAdminOnTheTerminal(t *testing.T) {
	stand := newTestUrComputeTermsStand(true)
	cli, output, tty := testUrComputeTermsCli(t, stand, []string{"yes"})
	if code := cli.main(context.Background(), []string{"ur", "compute", "terms", "accept", "--network=net-a"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, output.stderr.String())
	}
	calls, confirmed, params := stand.recorded()
	if !slices.Equal(calls, []string{sidecar.DaemonMethodComputeTerms, sidecar.DaemonMethodComputeTermsAccept}) || confirmed[0] || !confirmed[1] {
		t.Fatalf("called %v confirmed %v", calls, confirmed)
	}
	sent := &sidecar.DaemonComputeTermsAcceptParams{}
	if err := json.Unmarshal(params[1], sent); err != nil || sent.Version != 3 || sent.Network != "net-a" {
		t.Errorf("the acceptance sent %s", params[1])
	}
	shown := tty.written.String()
	if !strings.Contains(shown, "version 3") || !strings.Contains(shown, "Searches run under Parallel's terms.") ||
		!strings.Contains(shown, "No authorization is used outside URnetwork's tools.") || strings.Contains(shown, "\x1b") {
		t.Errorf("the terminal showed %q", shown)
	}
	if !strings.Contains(output.stdout.String(), "accepted    web_search version 3") {
		t.Errorf("printed:\n%s", output.stdout.String())
	}

	// a no accepts nothing
	for label, lines := range map[string][]string{"a no": {"no"}, "no terminal": nil} {
		refused := newTestUrComputeTermsStand(true)
		cli, _, _ := testUrComputeTermsCli(t, refused, lines)
		if code := cli.main(context.Background(), []string{"ur", "compute", "terms", "accept"}); code == urExitOk {
			t.Errorf("%s: exit ok", label)
		}
		if calls, _, _ := refused.recorded(); slices.Contains(calls, sidecar.DaemonMethodComputeTermsAccept) {
			t.Errorf("%s sent the acceptance: %v", label, calls)
		}
	}
	// a person who is no Owner or Admin is told who accepts, before the terminal is asked
	member := newTestUrComputeTermsStand(false)
	cli, output, tty = testUrComputeTermsCli(t, member, []string{"yes"})
	if code := cli.main(context.Background(), []string{"ur", "compute", "terms", "accept"}); code == urExitOk {
		t.Fatal("a member accepted")
	}
	if calls, _, _ := member.recorded(); slices.Contains(calls, sidecar.DaemonMethodComputeTermsAccept) || tty.written.Len() != 0 {
		t.Errorf("a member's run sent %v and showed %q", calls, tty.written.String())
	}
	if !strings.Contains(output.stderr.String(), "an Owner or an Admin accepts the terms of web search for the network") {
		t.Errorf("stderr: %s", output.stderr.String())
	}
	// the server's own refusal of the role prints with the terms' fix, not the refund route's
	roleRefused := newTestUrComputeTermsStand(true)
	roleRefused.replies[sidecar.DaemonMethodComputeTermsAccept] = &sidecar.DaemonComputeRefusalReply{Refusal: &sidecar.DaemonComputeRefusal{Code: sidecar.ComputeRefusalRoleRequired}}
	cli, output, _ = testUrComputeTermsCli(t, roleRefused, []string{"yes"})
	if code := cli.main(context.Background(), []string{"ur", "compute", "terms", "accept"}); code == urExitOk {
		t.Fatal("a refused acceptance exited ok")
	}
	if !strings.Contains(output.stderr.String(), "refused: role_required: an Owner or an Admin accepts the terms of web search for the network") {
		t.Errorf("stderr: %s", output.stderr.String())
	}
	// a clause no longer the one shown prints how to read the new one
	changed := newTestUrComputeTermsStand(true)
	changed.replies[sidecar.DaemonMethodComputeTermsAccept] = &sidecar.DaemonComputeRefusalReply{Refusal: &sidecar.DaemonComputeRefusal{Code: sidecar.ComputeRefusalTermsChanged}}
	cli, output, _ = testUrComputeTermsCli(t, changed, []string{"yes"})
	if code := cli.main(context.Background(), []string{"ur", "compute", "terms", "accept"}); code == urExitOk || !strings.Contains(output.stderr.String(), "run ur compute terms accept again") {
		t.Errorf("a changed clause: exit %d, %s", code, output.stderr.String())
	}
}

// The clause is never accepted by a caller with a harness process among its ancestors: the daemon refuses the Confirm
// method before it runs, however the call was confirmed.
func TestTermsRefusedUnderAHarness(t *testing.T) {
	stand := newTestUrComputeTermsStand(true)
	stand.underHarness = true
	cli, output, _ := testUrComputeTermsCli(t, stand, []string{"yes"})
	if code := cli.main(context.Background(), []string{"ur", "compute", "terms", "accept"}); code == urExitOk {
		t.Fatal("accepted under a harness")
	}
	if calls, _, _ := stand.recorded(); slices.Contains(calls, sidecar.DaemonMethodComputeTermsAccept) {
		t.Errorf("the acceptance ran: %v", calls)
	}
	if !strings.Contains(output.stderr.String(), "only a person accepts") {
		t.Errorf("stderr: %s", output.stderr.String())
	}
	// reading the terms under a harness is any member device's to do
	if code := cli.main(context.Background(), []string{"ur", "compute", "terms"}); code != urExitOk {
		t.Errorf("reading the terms under a harness: %s", output.stderr.String())
	}
}
