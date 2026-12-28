package cli

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The takeout methods, scripted: a start or a go_on that is allowed runs for one look and is done at the next.
type testUrTakeout struct {
	stateLock sync.Mutex
	standing  *sidecar.TakeoutStanding
	room      *sidecar.TakeoutRoom
	// the word that a start wants, "" for a computer that unlocks
	word string
	// what a start is refused with in place of either
	refusal sidecar.TakeoutProblem
	reason  sidecar.PersonUnlockReason
	// a caller under an agent
	personOnly bool
	calls      []*testUrStorageCall
	// an app's copy begins while ur counts
	appBegins bool
}

func (self *testUrTakeout) methods() []*sidecar.DaemonMethod {
	method := func(name string, confirm bool, answer func(params *sidecar.DaemonTakeoutStartParams, reply *sidecar.DaemonTakeoutReply)) *sidecar.DaemonMethod {
		return &sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.calls = append(self.calls, &testUrStorageCall{method: name, confirmed: call.Confirmed, params: append(json.RawMessage{}, call.Params...)})
			if confirm && self.personOnly {
				return nil, sidecar.ErrDaemonMethodPersonOnly
			}
			params, reply := &sidecar.DaemonTakeoutStartParams{}, &sidecar.DaemonTakeoutReply{}
			if err := json.Unmarshal(call.Params, params); err != nil {
				return nil, err
			}
			answer(params, reply)
			standing := *self.standing
			reply.Takeout = &standing
			return reply, nil
		}}
	}
	begin := func(params *sidecar.DaemonTakeoutStartParams, reply *sidecar.DaemonTakeoutReply) {
		switch {
		case self.refusal != "":
			reply.Refusal, reply.UnlockReason = self.refusal, self.reason
		case self.word != "" && params.Word == "":
			self.standing.AsksWord, self.standing.CanLogins = self.word, false
			reply.Refusal = sidecar.TakeoutProblemWord
		case params.Word != self.word:
			reply.Refusal = sidecar.TakeoutProblemTyped
		default:
			dir := params.Dir
			if self.standing.Copy != nil {
				dir = self.standing.Copy.PlaceName
			}
			self.standing.State = sidecar.TakeoutRunning
			self.standing.Copy = &sidecar.TakeoutCopy{PlaceName: dir, DoneByteCount: 3 << 20, TotalByteCount: 6 << 20, PartKind: sidecar.TakeoutPartMail}
		}
	}
	none := func(params *sidecar.DaemonTakeoutStartParams, reply *sidecar.DaemonTakeoutReply) {}
	return []*sidecar.DaemonMethod{
		method(sidecar.DaemonMethodTakeoutStatus, false, func(params *sidecar.DaemonTakeoutStartParams, reply *sidecar.DaemonTakeoutReply) {
			// one that runs is done at the second look in a row
			again := 1 < len(self.calls) && self.calls[len(self.calls)-2].method == sidecar.DaemonMethodTakeoutStatus
			if self.standing.State == sidecar.TakeoutRunning && again {
				self.standing.State = sidecar.TakeoutDone
				self.standing.Finished = &sidecar.TakeoutFinished{Path: self.standing.Copy.PlaceName + "/ur-takeout-home-2026-12-27", ByteCount: 6 << 20, FileCount: 12, UnreadCount: 2}
				self.standing.Copy = nil
			}
		}),
		method(sidecar.DaemonMethodTakeoutMeasure, false, func(params *sidecar.DaemonTakeoutStartParams, reply *sidecar.DaemonTakeoutReply) {
			self.standing.State = sidecar.TakeoutReady
			if self.appBegins {
				self.standing.State = sidecar.TakeoutRunning
				self.standing.Copy = &sidecar.TakeoutCopy{PlaceName: "/elsewhere"}
			}
		}),
		method(sidecar.DaemonMethodTakeoutRoom, true, func(params *sidecar.DaemonTakeoutStartParams, reply *sidecar.DaemonTakeoutReply) {
			reply.Room = self.room
		}),
		method(sidecar.DaemonMethodTakeoutStart, true, begin),
		method(sidecar.DaemonMethodTakeoutGoOn, true, begin),
		method(sidecar.DaemonMethodTakeoutCancel, true, func(params *sidecar.DaemonTakeoutStartParams, reply *sidecar.DaemonTakeoutReply) {
			self.standing.State = sidecar.TakeoutStopped
		}),
		method(sidecar.DaemonMethodTakeoutClearStopped, true, func(params *sidecar.DaemonTakeoutStartParams, reply *sidecar.DaemonTakeoutReply) {
			self.standing.State, self.standing.Copy = sidecar.TakeoutIdle, nil
		}),
		method(sidecar.DaemonMethodTakeoutClearDone, true, none),
	}
}

// The calls that change something, in their order.
func (self *testUrTakeout) acts() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	acts := []string{}
	for _, call := range self.calls {
		if call.method != sidecar.DaemonMethodTakeoutStatus && call.method != sidecar.DaemonMethodTakeoutMeasure && call.method != sidecar.DaemonMethodTakeoutRoom {
			acts = append(acts, call.method)
		}
	}
	return acts
}

func (self *testUrTakeout) last(t *testing.T, method string) *sidecar.DaemonTakeoutStartParams {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, call := range slices.Backward(self.calls) {
		if call.method == method {
			params := &sidecar.DaemonTakeoutStartParams{}
			if err := json.Unmarshal(call.params, params); err != nil {
				t.Fatal(err)
			}
			return params
		}
	}
	t.Fatalf("no %s was sent", method)
	return nil
}

func newTestUrTakeout() *testUrTakeout {
	return &testUrTakeout{
		room: &sidecar.TakeoutRoom{NeedByteCount: 6 << 20, FreeByteCount: 1 << 30},
		standing: &sidecar.TakeoutStanding{
			State: sidecar.TakeoutIdle, CanLogins: true, LoginCount: 4,
			Parts: []*sidecar.TakeoutPart{
				{Kind: sidecar.TakeoutPartFiles, Count: 9, ByteCount: 5 << 20},
				{Kind: sidecar.TakeoutPartMail, Count: 2, ByteCount: 1 << 20, About: true},
				{Kind: sidecar.TakeoutPartLogins, Count: 4, ByteCount: 400},
			},
			Left: []*sidecar.TakeoutLeft{{Kind: sidecar.TakeoutLeftOldVersions, Count: 31}, {Kind: sidecar.TakeoutLeftPasskeys}, {Kind: sidecar.TakeoutLeftLogins}},
		},
	}
}

// Runs ur takeout with args, and answers its exit, its output, its errors and what it wrote on the terminal. Nil answers
// are no terminal.
func (self *testUrTakeout) ur(t *testing.T, answers []string, args ...string) (int, string, string, string) {
	t.Helper()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range self.methods() {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.settings.StorageExportPollInterval = 0
	tty := &testTty{lines: answers}
	if answers != nil {
		cli.openTty = func() (urTty, error) { return tty, nil }
	}
	code := cli.main(context.Background(), append([]string{"ur", "takeout"}, args...))
	return code, stdout.String(), stderr.String(), tty.written.String()
}

func testUrTakeoutHas(t *testing.T, what string, text string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(text, want) {
			t.Errorf("%s: no %q in %q", what, want, text)
		}
	}
}

// A copy is told whole before the question: what goes in, what stays out and why, the room, and that it isn't encrypted.
// After the yes it is followed to its end.
func TestUrTakeout(t *testing.T) {
	takeout := newTestUrTakeout()
	dir := t.TempDir()
	code, out, stderr, asked := takeout.ur(t, []string{"y"}, dir)
	if code != urExitOk {
		t.Fatalf("exit %d, %q", code, stderr)
	}
	testUrTakeoutHas(t, "told", out, "Files: 9, 5 MiB", "Mail: 2, about 1 MiB", "Not in the copy:", "31 older versions of files", "Passkeys.",
		"Saved logins, unless you add --with-logins", "isn't encrypted", "Needs 6 MiB. 1 GiB is free there.", "Copying: Mail", "3 MiB of 6 MiB",
		"Your copy is ready: "+filepath.Join(dir, "ur-takeout-home-2026-12-27"), "12 files", "2 things that couldn't be read")
	if strings.Contains(out, "Saved logins: 4") || strings.Contains(out, "sign in as you") {
		t.Errorf("speaks of logins that nobody asked for: %q", out)
	}
	testUrTakeoutHas(t, "asked", asked, dir)
	if sent := takeout.last(t, sidecar.DaemonMethodTakeoutStart); sent.Dir != dir || sent.Logins || sent.Word != "" {
		t.Errorf("sent %+v", sent)
	}

	takeout = newTestUrTakeout()
	if code, out, stderr, _ := takeout.ur(t, []string{"y"}, dir, "--with-logins"); code != urExitOk || !strings.Contains(out, "Saved logins: 4") ||
		!strings.Contains(out, "sign in as you") || strings.Contains(out, "unless you add") {
		t.Errorf("with logins: exit %d, %q, %q", code, out, stderr)
	}
	if sent := takeout.last(t, sidecar.DaemonMethodTakeoutStart); !sent.Logins {
		t.Errorf("sent %+v", sent)
	}

	// a folder is sent whole, whatever the person wrote
	takeout = newTestUrTakeout()
	takeout.ur(t, []string{"y"}, "here")
	if sent := takeout.last(t, sidecar.DaemonMethodTakeoutStart); !filepath.IsAbs(sent.Dir) || filepath.Base(sent.Dir) != "here" {
		t.Errorf("sent %+v", sent)
	}
}

// Nothing begins without the person: not after a no, not for a script, not for an agent, and not where the unlock didn't
// come.
func TestUrTakeoutIsThePersons(t *testing.T) {
	dir := t.TempDir()
	for _, test := range []struct {
		name    string
		change  func(takeout *testUrTakeout)
		answers []string
		code    int
		out     string
		stderr  string
		acts    []string
	}{
		{name: "a no", answers: []string{"n"}, code: urExitOk, out: "nothing changed", acts: []string{}},
		{name: "a script", code: urExitFailed, stderr: "needs a terminal", acts: []string{}},
		{name: "an agent", change: func(takeout *testUrTakeout) { takeout.personOnly = true }, answers: []string{"y"}, code: urExitFailed, stderr: "only you can start this", acts: []string{}},
		{name: "no room", change: func(takeout *testUrTakeout) { takeout.room.FreeByteCount = 1 << 20 }, answers: []string{"y"}, code: urExitFailed, stderr: "needs 6 MiB, and 1 MiB is free", acts: []string{}},
		{name: "declined", change: func(takeout *testUrTakeout) {
			takeout.refusal, takeout.reason = sidecar.TakeoutProblemUnlock, sidecar.PersonUnlockDeclined
		}, answers: []string{"y"}, code: urExitFailed, stderr: "you did not unlock", acts: []string{sidecar.DaemonMethodTakeoutStart}},
	} {
		takeout := newTestUrTakeout()
		if test.change != nil {
			test.change(takeout)
		}
		code, out, stderr, _ := takeout.ur(t, test.answers, dir)
		if code != test.code || !strings.Contains(out, test.out) || !strings.Contains(stderr, test.stderr) || !slices.Equal(takeout.acts(), test.acts) {
			t.Errorf("%s: exit %d, %q, %q, sent %q", test.name, code, out, stderr, takeout.acts())
		}
	}
	// a script isn't even told what there is
	takeout := newTestUrTakeout()
	if _, out, _, _ := takeout.ur(t, nil, dir); out != "" || len(takeout.calls) != 0 {
		t.Errorf("a script was told %q", out)
	}
}

// A computer that can't ask for its unlock takes the typed word, and gives no logins (owner decision 1500).
func TestUrTakeoutByTheWord(t *testing.T) {
	dir := t.TempDir()
	takeout := newTestUrTakeout()
	takeout.word = sidecar.TakeoutWord
	code, _, stderr, asked := takeout.ur(t, []string{"y", "takeout"}, dir)
	if code != urExitOk || !strings.Contains(asked, "can't ask for your password. Type takeout") {
		t.Errorf("exit %d, %q, asked %q", code, stderr, asked)
	}
	if sent := takeout.last(t, sidecar.DaemonMethodTakeoutStart); sent.Word != "takeout" || sent.Logins {
		t.Errorf("sent %+v", sent)
	}

	takeout = newTestUrTakeout()
	takeout.word = sidecar.TakeoutWord
	if code, _, stderr, _ := takeout.ur(t, []string{"y", "yes"}, dir); code != urExitFailed || !strings.Contains(stderr, "isn't the word") {
		t.Errorf("another word: exit %d, %q", code, stderr)
	}
	takeout = newTestUrTakeout()
	takeout.word = sidecar.TakeoutWord
	if code, _, stderr, _ := takeout.ur(t, []string{"y", "takeout"}, dir, "--with-logins"); code != urExitFailed || !strings.Contains(stderr, "without --with-logins") {
		t.Errorf("logins: exit %d, %q", code, stderr)
	}
	// it is known already: one question, and no logins at all
	takeout = newTestUrTakeout()
	takeout.word, takeout.standing.AsksWord, takeout.standing.CanLogins = sidecar.TakeoutWord, sidecar.TakeoutWord, false
	if code, _, stderr, _ := takeout.ur(t, []string{"takeout"}, dir); code != urExitOk {
		t.Errorf("known: exit %d, %q", code, stderr)
	}
	if code, _, stderr, _ := takeout.ur(t, []string{"takeout"}, dir, "--with-logins"); code != urExitFailed || !strings.Contains(stderr, "without --with-logins") {
		t.Errorf("known, logins: exit %d, %q", code, stderr)
	}
}

// The same folder goes on with what stopped there, another one lets go of it only after a yes, and a copy that runs is
// followed.
func TestUrTakeoutGoesOn(t *testing.T) {
	dir, other := t.TempDir(), t.TempDir()
	stopped := func() *testUrTakeout {
		takeout := newTestUrTakeout()
		takeout.standing.State = sidecar.TakeoutStopped
		takeout.standing.Problem = sidecar.TakeoutProblemNetwork
		takeout.standing.Copy = &sidecar.TakeoutCopy{PlaceName: dir, DoneByteCount: 1 << 20, TotalByteCount: 6 << 20}
		return takeout
	}
	takeout := stopped()
	if code, out, stderr, _ := takeout.ur(t, []string{"y"}, dir); code != urExitOk || !strings.Contains(out, "only the rest is copied") || !strings.Contains(out, "Your copy is ready") {
		t.Errorf("the same folder: exit %d, %q, %q", code, out, stderr)
	}
	if acts := takeout.acts(); !slices.Equal(acts, []string{sidecar.DaemonMethodTakeoutGoOn}) {
		t.Errorf("the same folder sent %q", acts)
	}
	takeout = stopped()
	if code, _, stderr, _ := takeout.ur(t, []string{"y"}, dir, "--with-logins"); code != urExitFailed || !strings.Contains(stderr, "begun without saved logins") || len(takeout.acts()) != 0 {
		t.Errorf("logins later: exit %d, %q, sent %q", code, stderr, takeout.acts())
	}
	takeout = stopped()
	if code, out, _, asked := takeout.ur(t, []string{"n"}, other); code != urExitOk || !strings.Contains(out, "nothing changed") || !strings.Contains(asked, dir) || len(takeout.acts()) != 0 {
		t.Errorf("another folder, no: exit %d, %q, asked %q, sent %q", code, out, asked, takeout.acts())
	}
	takeout = stopped()
	if code, _, stderr, _ := takeout.ur(t, []string{"y", "y"}, other); code != urExitOk ||
		!slices.Equal(takeout.acts(), []string{sidecar.DaemonMethodTakeoutClearStopped, sidecar.DaemonMethodTakeoutStart}) {
		t.Errorf("another folder, yes: exit %d, %q, sent %q", code, stderr, takeout.acts())
	}

	running := func() *testUrTakeout {
		takeout := stopped()
		takeout.standing.State, takeout.standing.Problem = sidecar.TakeoutRunning, ""
		return takeout
	}
	takeout = running()
	if code, out, stderr, _ := takeout.ur(t, []string{}, dir); code != urExitOk || !strings.Contains(out, "Your copy is ready") || len(takeout.acts()) != 0 {
		t.Errorf("one that runs: exit %d, %q, %q, sent %q", code, out, stderr, takeout.acts())
	}
	takeout = running()
	if code, _, stderr, _ := takeout.ur(t, []string{"y"}, other); code != urExitFailed || !strings.Contains(stderr, "being made already") {
		t.Errorf("one that runs elsewhere: exit %d, %q", code, stderr)
	}

	// neither needs a terminal
	takeout = stopped()
	if code, out, stderr, _ := takeout.ur(t, nil, "--status"); code != urExitOk || !strings.Contains(out, "isn't finished: 1 MiB of 6 MiB") ||
		!strings.Contains(out, "can't be reached") || !strings.Contains(out, "ur takeout "+urDoctorQuote(dir)+" goes on with it") {
		t.Errorf("status: exit %d, %q, %q", code, out, stderr)
	}
	takeout = running()
	if code, out, stderr, _ := takeout.ur(t, nil, "--cancel"); code != urExitOk || !strings.Contains(out, "stopped. What's there stays") ||
		!slices.Equal(takeout.acts(), []string{sidecar.DaemonMethodTakeoutCancel}) {
		t.Errorf("cancel: exit %d, %q, %q, sent %q", code, out, stderr, takeout.acts())
	}
	takeout = newTestUrTakeout()
	if code, out, _, _ := takeout.ur(t, nil, "--cancel"); code != urExitOk || !strings.Contains(out, "no copy is being made") || len(takeout.acts()) != 0 {
		t.Errorf("nothing to cancel: exit %d, %q, sent %q", code, out, takeout.acts())
	}
}

// A copy that couldn't read everything never says that it is ready, and names what it goes without.
func TestUrTakeoutIsNotWhole(t *testing.T) {
	missing := []*sidecar.TakeoutMissing{
		{PartKind: sidecar.TakeoutPartMail, Count: 40, ByteCount: 4 << 20}, {PartKind: sidecar.TakeoutPartLogins}, {PartKind: sidecar.TakeoutPartFiles, Name: "Kit\x1bchen"},
	}
	before := strings.Join(urTakeoutLines(&sidecar.TakeoutStanding{Missing: missing}, false), "\n")
	testUrTakeoutHas(t, "before", before, "can't be read right now", "  Mail, about 40 missing, 4 MiB", "  Files: Kit")
	if strings.Contains(before, "logins") || strings.Contains(before, "\x1b") {
		t.Errorf("before it says %q", before)
	}
	testUrTakeoutHas(t, "with logins", strings.Join(urTakeoutLines(&sidecar.TakeoutStanding{Missing: missing}, true), "\n"), "  Saved logins\n")
	if whole := strings.Join(urTakeoutLines(&sidecar.TakeoutStanding{Missing: missing[1:2]}, false), "\n"); strings.Contains(whole, "right now") {
		t.Errorf("logins that nobody asked for are missed: %q", whole)
	}

	done := urTakeoutDoneLines(&sidecar.TakeoutFinished{Path: "/disk/ur-takeout", FileCount: 12, Missing: missing[:1], MissingCount: 3})
	testUrTakeoutHas(t, "first", done[0], "This copy isn't complete")
	testUrTakeoutHas(t, "done", strings.Join(done, "\n"), "  Mail, about 40 missing, 4 MiB", "  and 2 more", "/disk/ur-takeout", "12 files")
	if strings.Contains(strings.Join(done, "\n"), "ready") {
		t.Errorf("it says that it is ready: %q", done)
	}
}

// An app's copy that begins while ur counts is the one that is made.
func TestUrTakeoutWhileAnAppsRuns(t *testing.T) {
	takeout := newTestUrTakeout()
	takeout.appBegins = true
	code, out, stderr, _ := takeout.ur(t, []string{"y"}, t.TempDir())
	if code == urExitOk || !strings.Contains(stderr, urTakeoutProblemWords[sidecar.TakeoutProblemBusy]) {
		t.Errorf("exit %d, %q, %q", code, out, stderr)
	}
}

// Every part, every line of what stays out and every reason of the core has its words.
func TestUrTakeoutWords(t *testing.T) {
	for _, kind := range []sidecar.TakeoutPartKind{sidecar.TakeoutPartFiles, sidecar.TakeoutPartRepositories, sidecar.TakeoutPartMail, sidecar.TakeoutPartLogins,
		sidecar.TakeoutPartSessions, sidecar.TakeoutPartPrograms, sidecar.TakeoutPartSettings} {
		if urTakeoutPartWords[kind] == "" {
			t.Errorf("no words for the part %q", kind)
		}
	}
	for _, kind := range []sidecar.TakeoutLeftKind{sidecar.TakeoutLeftOldVersions, sidecar.TakeoutLeftElsewhere, sidecar.TakeoutLeftMailElsewhere, sidecar.TakeoutLeftCalendars,
		sidecar.TakeoutLeftPasskeys, sidecar.TakeoutLeftLogins, sidecar.TakeoutLeftLoginsHere, sidecar.TakeoutLeftTeam, sidecar.TakeoutLeftTeamClosed,
		sidecar.TakeoutLeftGroups, sidecar.TakeoutLeftMembers, sidecar.TakeoutLeftDrafts, sidecar.TakeoutLeftUnread} {
		if urTakeoutLeftWords[kind] == "" {
			t.Errorf("no words for what stays out, %q", kind)
		}
	}
	for _, problem := range []sidecar.TakeoutProblem{sidecar.TakeoutProblemFolder, sidecar.TakeoutProblemFolderGone, sidecar.TakeoutProblemFolderOther, sidecar.TakeoutProblemNoRoom,
		sidecar.TakeoutProblemNetwork, sidecar.TakeoutProblemLocked, sidecar.TakeoutProblemBusy, sidecar.TakeoutProblemTyped, sidecar.TakeoutProblemUnlock,
		sidecar.TakeoutProblemPersonOnly, sidecar.TakeoutProblemUnavailable, sidecar.TakeoutProblemFailed} {
		if urTakeoutProblemWords[problem] == "" {
			t.Errorf("no words for the reason %q", problem)
		}
	}
	if got := urTakeoutProblemError(sidecar.TakeoutProblemUnlock, "a later one").Error(); got != urTakeoutProblemWords[sidecar.TakeoutProblemUnlock] {
		t.Errorf("a reason of a later ur: %q", got)
	}
}
