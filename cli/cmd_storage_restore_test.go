// ur storage restore against a daemon whose restore methods a test scripts (D-EVS-81; owner decision 1271): a computer
// that isn't signed in signs in without starting storage, the person reads what the export says of itself and answers
// before the words are asked for, the words come from the terminal alone and are never shown, each later run goes on
// from where the restore stands, and every refusal says what to do. The daemon's own handlers run on a real store in
// storageengines/restore_alone_daemon_test.go.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The restore methods, scripted: each call of one answers its next reply, the last staying.
type testUrRestores struct {
	stateLock sync.Mutex
	calls     []*testUrStorageCall
	states    []*sidecar.DaemonStorageRestoreReply
}

// The confirmed calls, in order.
func (self *testUrRestores) acts() []*testUrStorageCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	acts := []*testUrStorageCall{}
	for _, call := range self.calls {
		if call.method != sidecar.DaemonMethodStorageRestoreState {
			acts = append(acts, call)
		}
	}
	return acts
}

func (self *testUrRestores) register(t *testing.T, daemon *sidecar.Daemon) {
	t.Helper()
	for name, confirm := range map[string]bool{
		sidecar.DaemonMethodStorageRestoreState: false, sidecar.DaemonMethodStorageRestoreCheck: true, sidecar.DaemonMethodStorageRestoreBegin: true,
		sidecar.DaemonMethodStorageRestoreGoOn: true, sidecar.DaemonMethodStorageRestoreStartNew: true,
	} {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.calls = append(self.calls, &testUrStorageCall{method: name, confirmed: call.Confirmed, params: append(json.RawMessage{}, call.Params...)})
			return testUrNext(&self.states), nil
		}}); err != nil {
			t.Fatal(err)
		}
	}
}

// A signed-in or a new computer, and what its enrollment was told.
type testUrRestoreTarget struct {
	testUrDaemonTarget
	holdsStart []bool
}

func (self *testUrRestoreTarget) enroll(ctx context.Context, credential *sidecar.SidecarEnrollCredential, network string) (*urEnrollReply, error) {
	self.holdsStart = append(self.holdsStart, credential.HoldsStart)
	return self.testUrDaemonTarget.enroll(ctx, credential, network)
}

type testUrRestore struct {
	target   *testUrRestoreTarget
	restores *testUrRestores
	cli      *urCli
	stdout   *bytes.Buffer
	stderr   *bytes.Buffer
	tty      *testTty
	logins   int
}

// A ur whose terminal answers lines, on a daemon that answers states in order.
func newTestUrRestore(t *testing.T, enrolled bool, states []*sidecar.DaemonStorageRestoreReply, lines ...string) *testUrRestore {
	t.Helper()
	self := &testUrRestore{target: &testUrRestoreTarget{}, restores: &testUrRestores{states: states}, tty: &testTty{lines: lines}}
	self.target.statusValue = sidecar.SidecarStatus{State: sidecar.SidecarStateUnenrolled}
	if enrolled {
		self.target.statusValue = sidecar.SidecarStatus{State: sidecar.SidecarStateOnline, Generation: 1}
	}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := registerUrDaemonMethods(daemon, "test", self.target, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
			t.Fatal(err)
		}
		self.restores.register(t, daemon)
	})
	self.cli, self.stdout, self.stderr = newTestUrCli(daemon.socketPath)
	self.cli.settings.StorageExportPollInterval = time.Millisecond
	self.cli.settings.StorageRestoreStateWait = 20 * time.Millisecond
	self.cli.openTty = func() (urTty, error) { return self.tty, nil }
	key := newTestUrcliAuthKey(t)
	self.cli.login = func(ctx context.Context, cli *urCli, invite *urLoginInvite) (string, func(), error) {
		self.logins += 1
		return key, func() {}, nil
	}
	return self
}

func (self *testUrRestore) run(t *testing.T, args ...string) int {
	t.Helper()
	return self.cli.main(t.Context(), append([]string{"ur", "storage", "restore"}, args...))
}

func testUrRestoreExport() *sidecar.DaemonStorageRestoreExport {
	made := time.Date(2026, time.December, 20, 9, 30, 0, 0, time.UTC)
	return &sidecar.DaemonStorageRestoreExport{
		ExportId: sidecar.NewId(), TimeMs: made.UnixMilli(), MemberCount: 1, HasCode: true,
		Devices:    []*sidecar.DaemonStorageRestoreDevice{{SidecarId: sidecar.NewId(), AdmittedMs: made.Add(-240 * time.Hour).UnixMilli()}},
		AdmitsAtMs: made.Add(120 * time.Hour).UnixMilli(), LapsesAtMs: made.Add(216 * time.Hour).UnixMilli(),
	}
}

func TestStorageRestoreBringsAnExportBackOnANewComputer(t *testing.T) {
	export, words, dir := testUrRestoreExport(), testUrRecoveryWords(t), t.TempDir()
	waiting := &sidecar.DaemonStorageRestoreReply{State: sidecar.DaemonStorageRestoreWaiting, AdmitsAtMs: export.AdmitsAtMs, LapsesAtMs: export.LapsesAtMs}
	restore := newTestUrRestore(t, false, []*sidecar.DaemonStorageRestoreReply{
		// the store opens a while after the sign-in
		{}, {State: sidecar.DaemonStorageRestoreReady},
		{State: sidecar.DaemonStorageRestoreReady, Act: sidecar.DaemonStorageRestoreActCheck},
		{State: sidecar.DaemonStorageRestoreReady, Export: export},
		{Act: sidecar.DaemonStorageRestoreActBegin}, {Act: sidecar.DaemonStorageRestoreActBegin}, {}, waiting,
	}, "y", words)
	if code := restore.run(t, dir); code != urExitOk {
		t.Fatalf("exit %d: %q %q", code, restore.stdout, restore.stderr)
	}
	if restore.logins != 1 || len(restore.target.holdsStart) != 1 || !restore.target.holdsStart[0] {
		t.Fatalf("%d sign-ins, which start no storage: %v", restore.logins, restore.target.holdsStart)
	}
	acts := restore.restores.acts()
	if len(acts) != 2 || acts[0].method != sidecar.DaemonMethodStorageRestoreCheck || acts[1].method != sidecar.DaemonMethodStorageRestoreBegin || !acts[0].confirmed || !acts[1].confirmed {
		t.Fatalf("%d acts: %+v", len(acts), acts)
	}
	folder, begun := &sidecar.DaemonStorageFolderParams{}, &sidecar.DaemonStorageRestoreParams{}
	if err := json.Unmarshal(acts[0].params, folder); err != nil || folder.Dir != dir {
		t.Errorf("checked %q, %v", folder.Dir, err)
	}
	if err := json.Unmarshal(acts[1].params, begun); err != nil || begun.ExportId == nil || *begun.ExportId != export.ExportId || string(begun.Words) != words {
		t.Errorf("began with the export %v and the words %t, %v", begun.ExportId, string(begun.Words) == words, err)
	}
	from, until := urStorageRestoreTime(export.AdmitsAtMs), urStorageRestoreTime(export.LapsesAtMs)
	for _, want := range []string{
		"checking the export\n", "This export was made on " + urStorageRestoreTime(export.TimeMs) + ". Everything newer will be gone.",
		export.Devices[0].SidecarId.String(), "You can read and write again from " + from, "between then and " + until,
		"restoring.", "Your storage is restored and waiting.",
	} {
		if !strings.Contains(restore.stdout.String(), want) {
			t.Errorf("ur doesn't say %q: %q", want, restore.stdout)
		}
	}
	shown := restore.stdout.String() + restore.stderr.String() + restore.tty.written.String()
	if strings.Contains(shown, words) || !strings.Contains(restore.tty.written.String(), "Do you have no other device left?") {
		t.Errorf("the terminal shows %q", restore.tty.written.String())
	}
}

// A no restores nothing and asks for no words, and so does an export that these words could never open.
func TestStorageRestoreAsksForNoWordsInVain(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(export *sidecar.DaemonStorageRestoreExport)
		answer string
		code   int
		want   string
	}{
		{name: "a no", answer: "n", code: urExitOk, want: "nothing was restored"},
		{name: "other members", change: func(export *sidecar.DaemonStorageRestoreExport) { export.MemberCount = 2 }, code: urExitFailed, want: "has other members"},
		{name: "no words", change: func(export *sidecar.DaemonStorageRestoreExport) { export.HasCode = false }, code: urExitFailed, want: "before you had 12 words"},
	} {
		t.Run(c.name, func(t *testing.T) {
			export := testUrRestoreExport()
			if c.change != nil {
				c.change(export)
			}
			lines := []string{}
			if c.answer != "" {
				lines = append(lines, c.answer)
			}
			restore := newTestUrRestore(t, true, []*sidecar.DaemonStorageRestoreReply{
				{State: sidecar.DaemonStorageRestoreReady}, {State: sidecar.DaemonStorageRestoreReady, Export: export},
			}, lines...)
			if code := restore.run(t, t.TempDir()); code != c.code || !strings.Contains(restore.stdout.String()+restore.stderr.String(), c.want) {
				t.Fatalf("exit %d: %q %q", code, restore.stdout, restore.stderr)
			}
			if acts := restore.restores.acts(); len(acts) != 1 || restore.logins != 0 || strings.Contains(restore.tty.written.String(), "12 words") {
				t.Errorf("%d acts, %d sign-ins, terminal %q", len(acts), restore.logins, restore.tty.written.String())
			}
		})
	}
}

// Every reason that an act did nothing says what to do.
func TestStorageRestoreSaysWhyItDidNothing(t *testing.T) {
	seen := map[string]string{}
	for _, errorId := range []string{
		sidecar.DaemonStorageRestoreErrorWordsOther, sidecar.DaemonStorageRestoreErrorWordsReplaced, sidecar.DaemonStorageRestoreErrorNoWords,
		sidecar.DaemonStorageRestoreErrorMembers, sidecar.DaemonStorageRestoreErrorIndexer, sidecar.DaemonStorageRestoreErrorKnown,
		sidecar.DaemonStorageRestoreErrorInUse, sidecar.DaemonStorageRestoreErrorFiles, sidecar.DaemonStorageRestoreErrorNoRoom,
		sidecar.DaemonStorageRestoreErrorUnchecked, sidecar.DaemonStorageRestoreErrorRetry,
	} {
		restore := newTestUrRestore(t, true, []*sidecar.DaemonStorageRestoreReply{
			{State: sidecar.DaemonStorageRestoreReady},
			{State: sidecar.DaemonStorageRestoreReady, Error: errorId, ErrorAct: sidecar.DaemonStorageRestoreActCheck},
		})
		text := urStorageRestoreErrors[errorId]
		if code := restore.run(t, t.TempDir()); code != urExitFailed || text == "" || !strings.Contains(restore.stderr.String(), text) {
			t.Errorf("%s: exit %d: %q", errorId, code, restore.stderr)
		}
		if other, told := seen[text]; told {
			t.Errorf("%s says what %s says", errorId, other)
		}
		seen[text] = errorId
	}
}

func TestStorageRestoreGoesOnFromWhereItStands(t *testing.T) {
	words, export := testUrRecoveryWords(t), testUrRestoreExport()
	waiting := &sidecar.DaemonStorageRestoreReply{State: sidecar.DaemonStorageRestoreWaiting, AdmitsAtMs: export.AdmitsAtMs, LapsesAtMs: export.LapsesAtMs}
	for _, c := range []struct {
		state string
		after *sidecar.DaemonStorageRestoreReply
		wants []string
	}{
		{state: sidecar.DaemonStorageRestoreUnfiled, after: waiting, wants: []string{"to start the three days", "You can read and write again from"}},
		{state: sidecar.DaemonStorageRestoreLapsed, after: waiting, wants: []string{"The three days start over", "You can read and write again from"}},
		{state: sidecar.DaemonStorageRestoreAdmitted, after: &sidecar.DaemonStorageRestoreReply{State: sidecar.DaemonStorageRestoreNone},
			wants: []string{"This computer is let in.", "Your storage is back, on this computer alone."}},
	} {
		restore := newTestUrRestore(t, true, []*sidecar.DaemonStorageRestoreReply{
			{State: c.state}, {State: c.state, Act: sidecar.DaemonStorageRestoreActGoOn}, c.after,
		}, words)
		if code := restore.run(t); code != urExitOk {
			t.Fatalf("%s: exit %d: %q", c.state, code, restore.stderr)
		}
		if acts := restore.restores.acts(); len(acts) != 1 || acts[0].method != sidecar.DaemonMethodStorageRestoreGoOn || !acts[0].confirmed {
			t.Errorf("%s: %+v", c.state, acts)
		}
		for _, want := range c.wants {
			if !strings.Contains(restore.stdout.String(), want) {
				t.Errorf("%s: ur doesn't say %q: %q", c.state, want, restore.stdout)
			}
		}
	}

	// while it waits there is nothing to enter
	restore := newTestUrRestore(t, true, []*sidecar.DaemonStorageRestoreReply{waiting})
	if code := restore.run(t); code != urExitOk || len(restore.restores.acts()) != 0 || !strings.Contains(restore.stdout.String(), "Your storage is restored and waiting.") {
		t.Errorf("while it waits: exit %d: %q", code, restore.stdout)
	}
}

// What a run without a folder, on a computer in use, or on one whose storage can't be read says; and nobody is signed in
// for a folder that isn't there.
func TestStorageRestoreSaysWhatIsMissing(t *testing.T) {
	ready, none := &sidecar.DaemonStorageRestoreReply{State: sidecar.DaemonStorageRestoreReady}, &sidecar.DaemonStorageRestoreReply{State: sidecar.DaemonStorageRestoreNone}
	for _, c := range []struct {
		name     string
		enrolled bool
		state    *sidecar.DaemonStorageRestoreReply
		dir      string
		code     int
		want     string
	}{
		{name: "no folder, signed out", state: ready, code: urExitFailed, want: "name the folder of your export"},
		{name: "a folder that isn't there", state: ready, dir: "/synthetic/nowhere", code: urExitFailed, want: "is no folder that can be read here"},
		{name: "no folder, signed in", enrolled: true, state: ready, code: urExitFailed, want: "ur storage restore --start-new"},
		{name: "a stopped restore", enrolled: true, state: &sidecar.DaemonStorageRestoreReply{State: sidecar.DaemonStorageRestoreStopped}, code: urExitFailed, want: "Name the same export's folder"},
		{name: "a computer in use", enrolled: true, state: none, dir: t.TempDir(), code: urExitFailed, want: "run ur logout, then this command again"},
		{name: "nothing to do", enrolled: true, state: none, code: urExitOk, want: "nothing is being restored"},
		{name: "storage that can't be read", enrolled: true, state: &sidecar.DaemonStorageRestoreReply{}, dir: t.TempDir(), code: urExitFailed, want: "couldn't read your account's storage yet"},
	} {
		restore := newTestUrRestore(t, c.enrolled, []*sidecar.DaemonStorageRestoreReply{c.state})
		args := []string{}
		if c.dir != "" {
			args = append(args, c.dir)
		}
		if code := restore.run(t, args...); code != c.code || !strings.Contains(restore.stdout.String()+restore.stderr.String(), c.want) {
			t.Errorf("%s: exit %d: %q %q", c.name, code, restore.stdout, restore.stderr)
		}
		if acts := restore.restores.acts(); len(acts) != 0 || restore.logins != 0 {
			t.Errorf("%s: %d acts, %d sign-ins", c.name, len(acts), restore.logins)
		}
	}
}

func TestStorageRestoreStartsNewStorageOnlyWhereNoneWasRestored(t *testing.T) {
	ready := []*sidecar.DaemonStorageRestoreReply{{State: sidecar.DaemonStorageRestoreReady}}
	for answer, want := range map[string]int{"y": 1, "n": 0} {
		restore := newTestUrRestore(t, true, ready, answer)
		if code := restore.run(t, "--start-new"); code != urExitOk {
			t.Fatalf("exit %d: %q", code, restore.stderr)
		}
		acts := restore.restores.acts()
		if len(acts) != want || !strings.Contains(restore.tty.written.String(), "An export can't be restored into it afterwards") {
			t.Errorf("a %q: %d acts after %q", answer, len(acts), restore.tty.written.String())
		}
		if want == 1 && (acts[0].method != sidecar.DaemonMethodStorageRestoreStartNew || !acts[0].confirmed) {
			t.Errorf("%+v", acts[0])
		}
	}
	for _, state := range []string{sidecar.DaemonStorageRestoreNone, sidecar.DaemonStorageRestoreStopped, sidecar.DaemonStorageRestoreWaiting, sidecar.DaemonStorageRestoreAdmitted} {
		restore := newTestUrRestore(t, true, []*sidecar.DaemonStorageRestoreReply{{State: state}}, "y")
		if code := restore.run(t, "--start-new"); code != urExitFailed || len(restore.restores.acts()) != 0 {
			t.Errorf("%s: exit %d, %d acts", state, code, len(restore.restores.acts()))
		}
	}
}
