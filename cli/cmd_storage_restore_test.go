// ur storage restore against a daemon whose restore methods a test scripts (D-EVS-81; owner decision 1271): a computer
// that isn't signed in signs in without starting storage, the person reads what the export says of itself and answers
// before the words are asked for, the words come from the terminal alone and are never shown, each later run goes on
// from where the restore stands, and every refusal says what to do. The daemon's own handlers run on a real store in
// storageengines/restore_alone_daemon_test.go.

package cli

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
	states    []*sidecar.DaemonStorageRestoreStatus
	// start's, instead of a status
	refusal string
	// why a call that goes on did nothing, one for each in turn
	goOnRefusals []string
}

// The confirmed calls, in order.
func (self *testUrRestores) acts() []*testUrStorageCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	acts := []*testUrStorageCall{}
	for _, call := range self.calls {
		if call.method != sidecar.DaemonMethodStorageRestoreStatus {
			acts = append(acts, call)
		}
	}
	return acts
}

func (self *testUrRestores) register(t *testing.T, daemon *sidecar.Daemon) {
	t.Helper()
	for name, confirm := range map[string]bool{
		sidecar.DaemonMethodStorageRestoreStatus: false, sidecar.DaemonMethodStorageRestoreCheck: true, sidecar.DaemonMethodStorageRestoreStart: true,
		sidecar.DaemonMethodStorageRestoreContinue: true, sidecar.DaemonMethodStorageRestoreCancel: true, sidecar.DaemonMethodStorageRestoreGiveUp: true,
		sidecar.DaemonMethodStorageRestoreStartNew: true,
	} {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.calls = append(self.calls, &testUrStorageCall{method: name, confirmed: call.Confirmed, params: append(json.RawMessage{}, call.Params...)})
			reply := &sidecar.DaemonStorageRestoreReply{Restore: testUrNext(&self.states)}
			if name == sidecar.DaemonMethodStorageRestoreStart && self.refusal != "" {
				reply.Refusal = &sidecar.DaemonStorageRefusal{Code: self.refusal}
			}
			if name == sidecar.DaemonMethodStorageRestoreContinue && 0 < len(self.goOnRefusals) {
				reply.Refusal, self.goOnRefusals = &sidecar.DaemonStorageRefusal{Code: self.goOnRefusals[0]}, self.goOnRefusals[1:]
			}
			return reply, nil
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
func newTestUrRestore(t *testing.T, enrolled bool, states []*sidecar.DaemonStorageRestoreStatus, lines ...string) *testUrRestore {
	t.Helper()
	return newTestUrRestoreWith(t, enrolled, states, nil, lines...)
}

// The same on a daemon that has the methods of more too.
func newTestUrRestoreWith(t *testing.T, enrolled bool, states []*sidecar.DaemonStorageRestoreStatus, more []*sidecar.DaemonMethod, lines ...string) *testUrRestore {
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
		for _, method := range more {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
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
		ExportId: sidecar.NewId(), TimeMs: made.UnixMilli(), MemberCount: 1, HasCode: true, ByteCount: 5 << 20, NeedByteCount: 6 << 20, FreeByteCount: -1,
		Devices:    []*sidecar.DaemonStorageRestoreDevice{{SidecarId: sidecar.NewId(), AdmittedMs: made.Add(-240 * time.Hour).UnixMilli()}},
		AdmitsAtMs: made.Add(120 * time.Hour).UnixMilli(), LapsesAtMs: made.Add(216 * time.Hour).UnixMilli(),
	}
}

// A status of step.
func testUrRestoreAt(step urStorageRestoreStep) *sidecar.DaemonStorageRestoreStatus {
	status := &sidecar.DaemonStorageRestoreStatus{Phase: sidecar.StorageRestoreAloneLocked}
	switch step {
	case urStorageRestoreUnknown, urStorageRestoreNone:
		status.Phase, status.InUse = sidecar.StorageRestoreAloneNone, step == urStorageRestoreNone
	case urStorageRestoreReady:
		status.Phase = sidecar.StorageRestoreAloneReady
	case urStorageRestoreStopped:
		status.Phase, status.StoppedByteCount, status.StoppedExportTimeMs = sidecar.StorageRestoreAloneStopped, 3<<20, testUrRestoreExport().TimeMs
	case urStorageRestoreLapsed:
		status.Lapsed = true
	case urStorageRestoreWaiting:
		export := testUrRestoreExport()
		status.AdmitsAtMs, status.LapsesAtMs = export.AdmitsAtMs, export.LapsesAtMs
	case urStorageRestoreAdmitted:
		status.Admitted = true
	case urStorageRestoreNewCode:
		status.Admitted, status.NeedsNewCode = true, true
	}
	return status
}

func testUrRestoreRuns(act sidecar.StorageRestoreAloneAct, done int64, total int64) *sidecar.DaemonStorageRestoreStatus {
	return &sidecar.DaemonStorageRestoreStatus{Phase: sidecar.StorageRestoreAloneReady, Act: act, DoneByteCount: done, TotalByteCount: total}
}

func TestStorageRestoreBringsAnExportBackOnANewComputer(t *testing.T) {
	export, words, dir := testUrRestoreExport(), testUrRecoveryWords(t), t.TempDir()
	checked, check, run := testUrRestoreAt(urStorageRestoreReady), sidecar.StorageRestoreAloneActCheck, sidecar.StorageRestoreAloneActRestore
	checked.Export = export
	restore := newTestUrRestore(t, false, []*sidecar.DaemonStorageRestoreStatus{
		// the store opens a while after the sign-in
		testUrRestoreAt(urStorageRestoreUnknown), testUrRestoreAt(urStorageRestoreReady),
		testUrRestoreRuns(check, 0, 100), checked,
		testUrRestoreRuns(run, 0, 100), testUrRestoreRuns(run, 41, 100), testUrRestoreRuns(run, 45, 100), testUrRestoreAt(urStorageRestoreUnknown),
		testUrRestoreAt(urStorageRestoreWaiting),
	}, "y", words)
	if code := restore.run(t, dir); code != urExitOk {
		t.Fatalf("exit %d: %q %q", code, restore.stdout, restore.stderr)
	}
	if restore.logins != 1 || len(restore.target.holdsStart) != 1 || !restore.target.holdsStart[0] {
		t.Fatalf("%d sign-ins, which start no storage: %v", restore.logins, restore.target.holdsStart)
	}
	acts := restore.restores.acts()
	if len(acts) != 2 || acts[0].method != sidecar.DaemonMethodStorageRestoreCheck || acts[1].method != sidecar.DaemonMethodStorageRestoreStart || !acts[0].confirmed || !acts[1].confirmed {
		t.Fatalf("%d acts: %+v", len(acts), acts)
	}
	folder, begun := &sidecar.DaemonStorageFolderParams{}, &sidecar.DaemonStorageRestoreWordsParams{}
	if err := json.Unmarshal(acts[0].params, folder); err != nil || folder.Dir != dir {
		t.Errorf("checked %q, %v", folder.Dir, err)
	}
	if err := json.Unmarshal(acts[1].params, begun); err != nil || begun.ExportId == nil || *begun.ExportId != export.ExportId || string(begun.Words) != words {
		t.Errorf("began with the export %v and the words %t, %v", begun.ExportId, string(begun.Words) == words, err)
	}
	from, until := urStorageRestoreTime(export.AdmitsAtMs), urStorageRestoreTime(export.LapsesAtMs)
	for _, want := range []string{
		"checking the export\n", "This export was made on " + urStorageRestoreTime(export.TimeMs) + ". Everything newer will be gone. What was erased since then comes back.\n",
		export.Devices[0].SidecarId.String(), "You can read and write again from " + from, "between then and " + until,
		"It holds " + urStorageSizeText(export.ByteCount), "restoring.", "  40% of ", "Your storage is restored and waiting.",
	} {
		if !strings.Contains(restore.stdout.String(), want) {
			t.Errorf("ur doesn't say %q: %q", want, restore.stdout)
		}
	}
	if told := strings.Count(restore.stdout.String(), "% of "); told != 1 {
		t.Errorf("ur says how far it is %d times: %q", told, restore.stdout)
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
		{name: "no room", change: func(export *sidecar.DaemonStorageRestoreExport) { export.FreeByteCount = 1 << 20 }, code: urExitFailed, want: "isn't enough room"},
	} {
		t.Log(c.name)
		export := testUrRestoreExport()
		if c.change != nil {
			c.change(export)
		}
		lines := []string{}
		if c.answer != "" {
			lines = append(lines, c.answer)
		}
		checked := testUrRestoreAt(urStorageRestoreReady)
		checked.Export = export
		restore := newTestUrRestore(t, true, []*sidecar.DaemonStorageRestoreStatus{testUrRestoreAt(urStorageRestoreReady), checked}, lines...)
		if code := restore.run(t, t.TempDir()); code != c.code || !strings.Contains(restore.stdout.String()+restore.stderr.String(), c.want) {
			t.Fatalf("exit %d: %q %q", code, restore.stdout, restore.stderr)
		}
		if acts := restore.restores.acts(); len(acts) != 1 || restore.logins != 0 || strings.Contains(restore.tty.written.String(), "12 words") {
			t.Errorf("%d acts, %d sign-ins, terminal %q", len(acts), restore.logins, restore.tty.written.String())
		}
	}
}

// Every reason that an act did nothing says what to do.
func TestStorageRestoreSaysWhyItDidNothing(t *testing.T) {
	seen := map[string]string{}
	for _, reason := range []string{
		sidecar.StorageRestoreAloneReasonWordsOther, sidecar.StorageRestoreAloneReasonWordsReplaced, sidecar.StorageRestoreAloneReasonNoWords,
		sidecar.StorageRestoreAloneReasonMembers, sidecar.StorageRestoreAloneReasonIndexer, sidecar.StorageRestoreAloneReasonKnown,
		sidecar.StorageRestoreAloneReasonInUse, sidecar.StorageRestoreAloneReasonOtherExport, sidecar.StorageRestoreAloneReasonFiles,
		sidecar.StorageRestoreAloneReasonFolder, sidecar.StorageRestoreAloneReasonNoRoom, sidecar.StorageRestoreAloneReasonRetry,
		sidecar.StorageRestoreAloneReasonElsewhere, sidecar.StorageRestoreAloneReasonSignedIn, sidecar.StorageRestoreAloneReasonOtherHolder,
	} {
		failed := testUrRestoreAt(urStorageRestoreReady)
		failed.Reason, failed.ReasonAct = reason, sidecar.StorageRestoreAloneActCheck
		restore := newTestUrRestore(t, true, []*sidecar.DaemonStorageRestoreStatus{testUrRestoreAt(urStorageRestoreReady), failed})
		text := urStorageRestoreReasons[reason]
		if code := restore.run(t, t.TempDir()); code != urExitFailed || text == "" || !strings.Contains(restore.stderr.String(), text) {
			t.Errorf("%s: exit %d: %q", reason, code, restore.stderr)
		}
		if other, told := seen[text]; told {
			t.Errorf("%s says what %s says", reason, other)
		}
		seen[text] = reason
	}

	// a refusal of the start itself, which runs nothing
	checked := testUrRestoreAt(urStorageRestoreReady)
	checked.Export = testUrRestoreExport()
	restore := newTestUrRestore(t, true, []*sidecar.DaemonStorageRestoreStatus{testUrRestoreAt(urStorageRestoreReady), checked}, "y", testUrRecoveryWords(t))
	restore.restores.refusal = sidecar.DaemonStorageRestoreUnchecked
	if code := restore.run(t, t.TempDir()); code != urExitFailed || !strings.Contains(restore.stderr.String(), "changed while you read about it") {
		t.Errorf("another export than the one that was shown: exit %d: %q", code, restore.stderr)
	}
}

func TestStorageRestoreGoesOnFromWhereItStands(t *testing.T) {
	words, waiting := testUrRecoveryWords(t), testUrRestoreAt(urStorageRestoreWaiting)
	for _, c := range []struct {
		step  urStorageRestoreStep
		after *sidecar.DaemonStorageRestoreStatus
		wants []string
	}{
		{step: urStorageRestoreUnfiled, after: waiting, wants: []string{"to start the three days", "You can read and write again from"}},
		{step: urStorageRestoreLapsed, after: waiting, wants: []string{"The three days start over", "You can read and write again from"}},
		{step: urStorageRestoreAdmitted, after: testUrRestoreAt(urStorageRestoreNone),
			wants: []string{"This computer is let in.", "Your storage is back, on this computer alone."}},
		{step: urStorageRestoreAdmitted, after: testUrRestoreAt(urStorageRestoreNewCode),
			wants: []string{"This computer is let in.", "one step is left", "ur keychain recovery-rotate"}},
	} {
		// why the restore before it ended is no answer to this one
		at := testUrRestoreAt(c.step)
		at.Reason, at.ReasonAct = sidecar.StorageRestoreAloneReasonRetry, sidecar.StorageRestoreAloneActRestore
		restore := newTestUrRestore(t, true, []*sidecar.DaemonStorageRestoreStatus{at, testUrRestoreAt(urStorageRestoreUnknown), c.after}, words)
		if code := restore.run(t); code != urExitOk {
			t.Fatalf("%s: exit %d: %q", c.step, code, restore.stderr)
		}
		if acts := restore.restores.acts(); len(acts) != 1 || acts[0].method != sidecar.DaemonMethodStorageRestoreContinue || !acts[0].confirmed {
			t.Errorf("%s: %+v", c.step, acts)
		}
		for _, want := range c.wants {
			if !strings.Contains(restore.stdout.String(), want) {
				t.Errorf("%s: ur doesn't say %q: %q", c.step, want, restore.stdout)
			}
		}
	}

	// while it waits there is nothing to enter
	restore := newTestUrRestore(t, true, []*sidecar.DaemonStorageRestoreStatus{waiting})
	if code := restore.run(t); code != urExitOk || len(restore.restores.acts()) != 0 || !strings.Contains(restore.stdout.String(), "Your storage is restored and waiting.") {
		t.Errorf("while it waits: exit %d: %q", code, restore.stdout)
	}
	// nor once new words are what is left
	restore = newTestUrRestore(t, true, []*sidecar.DaemonStorageRestoreStatus{testUrRestoreAt(urStorageRestoreNewCode)})
	if code := restore.run(t); code != urExitOk || len(restore.restores.acts()) != 0 || !strings.Contains(restore.stdout.String(), "ur keychain recovery-rotate") {
		t.Errorf("with new words left: exit %d: %q", code, restore.stdout)
	}
}

// What a run without a folder, on a computer in use, or on one whose storage can't be read says; and nobody is signed in
// for a folder that isn't there.
func TestStorageRestoreSaysWhatIsMissing(t *testing.T) {
	ready, none := testUrRestoreAt(urStorageRestoreReady), testUrRestoreAt(urStorageRestoreNone)
	for _, c := range []struct {
		name     string
		enrolled bool
		state    *sidecar.DaemonStorageRestoreStatus
		dir      string
		code     int
		want     string
	}{
		{name: "no folder, signed out", state: ready, code: urExitFailed, want: "name the folder of your export"},
		{name: "a folder that isn't there", state: ready, dir: "/synthetic/nowhere", code: urExitFailed, want: "is no folder that can be read here"},
		{name: "no folder, signed in", enrolled: true, state: ready, code: urExitFailed, want: "ur storage restore --start-new"},
		{name: "a stopped restore", enrolled: true, state: testUrRestoreAt(urStorageRestoreStopped), code: urExitFailed, want: "Name that export's folder"},
		{name: "a computer in use", enrolled: true, state: none, dir: t.TempDir(), code: urExitFailed, want: "run ur logout, then this command again"},
		{name: "nothing to do", enrolled: true, state: none, code: urExitOk, want: "nothing is being restored"},
		{name: "storage that can't be read", enrolled: true, state: testUrRestoreAt(urStorageRestoreUnknown), dir: t.TempDir(), code: urExitFailed, want: "couldn't read your account's storage yet"},
	} {
		restore := newTestUrRestore(t, c.enrolled, []*sidecar.DaemonStorageRestoreStatus{c.state})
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
	ready := []*sidecar.DaemonStorageRestoreStatus{testUrRestoreAt(urStorageRestoreReady)}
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
	for _, step := range []urStorageRestoreStep{urStorageRestoreNone, urStorageRestoreStopped, urStorageRestoreWaiting, urStorageRestoreAdmitted, urStorageRestoreNewCode} {
		restore := newTestUrRestore(t, true, []*sidecar.DaemonStorageRestoreStatus{testUrRestoreAt(step)}, "y")
		if code := restore.run(t, "--start-new"); code != urExitFailed || len(restore.restores.acts()) != 0 {
			t.Errorf("%s: exit %d, %d acts", step, code, len(restore.restores.acts()))
		}
	}
}

// A restore that runs is found by the next ur, which can stop it, and what a stopped one wrote goes only at the person's
// yes to its size.
func TestStorageRestoreStopsAndIsGivenUp(t *testing.T) {
	runs, stopped := testUrRestoreRuns(sidecar.StorageRestoreAloneActRestore, 1, 2), testUrRestoreAt(urStorageRestoreStopped)
	size := urStorageSizeText(stopped.StoppedByteCount)
	failed := testUrRestoreAt(urStorageRestoreStopped)
	failed.Reason, failed.ReasonAct = sidecar.StorageRestoreAloneReasonNoRoom, sidecar.StorageRestoreAloneActRestore
	for _, c := range []struct {
		name   string
		states []*sidecar.DaemonStorageRestoreStatus
		args   []string
		lines  []string
		code   int
		act    string
		want   string
	}{
		{name: "one that runs is followed to its end", states: []*sidecar.DaemonStorageRestoreStatus{runs, testUrRestoreAt(urStorageRestoreWaiting)}, code: urExitOk, want: "restored and waiting"},
		{name: "one that failed says why", states: []*sidecar.DaemonStorageRestoreStatus{runs, failed}, code: urExitFailed, want: "isn't enough room"},
		{name: "a stop", states: []*sidecar.DaemonStorageRestoreStatus{runs, stopped}, args: []string{"--cancel"}, code: urExitOk, act: sidecar.DaemonMethodStorageRestoreCancel, want: "stopped halfway"},
		{name: "a stop of nothing", states: []*sidecar.DaemonStorageRestoreStatus{stopped}, args: []string{"--cancel"}, code: urExitOk, want: "nothing is being restored"},
		{name: "a give-up", states: []*sidecar.DaemonStorageRestoreStatus{stopped, testUrRestoreAt(urStorageRestoreReady)}, args: []string{"--give-up"}, lines: []string{"y"}, code: urExitOk, act: sidecar.DaemonMethodStorageRestoreGiveUp, want: "removed."},
		{name: "no give-up after all", states: []*sidecar.DaemonStorageRestoreStatus{stopped}, args: []string{"--give-up"}, lines: []string{"n"}, code: urExitOk, want: "nothing changed"},
		{name: "a give-up of one that runs", states: []*sidecar.DaemonStorageRestoreStatus{runs}, args: []string{"--give-up"}, code: urExitFailed, want: "--cancel"},
		{name: "a give-up of nothing", states: []*sidecar.DaemonStorageRestoreStatus{testUrRestoreAt(urStorageRestoreWaiting)}, args: []string{"--give-up"}, code: urExitOk, want: "no stopped restore"},
	} {
		restore := newTestUrRestore(t, true, c.states, c.lines...)
		if code := restore.run(t, c.args...); code != c.code || !strings.Contains(restore.stdout.String()+restore.stderr.String(), c.want) {
			t.Errorf("%s: exit %d: %q %q", c.name, code, restore.stdout, restore.stderr)
		}
		acts := restore.restores.acts()
		if c.act == "" && len(acts) != 0 || c.act != "" && (len(acts) != 1 || acts[0].method != c.act || !acts[0].confirmed) {
			t.Errorf("%s: %d acts", c.name, len(acts))
		}
		if len(c.lines) != 0 && !strings.Contains(restore.tty.written.String(), size) {
			t.Errorf("%s asks %q", c.name, restore.tty.written.String())
		}
	}
}
