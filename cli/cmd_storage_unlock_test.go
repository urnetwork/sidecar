package cli

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The storage's enclave as the daemon tells of it: the first status until the person's yes, then one after the other.
type testUrStorageEnclave struct {
	statuses  []sidecar.EnclaveStoreStatus
	unlockErr []error
	unlocked  []sidecar.Id
	stand     testUrCloudStand
	more      []*sidecar.DaemonMethod
}

func (self *testUrStorageEnclave) cli(t *testing.T, ttyLines ...string) (*urCli, *testUrComputeOutput, *testTty) {
	t.Helper()
	poll, openBrowser := urStorageUnlockPoll, urCloudOpenBrowser
	urStorageUnlockPoll, urCloudOpenBrowser = time.Millisecond, func(string) error { return nil }
	t.Cleanup(func() { urStorageUnlockPoll, urCloudOpenBrowser = poll, openBrowser })
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range append([]*sidecar.DaemonMethod{
			testUrCloudMethod(&self.stand, sidecar.DaemonMethodStorageEnclave, false, func(params *sidecar.DaemonCloudStackParams) (any, error) {
				status := self.statuses[0]
				if 1 < len(self.statuses) && 0 < len(self.unlocked) {
					self.statuses = self.statuses[1:]
				}
				return &status, nil
			}),
			testUrCloudMethod(&self.stand, sidecar.DaemonMethodStorageEnclaveUnlock, true, func(params *sidecar.DaemonCloudStackParams) (any, error) {
				self.unlocked = append(self.unlocked, params.StackId)
				if 0 < len(self.unlockErr) {
					err := self.unlockErr[0]
					self.unlockErr = self.unlockErr[1:]
					if err != nil {
						return nil, err
					}
				}
				return &sidecar.CloudCreateResult{}, nil
			}),
			testUrCloudMethod(&self.stand, sidecar.DaemonMethodCloudSignInBegin, false, func(params *sidecar.DaemonCloudSignInBeginParams) (any, error) {
				return &sidecar.CloudSignInStart{SignInId: sidecar.NewId(), Cloud: sidecar.CloudGcp, Url: "https://accounts.example/sign-in", ExpiresMs: time.Now().Add(time.Minute).UnixMilli()}, nil
			}),
			testUrCloudMethod(&self.stand, sidecar.DaemonMethodCloudSignInEnd, false, func(params *sidecar.DaemonCloudSignInEndParams) (any, error) {
				return &sidecar.CloudCredential{}, nil
			}),
		}, self.more...) {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	var tty *testTty
	if ttyLines != nil {
		tty = &testTty{lines: ttyLines}
		cli.openTty = func() (urTty, error) { return tty, nil }
	}
	return cli, &testUrComputeOutput{stdout: stdout, stderr: stderr}, tty
}

// The person says yes once: the computer starts, proves what runs on it, and the second press, which asks for this
// computer's unlock, opens the storage.
func TestUrStorageUnlockOpensTheStorageOnOneYes(t *testing.T) {
	stackId := sidecar.NewId()
	locked := sidecar.EnclaveStoreStatus{Held: true, Locked: true, Opens: true, StackId: &stackId, Cloud: sidecar.CloudGcp}
	running, ready, open := locked, locked, sidecar.EnclaveStoreStatus{Held: true, Opens: true, StackId: &stackId, Cloud: sidecar.CloudGcp}
	running.Running, ready.Pending = true, sidecar.CloudPendingUnlock
	stand := &testUrStorageEnclave{statuses: []sidecar.EnclaveStoreStatus{locked, running, running, ready, open}}
	cli, output, tty := stand.cli(t, "y")
	if code := cli.main(t.Context(), []string{"ur", "storage", "unlock"}); code != urExitOk || !slices.Equal(stand.unlocked, []sidecar.Id{stackId, stackId}) {
		t.Fatalf("%d %s, pressed for %v", code, output.stderr, stand.unlocked)
	}
	if shown := tty.written.String(); !strings.Contains(shown, "Google Cloud has restarted and is locked") || !strings.Contains(shown, "costs money while it runs") {
		t.Errorf("asked %q", shown)
	}
	if said := output.stdout.String(); strings.Count(said, "proves what runs on it") != 1 || !strings.HasSuffix(said, "Your storage is open.\n") {
		t.Errorf("said %q", said)
	}
}

// Without a yes, without a terminal, on another person's device, and where the storage serves, nothing is started.
func TestUrStorageUnlockStartsNothingUnasked(t *testing.T) {
	stackId := sidecar.NewId()
	locked := sidecar.EnclaveStoreStatus{Held: true, Locked: true, Opens: true, StackId: &stackId, Cloud: sidecar.CloudAws}
	elsewhere, serves := locked, locked
	elsewhere.Opens, serves.Locked = false, false
	for name, one := range map[string]struct {
		status sidecar.EnclaveStoreStatus
		tty    []string
		code   int
		says   string
	}{
		"a no":                    {locked, []string{"n"}, urExitOk, "nothing changed"},
		"no terminal":             {locked, nil, urExitFailed, ""},
		"another person's device": {elsewhere, []string{"y"}, urExitFailed, "a device of the network's Owner"},
		"a storage that serves":   {serves, []string{"y"}, urExitOk, "Your storage is open."},
		"no enclave":              {sidecar.EnclaveStoreStatus{}, []string{"y"}, urExitOk, "nothing to unlock"},
	} {
		stand := &testUrStorageEnclave{statuses: []sidecar.EnclaveStoreStatus{one.status}}
		cli, output, _ := stand.cli(t, one.tty...)
		if code := cli.main(t.Context(), []string{"ur", "storage", "unlock"}); code != one.code || len(stand.unlocked) != 0 {
			t.Errorf("%s: %d, pressed %d times", name, code, len(stand.unlocked))
		}
		if said := output.stdout.String() + output.stderr.String(); !strings.Contains(said, one.says) {
			t.Errorf("%s: said %q", name, said)
		}
	}
}

// A start that stopped with a reason says it, and one that wants the cloud's sign-in asks for that once and goes on.
func TestUrStorageUnlockTellsWhyItStaysLocked(t *testing.T) {
	stackId := sidecar.NewId()
	locked := sidecar.EnclaveStoreStatus{Held: true, Locked: true, Opens: true, StackId: &stackId, Cloud: sidecar.CloudGcp}
	older := locked
	older.Code, older.Message = sidecar.EnclaveStoreRefusedOlder, "the disk holds an older state"
	stand := &testUrStorageEnclave{statuses: []sidecar.EnclaveStoreStatus{locked, older}}
	cli, output, _ := stand.cli(t, "y")
	if code := cli.main(t.Context(), []string{"ur", "storage", "unlock"}); code != urExitFailed || !strings.Contains(output.stderr.String(), "the disk holds an older state") || len(stand.unlocked) != 1 {
		t.Fatalf("%d %s, pressed %d times", code, output.stderr, len(stand.unlocked))
	}

	open := sidecar.EnclaveStoreStatus{Held: true, Opens: true, StackId: &stackId, Cloud: sidecar.CloudGcp}
	stand = &testUrStorageEnclave{statuses: []sidecar.EnclaveStoreStatus{locked, open}, unlockErr: []error{&sidecar.CloudError{Code: sidecar.CloudCodeSignIn, Reason: "sign in"}}}
	cli, output, _ = stand.cli(t, "y")
	if code := cli.main(t.Context(), []string{"ur", "storage", "unlock"}); code != urExitOk || len(stand.unlocked) != 2 {
		t.Fatalf("%d %s, pressed %d times", code, output.stderr, len(stand.unlocked))
	}
}

// What ur status says of the storage's enclave: nothing while it serves as it should.
func TestUrStorageEnclaveLines(t *testing.T) {
	held := sidecar.EnclaveStoreStatus{
		Held: true, Opens: true, Cloud: sidecar.CloudAws, EndsMs: time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC).UnixMilli(),
	}
	for _, one := range []struct {
		change func(status *sidecar.EnclaveStoreStatus)
		says   string
	}{
		{func(status *sidecar.EnclaveStoreStatus) {}, ""},
		{func(status *sidecar.EnclaveStoreStatus) { status.Held, status.Locked = false, true }, ""},
		{func(status *sidecar.EnclaveStoreStatus) { status.Locked = true }, "has restarted and is locked"},
		{func(status *sidecar.EnclaveStoreStatus) { status.Locked, status.Running = true, true }, "is starting"},
		{func(status *sidecar.EnclaveStoreStatus) {
			status.Locked, status.Pending = true, sidecar.CloudPendingUnlock
		}, "is ready"},
		{func(status *sidecar.EnclaveStoreStatus) { status.Locked, status.Opens = true, false }, "on a device of the network's Owner"},
		{func(status *sidecar.EnclaveStoreStatus) { status.Silent = true }, "doesn't answer"},
		{func(status *sidecar.EnclaveStoreStatus) { status.Renews = true }, ""},
		{func(status *sidecar.EnclaveStoreStatus) { status.EndsSoon, status.Renews = true, true }, "needs a newer version by 1 March 2027"},
		{func(status *sidecar.EnclaveStoreStatus) { status.EndsSoon = true }, "by 1 March 2027: ur storage move. After that it can't be opened again, and everything on it is lost for good"},
		{func(status *sidecar.EnclaveStoreStatus) { status.EndsSoon, status.Locked = true, true }, "ur storage unlock\nMove your storage off that computer by"},
		{func(status *sidecar.EnclaveStoreStatus) {
			status.EndsSoon, status.Locked, status.Ended = true, true, true
		}, "had to be moved out by 1 March 2027"},
	} {
		status := held
		one.change(&status)
		lines := strings.Join(urStorageEnclaveLines(&status), "\n")
		if (lines == "") != (one.says == "") || !strings.Contains(lines, one.says) {
			t.Errorf("%+v: %q", status, lines)
		}
	}
	if lines := urStorageEnclaveLines(nil); lines != nil {
		t.Errorf("no answer: %q", lines)
	}
}
