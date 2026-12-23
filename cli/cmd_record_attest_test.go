// ur record attest: the statement shown on the terminal, filed on a yes there alone and never called an approval, the
// caller's pid handed to the daemon's ancestry check, a run with no terminal filing nothing, and its method a Confirm
// one.

package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A daemon target that files a person's statements, as a test sets it.
type testUrRecordAttestTarget struct {
	testUrDaemonTarget
	filed []*urRecordAttestParams
	pids  []int
}

func (self *testUrRecordAttestTarget) recordAttest(ctx context.Context, params *urRecordAttestParams, pid int, confirmed bool) (*urRecordAttestReply, error) {
	if !confirmed {
		return nil, sidecar.ErrRecordAttestUnconfirmed
	}
	self.filed = append(self.filed, params)
	self.pids = append(self.pids, pid)
	return &urRecordAttestReply{Entries: []*urRecordAttestEntry{{LogId: sidecar.NewId(), EntryId: sidecar.NewId()}, {Spooled: true}}}, nil
}

func TestRecordAttestAsksOnTheTerminal(t *testing.T) {
	target := &testUrRecordAttestTarget{}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	repoId := sidecar.NewId()
	commits := []string{strings.Repeat("1", 40), strings.Repeat("2", 40)}
	args := []string{"ur", "record", "attest", "--statement=approved", "--commit=" + commits[0], "--commit=" + commits[1], "--repo=" + repoId.String(), "--note=looks right"}
	if code := cli.main(context.Background(), args); code != urExitFailed || len(target.filed) != 0 {
		t.Fatalf("with no terminal: exit %d", code)
	}
	tty := &testTty{lines: []string{"n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), args); code != urExitOk || len(target.filed) != 0 || !strings.Contains(stdout.String(), "nothing was stated") {
		t.Fatalf("after a no: exit %d: %s", code, stderr.String())
	}
	for _, want := range []string{"You state that you approved:", commits[0], commits[1], repoId.String(), `"looks right"`, "It approves no action and merges nothing."} {
		if !strings.Contains(tty.written.String(), want) {
			t.Errorf("the terminal lacks %q: %q", want, tty.written.String())
		}
	}
	tty = &testTty{lines: []string{"yes"}}
	if code := cli.main(context.Background(), args); code != urExitOk || len(target.filed) != 1 {
		t.Fatalf("after a yes: exit %d: %s", code, stderr.String())
	}
	filed := target.filed[0]
	if filed.Statement != "approved" || len(filed.Commits) != 2 || filed.Commits[1] != commits[1] || filed.RepoId == nil || *filed.RepoId != repoId || filed.Note != "looks right" {
		t.Errorf("the statement's params: %+v", filed)
	}
	if target.pids[0] != os.Getpid() {
		t.Errorf("the daemon was given pid %d, not the caller's %d", target.pids[0], os.Getpid())
	}
	if !strings.Contains(stdout.String(), "stated: approved, 2 commits; entry ") || !strings.Contains(stdout.String(), "waiting on this device to be sealed") {
		t.Errorf("the command says %q", stdout.String())
	}
	if code := cli.main(context.Background(), []string{"ur", "record", "attest", "--statement=merged", "--commit=" + commits[0]}); code != urExitFailed || len(target.filed) != 1 {
		t.Errorf("a statement no person makes: exit %d", code)
	}
}

// A daemon target that files statements and makes vaults, as a test sets it.
type testUrRecordAttestVaultTarget struct {
	testUrRecordVaultTarget
	waits  bool
	refuse error
	filed  int
}

func (self *testUrRecordAttestVaultTarget) recordAttest(ctx context.Context, params *urRecordAttestParams, pid int, confirmed bool) (*urRecordAttestReply, error) {
	if self.refuse != nil {
		return nil, self.refuse
	}
	if len(self.networks) != 0 {
		return nil, errors.New("the vault was made before the record took the statement")
	}
	self.filed += 1
	return &urRecordAttestReply{Entries: []*urRecordAttestEntry{{LogId: sidecar.NewId(), EntryId: sidecar.NewId(), Spooled: self.waits}}}, nil
}

// A person's first statement on a network whose devices all run ur has no vault to go in, and nothing else there makes
// one: their yes to it does, once the record took the statement. A no, a refused caller and a statement a vault took
// make none, and a vault that could not be made leaves the statement filed and says why it waits.
func TestRecordAttestMakesTheVaultOnItsYes(t *testing.T) {
	for _, test := range []struct {
		name   string
		answer string
		waits  bool
		refuse error
		err    error
		filed  int
		vaults int
		says   bool
	}{
		{name: "declined", answer: "n", waits: true},
		{name: "with no vault", answer: "yes", waits: true, filed: 1, vaults: 1},
		{name: "with a vault", answer: "yes", filed: 1},
		{name: "refused", answer: "yes", waits: true, refuse: sidecar.ErrRecordAttestHarness},
		{name: "vault failed", answer: "yes", waits: true, err: errors.New("no config stands yet"), filed: 1, vaults: 1, says: true},
		{name: "another device's vault", answer: "yes", waits: true, err: sidecar.ErrRecordVaultNotCreator, filed: 1, vaults: 1},
	} {
		target := &testUrRecordAttestVaultTarget{testUrRecordVaultTarget: testUrRecordVaultTarget{err: test.err}, waits: test.waits, refuse: test.refuse}
		daemon := startTestControlDaemon(t, target, nil)
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: []string{test.answer}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		want := urExitOk
		if test.refuse != nil {
			want = urExitFailed
		}
		if code := cli.main(context.Background(), []string{"ur", "record", "attest", "--statement=reviewed", "--commit=" + strings.Repeat("1", 40)}); code != want {
			t.Errorf("%s: exit %d: %s", test.name, code, stderr.String())
		}
		if target.filed != test.filed || len(target.networks) != test.vaults {
			t.Errorf("%s: %d statements filed and the vault asked for on %q", test.name, target.filed, target.networks)
		}
		log := tty.written.String()
		if line, question := strings.Index(log, urRecordAttestVaultLine), strings.Index(log, "[y/N]"); line < 0 || question < line {
			t.Errorf("%s: the question comes before what its yes covers:\n%s", test.name, log)
		}
		if strings.Contains(stdout.String(), "your vault is not made yet") != test.says {
			t.Errorf("%s: the command says %q", test.name, stdout.String())
		}
	}
}

// The attestation is a Confirm method, and a target with no record serves none.
func TestRecordAttestMethodConfirms(t *testing.T) {
	methods := urRecordAttestMethods(&testUrRecordAttestTarget{})
	if len(methods) != 1 || methods[0].Name != urMethodRecordAttest || !methods[0].Confirm {
		t.Errorf("the attest methods: %+v", methods)
	}
	if methods := urRecordAttestMethods(&testUrDaemonTarget{}); len(methods) != 0 {
		t.Error("a target with no record serves the attest method")
	}
}
