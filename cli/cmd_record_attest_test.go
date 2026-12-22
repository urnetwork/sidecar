// ur record attest: the statement shown on the terminal, filed on a yes there alone and never called an approval, the
// caller's pid handed to the daemon's ancestry check, a run with no terminal filing nothing, and its method a Confirm
// one.

package main

import (
	"context"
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
