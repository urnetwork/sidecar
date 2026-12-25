package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A daemon target that files a team record, or refuses, and counts what it was asked.
type testUrAdminRecordTarget struct {
	*testUrDaemonTarget
	repoId sidecar.Id
	err    error
	filed  int
}

func (self *testUrAdminRecordTarget) fileNewTeamRecord(ctx context.Context) (sidecar.Id, error) {
	self.filed += 1
	return self.repoId, self.err
}

// ur admin record new files one only on the person's yes at the terminal, and names the record it filed, also one that is
// not ready yet; beside a live one it says how that one is declined.
func TestUrAdminRecordNewAsksAPerson(t *testing.T) {
	for _, one := range []struct {
		name   string
		answer string
		tty    bool
		err    error
		filed  int
		says   string
	}{
		{name: "no terminal", filed: 0},
		{name: "no", tty: true, answer: "n", says: "nothing changed"},
		{name: "yes", tty: true, answer: "y", filed: 1, says: "the team record is "},
		{name: "one stands", tty: true, answer: "y", err: fmt.Errorf("%w: here", sidecar.ErrTeamRecordStands), filed: 1, says: "ur evs delete"},
		{name: "not ready", tty: true, answer: "y", err: fmt.Errorf("%w: no answer", sidecar.ErrTeamRecordUnfinished), filed: 1, says: "goes on with it by itself"},
	} {
		t.Run(one.name, func(t *testing.T) {
			target := &testUrAdminRecordTarget{repoId: sidecar.NewId(), err: one.err}
			methods := urAdminRecordMethods(target)
			if len(methods) != 1 || !methods[0].Confirm {
				t.Fatalf("the method takes no confirmation: %+v", methods)
			}
			daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
				if err := daemon.RegisterMethod(methods[0]); err != nil {
					t.Fatal(err)
				}
			})
			cli, stdout, stderr := newTestUrCli(daemon.socketPath)
			cli.openTty = func() (urTty, error) {
				if !one.tty {
					return nil, errors.New("no terminal in this test")
				}
				return &testTty{lines: []string{one.answer}}, nil
			}
			code := cli.main(t.Context(), []string{"ur", "admin", "record", "new"})
			said := stdout.String() + stderr.String()
			if (code == urExitOk) != (one.tty && !errors.Is(one.err, sidecar.ErrTeamRecordStands)) || target.filed != one.filed || !strings.Contains(said, one.says) {
				t.Errorf("exit %d after %d filings: %q", code, target.filed, said)
			}
			if (one.name == "yes" || one.name == "not ready") && !strings.Contains(said, target.repoId.String()) {
				t.Errorf("it names no record: %q", said)
			}
		})
	}
}
