package main

// ur install makes the member's vault through the daemon that runs, on the install's own yes (§11.12): without it a
// harness's sessions wait in the spool of a network whose devices all run ur (HOME-1).

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A daemon's networks as record.vault reaches them.
type testUrRecordVaultTarget struct {
	testUrDaemonTarget
	networks []string
	err      error
	// the member has no vault, until one is filed
	wants bool
	// how long the network's log was waited for: before that nobody can tell what vault there is
	waited time.Duration
}

func (self *testUrRecordVaultTarget) awaitRecordVault(ctx context.Context, network string, timeout time.Duration) {
	self.waited = timeout
}

func (self *testUrRecordVaultTarget) recordVaultWants(network string) (bool, error) {
	return 0 < self.waited && self.wants && len(self.networks) == 0, nil
}

func (self *testUrRecordVaultTarget) fileRecordVault(ctx context.Context, network string) error {
	self.networks = append(self.networks, network)
	return self.err
}

// A no makes no vault, a yes makes it once, an install that changes nothing asks for none, and a vault that could not
// be made is said while one that is not this device's to make is not.
func TestInstallMakesTheVaultOnItsYes(t *testing.T) {
	for _, test := range []struct {
		name   string
		answer string
		err    error
		filed  int
		says   bool
	}{
		{name: "declined", answer: "n"},
		{name: "confirmed", answer: "y", filed: 1},
		{name: "failed", answer: "y", err: errors.New("no config stands yet"), filed: 1, says: true},
		{name: "another device's", answer: "y", err: sidecar.ErrRecordVaultNotCreator, filed: 1},
	} {
		target := &testUrRecordVaultTarget{err: test.err}
		daemon := startTestControlDaemon(t, target, nil)
		cli, tty := newTestInstallHarnessCli(t, t.TempDir(), t.TempDir(), test.answer)
		cli.socketPath = func(instance string) (string, error) { return daemon.socketPath, nil }
		for range 2 {
			if code := cli.main(context.Background(), []string{"ur", "install", "claude"}); test.answer == "y" && code != urExitOk {
				t.Fatalf("%s: exit %d:\n%s", test.name, code, tty.written.String())
			}
		}
		log := tty.written.String()
		if len(target.networks) != test.filed || slices.ContainsFunc(target.networks, func(network string) bool { return network != "" }) {
			t.Errorf("%s: the vault was asked for on %q", test.name, target.networks)
		}
		if line, question := strings.Index(log, urInstallRecordVaultLine), strings.Index(log, "[y/N]"); line < 0 || question < line {
			t.Errorf("%s: the question comes before what its yes covers:\n%s", test.name, log)
		}
		if strings.Contains(log, "your vault is not made yet") != test.says {
			t.Errorf("%s: the install's log:\n%s", test.name, log)
		}
	}
}

// The method is the person's alone: no MCP session, hook or harness reaches a Confirm method.
func TestRecordVaultIsAConfirmMethod(t *testing.T) {
	methods := urRecordVaultMethods(&testUrRecordVaultTarget{})
	if len(methods) != 2 || methods[0].Name != urMethodRecordVault || !methods[0].Confirm ||
		methods[1].Name != urMethodRecordVaultWants || methods[1].Confirm {
		t.Fatalf("record.vault's methods: %+v", methods)
	}
	if methods := urRecordVaultMethods(&testUrDaemonTarget{}); len(methods) != 0 {
		t.Fatal("record.vault is served by a target that hosts no networks")
	}
}

// ur harness may itself have started the daemon, which has not read its network's log yet: whether there is a vault is
// answered once it has, or nothing would be asked and the session would fail for want of the vault.
func TestWhetherAVaultIsWantedWaitsForTheLog(t *testing.T) {
	target := &testUrRecordVaultTarget{wants: true}
	methods := urRecordVaultMethods(target)
	index := slices.IndexFunc(methods, func(method *sidecar.DaemonMethod) bool { return method.Name == urMethodRecordVaultWants })
	if index < 0 {
		t.Fatal("no method says whether a vault is wanted")
	}
	answer, err := methods[index].Handler(t.Context(), &sidecar.DaemonCall{})
	if err != nil {
		t.Fatal(err)
	}
	if reply, ok := answer.(*urRecordVaultWantsReply); !ok || !reply.Wants {
		t.Errorf("before the log was read the answer is %+v", answer)
	}
	if target.waited != defaultUrMountSettings().StandTimeout || defaultUrSettings().CallTimeout <= target.waited {
		t.Errorf("waited %s, of a call's %s", target.waited, defaultUrSettings().CallTimeout)
	}
}

// A first session on a network whose devices all run ur asks for the vault it needs and starts after the yes. A no, no
// terminal, or a vault that could not be made says so and starts nothing, and a member with a vault is asked nothing.
func TestHarnessMakesTheVaultItsFirstSessionNeeds(t *testing.T) {
	for _, test := range []struct {
		name   string
		answer string
		none   bool
		stands bool
		err    error
		filed  int
		starts bool
		says   string
	}{
		{name: "yes", answer: "y", filed: 1, starts: true},
		{name: "no", answer: "n", says: "a session needs your vault"},
		{name: "no terminal", none: true, says: "a session needs your vault"},
		{name: "could not", answer: "y", err: errors.New("no config stands yet"), filed: 1, says: "your vault is not made yet: no config stands yet"},
		{name: "a vault stands", answer: "/quit", stands: true, starts: true},
	} {
		target := &testUrRecordVaultTarget{err: test.err, wants: !test.stands}
		fake := newTestUrHarnessDaemon()
		daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
			fake.register(daemon)
			for _, method := range urRecordVaultMethods(target) {
				if err := daemon.RegisterMethod(method); err != nil {
					t.Fatal(err)
				}
			}
		})
		cli, _, stderr := newTestUrCli(daemon.socketPath)
		tty := &testUrHarnessTty{lines: make(chan string, 2)}
		tty.lines <- test.answer
		if test.answer == "y" {
			tty.lines <- "/quit"
		}
		if !test.none {
			cli.openTty = func() (urTty, error) { return tty, nil }
		}
		code := cli.main(context.Background(), []string{"ur", "harness", "--plain"})
		if (code == urExitOk) != test.starts || !strings.Contains(stderr.String(), test.says) {
			t.Errorf("%s: exit %d: %s", test.name, code, stderr.String())
		}
		if len(target.networks) != test.filed {
			t.Errorf("%s: the vault was filed %d times", test.name, len(target.networks))
		}
		if opened := len(fake.callsOf(sidecar.HarnessDaemonMethodAgent)); (opened == 1) != test.starts {
			t.Errorf("%s: %d sessions opened", test.name, opened)
		}
	}
}
