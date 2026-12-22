package main

// ur install makes the member's vault through the daemon that runs, on the install's own yes (§11.12): without it a
// harness's sessions wait in the spool of a network whose devices all run ur (HOME-1).

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A daemon's networks as record.vault reaches them.
type testUrRecordVaultTarget struct {
	testUrDaemonTarget
	networks []string
	err      error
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
	if len(methods) != 1 || methods[0].Name != urMethodRecordVault || !methods[0].Confirm {
		t.Fatalf("record.vault's methods: %+v", methods)
	}
	if methods := urRecordVaultMethods(&testUrDaemonTarget{}); len(methods) != 0 {
		t.Fatal("record.vault is served by a target that hosts no networks")
	}
}
