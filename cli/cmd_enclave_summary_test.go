// The local control socket and docopt route both list and show to the same
// terminal-safe read. No real provider or daemon network is used.

package main

import (
	"context"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Fixed stopped and running cards.
type testUrEnclaveSummary struct {
	testUrDaemonTarget
	stopped sidecar.Id
	running sidecar.Id
}

// A synthetic directory in the requested network.
func (self *testUrEnclaveSummary) enclaveSummaries(ctx context.Context, call *sidecar.DaemonCall, params *urEnclaveSummaryParams) ([]*sidecar.EnclaveSummary, error) {
	if params.Network != "work" {
		return nil, sidecar.ErrEnclaveSettingsUnavailable
	}
	cards := []*sidecar.EnclaveSummary{
		{EnclaveId: self.stopped, Name: "studio", Incarnation: 1, State: "stopped", StopCause: "balance", Role: "agents", Label: "AP"},
		{EnclaveId: self.running, Name: "office", Incarnation: 3, State: "running", Unreachable: true, Role: "indexer",
			Address: "2001:db8::1", PrivateName: "office.example", Shape: "cpu-1", Provider: sidecar.EnclaveProviderCathedral,
			Badge: sidecar.EnclaveCathedralBadge, HourNanoUsd: 6_000_000, Egress: "auto", Disclosure: "The operator can read mail."},
	}
	if params.Name == "" {
		return cards, nil
	}
	for _, card := range cards {
		if card.Name == params.Name {
			return []*sidecar.EnclaveSummary{card}, nil
		}
	}
	return nil, sidecar.ErrEnclaveNameMissing
}

// Both views retain the warning. Show cannot include another enclave.
func TestUrEnclaveListAndShow(t *testing.T) {
	target := &testUrEnclaveSummary{running: sidecar.NewId(), stopped: sidecar.NewId()}
	daemon := startTestControlDaemon(t, target, nil)
	for _, args := range [][]string{
		{"ur", "enclave", "ls", "--network=work"},
		{"ur", "enclave", "show", "office", "--network=work"},
	} {
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		if code := cli.main(t.Context(), args); code != urExitOk {
			t.Fatal("read", code, stderr.String())
		}
		for _, clue := range []string{"office", "running, unreachable", "2001:db8::1", "office.example", "cpu-1",
			sidecar.EnclaveCathedralBadge, "The operator can read mail.", sidecar.ComputeMoneyText(6_000_000)} {
			if !strings.Contains(stdout.String(), clue) {
				t.Fatalf("%q absent from %q", clue, stdout.String())
			}
		}
		if strings.Contains(stdout.String(), "stopped, reason balance") != (args[2] == "ls") {
			t.Fatal("wrong member selection", stdout.String())
		}
	}
}
