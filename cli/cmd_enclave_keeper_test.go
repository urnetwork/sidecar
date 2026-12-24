// Local terminal and daemon tests for the keeper review.
package main

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A single saved card unless a second one has been added.
type testUrEnclaveKeeper struct {
	testUrEnclaveResolver
	multiple   bool
	device     sidecar.Id
	ineligible bool
	stateLock  sync.Mutex
	saved      string
}

// Supply the optional single-enclave selection.
func (self *testUrEnclaveKeeper) enclaveSummaries(ctx context.Context, call *sidecar.DaemonCall, params *urEnclaveSummaryParams) ([]*sidecar.EnclaveSummary, error) {
	cards := []*sidecar.EnclaveSummary{{Name: "studio", EnclaveId: self.id}}
	if self.multiple {
		cards = append(cards, &sidecar.EnclaveSummary{Name: "other", EnclaveId: sidecar.NewId()})
	}
	return cards, nil
}

// Confirm the same network used for resolution.
func (self *testUrEnclaveKeeper) enclaveKeeper(ctx context.Context, call *sidecar.DaemonCall, network string) (urEnclaveKeeper, error) {
	if network != "work" {
		return nil, sidecar.ErrEnclaveSettingsUnavailable
	}
	return self, nil
}

// The proposal always leaves the current commitment untouched.
func (self *testUrEnclaveKeeper) Plan(ctx context.Context, id sidecar.Id, choice string) (*sidecar.EnclaveKeeperReview, error) {
	if id != self.id || choice != "off" && choice != self.device.String() {
		return nil, sidecar.ErrEnclaveSettingsInvalid
	}
	refusal := ""
	if self.ineligible {
		refusal = "Run `ur install-daemon`, then choose it again."
	}
	return &sidecar.EnclaveKeeperReview{EnclaveId: id, Name: "studio", Role: "agents", Incarnation: 7,
		Current: self.id.String(), NetworkId: self.id, DeviceId: self.device, MemberId: self.id, Choice: choice, Eligible: !self.ineligible, Terms: "The keeper cannot undo a stop.",
		CommitmentKnown: true, CommitmentNanoUsd: 2_000_000_000, MonthNanoUsd: 4_320_000_000, ReserveDefault: choice != "off",
		Refusal: refusal}, nil
}

// Only an exact confirmation is observable as a write.
func (self *testUrEnclaveKeeper) Confirm(ctx context.Context, review sidecar.EnclaveKeeperReview, origin sidecar.SidecarActOrigin) error {
	expected, err := self.Plan(ctx, review.EnclaveId, review.Choice)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err != nil || !review.Eligible || origin != sidecar.SidecarActConfirmed || *expected != review || self.saved != "" {
		return sidecar.ErrSidecarGateDenied
	}
	self.saved = review.Choice
	return nil
}

// Read the result from the test's other goroutine.
func (self *testUrEnclaveKeeper) result() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.saved
}

// Both the short form and an explicit name present the proposed and previous
// device, the restart limit and what happens to billing on a later start.
func TestUrEnclaveKeeperDecision(t *testing.T) {
	for _, withdraw := range []bool{false, true} {
		target := &testUrEnclaveKeeper{device: sidecar.NewId()}
		target.id = sidecar.NewId()
		daemon := startTestControlDaemon(t, target, nil)
		choice, month := target.device.String(), "reserve 30 days"
		args := []string{"ur", "enclave", "keeper", "studio", choice, "--network=work"}
		if withdraw {
			choice, month = "off", "pay as you go"
			args = []string{"ur", "enclave", "keeper", "off", "--network=work"}
		}
		for _, answer := range []string{"n", "y"} {
			cli, _, stderr := newTestUrCli(daemon.socketPath)
			tty := &testTty{lines: []string{answer}}
			cli.openTty = func() (urTty, error) { return tty, nil }
			if code := cli.main(t.Context(), args); code != urExitOk {
				t.Fatal(code, stderr.String())
			}
			prompt := tty.written.String()
			for _, part := range []string{target.id.String(), "Keeper", choice, "cannot undo a stop",
				"A month costs $4.32. Existing commitment " + sidecar.EnclavePriceText(2_000_000_000) + ", unchanged.", month, "No machine starts now"} {
				if !strings.Contains(prompt, part) {
					t.Fatal("missing", part, prompt)
				}
			}
			if answer == "n" && target.result() != "" || answer == "y" && target.result() != choice {
				t.Fatal(answer, target.result())
			}
		}
	}
}

// Neither selecting an arbitrary enclave nor relying on an offline device
// reaches confirmation, even when the terminal would have answered yes.
func TestUrEnclaveKeeperUnavailable(t *testing.T) {
	for _, multiple := range []bool{true, false} {
		target := &testUrEnclaveKeeper{device: sidecar.NewId(), multiple: multiple, ineligible: !multiple}
		target.id = sidecar.NewId()
		daemon := startTestControlDaemon(t, target, nil)
		cli, _, stderr := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: []string{"y"}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		args := []string{"ur", "enclave", "keeper", target.device.String(), "--network=work"}
		if code := cli.main(t.Context(), args); code == urExitOk || tty.written.Len() != 0 || target.result() != "" {
			t.Fatal("accepted ambiguous or unverified choice")
		}
		// the person is told what to do about a device that can't be the keeper
		if said := stderr.String(); !multiple && !strings.Contains(said, "that device can't keep the enclave. Run `ur install-daemon`, then choose it again.") {
			t.Fatal("refused without saying what to do", said)
		}
	}
}
