// A private daemon and a terminal recording the exact egress question.
package main

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A synthetic member device with one studio enclave.
type testUrEnclaveEgress struct {
	testUrEnclaveResolver
	guest     sidecar.Id
	warning   string
	stateLock sync.Mutex
	filed     bool
}

// A single paired network is available.
func (self *testUrEnclaveEgress) enclaveEgress(ctx context.Context, call *sidecar.DaemonCall, network string) (urEnclaveChoice[sidecar.EnclaveEgressReview], error) {
	if network != "work" {
		return nil, sidecar.ErrEnclaveSettingsUnavailable
	}
	return self, nil
}

// The host's response may deliberately omit the required warning.
func (self *testUrEnclaveEgress) Plan(ctx context.Context, id sidecar.Id, choice string) (*sidecar.EnclaveEgressReview, error) {
	return &sidecar.EnclaveEgressReview{
		Target:    sidecar.EnclaveLifecycleTarget{EnclaveId: self.id, SidecarId: self.guest, Incarnation: 6},
		NetworkId: self.id, MemberId: self.id, DeviceId: self.id, Name: "studio", Choice: choice,
		Current: sidecar.EnclaveEgressNone, BridgeMode: sidecar.EnclaveEgressNone, Mode: sidecar.EnclaveEgressAuto,
		TookTainted: true, Warning: self.warning,
	}, nil
}

// Only the exact confirmed action reaches this fake filer.
func (self *testUrEnclaveEgress) Confirm(ctx context.Context, review sidecar.EnclaveEgressReview, origin sidecar.SidecarActOrigin) error {
	expected, err := self.Plan(ctx, self.id, "auto")
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err != nil || *expected != review || origin != sidecar.SidecarActConfirmed || self.filed {
		return sidecar.ErrSidecarGateDenied
	}
	self.filed = true
	return nil
}

// Inspect the observable effect on the daemon goroutine.
func (self *testUrEnclaveEgress) result() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.filed
}

// An omitted warning is a refusal before the tty prompt. A person must see
// the exact target and the untrusted input warning and then choose yes.
func TestUrEnclaveEgressWarning(t *testing.T) {
	for _, answer := range []string{"missing", "n", "y"} {
		target := &testUrEnclaveEgress{guest: sidecar.NewId()}
		target.id = sidecar.NewId()
		if answer != "missing" {
			target.warning = "This guest received untrusted input."
		}
		daemon := startTestControlDaemon(t, target, nil)
		cli, _, stderr := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: []string{answer}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		code := cli.main(t.Context(), []string{"ur", "enclave", "egress", "studio", "auto", "--network=work"})
		if answer == "missing" {
			if code == urExitOk || tty.written.Len() != 0 || target.result() {
				t.Fatal("acted without the warning")
			}
			continue
		}
		if code != urExitOk || target.result() != (answer == "y") {
			t.Fatal("confirmation", answer, code, stderr.String())
		}
		for _, part := range []string{target.warning, target.guest.String(), "incarnation 6", "from none to auto"} {
			if !strings.Contains(tty.written.String(), part) {
				t.Fatal("missing", part, tty.written.String())
			}
		}
	}
}
