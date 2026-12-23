// The local daemon's stop and remove controls over synthetic cards.

package main

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// One known name with a fixed current incarnation.
type testUrEnclaveChange struct {
	testUrEnclaveResolver
	deviceId sidecar.Id
	replaced bool
	// Closed once the person has approved the removal, nil where they approve at once.
	approved chan struct{}

	stateLock sync.Mutex
	confirmed *sidecar.EnclaveLifecycleReview
}

// Accept the same member network the resolver reads.
func (self *testUrEnclaveChange) enclaveChanges(ctx context.Context, call *sidecar.DaemonCall, network string) (urEnclaveChanges, error) {
	if network != "work" {
		return nil, sidecar.ErrEnclaveSettingsUnavailable
	}
	return self, nil
}

// Marking a replacement simulates the directory changing before the daemon
// answers the plan. The CLI must refuse the different target before asking.
func (self *testUrEnclaveChange) ReviewChange(ctx context.Context, id sidecar.Id, remove bool) (*sidecar.EnclaveLifecycleReview, error) {
	if id != self.id {
		return nil, sidecar.ErrEnclaveSettingsConflict
	}
	if self.replaced {
		id = sidecar.NewId()
	}
	return &sidecar.EnclaveLifecycleReview{
		Target: sidecar.EnclaveLifecycleTarget{EnclaveId: id, SidecarId: self.deviceId, Incarnation: 8},
		Name:   "studio", Provider: sidecar.EnclaveProviderCathedral, Shape: "cpu-1", Role: "agents", Remove: remove,
	}, nil
}

// Caller must confirm this operation on this incarnation.
func (self *testUrEnclaveChange) ConfirmChange(ctx context.Context, review sidecar.EnclaveLifecycleReview, origin sidecar.SidecarActOrigin) error {
	if self.approved != nil {
		select {
		case <-self.approved:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if origin != sidecar.SidecarActConfirmed || review.Target.EnclaveId != self.id ||
		review.Target.SidecarId != self.deviceId || review.Target.Incarnation != 8 || self.confirmed != nil {
		return sidecar.ErrSidecarGateDenied
	}
	self.confirmed = &review
	return nil
}

// Return the completed request, if any.
func (self *testUrEnclaveChange) result() *sidecar.EnclaveLifecycleReview {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.confirmed
}

// Consent is per operation. A refusal, redirected stdin or changed id cannot
// reach the device-side approval path.
func TestUrEnclaveStopAndRmRequireTheirOwnConfirmation(t *testing.T) {
	for _, operation := range []string{"stop", "rm"} {
		target := &testUrEnclaveChange{deviceId: sidecar.NewId()}
		target.id = sidecar.NewId()
		daemon := startTestControlDaemon(t, target, nil)
		args := []string{"ur", "enclave", operation, "studio", "--network=work"}
		cli, _, _ := newTestUrCli(daemon.socketPath)
		cli.stdin = strings.NewReader("yes\n")
		if code := cli.main(t.Context(), args); code == urExitOk || target.result() != nil {
			t.Fatal(operation, "accepted stdin")
		}
		for _, answer := range []string{"n", "y"} {
			cli, stdout, stderr := newTestUrCli(daemon.socketPath)
			tty := &testTty{lines: []string{answer}}
			cli.openTty = func() (urTty, error) { return tty, nil }
			if code := cli.main(t.Context(), args); code != urExitOk {
				t.Fatal(operation, code, stderr.String())
			}
			prompt := tty.written.String()
			if !strings.Contains(prompt, target.id.String()) || !strings.Contains(prompt, "incarnation 8") ||
				(operation == "rm" && !strings.Contains(prompt, "destroys its machine")) ||
				(operation == "stop" && !strings.Contains(prompt, "retain its settings")) {
				t.Fatal(operation, prompt)
			}
			review := target.result()
			if answer == "n" {
				if review != nil || !strings.Contains(stdout.String(), "unchanged") {
					t.Fatal("acted after refusal", operation, stdout.String())
				}
			} else if review == nil || review.Remove != (operation == "rm") {
				t.Fatal("wrong operation", operation, review)
			}
		}
	}
}

// An id change between the name lookup and the review requires a new request.
func TestUrEnclaveRmRefusesChangedTarget(t *testing.T) {
	target := &testUrEnclaveChange{deviceId: sidecar.NewId(), replaced: true}
	target.id = sidecar.NewId()
	daemon := startTestControlDaemon(t, target, nil)
	cli, _, _ := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{"yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	args := []string{"ur", "enclave", "rm", "studio", "--network=work"}
	if code := cli.main(t.Context(), args); code == urExitOk || tty.written.Len() != 0 || target.result() != nil {
		t.Fatal("replacement inherited a review")
	}
}

// A person may take longer over the removal's approval than any request to the daemon may take.
func TestUrEnclaveRmWaitsForItsPerson(t *testing.T) {
	target := &testUrEnclaveChange{deviceId: sidecar.NewId(), approved: make(chan struct{})}
	target.id = sidecar.NewId()
	for _, method := range urEnclaveChangeMethods(target) {
		if method.Finishes != (method.Name == urEnclaveChangeMethod) {
			t.Errorf("%s is bounded as no wait for a person is: %t", method.Name, method.Finishes)
		}
	}
	daemon := startTestControlDaemon(t, target, nil)
	cli, output, stderr := newTestUrCli(daemon.socketPath)
	cli.settings.CallTimeout = 2 * time.Second
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y"}}, nil }
	approving := time.AfterFunc(3*time.Second, func() { close(target.approved) })
	defer approving.Stop()
	if code := cli.main(t.Context(), []string{"ur", "enclave", "rm", "studio", "--network=work"}); code != urExitOk ||
		!strings.Contains(output.String(), "removed enclave "+target.id.String()) {
		t.Fatalf("a removal approved after three seconds ended with %d: %s%s", code, output.String(), stderr.String())
	}
	if confirmed := target.result(); confirmed == nil || !confirmed.Remove {
		t.Fatalf("the approved removal was not confirmed: %+v", confirmed)
	}
}
