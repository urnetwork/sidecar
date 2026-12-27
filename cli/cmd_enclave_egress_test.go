// A private daemon and a terminal recording the exact egress question.
package main

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A synthetic member device with one studio enclave.
type testUrEnclaveEgress struct {
	testUrEnclaveResolver
	guest   sidecar.Id
	warning string
	// what the enclave says of its egress, nil where it doesn't answer
	held *sidecar.EnclaveEgressReport
	// Closed once the person has approved the change, nil where they approve at once.
	approved  chan struct{}
	stateLock sync.Mutex
	filed     bool
}

// A single paired network is available.
func (self *testUrEnclaveEgress) enclaveEgress(ctx context.Context, call *sidecar.DaemonCall, network string) (urEnclaveEgressChoice, error) {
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

// What the studio says of its egress, and what may be chosen instead.
func (self *testUrEnclaveEgress) Status(ctx context.Context, id sidecar.Id) (*sidecar.EnclaveEgressStatus, error) {
	if id != self.id {
		return nil, sidecar.ErrEnclaveSettingsUnavailable
	}
	return &sidecar.EnclaveEgressStatus{
		EnclaveId: id, Name: "studio", Incarnation: 6, Chosen: sidecar.EnclaveEgressAuto, Held: self.held,
		Options: []*sidecar.EnclaveEgressOption{
			{Choice: "auto", Mode: sidecar.EnclaveEgressAuto, Chosen: true},
			{Choice: self.guest.String(), Mode: sidecar.EnclaveEgressExits, ExitName: "office"},
			{Choice: "none", Mode: sidecar.EnclaveEgressNone},
			{Choice: "direct", Mode: sidecar.EnclaveEgressDirect, Bar: sidecar.EnclaveEgressBarPolicy},
		},
	}, nil
}

// The member's only enclave.
func (self *testUrEnclaveEgress) enclaveSummaries(ctx context.Context, call *sidecar.DaemonCall, params *urEnclaveSummaryParams) ([]*sidecar.EnclaveSummary, error) {
	return []*sidecar.EnclaveSummary{{EnclaveId: self.id, Name: "studio"}}, nil
}

// Only the exact confirmed action reaches this fake filer.
func (self *testUrEnclaveEgress) Confirm(ctx context.Context, review sidecar.EnclaveEgressReview, origin sidecar.SidecarActOrigin) error {
	if self.approved != nil {
		select {
		case <-self.approved:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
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

// A person may take longer over the change's approval than any request to the daemon may take.
func TestUrEnclaveEgressWaitsForItsPerson(t *testing.T) {
	target := &testUrEnclaveEgress{guest: sidecar.NewId(), warning: "This guest received untrusted input.", approved: make(chan struct{})}
	target.id = sidecar.NewId()
	for _, method := range urEnclaveEgressMethods(target) {
		if method.Finishes != (method.Name == urEnclaveEgressMethod) {
			t.Errorf("%s is bounded as no wait for a person is: %t", method.Name, method.Finishes)
		}
	}
	daemon := startTestControlDaemon(t, target, nil)
	cli, output, stderr := newTestUrCli(daemon.socketPath)
	cli.settings.CallTimeout = 2 * time.Second
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y"}}, nil }
	approving := time.AfterFunc(3*time.Second, func() { close(target.approved) })
	defer approving.Stop()
	if code := cli.main(t.Context(), []string{"ur", "enclave", "egress", "studio", "auto", "--network=work"}); code != urExitOk ||
		!strings.Contains(output.String(), "egress change filed") || !target.result() {
		t.Fatalf("a change approved after three seconds ended with %d: %s%s", code, output.String(), stderr.String())
	}
}

// Without a mode the command changes nothing and tells what holds now apart from what was chosen, with why it is off. One
// word that is a mode or an exit still changes the only enclave.
func TestUrEnclaveEgressShowsWhatHolds(t *testing.T) {
	target := &testUrEnclaveEgress{guest: sidecar.NewId(), warning: "This guest received untrusted input."}
	target.id = sidecar.NewId()
	daemon := startTestControlDaemon(t, target, nil)
	run := func(answer string, words ...string) (string, string) {
		t.Helper()
		cli, output, stderr := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: []string{answer}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		if code := cli.main(t.Context(), append(append([]string{"ur", "enclave", "egress"}, words...), "--network=work")); code != urExitOk {
			t.Fatalf("%v ended with %d: %s", words, code, stderr.String())
		}
		return output.String(), tty.written.String()
	}
	for _, test := range []struct {
		held  *sidecar.EnclaveEgressReport
		words []string
		says  string
	}{
		{words: []string{"studio"}, says: "Egress now unavailable, the enclave didn't answer"},
		{held: &sidecar.EnclaveEgressReport{}, says: "Egress now changing"},
		{held: &sidecar.EnclaveEgressReport{Mode: "auto"}, words: []string{"studio"}, says: "Egress now auto"},
		{held: &sidecar.EnclaveEgressReport{Mode: "none", Reason: sidecar.EnclaveEgressReasonUnread}, says: "Egress now none, it couldn't read its settings"},
		{held: &sidecar.EnclaveEgressReport{Mode: "none", Reason: sidecar.EnclaveEgressReasonNotApplied}, words: []string{"studio"}, says: "Egress now none, it couldn't apply"},
	} {
		target.held = test.held
		output, asked := run("n", test.words...)
		for _, part := range []string{test.says, "Chosen auto", "Can change to " + target.guest.String() + " (office)\n", "Can change to none\n", "Can't change to direct, a rule"} {
			if !strings.Contains(output, part) {
				t.Errorf("%v lacks %q:\n%s", test.words, part, output)
			}
		}
		if asked != "" || strings.Contains(output, "Can change to auto") {
			t.Errorf("%v asked %q and offers what is chosen:\n%s", test.words, asked, output)
		}
	}
	if output, asked := run("y", "auto"); !strings.Contains(asked, "from none to auto") || !strings.Contains(output, "egress change filed") || !target.result() {
		t.Errorf("one word that is a mode: asked %q, said %s", asked, output)
	}
}
