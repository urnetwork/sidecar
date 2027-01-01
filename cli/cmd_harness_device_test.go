// Exercise all three device selectors through the real terminal parser
// and local daemon socket. The remote operations stay on this fake host.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar"
)

// One immutable preview. Only a confirmed operation may act on it.
type testUrDeviceReview struct {
	review  sidecar.HarnessDeviceReview
	reads   atomic.Int32
	actions atomic.Int32
	decline bool
	// a confirmed operation's refusal, nil for the plain one
	refusal error
	// how often the terminal was ready to ask for the person's password, and whether it is now
	terminals atomic.Int32
	terminal  atomic.Bool
}

// Keep the daemon method, selector and confirmation state independent.
func (self *testUrDeviceReview) serve(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
	var params sidecar.HarnessRemoteParams
	var request sidecar.HarnessDeviceRequest
	if err := decodeUrParams(call, &params); err == nil && !call.Confirmed && params.Network == "example" &&
		params.Operation == sidecar.HarnessDeviceRoster && len(params.Body) == 0 {
		self.reads.Add(1)
		return &sidecar.RemoteHarnessList{Harnesses: []*sidecar.RemoteHarnessListEntry{{
			RemoteHarnessView: sidecar.RemoteHarnessView{Id: "device:" + self.review.Target.Device.String(), Kind: "device", Name: self.review.Target.Name},
		}}}, nil
	}
	if decodeUrParams(call, &params) != nil || params.Network != "example" || json.Unmarshal(params.Body, &request) != nil || request.Selector != "desk" {
		return nil, sidecar.ErrHarnessRpcRefused
	}
	review := self.review
	target := review.Target
	if call.Confirmed {
		if !self.terminal.Load() {
			return nil, errors.New("nothing on the terminal could ask for the password")
		}
		self.actions.Add(1)
		if self.refusal != nil {
			return nil, self.refusal
		}
		if !self.decline && params.Operation == sidecar.HarnessDeviceContinue && request.Review != nil && *request.Review == review {
			return &sidecar.SessionContinued{Plan: &review.Plan, AgentId: sidecar.NewId(), NewRunId: sidecar.NewId(), Name: "writer"}, nil
		}
		return nil, sidecar.ErrHarnessRpcRefused
	}
	self.reads.Add(1)
	switch params.Operation {
	case sidecar.HarnessDeviceList:
		return &sidecar.RemoteHarnessList{Harnesses: []*sidecar.RemoteHarnessListEntry{{
			RemoteHarnessView: sidecar.RemoteHarnessView{Id: "device:" + target.Device.String(), Kind: "device", Name: target.Name}, Live: request.Live,
		}}}, nil
	case sidecar.HarnessDeviceSelect:
		return &target, nil
	case sidecar.HarnessDevicePreview:
		if request.Spec != nil && request.Spec.RunId == review.Plan.RunId && request.Spec.Enclave == "" {
			return &review, nil
		}
	}
	return nil, sidecar.ErrHarnessRpcRefused
}

// The private instance exposes just the read and confirmed method. No
// alternative method, local launch or credential fallback can succeed.
func testUrHarnessDevice(t *testing.T, decline bool) (*testUrDeviceReview, *testUrDaemon) {
	t.Helper()
	host := &testUrDeviceReview{decline: decline, review: sidecar.HarnessDeviceReview{
		Target:         sidecar.HarnessDeviceTarget{Network: sidecar.NewId(), Member: sidecar.NewId(), Caller: sidecar.NewId(), Device: sidecar.NewId(), Name: "desk"},
		ConfirmationId: sidecar.NewId(), Plan: sidecar.SessionContinuePlan{RunId: sidecar.NewId(), NodeId: sidecar.NewId(),
			EntryId: sidecar.NewId(), AgentId: sidecar.NewId(), Act: sidecar.SessionContinueActContinue, Model: "synthetic", Private: true, Tainted: true, UntrustedCount: 1}}}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(d *sidecar.Daemon) {
		for _, method := range []*sidecar.DaemonMethod{
			{Name: sidecar.HarnessDaemonMethodDeviceRead, Handler: host.serve},
			{Name: sidecar.HarnessDaemonMethodRemote, Handler: host.serve, Confirm: true},
		} {
			if err := d.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	unlockOnTerminal := urHarnessUnlockOnTerminal
	t.Cleanup(func() { urHarnessUnlockOnTerminal = unlockOnTerminal })
	urHarnessUnlockOnTerminal = func(_ context.Context, pid int) func() {
		if pid != os.Getpid() {
			t.Errorf("the terminal asks for process %d", pid)
		}
		host.terminals.Add(1)
		host.terminal.Store(true)
		return func() { host.terminal.Store(false) }
	}
	return host, daemon
}

// Exercise the registered command forms without relying on display names
// for authority. A declined attach must never open a remote session.
func TestUrHarnessDeviceFlag(t *testing.T) {
	host, d := testUrHarnessDevice(t, false)
	cli, stdout, stderr := newTestUrCli(d.socketPath)
	if code := cli.main(t.Context(), []string{"ur", "harness", "ls", "--device=desk", "--network=example", "--live", "--json"}); code != urExitOk ||
		!strings.Contains(stdout.String(), "device:"+host.review.Target.Device.String()) || !strings.Contains(stdout.String(), `"live":true`) {
		t.Fatal("list", code, stdout.String(), stderr.String())
	}
	cli, stdout, stderr = newTestUrCli(d.socketPath)
	if code := cli.main(t.Context(), []string{"ur", "harness", "ls", "--network=example"}); code != urExitOk ||
		!strings.Contains(stdout.String(), "device:"+host.review.Target.Device.String()) || !strings.Contains(stdout.String(), "local view") {
		t.Fatal("list of all", code, stdout.String(), stderr.String())
	}
	cli, _, stderr = newTestUrCli(d.socketPath)
	tty := &testTty{lines: []string{"n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), []string{"ur", "harness", "--device", "desk", "--network=example", "--plain"}); code == urExitOk ||
		!strings.Contains(tty.written.String(), host.review.Target.Device.String()) || host.reads.Load() != 3 || host.actions.Load() != 0 {
		t.Fatal("declined attach", code, tty.written.String(), stderr.String())
	}
}

// The device is the one that was asked for by its name or by its whole id, with its dashes or without (owner decision 1740).
func TestUrHarnessSelectedDevice(t *testing.T) {
	target := sidecar.HarnessDeviceTarget{Network: sidecar.NewId(), Member: sidecar.NewId(), Caller: sidecar.NewId(), Device: sidecar.NewId(), Name: "desk"}
	id := target.Device.String()
	for selector, want := range map[string]bool{"desk": true, id: true, sidecar.ToolIdDigits(id): true, strings.ToUpper(id): true,
		"": false, "Desk": false, id[:8]: false, sidecar.NewId().String(): false} {
		if urHarnessSelectedDevice(target, selector) != want {
			t.Errorf("%q names the device: %t", selector, !want)
		}
	}
}

// A person who said yes hears why ur opened no link, in words.
func TestUrHarnessDeviceSaysWhyNoLink(t *testing.T) {
	for reason, words := range map[string]string{
		sidecar.RemoteHarnessDeniedByFeature:         "has not turned on enclaves",
		sidecar.RemoteHarnessDeniedByPolicy:          "access rules keep your devices apart",
		sidecar.RemoteHarnessDeniedByDevice:          "suspended, removed or not let in",
		sidecar.HarnessLinkConfigBehind:              "the network is taking it in",
		sidecar.HarnessLinkUnlockUnsupported:         "can't ask for this computer's unlock",
		sidecar.HarnessLinkUnlockChanged:             "changed while you were asked",
		sidecar.HarnessLinkUnlockPrefix + "declined": "you did not unlock",
		sidecar.HarnessLinkUnlockPrefix + "later":    "was not unlocked",
	} {
		host, d := testUrHarnessDevice(t, true)
		host.refusal = &sidecar.HarnessLinkRefusal{Reason: reason}
		cli, _, stderr := newTestUrCli(d.socketPath)
		tty := &testTty{lines: []string{"y"}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		if code := cli.main(t.Context(), []string{"ur", "harness", "--device", "desk", "--network=example", "--plain"}); code == urExitOk ||
			host.actions.Load() != 1 || !strings.Contains(stderr.String(), words) {
			t.Errorf("%s: exit %d after %d calls, %q", reason, code, host.actions.Load(), stderr.String())
		}
	}
}

// Require a reviewed positive answer. A failed send is never retried.
func TestUrHarnessDeviceContinuation(t *testing.T) {
	for _, sample := range []struct {
		answer  string
		fail    bool
		actions int32
	}{
		{answer: "n"}, {answer: "yes", actions: 1}, {answer: "y", fail: true, actions: 1},
	} {
		host, d := testUrHarnessDevice(t, sample.fail)
		cli, _, stderr := newTestUrCli(d.socketPath)
		tty := &testTty{lines: []string{sample.answer}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		args := []string{"ur", "harness", "continue", host.review.Plan.RunId.String(), "--device=desk", "--network=example"}
		if code := cli.main(t.Context(), args); (code != urExitOk) != sample.fail || host.reads.Load() != 1 || host.actions.Load() != sample.actions {
			t.Fatalf("%+v exit %d reads %d actions %d %s", sample, code, host.reads.Load(), host.actions.Load(), stderr.String())
		}
		if host.terminals.Load() != sample.actions || host.terminal.Load() {
			t.Errorf("%+v: %d askings on the terminal, open still: %t", sample, host.terminals.Load(), host.terminal.Load())
		}
		for _, text := range []string{"taint", "private mark", "1 untrusted", host.review.Target.Device.String(), host.review.Target.Caller.String(), host.review.Plan.NodeId.String()} {
			if !strings.Contains(tty.written.String(), text) {
				t.Fatalf("missing %q in %q", text, tty.written.String())
			}
		}
	}
}

// Neither a blank nor a mixed selector falls through to any daemon.
func TestUrHarnessDeviceMixedTargets(t *testing.T) {
	host, d := testUrHarnessDevice(t, false)
	for _, args := range [][]string{
		{"ur", "harness", "--device=desk", "--enclave=lab"},
		{"ur", "harness", "ls", "--device=desk", "--enclave=lab"},
		{"ur", "harness", "continue", host.review.Plan.RunId.String(), "--device=desk", "--enclave=lab"},
		{"ur", "harness", "ls", "--device="}, {"ur", "harness", "ls", "--device=device:desk"},
	} {
		cli, _, _ := newTestUrCli(d.socketPath)
		if code := cli.main(t.Context(), args); code == urExitOk || host.actions.Load() != 0 || host.reads.Load() != 0 {
			t.Fatal(args, code)
		}
	}
}

// Neither invocation may borrow confirmation from stdin.
func TestUrHarnessDeviceTerminal(t *testing.T) {
	host, d := testUrHarnessDevice(t, false)
	for _, args := range [][]string{
		{"ur", "harness", "--device=desk", "--network=example"},
		{"ur", "harness", "continue", host.review.Plan.RunId.String(), "--device=desk", "--network=example"},
	} {
		cli, _, errorText := newTestUrCli(d.socketPath)
		cli.openTty = func() (urTty, error) { return nil, io.EOF }
		cli.stdin = strings.NewReader("yes\n")
		if code := cli.main(t.Context(), args); code == urExitOk || !strings.Contains(errorText.String(), errUrNoTty.Error()) || host.reads.Load() != 0 || host.actions.Load() != 0 {
			t.Fatalf("no tty: %v, %d %s", args, code, errorText.String())
		}
	}
}

// The surface guard must also catch any missing device selector.
func TestUrHarnessDeviceSurface(t *testing.T) {
	harness := *urCommands["harness"]
	harness.usage = strings.ReplaceAll(harness.usage, "--device=", "--missing-device=")
	plant := map[string]*urCommand{"harness": &harness}
	for _, form := range []string{"harness --device", "harness ls --device --live --json", "harness continue --device"} {
		var owned int
		for _, entry := range urComputeCommandDesign {
			if entry.form == form && entry.owner == "HARN-M14-08" {
				owned++
			}
		}
		if owned != 1 || !urComputeFormRegistered(urCommands, form) || urComputeFormRegistered(plant, form) {
			t.Fatal("device form guard", form)
		}
	}
}
