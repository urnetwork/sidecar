// BR-ENC-1 over the daemon: a harness and an unconfirmed call reach no launcher, and what was shown crosses unchanged.

package cli

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// One offer and one start, counting the taps that reach the launcher.
type testUrEnclaveAgain struct {
	testUrEnclaveLaunch
	offer sidecar.EnclaveAgainOffer
	// a harness is above the caller
	underHarness bool

	callsLock sync.Mutex
	taps      []sidecar.EnclaveAgainOffer
	cancelled []sidecar.Id
}

// The launcher of the selected network alone, and none for a harness.
func (self *testUrEnclaveAgain) enclaveLauncher(ctx context.Context, call *sidecar.DaemonCall, network string) (urEnclaveLauncher, error) {
	if _, err := self.testUrEnclaveLaunch.enclaveLauncher(ctx, call, network); err != nil {
		return nil, err
	}
	return self, nil
}

// Whether another network's agent called.
func (self *testUrEnclaveAgain) harnessCaller(ctx context.Context, pid int) bool {
	return self.underHarness
}

// What stands beside the button.
func (self *testUrEnclaveAgain) AgainOffer(ctx context.Context) (*sidecar.EnclaveAgainOffer, error) {
	offer := self.offer
	return &offer, nil
}

// Files a request where what was shown still holds.
func (self *testUrEnclaveAgain) AgainAnswer(ctx context.Context, shown sidecar.EnclaveAgainOffer, origin sidecar.SidecarActOrigin) (*sidecar.EnclaveAgainAnswer, error) {
	self.callsLock.Lock()
	defer self.callsLock.Unlock()
	if origin != sidecar.SidecarActConfirmed {
		return nil, sidecar.ErrSidecarGateDenied
	}
	self.taps = append(self.taps, shown)
	if shown != self.offer {
		return &sidecar.EnclaveAgainAnswer{Changed: true}, nil
	}
	return &sidecar.EnclaveAgainAnswer{Start: &sidecar.EnclaveAgainStart{EnclaveId: self.id, Name: shown.Name, ApprovalId: self.networkId}}, nil
}

// The start is approved at once.
func (self *testUrEnclaveAgain) AgainWait(ctx context.Context, id sidecar.Id) (*sidecar.EnclaveAgainState, error) {
	if id != self.id {
		return nil, sidecar.ErrEnclaveLaunchChanged
	}
	return &sidecar.EnclaveAgainState{State: sidecar.EnclaveStartCreating}, nil
}

// Notes which start was taken back.
func (self *testUrEnclaveAgain) AgainCancel(id sidecar.Id, origin sidecar.SidecarActOrigin) error {
	self.callsLock.Lock()
	defer self.callsLock.Unlock()
	if origin != sidecar.SidecarActConfirmed {
		return sidecar.ErrSidecarGateDenied
	}
	self.cancelled = append(self.cancelled, id)
	return nil
}

func TestUrEnclaveAgain(t *testing.T) {
	target := &testUrEnclaveAgain{offer: sidecar.EnclaveAgainOffer{
		Name: "build-box-2", Shape: "cpu-1", Provider: sidecar.EnclaveProviderCathedral, Egress: "auto", HourNanoUsd: 6_000_000, DisclosureVersion: 2,
	}}
	target.id, target.networkId = sidecar.NewId(), sidecar.NewId()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range urEnclaveAgainMethods(target) {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, _, _ := newTestUrCli(daemon.socketPath)
	call := func(method string, params map[string]any, confirmed bool, answer any) error {
		t.Helper()
		if _, ok := params["network"]; !ok {
			params["network"] = "work"
		}
		return cli.callDaemon(t.Context(), method, params, confirmed, answer)
	}
	offer := sidecar.EnclaveAgainOffer{}
	if err := call(urEnclaveAgainOfferMethod, map[string]any{}, false, &offer); err != nil || offer != target.offer {
		t.Fatalf("offer %+v, %v", offer, err)
	}
	answer := sidecar.EnclaveAgainAnswer{}
	for _, refused := range []struct {
		name      string
		params    map[string]any
		confirmed bool
	}{
		{name: "unconfirmed", params: map[string]any{"offer": offer}},
		{name: "without what was shown", params: map[string]any{}, confirmed: true},
		{name: "with an id of its own", params: map[string]any{"offer": offer, "enclave_id": target.id}, confirmed: true},
		{name: "another network", params: map[string]any{"network": "other", "offer": offer}, confirmed: true},
	} {
		if err := call(urEnclaveAgainMethod, refused.params, refused.confirmed, &answer); err == nil || len(target.taps) != 0 {
			t.Fatal(refused.name, err, target.taps)
		}
	}
	if err := call(urEnclaveAgainMethod, map[string]any{"offer": offer}, true, &answer); err != nil || answer.Start == nil || answer.Start.EnclaveId != target.id || len(target.taps) != 1 || target.taps[0] != offer {
		t.Fatalf("tap %+v, %v, %+v", answer, err, target.taps)
	}
	dearer := offer
	dearer.HourNanoUsd++
	answer = sidecar.EnclaveAgainAnswer{}
	if err := call(urEnclaveAgainMethod, map[string]any{"offer": dearer}, true, &answer); err != nil || answer.Start != nil || !answer.Changed {
		t.Fatalf("another price %+v, %v", answer, err)
	}
	state := sidecar.EnclaveAgainState{}
	if err := call(urEnclaveAgainWaitMethod, map[string]any{"enclave_id": target.id}, false, &state); err != nil || state.State != sidecar.EnclaveStartCreating {
		t.Fatalf("wait %+v, %v", state, err)
	}
	if err := call(urEnclaveAgainCancelMethod, map[string]any{"enclave_id": target.id}, false, nil); err == nil || len(target.cancelled) != 0 {
		t.Fatal("an unconfirmed call took it back", err)
	}
	if err := call(urEnclaveAgainCancelMethod, map[string]any{"enclave_id": target.id}, true, nil); err != nil || len(target.cancelled) != 1 || target.cancelled[0] != target.id {
		t.Fatal("take back", err, target.cancelled)
	}
	// a harness of any network above the caller reaches none of the four
	target.underHarness = true
	taps := len(target.taps)
	for method, params := range map[string]map[string]any{
		urEnclaveAgainOfferMethod: {}, urEnclaveAgainMethod: {"offer": offer},
		urEnclaveAgainWaitMethod: {"enclave_id": target.id}, urEnclaveAgainCancelMethod: {"enclave_id": target.id},
	} {
		confirmed := method == urEnclaveAgainMethod || method == urEnclaveAgainCancelMethod
		if err := call(method, params, confirmed, nil); err == nil || errors.Is(err, context.Canceled) {
			t.Fatal("a harness reached", method, err)
		}
	}
	if len(target.taps) != taps || len(target.cancelled) != 1 {
		t.Fatal("a harness acted", target.taps, target.cancelled)
	}
}
