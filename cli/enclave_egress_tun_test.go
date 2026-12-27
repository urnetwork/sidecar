//go:build linux && ur_enclave

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Everything a mode changes, one after another as it is changed.
type testUrEnclaveEgressParts struct {
	events []string
	// what fails, by its event, and what the tun answers in place of the mode it was given
	fails map[string]error
	tun   func(status *urTunStatus)
	// the mode that the bridge holds, which is the state's own for auto and exits here
	mode bridge.BridgeEgressMode
}

type testUrEnclaveEgressSwitch struct {
	parts *testUrEnclaveEgressParts
	name  string
}

func (self *testUrEnclaveEgressParts) record(event string) error {
	self.events = append(self.events, event)
	return self.fails[event]
}

func (self *testUrEnclaveEgressSwitch) SetOn(on bool) {
	self.parts.record(fmt.Sprintf("%s %t", self.name, on))
}

func (self *testUrEnclaveEgressParts) SetEnclaveEgress(mode bridge.BridgeEgressMode) error {
	self.mode = mode
	return self.record("bridge " + urTunEgressModeName(mode))
}

func (self *testUrEnclaveEgressParts) tunUp(change *urTunChoiceChange) (*urTunStatus, error) {
	if change.RouteLocal == nil || *change.RouteLocal || change.DefaultEgress == nil {
		return nil, errors.New("the host's own route may stand in")
	}
	if err := self.record(fmt.Sprintf("tun %t", *change.DefaultEgress)); err != nil {
		return nil, err
	}
	status := &urTunStatus{Device: "ur0", EgressMode: urTunEgressModeName(self.mode), DefaultEgress: *change.DefaultEgress, DefaultRoute: *change.DefaultEgress}
	if self.tun != nil {
		self.tun(status)
	}
	return status, nil
}

func (self *testUrEnclaveEgressParts) egress() *urEnclaveEgressTun {
	return &urEnclaveEgressTun{
		destination: &testUrEnclaveEgressSwitch{parts: self, name: "destination"},
		resolver:    &testUrEnclaveEgressSwitch{parts: self, name: "resolver"},
		forward: func(tunInterface string, direct bool) error {
			return self.record(fmt.Sprintf("forward %s %t", tunInterface, direct))
		},
		bridge: func() (urEnclaveEgressBridge, error) { return self, self.fails["no bridge"] },
		tunUp:  self.tunUp,
	}
}

// Each mode in its order: what it closes first, the bridge before the tun, and a way out only at the end, once all of it
// stands. Whatever fails leaves the destination and the resolver closed.
func TestUrEnclaveEgressTun(t *testing.T) {
	refused := errors.New("refused")
	for name, c := range map[string]struct {
		mode   sidecar.EnclaveEgressMode
		fails  map[string]error
		tun    func(status *urTunStatus)
		events []string
		failed bool
	}{
		"auto":                   {mode: sidecar.EnclaveEgressAuto, events: []string{"resolver false", "bridge auto", "tun true", "forward ur0 false", "destination true", "resolver true"}},
		"exits":                  {mode: sidecar.EnclaveEgressExits, events: []string{"destination false", "resolver false", "bridge exits", "tun true", "forward ur0 false", "resolver true"}},
		"none":                   {mode: sidecar.EnclaveEgressNone, events: []string{"destination false", "resolver false", "bridge none", "tun false", "forward ur0 false"}},
		"direct":                 {mode: sidecar.EnclaveEgressDirect, events: []string{"destination false", "resolver false", "bridge none", "tun false", "forward ur0 true", "resolver true"}},
		"a mode it doesn't know": {mode: "open", failed: true, events: []string{"destination false", "resolver false"}},
		"no bridge yet":          {mode: sidecar.EnclaveEgressAuto, fails: map[string]error{"no bridge": refused}, failed: true, events: []string{"resolver false"}},
		"a bridge that refuses":  {mode: sidecar.EnclaveEgressAuto, fails: map[string]error{"bridge auto": refused}, failed: true, events: []string{"resolver false", "bridge auto"}},
		"a tun that refuses": {mode: sidecar.EnclaveEgressExits, fails: map[string]error{"tun true": refused}, failed: true,
			events: []string{"destination false", "resolver false", "bridge exits", "tun true"}},
		"a state that names another mode": {mode: sidecar.EnclaveEgressAuto, tun: func(status *urTunStatus) { status.EgressMode = "none" }, failed: true,
			events: []string{"resolver false", "bridge auto", "tun true"}},
		"a default route that another holds": {mode: sidecar.EnclaveEgressAuto, tun: func(status *urTunStatus) { status.DefaultRoute = false }, failed: true,
			events: []string{"resolver false", "bridge auto", "tun true"}},
		"a default route that stays": {mode: sidecar.EnclaveEgressNone, tun: func(status *urTunStatus) { status.DefaultRoute = true }, failed: true,
			events: []string{"destination false", "resolver false", "bridge none", "tun false"}},
		"the host's route in its place": {mode: sidecar.EnclaveEgressAuto, tun: func(status *urTunStatus) { status.RouteLocal = true }, failed: true,
			events: []string{"resolver false", "bridge auto", "tun true"}},
		"a kernel that doesn't forward": {mode: sidecar.EnclaveEgressAuto, fails: map[string]error{"forward ur0 false": refused}, failed: true,
			events: []string{"resolver false", "bridge auto", "tun true", "forward ur0 false"}},
	} {
		parts := &testUrEnclaveEgressParts{fails: c.fails, tun: c.tun}
		err := parts.egress().SetEgress(t.Context(), c.mode)
		if (err != nil) != c.failed || !slices.Equal(parts.events, c.events) {
			t.Errorf("%s: %q, %v", name, parts.events, err)
		}
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	parts := &testUrEnclaveEgressParts{}
	if err := parts.egress().SetEgress(ended, sidecar.EnclaveEgressDirect); !errors.Is(err, context.Canceled) ||
		!slices.Equal(parts.events, []string{"destination false", "resolver false"}) {
		t.Errorf("after its end: %q, %v", parts.events, err)
	}
}
