//go:build linux

// ur's side of the packages' helper (unlock_linux.go) over a fake bus: only root's yes unlocks, each other answer is
// its refusal, and the connection is closed however an asking ends. The helper with the real polkit is
// cli/ur-unlock's own test.

package cli

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The bus as a test answers it.
type testLinuxUnlockBus struct {
	startErr error
	runBy    uint32
	answer   string
	askErr   error
	// what was asked, and whether the connection was closed
	asked  []string
	closed bool
	// runs while the prompt is open
	whileOpen func()
}

func (self *testLinuxUnlockBus) start(ctx context.Context, name string) (string, error) {
	return ":1.7", self.startErr
}

func (self *testLinuxUnlockBus) user(ctx context.Context, connection string) (uint32, error) {
	return self.runBy, nil
}

func (self *testLinuxUnlockBus) ask(ctx context.Context, connection string, field string, site string, account string) (string, error) {
	self.asked = append(self.asked, connection+" "+field+" "+site+" "+account)
	if self.whileOpen != nil {
		self.whileOpen()
	}
	return self.answer, self.askErr
}

func (self *testLinuxUnlockBus) Close() error {
	self.closed = true
	return nil
}

func TestLinuxHelperUnlockTakesRootsYesAlone(t *testing.T) {
	for name, asking := range map[string]struct {
		bus    testLinuxUnlockBus
		reason sidecar.PersonUnlockReason
		asked  int
	}{
		"yes":                    {bus: testLinuxUnlockBus{answer: "yes"}, asked: 1},
		"no":                     {bus: testLinuxUnlockBus{answer: "no"}, reason: sidecar.PersonUnlockDeclined, asked: 1},
		"no agent":               {bus: testLinuxUnlockBus{answer: "no_agent"}, reason: sidecar.PersonUnlockNoAgent, asked: 1},
		"allowed without asking": {bus: testLinuxUnlockBus{answer: "never_asks"}, reason: sidecar.PersonUnlockNeverAsks, asked: 1},
		"a prompt is open":       {bus: testLinuxUnlockBus{answer: "busy"}, reason: sidecar.PersonUnlockStillOpen, asked: 1},
		"polkit failed":          {bus: testLinuxUnlockBus{answer: "failed"}, reason: sidecar.PersonUnlockFailed, asked: 1},
		"an unknown answer":      {bus: testLinuxUnlockBus{answer: "YES"}, reason: sidecar.PersonUnlockFailed, asked: 1},
		"a yes beside an error":  {bus: testLinuxUnlockBus{answer: "yes", askErr: errors.New("a bus's error")}, reason: sidecar.PersonUnlockFailed, asked: 1},
		"not installed":          {bus: testLinuxUnlockBus{startErr: errLinuxUnlockAbsent, answer: "yes"}, reason: sidecar.PersonUnlockNotInstalled},
		"it does not start":      {bus: testLinuxUnlockBus{startErr: errors.New("a bus's error"), answer: "yes"}, reason: sidecar.PersonUnlockFailed},
		"another user's program": {bus: testLinuxUnlockBus{runBy: 1000, answer: "yes"}, reason: sidecar.PersonUnlockNotInstalled},
	} {
		bus := asking.bus
		unlock := &linuxHelperUnlock{dial: func(ctx context.Context) (linuxUnlockBus, error) { return &bus, nil }}
		err := unlock.Unlock(t.Context(), &sidecar.PersonUnlockPrompt{Purpose: sidecar.PersonUnlockPassword, Site: "shop.example", Account: "ada"})
		var refusal *sidecar.PersonUnlockRefusal
		if asking.reason == "" && err != nil || asking.reason != "" && (!errors.As(err, &refusal) || refusal.Reason != asking.reason) {
			t.Errorf("%s: %v, want %q", name, err, asking.reason)
		}
		if len(bus.asked) != asking.asked || asking.asked == 1 && bus.asked[0] != ":1.7 password shop.example ada" || !bus.closed {
			t.Errorf("%s: asked %q, closed %v", name, bus.asked, bus.closed)
		}
	}
	// a login as root names the cloud computer, the network and what runs there, whose bar is no part of a network's name
	root := &testLinuxUnlockBus{answer: "yes"}
	err := (&linuxHelperUnlock{dial: func(ctx context.Context) (linuxUnlockBus, error) { return root, nil }}).Unlock(t.Context(),
		&sidecar.PersonUnlockPrompt{Purpose: sidecar.PersonUnlockEnclaveRoot, Device: "studio", Network: "ac|me", Command: "reset"})
	if want := `:1.7 enclave_root studio ac?me|run "reset" there`; err != nil || len(root.asked) != 1 || root.asked[0] != want {
		t.Errorf("a login as root: asked %q, %v, want %q", root.asked, err, want)
	}
	// a yes that comes once the asking ended is nobody's
	ctx, cancel := context.WithCancel(t.Context())
	bus := &testLinuxUnlockBus{answer: "yes", whileOpen: cancel}
	unlock := &linuxHelperUnlock{dial: func(ctx context.Context) (linuxUnlockBus, error) { return bus, nil }}
	var refusal *sidecar.PersonUnlockRefusal
	if err := unlock.Unlock(ctx, &sidecar.PersonUnlockPrompt{}); !errors.As(err, &refusal) || refusal.Reason != sidecar.PersonUnlockEnded || !bus.closed {
		t.Errorf("a late yes: %v, closed %v", err, bus.closed)
	}
	// no system bus at all
	unlock.dial = func(ctx context.Context) (linuxUnlockBus, error) { return nil, errors.New("no socket") }
	if err := unlock.Unlock(t.Context(), &sidecar.PersonUnlockPrompt{}); !errors.As(err, &refusal) || refusal.Reason != sidecar.PersonUnlockNotInstalled {
		t.Errorf("no system bus: %v", err)
	}
}
