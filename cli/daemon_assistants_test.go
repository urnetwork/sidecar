// The server of outside assistants on a computer whose person signs in after the daemon, or a Mac's app, started.

package cli

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
	"github.com/urnetwork/sidecar/sidecartest"
)

type testUrAssistantTools struct{}

func (self testUrAssistantTools) ServeAssistant(w http.ResponseWriter, r *http.Request, access *sidecar.AssistantAccess) {
}

func (self testUrAssistantTools) EndAssistant(approvalId sidecar.Id) {}

// The daemon starts its part before anybody signed in. The first sign-in has the computer able to serve, with no second
// start, and off until its person turns it on. The end of the part takes that away.
func TestAComputerServesAssistantsAfterTheFirstSignIn(t *testing.T) {
	testAssistantsAfterTheFirstSignIn(t, func(world *testUrFollowWorld, running *sidecar.Sidecar) func() {
		return running.FollowAssistants(world.ctx, testUrAssistantTools{})
	})
}

// So does an app that has no daemon. A test has one world of its own, whose hooks are the process's.
func TestAnAppServesAssistantsAfterTheFirstSignIn(t *testing.T) {
	testAssistantsAfterTheFirstSignIn(t, func(world *testUrFollowWorld, running *sidecar.Sidecar) func() {
		settings := sidecar.DefaultSidecarSettings()
		settings.Log = sidecar.NewNoopLogger()
		return mcp.ServeOwnAssistants(world.ctx, running, settings)
	})
}

// A computer whose part start starts, from before its first sign-in until the part's end.
func testAssistantsAfterTheFirstSignIn(t *testing.T, start func(world *testUrFollowWorld, running *sidecar.Sidecar) func()) {
	t.Helper()
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	var stop func()
	instance, err := world.net.StartInstance("assistants", &sidecartest.TestInstanceArgs{
		Start: func(running *sidecar.Sidecar) error {
			if running.Identity() != nil {
				return errors.New("signed in already")
			}
			if startUrConfigFollower(running, sidecar.NewNoopLogger()) == nil {
				return errors.New("no follower started")
			}
			stop = start(world, running)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	running, err := instance.AddSidecarIn(network.NetworkId(), nil)
	if err != nil {
		t.Fatal(err)
	}
	changed := make(chan struct{}, 1)
	defer running.AddEventCallback(func(sidecar.SidecarEvent) {
		select {
		case changed <- struct{}{}:
		default:
		}
	})()
	waitCtx, cancel := context.WithTimeout(world.ctx, urTestTimeout)
	defer cancel()
	network.AdmitSidecar(network.Owner(), running.Identity(), network.Owner().MemberId, 0)
	world.standing(running, network)
	here := func() *sidecar.AssistantServerStatus {
		assistants, err := running.Assistants()
		if err != nil {
			t.Fatal(err)
		}
		view, err := assistants.View(world.ctx)
		if err != nil {
			t.Fatal(err)
		}
		return view.Here
	}
	for here().Refusal != sidecar.AssistantServes {
		select {
		case <-changed:
		case <-waitCtx.Done():
			t.Fatalf("the computer can't serve after the sign-in: %q", here().Refusal)
		}
	}
	if status := here(); status.On || status.Address != "" {
		t.Errorf("a computer nobody turned on is on, at %q", status.Address)
	}
	stop()
	if got := here().Refusal; got != sidecar.AssistantServeRefusedApp {
		t.Errorf("a computer whose server ended answers %q", got)
	}
}
