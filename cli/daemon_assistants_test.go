// The daemon's server of outside assistants on a computer whose person signs in after the daemon started.

package cli

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

type testUrAssistantTools struct{}

func (self testUrAssistantTools) ServeAssistant(w http.ResponseWriter, r *http.Request, access *sidecar.AssistantAccess) {
}

func (self testUrAssistantTools) EndAssistant(approvalId sidecar.Id) {}

// The daemon starts its part before anybody signed in. The first sign-in has the computer able to serve, with no second
// start of the daemon, and the end of the part takes that away.
func TestDaemonServesAssistantsAfterTheFirstSignIn(t *testing.T) {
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
			stop = startUrAssistants(world.ctx, running, testUrAssistantTools{}, sidecar.NewNoopLogger())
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
	network.AdmitSidecar(network.Owner(), running.Identity(), network.Owner().MemberId, 0)
	world.standing(running, network)
	refusal := func() sidecar.AssistantServeRefusal {
		assistants, err := running.Assistants()
		if err != nil {
			t.Fatal(err)
		}
		view, err := assistants.View(world.ctx)
		if err != nil {
			t.Fatal(err)
		}
		return view.Here.Refusal
	}
	for end := time.Now().Add(urTestTimeout); refusal() != sidecar.AssistantServes; time.Sleep(10 * time.Millisecond) {
		if !time.Now().Before(end) {
			t.Fatalf("the computer can't serve after the sign-in: %q", refusal())
		}
	}
	stop()
	if got := refusal(); got != sidecar.AssistantServeRefusedApp {
		t.Errorf("a computer whose daemon ended its part answers %q", got)
	}
}
