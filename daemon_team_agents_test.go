//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's methods for the team's sessions (daemon_team_agents.go) are a person's alone: nothing of them is read or done
// for an agent, no act without the person's word, and none on params that it doesn't read.

package sidecar_test

import (
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestDaemonTeamAgentsAreForAPersonAlone(t *testing.T) {
	world := newTestTeamAccessWorld(t)
	world.standing(world.running, world.network)
	reads := map[string]bool{
		sidecar.DaemonMethodTeamAgents: true, sidecar.DaemonMethodTeamAgentPage: true, sidecar.DaemonMethodTeamAgentAnswers: true, sidecar.DaemonMethodTeamAgentUse: true,
	}
	acts := map[string]bool{
		sidecar.DaemonMethodTeamAgentAsk: true, sidecar.DaemonMethodTeamAgentCancel: true, sidecar.DaemonMethodTeamAgentShow: true, sidecar.DaemonMethodTeamAgentEnd: true,
		sidecar.DaemonMethodTeamAgentTask: true, sidecar.DaemonMethodTeamAgentStop: true, sidecar.DaemonMethodTeamAgentAnswer: true,
	}
	networkId := world.network.NetworkId()
	methods := sidecar.DaemonTeamAgentsMethods(func() []sidecar.DaemonNetwork {
		return []sidecar.DaemonNetwork{{NetworkId: networkId, Sidecar: world.running}}
	})
	if len(methods) != len(reads)+len(acts) {
		t.Fatalf("%d methods, not %d", len(methods), len(reads)+len(acts))
	}
	for _, method := range methods {
		if !reads[method.Name] && !acts[method.Name] || method.Confirm != acts[method.Name] || !method.Network {
			t.Errorf("%s: confirm %t, network %t", method.Name, method.Confirm, method.Network)
		}
		call := func(hello *sidecar.DaemonHello, confirmed bool, params string) error {
			_, err := method.Handler(t.Context(), &sidecar.DaemonCall{Hello: hello, NetworkId: networkId, Sidecar: world.running, Params: json.RawMessage(params), Confirmed: confirmed})
			return err
		}
		person := &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, PeerPid: int64(os.Getpid())}
		if err := call(&sidecar.DaemonHello{Mode: sidecar.DaemonModeMcp, PeerPid: int64(os.Getpid())}, true, `{}`); !errors.Is(err, sidecar.ErrTeamAgentPerson) {
			t.Errorf("%s answered an agent: %v", method.Name, err)
		}
		if err := call(&sidecar.DaemonHello{Mode: sidecar.DaemonModeControl}, true, `{}`); !errors.Is(err, sidecar.ErrTeamAgentPerson) {
			t.Errorf("%s answered a process it doesn't know: %v", method.Name, err)
		}
		if err := call(nil, true, `{}`); !errors.Is(err, sidecar.ErrTeamAgentPerson) {
			t.Errorf("%s answered whom it doesn't know: %v", method.Name, err)
		}
		if err := call(person, false, `{}`); acts[method.Name] && !errors.Is(err, sidecar.ErrTeamAgentPerson) {
			t.Errorf("%s ran without the person's word: %v", method.Name, err)
		}
		if err := call(person, true, `{"a_later_one":1}`); err == nil || err.Error() != "name what of the team's sessions this is about" {
			t.Errorf("%s took params that it doesn't read: %v", method.Name, err)
		}
	}
}
