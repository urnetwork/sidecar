//go:build (darwin || linux) && !ios && !android && !ios_extension && !sdk_mobile_bind && !sidecar_http

package cli

import (
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// ur daemon's own gateway, over a network whose signed policy gives each agent two dollars a day and twenty a month: a
// program's access names a budget within them, and an amount above asks for the person's approval, the access kept at
// the agent's default until then.
func TestUrDaemonHoldsAProgramsBudgetToTheNetworksPolicy(t *testing.T) {
	const usd int64 = 1_000_000_000
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	if !network.State().AuthFeatureOn(sidecar.AuthFeatureComputePolicy) {
		network.SetServiceSettings(&protocol.ServiceSettings{AuthFeatures: uint32(sidecar.AuthFeatureComputePolicy)})
	}
	network.SaveAclPolicy([]byte(`{
		"grants": [],
		"compute": {"budgets": [{"subjects": ["autogroup:member"], "per": "agent", "day_usd": 2, "month_usd": 20}]},
	}`), nil)
	engines := enginenet.NewEngines(t, world.net, testUrHostedEnginesSettings())
	engines.OpenNetwork(network.NetworkId())
	running := world.host(network, nil)
	world.standing(running, network)
	world.awaitMcpPolicy(running, network.Tip())

	directory := shortTestDirectory(t)
	settings := sidecar.DefaultSidecarSettings()
	gateway := newUrDaemonGateway(directory, settings, nil, sidecar.NewNoopLogger())
	defer gateway.Close()
	started := startTestUrDaemon(t, directory, func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(network.NetworkId(), running); err != nil {
			t.Fatal(err)
		}
		if err := startUrDaemonGateway(daemon, gateway, settings, sidecar.NewNoopLogger()); err != nil {
			t.Fatal(err)
		}
	})
	cli, _, _ := newTestUrCli(started.socketPath)
	makes := func(day int64, month int64) (*sidecar.GatewayGrant, []*sidecar.GatewayGrantRaiseOutcome) {
		t.Helper()
		made := &sidecar.GatewayGrantsReply{}
		if err := cli.callDaemon(world.ctx, sidecar.DaemonMethodGatewayGrants, &sidecar.GatewayGrantsParams{
			Action: sidecar.GatewayGrantsActionMake, Harness: "codex", Network: network.NetworkId().String(), DayNanoUsd: &day, MonthNanoUsd: &month,
		}, false, made); err != nil {
			t.Fatal(err)
		}
		if len(made.Grants) != 1 || made.Grants[0].Grant == nil {
			t.Fatalf("made %d grants", len(made.Grants))
		}
		return made.Grants[0].Grant, made.Raises
	}
	grant, raises := makes(1*usd, 20*usd)
	if grant.DayNanoUsd == nil || *grant.DayNanoUsd != 1*usd || grant.MonthNanoUsd == nil || *grant.MonthNanoUsd != 20*usd || len(raises) != 0 {
		t.Fatalf("a budget within the policy's made %+v and asked %d raises", grant, len(raises))
	}
	// five dollars is what the server gives an agent where the policy says nothing
	grant, raises = makes(5*usd, 1*usd)
	if len(raises) != 1 || raises[0].Period != "day" || raises[0].DefaultNanoUsd != 2*usd || raises[0].Outcome == sidecar.GatewayRaiseDone {
		t.Fatalf("a day above the policy's asked %+v", raises)
	}
	if grant.DayNanoUsd != nil || grant.MonthNanoUsd == nil || *grant.MonthNanoUsd != 1*usd {
		t.Fatalf("a day above the policy's made %+v", grant)
	}
}
