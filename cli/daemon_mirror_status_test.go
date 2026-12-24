// `ur status`'s coverage lines on a running daemon (INST-26, LIFE-5; §11.13's status row): the mirrors its composition
// binds to a network keep the repos the network's log designates this device for, and the lines say so, over real
// engines. status_coverage_test.go prints replies of its own.

package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// Before a designation the network is named unmirrored; once `ur indexer add --services=mirror` names this device, the
// daemon mirrors the network's config repo in full with nothing further asked of it.
func TestUrStatusShowsTheDaemonsMirrorsCoverage(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*urTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	settings := enginenet.DefaultEnginesSettings()
	settings.FollowBeforeExchange = true
	engines := enginenet.NewEngines(t, net, settings)
	instance, err := net.StartInstance("indexer", &sidecartest.TestInstanceArgs{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	networkId := sidecar.NewId()
	engines.OpenNetwork(networkId)
	engines.Api().SetPersonalOwner(networkId, sidecar.NewId())
	running, err := instance.AddSidecarIn(networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	follower := startUrConfigFollower(running, sidecar.NewNoopLogger())
	if _, err := follower.WaitStanding(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := urDaemonEvsClient(running); err != nil {
		t.Fatal(err)
	}

	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(networkId, running); err != nil {
			t.Fatal(err)
		}
		for _, method := range append(urIndexerDesignationMethods(nil), urStatusCoverageMethods(&urDaemonNetwork{daemon: daemon})...) {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli := newUnitTestUrCli(t, daemon.socketPath, t.TempDir(), &testUnitRunner{})
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	var output bytes.Buffer
	cli.stdout = &output
	status := func() string {
		output.Reset()
		printUrStatusCoverage(ctx, cli)
		return output.String()
	}
	client := follower.Client()
	full := "coverage:   repo " + sidecar.Id(client.State().Genesis().GetConfigRepoId()).String() + " full\n"
	if lines := status(); !strings.Contains(lines, "unmirrored: network "+networkId.String()) || strings.Contains(lines, "coverage:") {
		t.Fatalf("before the designation:\n%s", lines)
	}

	// the daily git-lfs prunes are bound beside the mirrors, and a network with no mount has no line of them
	if lines, err := running.LfsPruneStatusLines(ctx); err != nil || len(lines) != 0 {
		t.Fatalf("the git-lfs prunes of a network with no mount: %q, %v", lines, err)
	}

	if code := cli.main(ctx, []string{"ur", "indexer", "add", "--services=mirror", "--network=" + networkId.String()}); code != urExitOk {
		t.Fatalf("designate this device: %d: %v", code, cli.stderr)
	}
	if err := client.CatchUp(ctx); err != nil {
		t.Fatal(err)
	}
	for {
		_, changed := net.Clock().WatchTimers()
		lines := status()
		if strings.Contains(lines, full) {
			indexer := "indexer:    " + running.Identity().SidecarId.String() + " (network scope): services mirror; newest sign "
			if !strings.Contains(lines, indexer) || strings.Contains(lines, "unmirrored: network") {
				t.Fatalf("with the config repo mirrored:\n%s", lines)
			}
			return
		}
		// the mirrors look at the plan again, or finish the round they are in, and wait on the clock anew
		net.Clock().Advance(sidecar.DefaultEvsMirrorHostSettings().PlanInterval)
		select {
		case <-changed:
		case <-ctx.Done():
			t.Fatalf("the config repo is not mirrored in full:\n%s", lines)
		}
	}
}
