package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// START-6: a log held at a feature this release lacks is named with the position, the feature and the update; a fork, a
// re-derivation and a log that follows on are not.
func TestStatusNamesAHeldLog(t *testing.T) {
	const held = "  config:   held at position 41: the network turned on implicit_tag_owners, which this ur does not know, so it signs and approves nothing here; run ur update\n"
	const followed = "  config:   followed, at position 40\n"
	for _, test := range []struct {
		name string
		stop *sidecar.ConfigForkError
		want string
	}{
		{name: "none", stop: nil, want: followed},
		{name: "a hold", stop: &sidecar.ConfigForkError{N: 41, UpgradeRequired: sidecar.AuthFeatureImplicitTagOwners}, want: held},
		{name: "a re-derivation", stop: &sidecar.ConfigForkError{N: 41, UpgradeRequired: sidecar.AuthFeatureImplicitTagOwners, Rederiving: true}, want: followed},
		{name: "a fork", stop: &sidecar.ConfigForkError{N: 41}, want: followed},
	} {
		network := &urNetworkStatus{Config: string(sidecar.SidecarConfigFollowerStanding), ConfigPin: 40}
		network.setConfigHold(test.stop)
		stdout := &bytes.Buffer{}
		printUrNetworkConfig(&urCli{stdout: stdout}, network)
		if screen := stdout.String(); !strings.HasPrefix(screen, test.want) {
			t.Errorf("%s reads %q, want %q", test.name, screen, test.want)
		}
	}
}

// A key change that no Owner's or Admin's device made for a day shows under the network's config line until one does.
func TestStatusNamesAnOverdueSocketKey(t *testing.T) {
	network := &urNetworkStatus{Config: string(sidecar.SidecarConfigFollowerStanding), ConfigPin: 40}
	stdout := &bytes.Buffer{}
	printUrNetworkConfig(&urCli{stdout: stdout}, network)
	if screen := stdout.String(); strings.Contains(screen, "key:") {
		t.Errorf("a key in time reads %q", screen)
	}
	network.SocketKeyOverdueSinceMs = 1800000000000
	stdout.Reset()
	printUrNetworkConfig(&urCli{stdout: stdout}, network)
	if screen := stdout.String(); !strings.Contains(screen, "key:") || !strings.Contains(screen, "2027-01-15T08:00:00Z") || !strings.Contains(screen, "Owner or Admin") {
		t.Errorf("an overdue key reads %q", screen)
	}
}
