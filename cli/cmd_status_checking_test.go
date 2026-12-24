package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// While a new device checks its network's log, `ur status` says how far it is; before and after, what it did before.
func TestUrStatusSaysHowFarTheCheckOfTheLogIs(t *testing.T) {
	reply := &urStatusReply{Instance: "test", KeyStore: "memory", Networks: []urNetworkStatus{
		{NetworkId: sidecar.NewId(), State: "online", Config: string(sidecar.SidecarConfigFollowerStanding), ConfigChecking: &urConfigChecking{Done: 3200, Total: 10000}},
		{NetworkId: sidecar.NewId(), State: "online", Config: string(sidecar.SidecarConfigFollowerStanding), ConfigPin: 12},
	}}
	encoded, err := json.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	decoded := &urStatusReply{}
	if err := json.Unmarshal(encoded, decoded); err != nil {
		t.Fatal(err)
	}
	cli, out, _ := newTestUrCli("")
	printUrStatus(cli, decoded)
	for _, want := range []string{
		"  config:   checking the network's log on this device: 3200 of 10000 entries; nothing on the network is admitted before\n",
		"  config:   followed, at position 12\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("ur status printed:\n%s\nwithout %q", out.String(), want)
		}
	}
	if count := strings.Count(out.String(), "  config:"); count != 2 {
		t.Errorf("%d config lines", count)
	}
}
