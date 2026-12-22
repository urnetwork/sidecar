package main

// `ur status`'s config line (DESIGN-COMPUTE §16.6): a network that turned on a feature this ur lacks shows where its
// log is held and the command that ends it, never that it follows.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestUrStatusNamesTheUpdateAHeldNetworkNeeds(t *testing.T) {
	reply := &urStatusReply{Instance: "test", KeyStore: "memory", Networks: []urNetworkStatus{
		{NetworkId: sidecar.NewId(), State: "online", Config: string(sidecar.SidecarConfigFollowerStanding), ConfigPin: 41,
			ConfigUpgradeRequired: (sidecar.AuthFeatureListeners | sidecar.AuthFeatureEnclaves).String()},
		{NetworkId: sidecar.NewId(), State: "online", Config: string(sidecar.SidecarConfigFollowerStanding), ConfigPin: 7,
			ConfigUpgradeRequired: sidecar.AuthFeature(0).String()},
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
	shown := out.String()
	for _, want := range []string{
		"  config:   held at position 41: the network turned on listeners,enclaves, which this ur lacks; `ur update` updates it\n",
		"  config:   followed, at position 7\n",
	} {
		if !strings.Contains(shown, want) {
			t.Fatalf("ur status printed:\n%s\nwithout %q", shown, want)
		}
	}
	if strings.Contains(shown, "followed, at position 41") {
		t.Fatalf("ur status says a held network is followed:\n%s", shown)
	}
}
